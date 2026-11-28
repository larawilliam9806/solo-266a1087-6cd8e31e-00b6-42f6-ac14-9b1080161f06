"""Streaming downloads of deleted logs held open by a recorded process.

Design constraints implemented here:

* A download is served from its own read-only descriptor opened through
  ``/proc/<holder-pid>/fd/<fd>``.  Once opened, the descriptor (and therefore
  the unlinked inode) stays valid even if the original writer exits.
* Content is read with ``pread`` in fixed-size chunks.  Memory consumption is
  bounded by ``chunk_size`` regardless of the requested byte range, and no
  temporary or cache copy is written to disk.
* The byte range is validated against ``st_size`` observed at open time; later
  appends never change the response length.
* Every exit path (completed, read error, client disconnect, cancellation)
  closes the descriptor exactly once.
* Only append-style writers (``O_APPEND`` on the holder's descriptor) are
  accepted, because byte offsets are only stable for append-only logs.
"""

from __future__ import annotations

import asyncio
import os
import stat as stat_module
import threading
import uuid
from dataclasses import dataclass, field
from typing import Any, AsyncIterator
from urllib.parse import quote

from starlette.concurrency import run_in_threadpool
from starlette.responses import StreamingResponse

from .errors import AssessmentError
from .procfs import iso_now, parse_deleted_link, read_boot_id, read_pid_identity

O_APPEND_FLAG = 0o2000

DEFAULT_CHUNK_SIZE = 64 * 1024
MIN_CHUNK_SIZE = 4 * 1024
MAX_CHUNK_SIZE = 1024 * 1024

# Read errors that mean "retry the same offset later" rather than "give up".
_TRANSIENT_READ_ERRNOS = {11, 4}  # EAGAIN/EWOULDBLOCK, EINTR

TERMINAL_STATUSES = {"completed", "failed", "aborted"}


@dataclass
class DownloadSession:
    id: str
    assessment_id: str
    file_key: str
    display_path: str
    source_pid: int
    source_fd: int
    start: int
    end: int
    total_size_at_open: int
    explicit_range: bool
    opened_at: str
    allocated_bytes_at_open: int = 0
    allocated_blocks_512_at_open: int = 0
    chunk_size: int = DEFAULT_CHUNK_SIZE
    status: str = "streaming"
    bytes_sent: int = 0
    error_code: str | None = None
    error_message: str | None = None
    closed_at: str | None = None
    _fd: int | None = field(default=None, repr=False)
    _io_lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def __del__(self) -> None:  # pragma: no cover - last-resort safety net
        fd = getattr(self, "_fd", None)
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
            self._fd = None

    @property
    def length(self) -> int:
        return max(0, self.end - self.start + 1)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "session_id": self.id,
            "assessment_id": self.assessment_id,
            "file_key": self.file_key,
            "display_path": self.display_path,
            "source_pid": self.source_pid,
            "source_fd": self.source_fd,
            "start": self.start,
            "end": self.end,
            "length": self.length,
            "total_size_at_open": self.total_size_at_open,
            "allocated_bytes_at_open": self.allocated_bytes_at_open,
            "allocated_blocks_512_at_open": self.allocated_blocks_512_at_open,
            "opened_at": self.opened_at,
            "status": self.status,
            "active": self.status == "streaming",
            "bytes_sent": self.bytes_sent,
            "error_code": self.error_code,
            "error_message": self.error_message,
            "closed_at": self.closed_at,
        }


class DownloadManager:
    """Tracks active download descriptors without blocking assessments.

    The manager lock only protects small metadata dictionaries; chunk reads and
    streaming happen outside it, so creating assessments or rechecks never
    waits for a download to finish.
    """

    def __init__(self, *, chunk_size: int = DEFAULT_CHUNK_SIZE, retained_sessions: int = 200) -> None:
        self.chunk_size = max(MIN_CHUNK_SIZE, min(MAX_CHUNK_SIZE, int(chunk_size)))
        self.retained_sessions = max(10, int(retained_sessions))
        self._lock = threading.RLock()
        self._sessions: dict[str, DownloadSession] = {}
        self._order: list[str] = []

    # ------------------------------------------------------------------
    # Session lifecycle
    # ------------------------------------------------------------------
    def open_session(
        self,
        *,
        fd: int,
        assessment_id: str,
        file_key: str,
        display_path: str,
        source_pid: int,
        source_fd: int,
        start: int,
        end: int,
        total_size_at_open: int,
        explicit_range: bool,
        allocated_bytes_at_open: int = 0,
        allocated_blocks_512_at_open: int = 0,
    ) -> DownloadSession:
        session = DownloadSession(
            id="dls_" + uuid.uuid4().hex[:16],
            assessment_id=assessment_id,
            file_key=file_key,
            display_path=display_path,
            source_pid=source_pid,
            source_fd=source_fd,
            start=start,
            end=end,
            total_size_at_open=total_size_at_open,
            explicit_range=explicit_range,
            opened_at=iso_now(),
            allocated_bytes_at_open=allocated_bytes_at_open,
            allocated_blocks_512_at_open=allocated_blocks_512_at_open,
            chunk_size=self.chunk_size,
        )
        session._fd = fd
        with self._lock:
            self._sessions[session.id] = session
            self._order.append(session.id)
            self._prune_locked()
        return session

    def _prune_locked(self) -> None:
        # Keep a bounded history for observability.  Only terminal sessions are
        # eligible; active sessions are never dropped.
        while len(self._order) > self.retained_sessions:
            for index, session_id in enumerate(self._order):
                session = self._sessions.get(session_id)
                if session is None or session.status in TERMINAL_STATUSES:
                    self._order.pop(index)
                    self._sessions.pop(session_id, None)
                    break
            else:  # pragma: no cover - all sessions active
                return

    def get(self, session_id: str) -> DownloadSession | None:
        with self._lock:
            return self._sessions.get(session_id)

    def require(self, session_id: str) -> DownloadSession:
        session = self.get(session_id)
        if session is None:
            raise AssessmentError(404, "download_session_not_found", f"下载会话不存在：{session_id}")
        return session

    def finish(
        self,
        session_id: str,
        status: str,
        error_code: str | None = None,
        error_message: str | None = None,
    ) -> None:
        """Release the descriptor and record a terminal status.

        Idempotent: the first terminal status wins, and the descriptor is
        closed exactly once even if the response path and the generator unwind
        concurrently.
        """
        session = self.get(session_id)
        if session is None:
            return

        # The read path takes the same lock, so close cannot race a pread().
        with session._io_lock:
            fd = session._fd
            if fd is not None:
                session._fd = None
                try:
                    os.close(fd)
                except OSError:
                    pass

        with self._lock:
            if session.status == "streaming":
                session.status = status
                session.error_code = error_code
                session.error_message = error_message
            session.closed_at = session.closed_at or iso_now()

    def release(self, session_id: str, *, reason: str = "download_interrupted") -> None:
        self.finish(
            session_id,
            "aborted",
            reason,
            "下载未正常完成（客户端断开、响应取消或读取中止），已释放本次持有的句柄。",
        )

    # ------------------------------------------------------------------
    # Streaming
    # ------------------------------------------------------------------
    def read_chunk(self, session_id: str, offset: int, size: int) -> bytes | None:
        """Read up to ``size`` bytes at ``offset``; ``None`` means transient."""
        session = self.get(session_id)
        if session is None:
            return b""
        with session._io_lock:
            if session._fd is None:
                return b""
            try:
                return os.pread(session._fd, size, offset)
            except OSError as exc:
                if exc.errno in _TRANSIENT_READ_ERRNOS:
                    return None
                raise

    def add_progress(self, session_id: str, sent: int) -> None:
        with self._lock:
            session = self._sessions.get(session_id)
            if session is not None:
                session.bytes_sent += sent

    async def stream(self, session_id: str) -> AsyncIterator[bytes]:
        session = self.get(session_id)
        if session is None:  # pragma: no cover - session is registered first
            return

        offset = session.start
        end = session.end
        chunk_size = session.chunk_size
        transient_retries = 0
        try:
            while offset <= end:
                wanted = min(chunk_size, end - offset + 1)
                try:
                    chunk = await run_in_threadpool(self.read_chunk, session_id, offset, wanted)
                except OSError as exc:
                    self.finish(
                        session_id,
                        "failed",
                        "read_error",
                        f"读取已删日志失败：{exc}",
                    )
                    return
                if chunk is None:
                    transient_retries += 1
                    if transient_retries > 5:
                        self.finish(
                            session_id,
                            "failed",
                            "read_error",
                            "读取已删日志多次被信号/非阻塞条件中断，已停止并释放句柄。",
                        )
                        return
                    await _sleep(0.05 * transient_retries)
                    continue
                transient_retries = 0
                if not chunk:
                    # The file shrank below the length observed at open time.
                    self.finish(
                        session_id,
                        "failed",
                        "short_read",
                        (
                            "读取提前结束：文件在打开后变短，未能按打开时的长度"
                            f"（{session.total_size_at_open} 字节）完整返回；已释放句柄。"
                        ),
                    )
                    return
                offset += len(chunk)
                self.add_progress(session_id, len(chunk))
                yield chunk
            self.finish(session_id, "completed")
        except BaseException:
            self.release(session_id)
            raise
        finally:
            # Covers completion (no-op) and any abnormal unwind that did not
            # pass through the except branch (e.g. GeneratorExit).
            self.release(session_id)

    # ------------------------------------------------------------------
    # Introspection for live assessment results
    # ------------------------------------------------------------------
    def session_views(self) -> list[dict[str, Any]]:
        with self._lock:
            return [session.to_dict() for session in self._sessions.values()]

    def active_session_views(self) -> list[dict[str, Any]]:
        with self._lock:
            return [
                session.to_dict()
                for session in self._sessions.values()
                if session.status == "streaming"
            ]

    def active_file_keys(self) -> set[str]:
        with self._lock:
            return {
                session.file_key
                for session in self._sessions.values()
                if session.status == "streaming"
            }

    def active_groups(self) -> list[dict[str, Any]]:
        """Group active sessions by inode for the live result's separate list."""
        groups: dict[str, dict[str, Any]] = {}
        for session in self.session_views():
            if not session["active"]:
                continue
            key = session["file_key"]
            group = groups.get(key)
            if group is None:
                group = {
                    "file_key": key,
                    "display_path": session["display_path"],
                    "held_by_download_session": True,
                    "download_held": True,
                    "counted_in_estimate": False,
                    "not_counted_reasons": ["held_by_download_session"],
                    "message": "该日志当前由下载会话持有，暂不计入可回收量。",
                    "download_session_count": 0,
                    "session_ids": [],
                    "source_pids": [],
                    "assessment_ids": [],
                    "sessions": [],
                }
                groups[key] = group
            group["download_session_count"] += 1
            group["session_ids"].append(session["id"])
            if session["source_pid"] not in group["source_pids"]:
                group["source_pids"].append(session["source_pid"])
            if session["assessment_id"] not in group["assessment_ids"]:
                group["assessment_ids"].append(session["assessment_id"])
            group["sessions"].append(session)
        return [groups[key] for key in sorted(groups)]


async def _sleep(seconds: float) -> None:
    await asyncio.sleep(seconds)


class DownloadStreamingResponse(StreamingResponse):
    """Streaming response that releases the download descriptor on every exit."""

    def __init__(
        self,
        content: AsyncIterator[bytes],
        *,
        release: Any,
        **kwargs: Any,
    ) -> None:
        super().__init__(content, **kwargs)
        self._release = release

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        try:
            await super().__call__(scope, receive, send)
        finally:
            self._release()


# ----------------------------------------------------------------------
# Source verification
# ----------------------------------------------------------------------
def _read_fd_flags(pid: int, fd: int, proc_root: str) -> int | None:
    path = os.path.join(proc_root, str(pid), "fdinfo", str(fd))
    try:
        with open(path, "r", encoding="ascii", errors="replace") as handle:
            for line in handle:
                if line.startswith("flags:"):
                    raw = line.split(":", 1)[1].strip()
                    try:
                        return int(raw, 8)
                    except ValueError:
                        return None
    except (FileNotFoundError, PermissionError, OSError):
        return None
    return None


def _same_identity(recorded: dict[str, Any], current: Any) -> bool:
    if current.is_terminated:
        return False
    if current.start_time_ticks is None:
        return False
    if recorded.get("start_time_ticks") != current.start_time_ticks:
        return False
    recorded_boot = recorded.get("boot_id")
    if recorded_boot and current.boot_id and recorded_boot != current.boot_id:
        return False
    return True


def _candidate_fds(pid: int, recorded_fds: list[int], proc_root: str) -> tuple[list[int], dict[str, Any] | None]:
    candidates: list[int] = []
    seen: set[int] = set()
    for fd in recorded_fds:
        if isinstance(fd, int) and fd >= 0 and fd not in seen:
            seen.add(fd)
            candidates.append(fd)

    fd_dir = os.path.join(proc_root, str(pid), "fd")
    try:
        with os.scandir(fd_dir) as scanner:
            found = sorted(int(entry.name) for entry in scanner if entry.name.isdigit())
    except PermissionError as exc:
        return candidates, {"code": "fd_dir_permission_denied", "pid": pid, "message": str(exc)}
    except OSError as exc:
        return candidates, {"code": "fd_dir_unreadable", "pid": pid, "message": str(exc)}

    for fd in found:
        if fd not in seen:
            seen.add(fd)
            candidates.append(fd)
    return candidates, None


def _audit_online_holders(
    file_record: dict[str, Any],
    proc_root: str,
    boot_id: str | None,
) -> list[dict[str, Any]]:
    """Refuse the download when any still-live recorded holder is not O_APPEND.

    Appending from a non-append descriptor can overwrite earlier bytes, which
    makes a byte range unverifiable.  Holders that have already exited cannot
    write any more and are skipped; their identity is irrelevant to this check.
    """
    problems: list[dict[str, Any]] = []
    expected_key = file_record["file_key"]
    for holder in file_record.get("holders", []):
        pid = holder.get("pid")
        if not isinstance(pid, int):
            continue
        current = read_pid_identity(pid, proc_root, boot_id)
        if current.is_terminated:
            continue
        recorded = file_record.get("holder_identities", {}).get(str(pid), {})
        if not _same_identity(recorded, current):
            # The verified holder must match; other recorded holders that were
            # reused are simply a different process now and cannot be audited.
            problems.append(
                {
                    "pid": pid,
                    "code": "holder_identity_changed_or_reused",
                    "message": (
                        f"记录中的持有者 PID {pid} 已被退出或被复用，无法确认当前打开该文件的进程"
                        "仍是原写入者；为免认错文件，已拒绝留取。"
                    ),
                }
            )
            continue

        for item in holder.get("fds", []):
            fd = item.get("fd")
            if not isinstance(fd, int):
                continue
            fd_path = os.path.join(proc_root, str(pid), "fd", str(fd))
            try:
                fd_stat = os.stat(fd_path)
            except OSError:
                continue
            if f"{fd_stat.st_dev}:{fd_stat.st_ino}" != expected_key:
                continue
            flags = _read_fd_flags(pid, fd, proc_root)
            if flags is None:
                problems.append(
                    {
                        "pid": pid,
                        "fd": fd,
                        "code": "append_flag_unreadable",
                        "message": "仍有一个持有者打开着该日志，但无法读取其 FD 打开标志，不能确认是追加式写入。",
                    }
                )
            elif not flags & O_APPEND_FLAG:
                problems.append(
                    {
                        "pid": pid,
                        "fd": fd,
                        "code": "not_append_only",
                        "message": "仍有一个持有者以非 O_APPEND 方式打开该日志，偏移可能被覆盖写入，不能按追加式日志留取。",
                    }
                )
    return problems


def open_verified_source(file_record: dict[str, Any], proc_root: str = "/proc") -> dict[str, Any]:
    """Open a fresh read-only descriptor on the recorded deleted log.

    Verifies, against the assessment record and the live process table:
    the holder PID's start time (PID-reuse defense), the descriptor's
    device:inode, that the file is still a deleted regular file, and that the
    holder opened it with ``O_APPEND``.
    """
    expected_key = file_record["file_key"]
    holder_identities = file_record.get("holder_identities") or {}
    holders_by_pid = {
        int(holder["pid"]): holder for holder in file_record.get("holders", []) if "pid" in holder
    }
    if not holder_identities:
        raise AssessmentError(
            409,
            "download_source_unavailable",
            "评估记录中没有可用于核实的持有进程身份，无法安全留取该日志。",
            {"file_key": expected_key, "reason": "no_recorded_holders"},
        )

    boot_id = read_boot_id(proc_root)
    attempts: list[dict[str, Any]] = []

    for pid_text in sorted(holder_identities, key=lambda value: int(value)):
        pid = int(pid_text)
        recorded = holder_identities[pid_text] or {}
        current = read_pid_identity(pid, proc_root, boot_id)
        if not _same_identity(recorded, current):
            attempts.append(
                {
                    "pid": pid,
                    "code": "holder_identity_changed_or_exited",
                    "message": (
                        f"持有者 PID {pid} 已退出、无法确认身份或启动时刻已变化"
                        "（PID 可能已被复用），不能据记录核实其打开的文件。"
                    ),
                    "recorded_start_time_ticks": recorded.get("start_time_ticks"),
                    "current_start_time_ticks": current.start_time_ticks,
                    "current_state": current.state,
                }
            )
            continue

        recorded_fds = [
            item["fd"]
            for item in holders_by_pid.get(pid, {}).get("fds", [])
            if isinstance(item.get("fd"), int)
        ]
        candidates, scan_error = _candidate_fds(pid, recorded_fds, proc_root)
        if scan_error:
            attempts.append(scan_error)

        for fd in candidates:
            fd_path = os.path.join(proc_root, str(pid), "fd", str(fd))
            try:
                link_target = os.readlink(fd_path)
            except FileNotFoundError:
                continue
            except OSError as exc:
                attempts.append(
                    {"pid": pid, "fd": fd, "code": "fd_link_unreadable", "message": str(exc)}
                )
                continue

            try:
                fd_stat = os.stat(fd_path)
            except FileNotFoundError:
                continue
            except OSError as exc:
                attempts.append(
                    {"pid": pid, "fd": fd, "code": "fd_stat_unreadable", "message": str(exc)}
                )
                continue

            actual_key = f"{fd_stat.st_dev}:{fd_stat.st_ino}"
            if actual_key != expected_key:
                continue
            if not stat_module.S_ISREG(fd_stat.st_mode):
                attempts.append(
                    {"pid": pid, "fd": fd, "code": "not_regular_file", "message": "FD 不是常规文件。"}
                )
                continue
            if parse_deleted_link(link_target) is None or fd_stat.st_nlink != 0:
                attempts.append(
                    {
                        "pid": pid,
                        "fd": fd,
                        "code": "file_not_deleted",
                        "message": "该 FD 指向的文件仍有目录链接，不是已删除日志，无法按删除后内容留取。",
                    }
                )
                continue

            flags = _read_fd_flags(pid, fd, proc_root)
            if flags is None:
                attempts.append(
                    {
                        "pid": pid,
                        "fd": fd,
                        "code": "append_flag_unreadable",
                        "message": "无法读取持有者 FD 的打开标志，不能确认这是追加式日志。",
                    }
                )
                continue
            if not flags & O_APPEND_FLAG:
                attempts.append(
                    {
                        "pid": pid,
                        "fd": fd,
                        "code": "not_append_only",
                        "message": "持有者未以 O_APPEND 打开该文件，偏移可能被覆盖写入，不能按追加式日志留取。",
                    }
                )
                continue

            try:
                new_fd = os.open(fd_path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
            except OSError as exc:
                attempts.append(
                    {
                        "pid": pid,
                        "fd": fd,
                        "code": "reopen_failed",
                        "message": f"无法通过 /proc 重新打开该已删日志：{exc}",
                    }
                )
                continue

            try:
                opened_stat = os.fstat(new_fd)
                opened_key = f"{opened_stat.st_dev}:{opened_stat.st_ino}"
                if opened_key != expected_key or not stat_module.S_ISREG(opened_stat.st_mode):
                    raise AssessmentError(
                        409,
                        "download_source_changed",
                        "重新打开的文件与评估记录中的 device:inode 不一致，可能发生了 FD 复用；已放弃下载。",
                        {"file_key": expected_key, "opened_key": opened_key},
                    )

                # Re-check identity after open so a PID reuse between the first
                # check and open() cannot smuggle in another process's FD.
                after = read_pid_identity(pid, proc_root, boot_id)
                if not _same_identity(recorded, after):
                    raise AssessmentError(
                        409,
                        "download_source_identity_changed",
                        f"打开文件期间持有者 PID {pid} 的身份发生变化（可能被复用或已退出）；已放弃下载。",
                        {"file_key": expected_key, "pid": pid},
                    )
            except BaseException:
                try:
                    os.close(new_fd)
                except OSError:
                    pass
                raise

            # Audit every *other* recorded holder that is still alive.  A
            # non-append writer could overwrite the ranges we are about to
            # serve, so a single such holder refuses the whole download.
            audit_problems = _audit_online_holders(file_record, proc_root, boot_id)
            if audit_problems:
                try:
                    os.close(new_fd)
                except OSError:
                    pass
                raise AssessmentError(
                    409,
                    "download_source_not_append_only",
                    "该日志仍有持有者以非追加方式打开，或无法核实其打开标志，"
                    "不能保证按字节范围留取的是追加内容；未开始下载。",
                    {
                        "file_key": expected_key,
                        "display_path": file_record.get("display_path"),
                        "problems": audit_problems,
                        "attempts": attempts,
                    },
                )

            return {
                "fd": new_fd,
                "pid": pid,
                "source_fd": fd,
                "total_size_at_open": int(opened_stat.st_size),
                "device": opened_stat.st_dev,
                "inode": opened_stat.st_ino,
                "link_target": link_target,
            }

    raise AssessmentError(
        409,
        "download_source_unavailable",
        "无法核实评估记录中的持有进程身份或该进程当前打开的已删追加式日志，未开始下载。",
        {
            "file_key": expected_key,
            "display_path": file_record.get("display_path"),
            "attempts": attempts,
            "reason": "no_verified_append_only_deleted_holder",
        },
    )


def content_disposition(display_path: str) -> str:
    name = os.path.basename(display_path) or "deleted-log"
    ascii_name = name.encode("ascii", "replace").decode("ascii").replace('"', "_")
    quoted = quote(name, safe="")
    return f"attachment; filename=\"{ascii_name}\"; filename*=UTF-8''{quoted}"


# ----------------------------------------------------------------------
# Byte-range handling
# ----------------------------------------------------------------------
@dataclass(frozen=True)
class RangeSpec:
    """A parsed but not yet size-resolved request; None bounds mean open-ended."""

    start: int | None
    end: int | None
    suffix: int | None = None


def parse_byte_range(raw: Any) -> RangeSpec | None:
    """Parse ``bytes=start-end`` (also ``start-``, ``-suffix``, or ``start``).

    Multi-range requests are rejected because a segmented, single-file stream is
    required.  Returns ``None`` when no range was supplied (whole file).
    """
    if raw is None:
        return None
    if isinstance(raw, int) and not isinstance(raw, bool):
        if raw < 0:
            raise AssessmentError(400, "invalid_byte_range", f"字节范围不能为负数：{raw}")
        return RangeSpec(start=raw, end=raw)
    if not isinstance(raw, str):
        raise AssessmentError(400, "invalid_byte_range", "字节范围格式无效，应形如 bytes=0-1023。")

    text = raw.strip()
    if not text:
        return None
    if text.lower().startswith("bytes="):
        text = text[6:].strip()
    if "," in text:
        raise AssessmentError(
            400,
            "unsupported_multi_range",
            "一次请求只支持单个连续字节范围；请分段请求，服务端会以流式分段返回。",
        )
    if "-" not in text:
        if text.isdigit():
            value = int(text)
            return RangeSpec(start=value, end=value)
        raise AssessmentError(400, "invalid_byte_range", f"字节范围格式无效：{raw!r}")

    start_text, _, end_text = text.partition("-")
    start_text = start_text.strip()
    end_text = end_text.strip()
    if start_text and not start_text.isdigit():
        raise AssessmentError(400, "invalid_byte_range", f"字节范围起点无效：{raw!r}")
    if end_text and not end_text.isdigit():
        raise AssessmentError(400, "invalid_byte_range", f"字节范围终点无效：{raw!r}")
    if not start_text and not end_text:
        raise AssessmentError(400, "invalid_byte_range", "字节范围不能为空，例如 bytes=0-。")

    if not start_text:
        suffix = int(end_text)
        if suffix <= 0:
            raise AssessmentError(400, "invalid_byte_range", "后缀范围长度必须大于 0。")
        return RangeSpec(start=None, end=None, suffix=suffix)

    start = int(start_text)
    end = int(end_text) if end_text else None
    return RangeSpec(start=start, end=end)


def resolve_byte_range(
    spec: RangeSpec | None,
    size_at_open: int,
    *,
    display_path: str,
) -> tuple[int, int, bool]:
    """Resolve a parsed range against the file length observed at open time.

    Returns ``(start, end, explicit)`` with an inclusive ``end``.  Any bound
    outside ``[0, size_at_open)`` is rejected with a concrete reason instead of
    being silently clamped, so a truncated or mis-addressed log is never
    returned as if it were complete.
    """
    if spec is None:
        if size_at_open <= 0:
            # An empty deleted log is still a valid, verifiable source.
            return 0, -1, False
        return 0, size_at_open - 1, False

    if spec.suffix is not None:
        if spec.suffix > size_at_open:
            raise AssessmentError(
                416,
                "byte_range_out_of_bounds",
                (
                    f"请求的后缀范围 {-spec.suffix} 字节超过打开时的文件长度 "
                    f"{size_at_open} 字节（{display_path}）。"
                ),
                {
                    "display_path": display_path,
                    "total_size_at_open": size_at_open,
                    "requested_suffix": spec.suffix,
                },
            )
        start = size_at_open - spec.suffix
        return start, size_at_open - 1, True

    start = spec.start or 0
    if start < 0:
        raise AssessmentError(416, "byte_range_out_of_bounds", "字节范围起点不能为负数。")
    if start >= size_at_open:
        raise AssessmentError(
            416,
            "byte_range_out_of_bounds",
            (
                f"字节范围起点 {start} 超出打开时的文件长度 {size_at_open} 字节"
                f"（{display_path}）。"
            ),
            {
                "display_path": display_path,
                "total_size_at_open": size_at_open,
                "requested_start": start,
            },
        )
    end = size_at_open - 1 if spec.end is None else spec.end
    if end < start:
        raise AssessmentError(
            416,
            "invalid_byte_range",
            f"字节范围终点 {end} 小于起点 {start}。",
            {"display_path": display_path, "requested_start": start, "requested_end": end},
        )
    if end >= size_at_open:
        raise AssessmentError(
            416,
            "byte_range_out_of_bounds",
            (
                f"字节范围终点 {end} 超出打开时的文件长度 {size_at_open} 字节"
                f"（最后可读字节为 {size_at_open - 1}）；文件可能在评估后变短，"
                "或请求的终点超出了当前可读范围。"
            ),
            {
                "display_path": display_path,
                "total_size_at_open": size_at_open,
                "requested_end": end,
                "last_readable_offset": size_at_open - 1,
            },
        )
    return start, end, True

