"""Tests for the deleted-log download API and its interaction with assessments."""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.downloads import (  # noqa: E402
    DownloadManager,
    O_APPEND_FLAG,
    parse_byte_range,
    resolve_byte_range,
)
from app.errors import AssessmentError  # noqa: E402
from app.service import DiskReclamationService  # noqa: E402

CHUNK = 64 * 1024
SIZE = 2 * 1024 * 1024


def _holder_script(tmp_path: Path, log_path: Path, *, append: bool = True) -> Path:
    script = tmp_path / f"holder-{os.getpid()}-{time.time_ns()}.py"
    flags = "os.O_RDWR | os.O_APPEND" if append else "os.O_RDWR"
    script.write_text(
        "import os, time\n"
        f"fd = os.open({str(log_path)!r}, {flags})\n"
        "os.fsync(fd)\n"
        "print(os.getpid(), fd, flush=True)\n"
        "while True:\n"
        "    time.sleep(3600)\n",
        encoding="utf-8",
    )
    return script


def _start_holder(tmp_path: Path, log_path: Path, *, append: bool = True) -> subprocess.Popen:
    proc = subprocess.Popen(
        [sys.executable, str(_holder_script(tmp_path, log_path, append=append))],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdout is not None
    pid_text, fd_text = proc.stdout.readline().strip().split()
    proc.holder_pid = int(pid_text)  # type: ignore[attr-defined]
    proc.holder_fd = int(fd_text)  # type: ignore[attr-defined]
    return proc


def _wait_for_holders(pids: list[int], fds: list[int], inode: int) -> None:
    deadline = time.time() + 5
    while time.time() < deadline:
        try:
            if all(os.stat(f"/proc/{pid}/fd/{fd}").st_ino == inode for pid, fd in zip(pids, fds)):
                return
        except FileNotFoundError:
            pass
        time.sleep(0.05)
    raise AssertionError("holders never opened the expected inode")


@pytest.fixture
def deleted_log(tmp_path: Path):
    mountpoint = tmp_path / "logmount"
    mountpoint.mkdir()
    log_path = mountpoint / "shared-deleted.log"

    # Distinct, verifiable content across the whole file.
    block = bytes(range(256)) * 256  # 64 KiB
    with open(log_path, "wb") as handle:
        written = 0
        while written < SIZE:
            handle.write(block)
            written += len(block)
        handle.flush()
        os.fsync(handle.fileno())
        os.posix_fallocate(handle.fileno(), 0, SIZE)
        os.fsync(handle.fileno())
        stat_result = os.fstat(handle.fileno())

    inode = os.stat(log_path).st_ino
    expected = log_path.read_bytes()

    first = _start_holder(tmp_path, log_path)
    second = _start_holder(tmp_path, log_path)
    pids = [first.holder_pid, second.holder_pid]
    _wait_for_holders(pids, [first.holder_fd, second.holder_fd], inode)

    os.unlink(log_path)

    yield {
        "mountpoint": mountpoint,
        "log_path": log_path,
        "pids": pids,
        "processes": [first, second],
        "inode": inode,
        "expected": expected,
        "allocated_bytes": stat_result.st_blocks * 512,
        "allocated_blocks": stat_result.st_blocks,
    }

    for proc in (first, second):
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)


def _create(service: DiskReclamationService, scenario, pids=None):
    return service.create_assessment(
        service.parse_request(
            {
                "mountpoint": str(scenario["mountpoint"]),
                "restart_pids": pids if pids is not None else scenario["pids"],
                "log_only": False,
            },
            {},
        )
    )


def _file_for(assessment, scenario):
    return next(item for item in assessment["files"] if item["file_key"].endswith(f":{scenario['inode']}"))


def _collect(response) -> bytes:
    chunks = []
    for chunk in response.body_iterator:
        if isinstance(chunk, str):
            chunk = chunk.encode()
        chunks.append(chunk)
    return b"".join(chunks)


def _drain_stream(manager: DownloadManager, session_id: str) -> bytes:
    """Drive the async generator to completion without an ASGI server."""
    import asyncio

    async def run() -> bytes:
        out = bytearray()
        async for chunk in manager.stream(session_id):
            out.extend(chunk)
        return bytes(out)

    return asyncio.run(run())


# ----------------------------------------------------------------------
# Range parsing
# ----------------------------------------------------------------------
def test_parse_byte_range_variants():
    spec = parse_byte_range("bytes=0-99")
    assert (spec.start, spec.end) == (0, 99)
    assert parse_byte_range("100-").start == 100
    assert parse_byte_range("-50").suffix == 50
    assert parse_byte_range(None) is None
    assert parse_byte_range("") is None
    with pytest.raises(AssessmentError) as multi:
        parse_byte_range("bytes=0-9,20-29")
    assert multi.value.code == "unsupported_multi_range"


def test_resolve_byte_range_enforces_open_length():
    start, end, explicit = resolve_byte_range(parse_byte_range("10-19"), 100, display_path="x")
    assert (start, end, explicit) == (10, 19, True)
    # Whole file defaults to the full open-time length.
    assert resolve_byte_range(None, 100, display_path="x") == (0, 99, False)
    # Open-ended range is capped at the open-time length, not the live size.
    assert resolve_byte_range(parse_byte_range("90-"), 100, display_path="x") == (90, 99, True)
    # Suffix beyond the file gives a reason, not a clamp.
    with pytest.raises(AssessmentError) as suffix:
        resolve_byte_range(parse_byte_range("-200"), 100, display_path="x")
    assert suffix.value.code == "byte_range_out_of_bounds"
    with pytest.raises(AssessmentError) as past_end:
        resolve_byte_range(parse_byte_range("10-100"), 100, display_path="x")
    assert past_end.value.code == "byte_range_out_of_bounds"
    with pytest.raises(AssessmentError):
        resolve_byte_range(parse_byte_range("100-"), 100, display_path="x")


# ----------------------------------------------------------------------
# Happy path and streams
# ----------------------------------------------------------------------
def test_download_streams_full_file_in_bounded_chunks(deleted_log):
    scenario = deleted_log
    manager = DownloadManager(chunk_size=CHUNK)
    service = DiskReclamationService(download_manager=manager)
    assessment = _create(service, scenario)
    file_record = _file_for(assessment, scenario)

    response = service.start_download(assessment["id"], file_identifier=file_record["file_key"])
    assert response.status_code == 200
    built_headers = {key.lower(): value for key, value in response.headers.items()}
    assert int(built_headers["content-length"]) == len(scenario["expected"])
    assert built_headers["x-total-size-at-open"] == str(len(scenario["expected"]))

    session_id = built_headers["x-download-session-id"]
    received = _drain_stream(manager, session_id)
    assert received == scenario["expected"], "downloaded bytes must match the deleted log"

    session = manager.get(session_id)
    assert session is not None
    assert session.status == "completed"
    assert session._fd is None, "descriptor must be released after completion"
    assert session.bytes_sent == len(scenario["expected"])

    # Streaming really is chunked, so memory is bounded by chunk size.
    assert manager.chunk_size == CHUNK
    assert session.length > CHUNK


def test_explicit_range_returns_exact_slice(deleted_log):
    scenario = deleted_log
    manager = DownloadManager(chunk_size=CHUNK)
    service = DiskReclamationService(download_manager=manager)
    assessment = _create(service, scenario)
    file_record = _file_for(assessment, scenario)

    response = service.start_download(
        assessment["id"],
        file_identifier=file_record["display_path"],
        byte_range="bytes=1000-1999",
    )
    assert response.status_code == 206
    headers = {key.lower(): value for key, value in response.headers.items()}
    assert headers["content-range"] == f"bytes 1000-1999/{len(scenario['expected'])}"
    assert headers["content-length"] == "1000"

    data = _drain_stream(manager, headers["x-download-session-id"])
    assert data == scenario["expected"][1000:2000]


def test_range_beyond_open_length_returns_reason(deleted_log):
    scenario = deleted_log
    manager = DownloadManager(chunk_size=CHUNK)
    service = DiskReclamationService(download_manager=manager)
    assessment = _create(service, scenario)
    file_record = _file_for(assessment, scenario)

    with pytest.raises(AssessmentError) as error:
        service.start_download(
            assessment["id"],
            file_identifier=file_record["file_key"],
            byte_range=f"bytes=0-{len(scenario['expected']) + 10}",
        )
    assert error.value.status_code == 416
    assert error.value.code == "byte_range_out_of_bounds"
    assert "超出打开时的文件长度" in error.value.message


def test_unknown_or_ambiguous_file_identifier_is_refused(deleted_log):
    scenario = deleted_log
    service = DiskReclamationService(download_manager=DownloadManager(chunk_size=CHUNK))
    assessment = _create(service, scenario)

    with pytest.raises(AssessmentError) as missing:
        service.start_download(assessment["id"], file_identifier="no-such-file.log")
    assert missing.value.code == "download_file_not_found"

    with pytest.raises(AssessmentError) as unknown_assessment:
        service.start_download("asmt_does_not_exist", file_identifier="x")
    assert unknown_assessment.value.code == "assessment_not_found"


def test_non_append_holder_is_refused(tmp_path: Path):
    mountpoint = tmp_path / "logs"
    mountpoint.mkdir()
    log_path = mountpoint / "overwritten.log"
    with open(log_path, "wb") as handle:
        handle.write(b"x" * 1024)
    inode = os.stat(log_path).st_ino
    proc = _start_holder(tmp_path, log_path, append=False)
    try:
        _wait_for_holders([proc.holder_pid], [proc.holder_fd], inode)
        os.unlink(log_path)
        service = DiskReclamationService(download_manager=DownloadManager(chunk_size=CHUNK))
        assessment = service.create_assessment(
            service.parse_request(
                {"mountpoint": str(mountpoint), "restart_pids": [proc.holder_pid], "log_only": False},
                {},
            )
        )
        file_record = next(item for item in assessment["files"] if item["file_key"].endswith(f":{inode}"))
        with pytest.raises(AssessmentError) as error:
            service.start_download(assessment["id"], file_identifier=file_record["file_key"])
        assert error.value.code == "download_source_unavailable"
        assert any(item.get("code") == "not_append_only" for item in error.value.details["attempts"])
    finally:
        proc.terminate()
        proc.wait(timeout=3)


# ----------------------------------------------------------------------
# Lifecycle guarantees
# ----------------------------------------------------------------------
def test_mixed_append_and_overwriting_holders_are_refused(tmp_path: Path):
    mountpoint = tmp_path / "logs"
    mountpoint.mkdir()
    log_path = mountpoint / "mixed.log"
    with open(log_path, "wb") as handle:
        handle.write(b"x" * 4096)
    inode = os.stat(log_path).st_ino

    appending = _start_holder(tmp_path, log_path, append=True)
    overwriting = _start_holder(tmp_path, log_path, append=False)
    try:
        _wait_for_holders(
            [appending.holder_pid, overwriting.holder_pid],
            [appending.holder_fd, overwriting.holder_fd],
            inode,
        )
        os.unlink(log_path)
        service = DiskReclamationService(download_manager=DownloadManager(chunk_size=CHUNK))
        assessment = service.create_assessment(
            service.parse_request(
                {
                    "mountpoint": str(mountpoint),
                    "restart_pids": [appending.holder_pid, overwriting.holder_pid],
                    "log_only": False,
                },
                {},
            )
        )
        file_record = next(item for item in assessment["files"] if item["file_key"].endswith(f":{inode}"))
        with pytest.raises(AssessmentError) as error:
            service.start_download(assessment["id"], file_identifier=file_record["file_key"])
        assert error.value.code == "download_source_not_append_only"
        assert any(
            problem["pid"] == overwriting.holder_pid and problem["code"] == "not_append_only"
            for problem in error.value.details["problems"]
        )
    finally:
        for proc in (appending, overwriting):
            proc.terminate()
            proc.wait(timeout=3)


def test_download_survives_original_holder_exit(deleted_log):
    scenario = deleted_log
    manager = DownloadManager(chunk_size=CHUNK)
    service = DiskReclamationService(download_manager=manager)
    assessment = _create(service, scenario)
    file_record = _file_for(assessment, scenario)

    response = service.start_download(assessment["id"], file_identifier=file_record["file_key"])
    session_id = {k.lower(): v for k, v in response.headers.items()}["x-download-session-id"]

    # Read a couple of chunks, then kill every original holder and finish.
    import asyncio

    async def run() -> bytes:
        out = bytearray()
        chunks = 0
        async for chunk in manager.stream(session_id):
            out.extend(chunk)
            chunks += 1
            if chunks == 2:
                for proc in scenario["processes"]:
                    if proc.poll() is None:
                        proc.terminate()
                for proc in scenario["processes"]:
                    proc.wait(timeout=3)
        return bytes(out)

    data = asyncio.run(run())
    assert data == scenario["expected"]
    assert manager.get(session_id).status == "completed"


def test_assessment_and_recheck_do_not_wait_for_download(deleted_log):
    scenario = deleted_log
    manager = DownloadManager(chunk_size=CHUNK)
    service = DiskReclamationService(download_manager=manager)
    assessment = _create(service, scenario)
    file_record = _file_for(assessment, scenario)

    response = service.start_download(assessment["id"], file_identifier=file_record["file_key"])
    session_id = {k.lower(): v for k, v in response.headers.items()}["x-download-session-id"]

    # The session is open but nothing has been streamed yet: exactly the state
    # a slow client leaves the server in.
    started = time.time()
    fresh = _create(service, scenario)
    recheck = service.recheck(assessment["id"])
    elapsed = time.time() - started
    assert elapsed < 5, "creating an assessment must not block on an open download"
    assert fresh["status"] == "active"
    assert recheck["status"] == "active"
    assert manager.get(session_id).status == "streaming"

    manager.release(session_id)


def test_download_does_not_change_original_estimate_or_validity(deleted_log):
    scenario = deleted_log
    manager = DownloadManager(chunk_size=CHUNK)
    service = DiskReclamationService(download_manager=manager)
    assessment = _create(service, scenario)
    file_record = _file_for(assessment, scenario)

    original_bytes = assessment["estimated_reclaim_bytes"]
    original_file_bytes = file_record["reclaim_bytes"]

    response = service.start_download(assessment["id"], file_identifier=file_record["file_key"])
    session_id = {k.lower(): v for k, v in response.headers.items()}["x-download-session-id"]
    _drain_stream(manager, session_id)

    recheck = service.recheck(assessment["id"])
    assert recheck["status"] == "active"
    assert recheck["original_estimate"]["estimated_reclaim_bytes"] == original_bytes
    stored = service.get_record(assessment["id"], live_check=False)
    assert stored["estimated_reclaim_bytes"] == original_bytes
    assert stored["valid"] is True
    assert _file_for(stored, scenario)["reclaim_bytes"] == original_file_bytes


def test_live_result_lists_download_held_log_separately(deleted_log):
    scenario = deleted_log
    manager = DownloadManager(chunk_size=CHUNK)
    service = DiskReclamationService(download_manager=manager)
    assessment = _create(service, scenario)
    file_record = _file_for(assessment, scenario)
    file_key = file_record["file_key"]

    # Baseline: both holders are in the restart list, so the file counts.
    assert file_record["counted_in_estimate"] is True
    baseline = assessment["estimated_reclaim_bytes"]

    response = service.start_download(assessment["id"], file_identifier=file_key)
    session_id = {k.lower(): v for k, v in response.headers.items()}["x-download-session-id"]

    live = service.get_record(assessment["id"], live_check=True)
    held_keys = [item["file_key"] for item in live["download_held_files"]]
    assert held_keys == [file_key], "the download-held log must be listed separately"
    listed = live["download_held_files"][0]
    assert listed["counted_in_estimate"] is False
    assert listed["download_session_count"] == 1
    assert file_key in live["downloads"]["held_file_keys"]

    # The original estimate and validity are untouched by the download.
    assert live["estimated_reclaim_bytes"] == baseline
    assert live["status"] == "active"
    assert live["valid"] is True
    # A separate live figure excludes the download-held log.
    assert live["current_reclaimable_bytes"] == baseline - file_record["allocated_bytes"]
    assert live["excluded_from_current_reclaim"] == [file_key]
    # Only the live/current view excludes it from the reclaimable amount.
    recheck = service.recheck(assessment["id"])
    assert recheck["current_estimate"]["download_held_files"][0]["file_key"] == file_key
    excluded = next(item for item in recheck["current_estimate"]["files"] if item["file_key"] == file_key)
    assert excluded["counted_in_estimate"] is False
    assert "held_by_download_session" in excluded["not_counted_reasons"]
    assert recheck["current_estimate"]["estimated_reclaim_bytes"] == baseline - file_record["allocated_bytes"]
    # ...and the recorded original estimate is still the untouched value.
    assert recheck["original_estimate"]["estimated_reclaim_bytes"] == baseline
    assert recheck["status"] == "active"

    manager.release(session_id)


def test_download_held_log_still_listed_after_all_holders_exit(deleted_log):
    scenario = deleted_log
    manager = DownloadManager(chunk_size=CHUNK)
    service = DiskReclamationService(download_manager=manager)
    assessment = _create(service, scenario)
    file_record = _file_for(assessment, scenario)

    response = service.start_download(assessment["id"], file_identifier=file_record["file_key"])
    session_id = {k.lower(): v for k, v in response.headers.items()}["x-download-session-id"]

    for proc in scenario["processes"]:
        proc.terminate()
        proc.wait(timeout=3)

    live = service.get_record(assessment["id"], live_check=True)
    held = live["download_held_files"]
    assert [item["file_key"] for item in held] == [file_record["file_key"]]
    assert held[0]["counted_in_estimate"] is False
    assert held[0]["application_holder_pids"] == []

    # The download still reads to completion even though no application
    # process holds the inode anymore.
    data = _drain_stream(manager, session_id)
    assert data == scenario["expected"]
    manager.release(session_id)


def test_failed_read_releases_descriptor(deleted_log, monkeypatch):
    scenario = deleted_log
    manager = DownloadManager(chunk_size=CHUNK)
    service = DiskReclamationService(download_manager=manager)
    assessment = _create(service, scenario)
    file_record = _file_for(assessment, scenario)

    response = service.start_download(assessment["id"], file_identifier=file_record["file_key"])
    session_id = {k.lower(): v for k, v in response.headers.items()}["x-download-session-id"]

    def boom(*_args, **_kwargs):
        raise OSError(5, "simulated read failure")

    monkeypatch.setattr(os, "pread", boom)
    assert _drain_stream(manager, session_id) == b""
    session = manager.get(session_id)
    assert session.status == "failed"
    assert session.error_code == "read_error"
    assert session._fd is None


def test_client_disconnect_releases_descriptor(deleted_log):
    scenario = deleted_log
    manager = DownloadManager(chunk_size=CHUNK)
    service = DiskReclamationService(download_manager=manager)
    assessment = _create(service, scenario)
    file_record = _file_for(assessment, scenario)

    response = service.start_download(assessment["id"], file_identifier=file_record["file_key"])
    session_id = {k.lower(): v for k, v in response.headers.items()}["x-download-session-id"]
    assert manager.get(session_id)._fd is not None

    # Generate only one chunk, then abandon the response as a disconnect would.
    import asyncio

    async def run() -> None:
        agen = manager.stream(session_id)
        await agen.__anext__()
        await agen.aclose()

    asyncio.run(run())
    session = manager.get(session_id)
    assert session.status in {"aborted", "failed"}
    assert session._fd is None

    # And the wrapper's release hook is idempotent.
    response._release()
    response._release()
    assert manager.get(session_id)._fd is None


def test_reused_holder_pid_is_not_trusted(tmp_path: Path, deleted_log):
    scenario = deleted_log
    manager = DownloadManager(chunk_size=CHUNK)
    service = DiskReclamationService(download_manager=manager)
    assessment = _create(service, scenario)
    file_record = _file_for(assessment, scenario)

    # Simulate a PID-reuse mismatch by corrupting the recorded start time.
    with service._lock:
        record = service._records[assessment["id"]]
        target = next(item for item in record["files"] if item["file_key"] == file_record["file_key"])
        for holder in target["holder_identities"].values():
            holder["start_time_ticks"] = holder["start_time_ticks"] - 1

    with pytest.raises(AssessmentError) as error:
        service.start_download(assessment["id"], file_identifier=file_record["file_key"])
    assert error.value.code == "download_source_unavailable"
    assert any(
        attempt.get("code") == "holder_identity_changed_or_exited"
        for attempt in error.value.details["attempts"]
    )


def test_download_request_parsing_accepts_aliases():
    service = DiskReclamationService(download_manager=DownloadManager())
    params = service.parse_download_request(
        None,
        {"assessment_id": "asmt_x", "file": "/var/log/demo/a.log", "start": 10, "length": 5},
        {},
    )
    assert params["assessment_id"] == "asmt_x"
    assert params["file_identifier"] == "/var/log/demo/a.log"
    assert params["byte_range"] == "10-14"

    params = service.parse_download_request(
        "asmt_y", {}, {"file_key": "1:2", "byte_range": "bytes=0-3"}
    )
    assert params["byte_range"] == "bytes=0-3"

    with pytest.raises(AssessmentError) as missing_id:
        service.parse_download_request(None, {"file_key": "1:2"}, {})
    assert missing_id.value.code == "missing_assessment_id"

    with pytest.raises(AssessmentError) as missing_file:
        service.parse_download_request("asmt_z", {}, {})
    assert missing_file.value.code == "missing_file_identifier"


def test_append_flag_constant_matches_linux():
    # Linux O_APPEND as reported in /proc/<pid>/fdinfo/<fd> is octal 2000.
    assert O_APPEND_FLAG == 0o2000


def test_api_download_endpoint_is_wired():
    pytest.importorskip("fastapi")
    pytest.importorskip("httpx")  # TestClient dependency
    from fastapi.testclient import TestClient

    from app.main import app

    with TestClient(app) as client:
        missing = client.get("/downloads")
        assert missing.status_code == 200
        assert "downloads" in missing.json()

        bad = client.get("/assessments/asmt_missing/download?file_key=1:2")
        assert bad.status_code == 404
        assert bad.json()["code"] == "assessment_not_found"

        no_file = client.post("/download", json={"assessment_id": "asmt_x"})
        assert no_file.status_code == 422
        assert no_file.json()["code"] == "missing_file_identifier"

        no_id = client.post("/download", json={"file_key": "1:2"})
        assert no_id.status_code == 422
        assert no_id.json()["code"] == "missing_assessment_id"
