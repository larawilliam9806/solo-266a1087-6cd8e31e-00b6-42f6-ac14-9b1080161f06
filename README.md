# Linux 已删日志磁盘回收评估 API

日志文件被 `rm` 后，只要还有进程持有它的 FD，内核就不会释放对应数据块。本服务通过只读扫描容器内的 `/proc/<pid>/fd`，评估值班员重启指定 PID 后能够回收多少磁盘空间。

- FastAPI + Uvicorn
- `docker compose up --build -d` 一键启动
- 同一容器内启动两个共用同一个“已删除日志”的演示进程
- 不发送信号、不停止进程；评估和复查均为只读 `/proc` 操作
- 按 `st_blocks × 512` 计算实际已分配磁盘块，不使用可能稀疏的逻辑大小
- 以 `(st_dev, st_ino)` 去重，同一文件即使有多个进程、多个 FD 也只计一次
- 只有全部持有者都在拟重启 PID 名单中，文件才计入预计释放量
- 名单外持有者会在文件和顶层 `outside_holders` 中列出
- 复查时检测目标 PID 退出、PID 复用、持有者变化、分配块/占用量变化，并把原评估标记为 `stale`
- 无法完整枚举持有者或进程身份时返回 `status="unable_to_confirm"` / `confirmable=false` / `unable_to_confirm=true`，消息包含“无法确认”

## 快速开始

```bash
docker compose up -d --build
curl -sS http://127.0.0.1:8000/healthz
curl -sS http://127.0.0.1:8000/demo | python -m json.tool
```

`/demo` 会返回：

- 演示挂载点：`/var/log/demo`（compose 命名卷 `demo-logs`）
- 已删除日志路径：`/var/log/demo/shared-deleted.log`
- 两个当前持有者的容器内 PID
- 可直接复制的请求体和 curl 示例

也可以用容器内附带的 `lsof` 独立核对：

```bash
docker compose exec api lsof +L1 | grep -E 'shared-deleted|deleted'
```

## 评估

把 `/demo` 返回的两个 PID 都填入 `restart_pids`：

```bash
curl -sS -X POST http://127.0.0.1:8000/assessments \
  -H 'Content-Type: application/json' \
  -d '{
    "mountpoint": "/var/log/demo",
    "restart_pids": [12, 13]
  }' | python -m json.tool
```

常用别名字段也支持：`mount_point` / `mountPoint` / `path`，`pids` / `target_pids` / `restartPids`。

也可以用 query 参数发起便捷请求：

```bash
curl -sS 'http://127.0.0.1:8000/evaluate?mountpoint=/var/log/demo&restart_pids=12,13'
```

关键字段：

```json
{
  "id": "asmt_...",
  "status": "active",
  "confirmable": true,
  "valid": true,
  "estimated_reclaim_bytes": 67108864,
  "estimated_reclaim_blocks_512": 131072,
  "files": [
    {
      "file_key": "64768:12345",
      "display_path": "/var/log/demo/shared-deleted.log",
      "allocated_bytes": 67108864,
      "allocated_blocks_512": 131072,
      "holder_pids": [12, 13],
      "all_holders_in_restart_list": true,
      "outside_restart_pids": [],
      "counted_in_estimate": true
    }
  ]
}
```

### 只计划重启其中一个进程

```bash
curl -sS -X POST http://127.0.0.1:8000/assessments \
  -H 'Content-Type: application/json' \
  -d '{"mountpoint":"/var/log/demo","restart_pids":[12]}'
```

因为最后一个持有者关闭 FD 前空间不会释放，所以该文件本次计入金额为 `0`；响应中会包含：

- `files[].outside_restart_pids`
- `files[].outside_holders`
- 顶层 `outside_holders`

## 重启前留取已删日志（下载 API）

值班员可以在重启前，把记录里仍在打开着的已删日志按字节范围流式下载留档。

```bash
ASSESSMENT_ID=asmt_...
FILE_KEY=64768:12345

# 整个文件
curl -sS -OJ "http://127.0.0.1:8000/assessments/${ASSESSMENT_ID}/download?file_key=${FILE_KEY}"

# 分段：前 1 MiB
curl -sS -o part0.bin \
  "http://127.0.0.1:8000/assessments/${ASSESSMENT_ID}/download?file_key=${FILE_KEY}&byte_range=bytes=0-1048575"

# 或用标准 HTTP Range
curl -sS -r 1048576-2097151 -o part1.bin \
  "http://127.0.0.1:8000/assessments/${ASSESSMENT_ID}/download?file_key=${FILE_KEY}"
```

也可以用 POST 提交：

```bash
curl -sS -X POST "http://127.0.0.1:8000/download" \
  -H 'Content-Type: application/json' \
  -d '{"assessment_id":"asmt_...","file_key":"64768:12345","start":0,"length":1048576}' \
  -o part.bin
```

请求字段：

| 字段 | 说明 |
| --- | --- |
| `assessment_id` | 评估编号；也可放在路径 `/assessments/{id}/download` |
| `file_key` | 文件标识：优先使用记录里的 `device:inode`；也接受 `display_path`、唯一文件名、`inode:12345` |
| `byte_range` / `range` / `bytes` | `bytes=start-end`、`start-`、`-suffix`；也接受 `start` + `end` 或 `start` + `length` |

行为保证：

- **先核实再下载**：按评估记录核对持有进程的 `start_time_ticks`/boot ID（防 PID 复用）、FD 所指文件的 `device:inode`，确认文件已删除（`nlink=0`）且仍为常规文件。
- **只处理追加式日志**：读取 `/proc/<pid>/fdinfo/<fd>` 的 `flags`，必须带 `O_APPEND`；偏移可能被覆盖写入的文件会被拒绝并说明原因。
- **范围以打开时长度为准**：打开 FD 时取 `f_stat.st_size` 固定为本会话上限；`end` 越界、后缀过长、起点超出都会返回 `416 byte_range_out_of_bounds` 并说明原因，不会悄悄截断。空文件返回 `Content-Length: 0`。
- **认不准就拒绝**：找不到文件、标识匹配多个文件、持有者已退出/被复用、无法读取 FD 或打开标志时返回 `404`/`409` 及中文原因与 `details.attempts`。
- **分段返回，内存有界**：服务端按固定块（默认 64 KiB，可用 `DOWNLOAD_CHUNK_SIZE` 调整，上限 1 MiB）用 `pread` 顺序读取并流式发送；单次下载内存不随范围大小增长，磁盘上不产生副本。
- **原进程退出后仍可读完**：响应开始前已单独打开只读 FD；即使读写进程随后退出，已开始的下载仍能读到打开时的完整长度。
- **不阻塞评估**：评估创建与复查不受下载影响，下载也不会改写原始估计或其有效性。
- **实时结果单列**：被下载占住的日志出现在 `download_held_files`（及 `downloads.held_files`）中，`counted_in_estimate=false`，原因 `held_by_download_session`；即使其他持有者都已退出，它们仍会列在那里，因为句柄未关闭前空间不会释放。实时评估另给出 `current_reclaimable_bytes`/`current_reclaimable_blocks_512`/`current_reclaimable_file_count`，以及 `excluded_from_current_reclaim`，仅扣掉这些日志；记录里的原估计与 `valid` 保持不变，复查的 `current_estimate` 同样把该文件标为未计入。
- **句柄必释放**：下载完成、读取失败、客户端断开或响应取消时释放本次持有的 FD（幂等）。可用 `GET /downloads`、`GET /assessments/{id}/downloads`、`GET /downloads/{session_id}` 查看会话状态与已发送字节数。

下载响应头包含 `X-Download-Session-Id`、`X-File-Key`、`X-Total-Size-At-Open`、`X-Byte-Range`；显式范围返回 `206` 与 `Content-Range`，整文件返回 `200`。

下载只读取已删除 inode 的当前内容；它不改变文件本身，也不代表日志在重启后还能从磁盘路径恢复。

> 部署提示：评估/复查扫描会忽略 API 自身进程的 FD，这样下载句柄不会被当成新的持有者。默认 compose 为单 worker 部署；若自行以多 worker 运行，其他 worker 的下载句柄可能被当作持有者，请保持单进程或按需调整扫描忽略规则。

## 复查与失效

创建评估后，进程正常运行时可反复复查：

```bash
ASSESSMENT_ID=asmt_...
curl -sS -X POST \
  "http://127.0.0.1:8000/assessments/${ASSESSMENT_ID}/recheck" \
  | python -m json.tool
```

也支持 `GET /assessments/{id}/recheck`、`/review`、`/verify` 别名。直接请求 `GET /assessments/{id}` 默认也会做一次实时检查并更新状态；加 `?live=false` 只读取已存记录。Compose 还默认开启 2 秒一次的只读后台巡检（`ENABLE_BACKGROUND_WATCHER=true`），因此即使只轮询评估详情或列表，目标退出/持有者或块变化也会把记录置为 `stale`。

失效原因代码包括：

| 代码 | 含义 |
| --- | --- |
| `target_pid_exited` | 拟重启目标 PID 已退出 |
| `target_pid_reused` | PID 仍存在，但 `/proc/<pid>/stat` 启动时刻变化，说明 PID 已被复用 |
| `holder_added` | 相关文件出现新的持有者 |
| `holder_removed` | 原持有者关闭文件或退出 |
| `holder_pid_reused` | 持有者 PID 被不同启动时刻的进程复用 |
| `allocation_changed` | `st_blocks` / 实际分配磁盘块发生变化 |
| `logical_size_changed` | 逻辑文件大小发生变化 |
| `relevant_file_no_longer_open` | 原相关文件已无打开的 FD |
| `new_relevant_file` | 挂载范围内出现新的已删打开日志/文件 |

失效后记录会变为：

```json
{
  "status": "stale",
  "valid": false,
  "stale": true,
  "invalid": true,
  "invalidated_at": "...",
  "invalidation_reasons": [
    {"code": "target_pid_exited", "pid": 12, "message": "..."}
  ]
}
```

原始估计值保留在记录和复查响应的 `original_estimate` 中，不会被覆盖。

### PID 复用如何识别

仅比较 PID 数字不可靠。服务在创建评估时记录：

- PID
- `/proc/<pid>/stat` 第 22 字段：进程启动后的 clock ticks
- `/proc/sys/kernel/random/boot_id`

复查时 PID 相同但启动时刻或 boot ID 不同，即判定为 PID 复用并使原估计失效。

## 无法确认全部持有者

扫描过程中如果出现以下情况，服务不会给出“看起来精确”的释放量：

- 无法列出 `/proc`
- 某些 PID 在扫描期间消失，不能排除它曾持有相关 FD
- 无权读取某些 `/proc/<pid>/fd` 或对 FD 执行 `stat`
- 无法读取目标 PID 的启动时间，不能可靠识别 PID 复用
- 同一文件在一次扫描中读到不一致的分配块数

此时响应为：

```json
{
  "status": "unable_to_confirm",
  "confirmable": false,
  "unable_to_confirm": true,
  "valid": null,
  "estimated_reclaim_bytes": null,
  "message": "无法确认全部持有者或磁盘块占用……",
  "scan_completeness": {
    "complete": false,
    "errors": [{"scope": "fd_dir", "code": "permission_denied", "pid": 123}]
  }
}
```

容器以 root 运行并在 compose 中加入 `CAP_SYS_PTRACE`，正常演示中可以完整检查同容器进程。

## 手工失效演示

先创建一个包含两个演示 PID 的评估，然后在另一个终端终止其中一个：

```bash
docker compose exec api sh -c 'kill "$DEMO_HOLDER_1_PID"'
curl -sS -X POST \
  "http://127.0.0.1:8000/assessments/${ASSESSMENT_ID}/recheck"
```

响应应包含 `target_pid_exited` 和 `holder_removed`，状态为 `stale`。

## API 一览

交互式 OpenAPI 文档：`http://127.0.0.1:8000/docs`

无需外部依赖的值班员表单：`http://127.0.0.1:8000/ui`（可点击“从 /demo 填充”）。

| 方法和路径 | 说明 |
| --- | --- |
| `POST /assessments` | 创建评估 |
| `GET /assessments?mountpoint=...&restart_pids=1,2` | query 方式创建评估 |
| `GET /assessments` | 列出历史评估摘要 |
| `GET /assessments/{id}` | 获取记录；默认实时检查，`?live=false` 读取快照状态 |
| `POST/GET /assessments/{id}/recheck` | 复查并比较原快照 |
| `POST/GET /assessments/{id}/review` | recheck 别名 |
| `GET/POST /assessments/{id}/download` | 流式下载记录中的已删日志（支持字节范围） |
| `GET/POST /download` | 通过 body/query 提供评估编号与文件标识的下载别名 |
| `GET /assessments/{id}/downloads` | 查看该评估相关的下载会话 |
| `GET /downloads` / `GET /downloads/{session_id}` | 查看全部下载会话及其状态 |
| `POST/GET /evaluate` | 创建评估的通用别名 |
| `GET /demo` | 发现演示日志、挂载点和两个持有者 PID |
| `GET /healthz` | 健康检查 |

同时挂载了 `/api/...` 和 `/api/v1/...` 路径别名。

## 磁盘计算说明

Linux `stat.st_blocks` 以 512 字节块为单位，表示文件实际已分配的磁盘块：

```text
allocated_bytes = st_blocks × 512
```

服务不使用 `st_size` 作为回收估计，因为稀疏文件或预分配文件的逻辑大小与实际占用可能不同。设备号和 inode 组成 `file_key`，两个演示进程持有同一个 inode，因此 64 MiB 演示文件只会被计算一次。

默认评估所填挂载点/目录范围内所有“已删除但仍打开的常规文件”，并为每个文件返回 `log_like` 标记；如果值班员希望只保留文件名/路径像日志的结果，可在请求中加入 `"log_only": true`。套接字、管道、目录等非 `S_ISREG` 对象不会计入。

## 本地非 Docker 检查

核心扫描和状态逻辑只依赖 Python 标准库：

```bash
python -m py_compile app/*.py
```

安装 API 依赖后可运行测试：

```bash
pip install -r requirements.txt pytest httpx
pytest -q
```
