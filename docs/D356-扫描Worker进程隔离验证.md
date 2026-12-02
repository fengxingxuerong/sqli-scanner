# D356-2 扫描执行 Worker 进程隔离验证

> 交接项：D356「持久化任务与 Worker 隔离」任务 2（Worker 进程隔离）。
> 验收对应：「Worker 崩溃不会永久 running」的**即时收尾**（D356-1 只覆盖「下次启动扫尾」）。
> 环境：本地 Windows，Node 22，`D:\projects\sqli-scanner`。

## 1. 原来缺什么

D356-1 把任务状态落进了 append-only 账本，但扫描本身仍跑在 API 主进程里：

- 引擎里的解析器/检测器面对的是**不可信目标响应**，一个 OOM、栈溢出或原生依赖崩溃会直接带走 API 进程；
- 进程被 `kill -9` 时，任务要等**下一次启动**才被标成 `interrupted`，期间 API 客户端看到的是 404 或永远 `running`；
- 扫描的 CPU（发现、指纹、检测、提取）与 API 的请求处理抢同一个事件循环，长扫描会拉高所有接口的尾延迟。

D356-2 把「扫描执行」搬进独立子进程，API 进程只保留门面与快照。

## 2. 进程模型

```
API 进程（Express）                      Worker 进程（每扫描一个）
┌─────────────────────────┐   fork     ┌──────────────────────────┐
│ ScanWorkerManager       │ ─────────▶ │ scanWorkerMain           │
│  · scans Map（镜像）     │            │  · ScanManager（真引擎）  │
│  · eventBus（SSE/治理）  │ ◀───────── │  · eventBus（本进程）     │
│  · jobStore / 台账       │  IPC 事件   │  · 目标 HTTP 请求         │
└─────────────────────────┘  + RPC     └──────────────────────────┘
```

- **一扫描一进程**：scanId、上下文、HTTP 会话天然不串台；崩溃影响面就是一个扫描。
- **协议**（`server/src/engine/worker/scanWorkerMain.js`）：
  - 父 → 子：`start` / `report` / `status` / `stop` / `pause` / `resume` / `shutdown`
  - 子 → 父：`ready` / `started` / `event` / `status` / `report` / `result` / `error`
- **事件**：Worker 把引擎事件原样转回父进程，父进程 `eventBus.emit` —— SSE、治理收尾、
  台账落盘走的仍是同一条总线，没有第二条事件通道。
- **报告**：运行中按需 RPC（`getReport`）；**终态取一次即缓存**，随后子进程回收，
  `/scan/:id/report` 继续从缓存读（台账落盘用的是同一份）。
- **状态**：Worker 在每个事件后推一条 `ScanManager.status()`（KB 级），父进程 `status()` 读镜像，
  `/scan/:id/status` 轮询不走 RPC、不读报告正文（延续 D354 的口径）。
- **容量**：镜像沿用 `SCAN_RETIRE_TTL_MS`（默认 30s）回收；`maxScans=100` 超限淘汰最旧的非运行中扫描，
  并同步 `releaseScanScope`。

## 3. 崩溃收尾链路（本子项的核心验收）

```
子进程 exit(code≠0/signal) 
  → ScanWorkerManager._onExit：status='error'
  → eventBus.emit(scan_error)
  → scanGovernance.onEvent：finish() → endJob(scanId,'scan_error')
  → jobStore：running → error（立刻，不等重启）
  → release()：并发槽归还
```

`server/tests/scanWorker.job.test.js` 断言了整条链路：崩溃后 `getJob(scanId).status === 'error'`，
且 release 恰好调用一次。实测 kill -9 到 `status=error` **7.1ms**。

## 4. 与现有契约的差异（必须知道）

| 项 | 进程内模式 | Worker 模式 |
|---|---|---|
| `getReport` / `exportReport` / `stop` / `pause` / `resume` | 同步 | **Promise**（调用方已统一 `await`；REST/MCP 行为不变） |
| 按 scanId 利用的会话继承 | 复用扫描的 Cookie/CSRF/限速桶 | **不继承**（`getScanClient` 不存在 → 退回全局 HttpClient，`resolvedFrom.sessionInherited=false`）；显式传 target+headers 的利用不受影响 |
| 启动开销 | 1-6ms | **~0.8s**（子进程模块加载 + 引擎初始化）；扫描本身通常数秒起，占比可接受 |
| 运行中取报告 | 内存深拷贝 | IPC 快照（10MB 实测 11.5ms） |
| MCP | 同进程 ScanManager | 本子项**未接**（MCP 是独立进程，另行接线） |

开关：`SQLI_SCAN_WORKER=1`；默认 `0`，行为与测试零变化。子进程环境会剥掉
`SCAN_API_TOKEN` / `SCAN_API_TOKEN_FILE`（引擎不需要，且它不监听端口）。

## 5. 实测数字

| 指标 | 实测 |
|---|---|
| Worker 进程就绪（fork → ready） | 66.3ms（5 次：66-71ms） |
| API 启一次真实扫描（start 返回） | 801 / 811 / 810ms；同机进程内 6 / 1 / 1ms |
| 10MB 报告快照经 IPC | **11.5ms** |
| kill -9 → 状态变 error | **7.1ms** |
| 真机 E2E（`SQLI_SCAN_WORKER=1`） | 扫描 5.5s 完成、1 个注入点、报告 live、台账目录生成、job `completed` |

E2E 的 job 账本行：`{"jobId":"…","status":"completed","target":"http://127.0.0.1:4598/item"}`
（target 已剥 query）。

## 6. 测试（10 例）

| 文件 | 例数 | 覆盖 |
|---|---|---|
| `server/tests/scanWorkerManager.test.js` | 7 | 独立 PID、事件转发、报告 RPC/导出、stop/pause/resume、终态报告缓存、崩溃 scan_error、RPC 超时、TTL 回收 |
| `server/tests/scanWorker.real.test.js` | 2 | **真实 Worker** 完整扫本地目标（PID≠API、points≥1、HTML 导出）；扫描中 `SIGKILL` → 状态 error + scan_error |
| `server/tests/scanWorker.job.test.js` | 1 | 崩溃 → jobStore `error` + 并发槽释放（接 D356-1） |

服务端全量：**4513 tests / 4507 pass / 0 fail / 6 skipped**。

## 7. 边界（未做）

- **默认关闭**：进程隔离是架构能力，不是默认路径；默认路径仍是进程内引擎（测试/CLI 零变化）。
- **每扫描一次进程启动**：+0.8s；worker 复用池/预热不属 D356 验收（D356-4 只做多 Worker 配额/租约正确性），留给后续性能项。
- **MCP 未接**：MCP 独立进程仍用进程内 ScanManager。
- **按 scanId 利用不继承会话**：见上表；需要会话的利用请显式传 headers/cookies。
- **心跳过期回收未做**：进程活着但心跳停了仍会一直 running（D356-3 已完成，见 [心跳过期回收验证](D356-心跳过期回收验证.md)）。
- **多 Worker 租约未做**：本子项是一任务一进程，不做跨实例抢占；D356-4 再做。
- **报告 RPC 是整份快照**：10MB 11.5ms；运行中高频轮询 `/scan/:id` 会重复搬运，轮询请用 `/status`。

## 8. 复现

```powershell
cd D:\projects\sqli-scanner
node scripts/complexity-guard.mjs
npm run typecheck:server
cd server
node --env-file=.env.test --import=./tests/_setup.mjs --test tests/scanWorkerManager.test.js tests/scanWorker.real.test.js tests/scanWorker.job.test.js

# 真机 E2E（另起本地目标）：
$env:SQLI_SCAN_WORKER='1'; $env:PORT='4599'; npm start
# POST /api/scan/start → GET /api/scan/:id/status → GET /api/jobs
```

## 9. 结论

D356-2 可关闭：扫描执行已在独立进程、崩溃即时收尾、API 不受影响、报告/台账/SSE 契约保持。
D356 整批仍需 3（心跳过期）与 4（多 Worker 配额/租约），不可提前标完成。
