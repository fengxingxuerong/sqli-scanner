# D356-1 任务账本（Job Store）与崩溃恢复验证

> 交接项：D356「持久化任务与 Worker 隔离」任务 1（Job Store 与状态迁移）+ 任务 3 的崩溃收尾部分。
> 验收对应：「API 重启后任务可查询」「Worker 崩溃不会永久 running」。
> 环境：本地 Windows，Node 22，`D:\projects\sqli-scanner`。

## 1. 原来缺什么

扫描任务的生命周期只活在 `ScanManager.scans` 这个内存 Map 里。进程一重启：

- 正在跑的任务凭空消失，`GET /api/scans` 里查不到，客户端只能拿到 404；
- 已经结束的任务只剩台账（`data/ledger/`），而台账是**结果**不是**任务状态** —— 没有 `error`、没有「被中断」这种语义；
- 一个正在跑的任务如果进程被 `kill -9`，没有任何痕迹说明它「本来在跑、然后崩了」。

D354 加的 `/api/scan/:id/status` 解决了「轮询不用拉整份报告」，但它的数据源仍是内存，重启即空。

## 2. 做法：append-only 任务账本

新增 `server/src/services/jobStore.js`（约 230 行），每次扫描只写三类事件，每条一行 JSON：

| 事件 | 时机 | 关键字段 |
|---|---|---|
| `start` | `trackScanTerminal` 订阅时 | `jobId`、`target`（剥凭据）、`owner`、`at` |
| `beat` | 扫描事件到达，**节流 2s** | `jobId`、`at` |
| `finish` | 终结事件（完成/报错/停止） | `jobId`、`status`、`error`、`at` |

读取 = 全量重放，last-write-wins；半行/坏行直接跳过（崩溃时最后一行可能就是半截）。
存储位置默认 `<ledger>/jobs.jsonl`（跟随 `SQLI_LEDGER_DIR`），`SQLI_JOBS_FILE` 可覆盖（测试隔离），
`SQLI_JOB_STORE=0` 整体关闭（`server/tests/_setup.mjs` 里全局置 0，避免测试往仓库 `data/` 写账本）。

**为什么不做快照/压实**（与 D355 裁决日志的选择相反）：一个任务只有 3 类事件，1000 次扫描约 3000 行、
实测 345KB，全量重放 ~3.5ms；而「读全量 → 重写快照」正是 D355 裁决里踩过的跨进程丢更新。
压实等 D356-4 真有多个 Worker 同时写这份日志时，再按 offset 做。

### owner / bootId

`owner` 是每次进程启动生成的 bootId：`` `${pid}-${Date.now().toString(36)}-${随机6位}` ``。
重启必然不同，所以「哪些任务是上一个进程留下的」不需要额外状态就能判断。

### 崩溃收尾（sweep）

`server/index.js` 的 `start()` 里调 `sweepOrphanJobs()`：把所有 `status === 'running'` 且
`owner !== 当前 owner` 的任务追加一条 `finish(status='interrupted', error='owner-gone')`。
这是「Worker 崩溃不会永久 running」的落点 —— 崩溃的进程没机会写 finish，但下一次启动一定认得出它。

注意这是 **owner 维度**的收尾，不是时间维度：进程还活着但任务卡死（心跳停了）不会被这里收掉，
那属于 D356-3「心跳过期回收」，本子项未做。

### 目标脱敏

`safeTarget()` 只保留 `origin + pathname`，剥掉 userinfo 与 query。凭据不会进任务账本，
query 里的注入 payload 也不会（账本只回答「哪个目标」，不复述请求）。

## 3. 接线点

| 文件 | 改动 |
|---|---|
| `server/src/services/jobStore.js` | 新增：事件写入、重放、`getJob` / `listJobs` / `sweepOrphanJobs` |
| `server/src/api/scanGovernance.js` | `trackScanTerminal` 内 start → `beginJob`，事件 → `beatJob`（2s 节流），终结 → `endJob`；`resetForTest` 清心跳表 |
| `server/index.js` | `start()` 里 `sweepOrphanJobs()`，有收尾时打 warn |
| `server/src/api/scanRoutes.js` | 新增 `GET /api/jobs`（limit 1..200，默认 50）、`GET /api/jobs/:id`（未知 404 / 2001）；抽成模块级 `registerJobRoutes` 以守住 `createRoutes` 的 295 行基线 |
| `server/tests/_setup.mjs` | 全局 `SQLI_JOB_STORE=0` |

账本写失败不抛：`appendEvent` 只吞异常，扫描的启动/终结路径不能被磁盘问题带崩。
心跳表 `lastBeatAt` 在终结时 delete，避免按 scanId 无界增长。

## 4. 测试（12 例）

| 文件 | 例数 | 覆盖 |
|---|---|---|
| `server/tests/jobStore.test.js` | 7 | 生命周期与字段、userinfo/query 剥离、换 owner 后 interrupted、重启后仍读得到历史、只追加不重写、半行/坏行跳过、开关 no-op、bootId 每次不同 |
| `server/tests/jobStore.governance.test.js` | 3 | 真实 `trackScanTerminal` 接线：完成后 `completed`、`scan_error` 后 `error`、节流后 beat 不刷屏 |
| `server/tests/jobStore.routes.test.js` | 2 | 真实 `createRoutes` + stub ScanManager：列表带 limit 上限、未知 id 404 |

全量：`server 4503 tests / 4497 pass / 0 fail / 6 skipped`（245s 量级）。

## 5. 实测数字

`.security/jobstore-bench.mjs`（临时脚本，不提交）在临时目录写 1000 个任务 × 3 类事件：

| 指标 | 实测 |
|---|---|
| 账本体积 | 3000 行 / **353,670 B**（≈ 118 B/行，≈ 354 B/任务） |
| 单条追加（含 mkdir + JSON） | **0.197ms** |
| `listJobs({limit:200})` | p50 **3.5ms** / p95 4.4ms（全量重放 3000 行 + 排序） |
| `getJob(id)` | p50 **2.5ms** / p95 3.2ms |
| 启动收尾 300 个孤儿任务 | **52.6ms**（一次性，300 条 finish 追加） |
| 收尾后状态 | 孤儿 `interrupted`；本进程的 `completed` 不受影响 |

结论：1000 任务量级下「每次请求重放一遍」完全够用（个位数 ms）；斜率是线性的，
1 万任务约 30ms 量级 —— 到那时该做的是快照/索引，不是提前优化。

## 6. 边界（明确未做）

- **心跳过期回收未做**：只按 owner 收尾，进程活着但任务卡死仍会一直 `running`（D356-3 已完成，见 [心跳过期回收验证](D356-心跳过期回收验证.md)）。
- **多进程写同一份日志未做**：两个 Worker 同时 append 不会互相覆盖（O_APPEND），但也没有压实；
  重复执行的防护（任务归属/租约）属于 D356-2 / D356-4。
- **Worker 进程隔离未做**：扫描仍在 API 主进程里跑（D356-2）。
- **队列里未落盘的任务会丢**：D355 的台账写队列 + 本账本都不解决硬杀时未 flush 的条目。
- 账本只记任务状态，不记进度细节（进度仍走 SSE / `/status`）。

## 7. 复现

```powershell
cd D:\projects\sqli-scanner
node scripts/complexity-guard.mjs
npm run typecheck:server
npm run readme:check
cd server
node --env-file=.env.test --import=./tests/_setup.mjs --test tests/jobStore.test.js tests/jobStore.governance.test.js tests/jobStore.routes.test.js
npm test
```

手工验证重启语义（两个终端）：

```powershell
# 终端 1：起服务，起一个扫描，然后 Ctrl+C / 直接杀进程
cd server; $env:SQLI_JOB_STORE='1'; npm start
# 终端 2：杀之前能查到 running（默认端口 4567）
curl -H "Authorization: Bearer <token>" http://127.0.0.1:4567/api/jobs

# 重启后再查：同一个 jobId 应该变成 interrupted
```

## 8. 结论

D356-1 可关闭：任务状态已持久化、重启可查、崩溃收尾可用、路由与文档已同步。
D356 整批仍需 2/3/4 三项，不可提前标完成。
