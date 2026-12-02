# D356-4 多 Worker 租约与全局配额验证

> 交接项：D356「持久化任务与 Worker 隔离」任务 4（多 Worker 配额和限速）。
> 验收对应：「多 Worker 下不重复执行同一任务」，并要求全局配额/限速不被进程数放大。
> 环境：本地 Windows，Node 22，`D:\projects\sqli-scanner`。

## 1. 原来缺什么

D356-1 的任务账本只解决「单进程重启后可查」：`sweepOrphanJobs()` 把所有别的 `owner` 的
running 都当成崩溃收尾。D356-2 的 Worker 是「一扫描一进程」，但 API 仍默认单进程；D356-3
的心跳回收只收**本进程 owner**。一旦同机起两个 API 进程（或一个 API + 一个 Worker 编排进程）：

- 两个进程各自用 `ScanManager.scans` 判重，同一个 `scanId` 在两边都可能被启动；
- `MAX_SCAN_API_CONCURRENT` 是模块内 `activeScanCount`，N 个进程就有 N 倍额度；
- `scanStartLimiter` 是进程内 `Map`，同一 token 的 10 次/分钟被放大成 10×N；
- 启动 sweep 会把另一个**还活着**的进程的 running 误标成 `interrupted`，造成假崩溃。

D356-4 的目标不是做队列，而是把「谁有权执行这个任务」和「全局正在跑多少」收敛到任务账本上：
**账本即租约，租约即额度**。

## 2. 设计

### 2.1 任务租约：`start/beat` 带 `leaseUntil`

`jobStore.recordJobStart()` / `recordJobBeat()` 现在写：

```json
{"t":"start","jobId":"...","owner":"<pid>-<time>-<rand>","leaseUntil":"ISO","leaseId":"<owner>-<uuid>"}
```

- `owner` 仍是每次进程启动的 bootId（D356-1），但形状固定为 `<pid>-<time>-<rand>`，
  这样启动 sweep 能从 owner 里取出 pid，用 `process.kill(pid, 0)` 判断进程是否还活着；
- `leaseUntil` 默认 `now + SQLI_JOB_LEASE_MS`，缺省等于 `SQLI_JOB_STALE_MS`（5 分钟）；
- 心跳同时续租：事件驱动的心跳每 2s 节流写一条，既证明「任务在推进」，也把租约往后推；
- 旧账本没有 `leaseUntil` 时回落到 `heartbeatAt + 阈值`，升级后不会留下一批永远不过期的任务。

### 2.2 `claimJob()`：文件锁内完成「查重 + 数 running + 追加 start」

REST 启动不再先 `manager.start()` 再补账本，而是：

```
预生成 scanId
  → claimJob({jobId: scanId, maxConcurrent})
      → withFileLock(<jobs>.lock)
          → readJobs()
          → jobs.has(scanId) ? false          // 同一任务只能被认领一次
          → 过期租约先写 finish(interrupted, lease-expired)，释放额度
          → 数所有 owner 的 running（paused 也占额度）
          → active >= maxConcurrent ? false
          → appendEvent(start, leaseUntil, leaseId) → true
  → 只有 claim 成功才把同一个 scanId 交给 ScanManager / ScanWorkerManager
```

`claimJob()` 的返回值语义：

| 情况 | 返回 | 路由行为 |
|---|---|---|
| 账本关闭（`SQLI_JOB_STORE=0`） | `true` | 保留纯进程内额度语义（测试/单机旧行为） |
| 同 `jobId` 已存在（running 或终态） | `false` | `ENGINE_BUSY`，不启动引擎 |
| 全局 running 已达 `maxConcurrent` | `false` | `ENGINE_BUSY`，不启动引擎 |
| 抢锁失败/账本不可写 | `false` | 宁可拒绝，也不放一个无法记账的任务过去 |
| 成功 | `true` | 追加 start，引擎拿同一个 scanId |

这里有一个有意的取舍：**`claimJob` 只保证同一个 `scanId` 不被重复执行**。两个不同的 HTTP
请求各自生成新 scanId，仍会各自执行；真正的请求级幂等（同一客户端重试不重复扫描）属 D357 的
`idempotencyKey`，不在本批冒充已解决。

### 2.3 启动 sweep：只收「owner 进程已死」的任务

`sweepOrphanJobs()` 不再把所有别的 owner 当死的：

- owner 形如 `<pid>-...` 且 `process.kill(pid, 0)` 成功 → 进程还活着，保留，交给租约/reaper；
- pid 已消失（ESRCH）→ 崩溃进程，立即写 `finish(interrupted, owner-gone)`；
- owner 不是 bootId 形状（`owner-a`、测试注入、外部工具写入）→ 无法证明活着，按崩溃处理。

这样单进程重启仍能马上把旧 running 标 `interrupted`（D356-1 行为不回退），多 API 进程同机
部署又不会互相误杀。代价是**pid 复用**的极端场景可能把一个新进程误认成旧 owner；当前没有
跨平台读取进程启动时间，作为已知残余风险记录，不声称已消除。

### 2.4 `paused` 是合法长态

暂停的扫描没有事件、也不应该有心跳。`canExpire()` 的规则是：

- `paused && ownerAlive(owner)` → **不按租约回收**，它仍占全局额度（有意为之：暂停不是结束）；
- `paused && owner 已死` → 允许回收，避免崩溃进程的暂停任务永久占额度；
- `running && 租约过期` → 可回收（活着的进程如果事件循环卡死，也应按租约让别人接手）；
- 终态 → 永不回收。

`recordJobPause(jobId, true/false)` 把 pause/resume 写进账本；`scanGovernance` 在
`scan_paused` / `scan_resumed` 事件上各写一条，跨进程 reaper 才能区分「暂停」与「卡死」。

### 2.5 `recordJobFinish()` 锁内幂等

此前 `finish` 是裸 append：多 Worker 各收到一次终态事件、或本进程 reaper 与跨进程 reaper
同时看到同一个过期任务时，会写多条 finish。现在：

```
withFileLock(<jobs>.lock)
  → prev = readJobs().get(jobId)
  → prev 已是终态 ? return       // 迟到的 error/stop 不覆盖 completed
  → append finish
```

锁不可用（只读盘/超时）时退回 append-only —— 宁可多一行，也不让任务卡在 running；这个
降级路径在文档里如实标为「锁失败时可能重复一行，但状态仍由第一条终态决定」。

### 2.6 跨进程 reaper：只改账本，不跨进程杀引擎

`jobReaper` 每轮在收完**本进程** stale 后，多做一个 `sweepForeign(ctx)`：

```
listExpiredLeases({excludeOwner: currentOwner(), maxAgeMs, now})
  → 对每个 job 调 finishExpiredJob({status:'interrupted', error:'lease-expired'})
```

`finishExpiredJob()` 在文件锁内重读、再判 `canExpire()`，多个回收器只有一个能写成功。
它**不发本地 `scan_error`、不调本地 `manager.stop()`** —— 别的进程的引擎不在本进程地址空间里，
不能假装能停。这是「配额恢复」与「跨进程停止」的明确取舍：

- 账本会立刻把任务标 `interrupted`，全局额度恢复；
- 对方进程如果还活着但事件循环卡死，它的引擎可能在短时间内继续发包；
- 对方进程如果已经死了，任务不会再发包。

本进程自己的过期任务仍走完整路径：`scan_error(SCAN_TIMEOUT)` → `trackScanTerminal` →
`recordJobFinish(error)` → `release()` → `manager.stop()`。两套路径在账本上由
`recordJobFinish` 的幂等闸门收敛，不会二次释放。

### 2.7 路由预生成 scanId

`/scan/start` 与 `/scan/:id/point/:pointId/retest` 共用 `startClaimedScan()`：

1. `scanId = nanoid(12)`；
2. `claimJob({jobId: scanId, target, maxConcurrent})`，失败 `release()` + `ENGINE_BUSY`；
3. `sm.start(input, {scanId})`（Worker 模式同一个 id 透传给子进程）；
4. 启动失败 → `recordJobFinish(error, start-failed)`，不留占额度的 running；
5. 成功 → `registerScanScope` + `trackScanTerminal(..., {jobStarted:true})`，后者不再重复写 start。

`ScanManager.start(input, opts)` 增加 `assertScanIdAvailable()`：校验 1–64 位 `[A-Za-z0-9_-]`
且内存里不重复；`ScanWorkerManager.start(input, opts)` 把 `scanId` 放进 `start` RPC，
`scanWorkerMain.handleStart` 原样传给子进程的 `manager.start`。账本任务与引擎扫描从此同身份，
不会出现「账本一个 id、引擎另一个 id」。

### 2.8 多进程共享限速

`createRateLimiter({file})` 新增可选共享文件模式；`scanStartLimiter` 只在
`SQLI_MULTI_WORKER=1` 时使用 `<ledger>/rate-limit.json`：

- `rateLimitStore.createFileCounter(file, windowMs)`：文件锁内读 JSON、清过期 key、累加、
  `writeFileSync(tmp) + renameSync` 原子替换；
- key 仍是 token 的 SHA-256 摘要（`h:` 前缀），文件里不出现 token 原文；
- 计额失败（锁/写失败）回落到进程内 `memoryHit`，保留 `RateLimit-*` 头与 429 语义；
- 默认 `SQLI_MULTI_WORKER=0`，单进程仍是纯内存 Map，零磁盘开销。

注意：共享文件只覆盖 `POST /scan/start` 的分钟级限速；`/exploit/*` 的令牌桶与
`/report/ai` 的每 IP 限速仍各自进程内，本批没有改。多进程下全局扫描并发由 `claimJob` 保证，
不依赖这个开关。

## 3. 接线点

| 文件 | 改动 |
|---|---|
| `server/src/services/fileLock.js` | 新增 `withFileLock()`：`wx` 抢锁、2ms `Atomics.wait` 退避、10s stale、默认 2s 超时 |
| `server/src/services/jobStore.js` | `jobLeaseMs/ledgerFile/ownerAlive/leaseExpired/canExpire/claimJob/recordJobPause/listExpiredLeases/finishExpiredJob`；`start/beat` 写租约；`finish` 锁内幂等；sweep 只收死 owner；`applyJobEvent` 拆成 start/beat/pause/finish |
| `server/src/services/jobReaper.js` | `sweepForeign()` + `lastForeignSwept/totalForeignSwept`；health 只暴露计数 |
| `server/src/api/scanGovernance.js` | `beginJob(..., alreadyStarted)` 跳过重复 start；`trackScanTerminal` 第五参 `{jobStarted}`；pause/resume 落账 |
| `server/src/api/scanRoutes.js` | 预生成 scanId + `startClaimedScan`；SSRF/scope/重测校验抽成 `assertPrimaryTarget/checkSecondOrderTriggers/checkSecondUrl/checkTriggerRequest/validateStartTarget/prepareRetest` |
| `server/src/api/rateLimit.js` | `createRateLimiter({file})`；`SQLI_MULTI_WORKER=1` 时 `scanStartLimiter` 用共享文件；失败回落内存 |
| `server/src/api/rateLimitStore.js` | 新增共享 JSON 固定窗口计数器 |
| `server/src/engine/ScanManager.js` | `start(input, {scanId})` + `assertScanIdAvailable()` |
| `server/src/engine/worker/scanWorkerManager.js` | `start(input, {scanId})` 透传/重复检查 |
| `server/src/engine/worker/scanWorkerMain.js` | `handleStart` 接收 `msg.scanId` |

## 4. 测试

| 文件 | 例数 | 覆盖 |
|---|---|---|
| `server/tests/jobStore.lease.test.js` | 6 | 同一 jobId 只成功一次、全局满额/终结放行、租约过期与心跳续租、paused（活 owner 不回收/死 owner 可回收）、启动 sweep 活/死 owner、finish 幂等 |
| `server/tests/jobStore.multiprocess.test.js` | 3 | 两个真实 Node 子进程同时 claim 同一 jobId 恰好一个成功；`maxConcurrent=1` 时不同 jobId 也只有一个成功；两个进程同时收尾同一过期租约只有一条 finish |
| `server/tests/jobReaper.cross.test.js` | 2 | 别的 owner 租约过期 → 账本 `interrupted`、不发本地事件/不调 stop、`lastForeignSwept=1`；paused 外进程不回收；重复 tick 只写一条 finish |
| `server/tests/rateLimit.shared.test.js` | 3 | 两个 limiter 实例共享同一文件：同 token 第 3 次 429、不同 token 独立、文件不含 token 原文、窗口翻新重置；共享文件不可写时回落进程内计数且仍 429 |
| `server/tests/rateLimit.multiworker.test.js` | 2 | `SQLI_MULTI_WORKER=1` 真的把 `scanStartLimiter` 切到共享文件；第 3 次同 token 429；文件存在且不含 token 原文 |
| `server/tests/scanRoutes.claim.test.js` | 3 | 路由预生成 scanId、引擎拿同一个 id、账本只有一条 start；引擎启动失败 → finish(error,start-failed)；全局额度满 → `ENGINE_BUSY` 且不新增 start |
| `server/tests/scanWorkerManager.test.js` | 9 | 既有 Worker 代理契约 + 「外部 scanId 原样进 Worker」+ 重复外部 scanId 在 spawn 前拒绝 |

新增 fixture：`server/tests/fixtures/claimChild.mjs`（独立进程 claim）、
`server/tests/fixtures/finishChild.mjs`（独立进程收尾过期租约）、
`server/tests/fixtures/rateHitChild.mjs`（独立进程打共享限速窗口）。

### 4.1 全方面测试补强（2026-12-02，12 例）

首轮交付只覆盖了 D356-4 的主路径；这一轮把「文件锁/共享计数器/scanId 校验」从间接覆盖
补成直接判据，并加真实跨进程限速与真实 Worker 外部 id：

| 文件 | 例数 | 覆盖 |
|---|---|---|
| `server/tests/fileLock.test.js` | 4 | 正常返回值并删锁；fn 抛错仍释放；stale 锁可清理；活锁超时抛 `AppError` 且不误删别人的锁 |
| `server/tests/rateLimitStore.test.js` | 2 | 跨实例累加、窗口过期清 key、锁文件删除；坏 JSON 按空表处理 |
| `server/tests/rateLimit.multiprocess.test.js` | 1 | 三个真实 Node 子进程共享同一文件，max=2 恰好 2×200 + 1×429，文件计数为 3 |
| `server/tests/scanManager.scanId.test.js` | 2 | 非法/重复外部 scanId 抛 `SCAN_ID_INVALID`，不建扫描/不覆盖已有槽 |
| `server/tests/scanWorker.real.test.js` | +1 | 真实 Worker 把外部 scanId 原样穿过 IPC，父进程镜像与报告都按同一 id |


## 5. 实测

### 5.1 多进程互斥

`node --env-file=.env.test --import=./tests/_setup.mjs --test tests/jobStore.multiprocess.test.js`
（3/3）：

- 两个真实 Node 子进程同时 `claimJob('same-job', max=8)` → 恰好 1 个 `{ok:true}`；
- 两个子进程同时 `claimJob('quota-a'/'quota-b', max=1)` → 恰好 1 个 `{ok:true}`；
- 两个子进程同时 `finishExpiredJob('expired-race')` → 恰好 1 个 `{ok:true}`，账本只有一条 finish。

### 5.2 测试结果

本批新增/修改测试全绿；服务端全量 `npm test`：**4554 tests / 4548 pass / 0 fail / 6 skipped**（退出码 0）。

> 本机复跑全量时要把 `C:\Program Files\Git\cmd` 放进 `PATH`；否则 `artifactDrift`、
> `orphanScripts`、`pythonRegexEscapes` 等依赖 `git ls-files` 的自证会因 `spawnSync git ENOENT`
> 判红（本轮第一次全量即因此 4 红，补 PATH 后 0 红）。

### 5.3 两个真实 API 进程的端到端

本地起两个真实 `server/index.js`（不同 `PORT`，共享同一个 `SQLI_JOBS_FILE`，
`MAX_SCAN_API_CONCURRENT=1`、`SCAN_LEDGER=0`、`SSRF_ALLOW_PRIVATE=1`、`SQLI_SCAN_WORKER=0`），
目标是一个 10s 后才响应的本地 HTTP 服务；同时向两个 API POST `/api/scan/start`：

- 进程 A：`{"code":2002,"message":"引擎忙：全局并发扫描已达上限，请稍后再试"}`；
- 进程 B：`{"code":0,"data":{"scanId":"PkFj2xZrr-RZ"}}`；
- 账本恰好一条 `start`，`owner=15256-…`，`leaseUntil` 比 `at` 晚 5 分钟。

结论：两个 API 进程共享账本时，`maxConcurrent=1` 没有被放大成 2；失败请求没有留下 start 行，
成功请求的引擎 scanId 与账本 jobId 完全一致。

### 5.4 门禁

`npm run gate:fast`：**26/26 步通过，258.6s**（2026-12-02 本机；超 150s 预算只打标不判红）。
`node scripts/complexity-guard.mjs`：771 个文件，基线内技术债 **209** 个函数（本次删除 8 个陈旧基线条目、
下调 17 个，未新增）；`npm run typecheck:server` 与 `npm run lint`（0 error）通过；
`changelog-index --check`、`gen-docs-index --check`、`quality-ledger --check`、`facts:check` 均通过。

## 6. 边界（明确未做/不承诺）

- **`claimJob` 不是请求级幂等**：同一个 `scanId` 只能被认领一次；不同 HTTP 请求仍各自生成
  scanId。`idempotencyKey` 属 D357，本批不冒充。
- **跨进程 reaper 不能停别人的引擎**：只把账本标 `interrupted` 释放额度；对方进程若还活着
  但事件循环卡死，可能短时间继续发包。要真正跨进程 kill 需要 pid/信号权限与进程身份校验，
  不是本批范围。
- **`SQLI_MULTI_WORKER=1` 才共享限速文件**：不改开关时全局扫描并发仍由 `claimJob` 保证，
  但 `scanStartLimiter` 仍是进程内；`/exploit/*` 与 `/report/ai` 的限速也未共享。
- **Worker 复用池未实现**：当前仍是「一扫描一进程」。D356-2 文档曾把「复用池/预热」写在
  D356-4 名下，本次验收只覆盖多 Worker 配额/租约正确性；复用池是启动开销优化，不属 D356
  验收，已从 D356-2 的批次归属中移出，留给后续性能项。
- **pid 复用**：启动 sweep 只 `kill(pid,0)`，不校验进程启动时间；极端 pid 复用可能误判
  owner 活着。当前按残余风险记录。
- **锁失败降级**：`recordJobFinish` 在锁不可用时退回 append-only，可能多一行 finish；状态由
  第一条终态决定，不会把 completed 改回 running。
- **文件锁是同机语义**：`wx` 不保证 NFS 多主机可靠；D356-4 只承诺单机多进程。
- **paused 长期占额度**：owner 活着时 paused 是有意的合法长态，不按租约回收；owner 死亡后由
  启动 sweep 或 reaper 收。
- **工作树未 commit**：D352/D353/D355/D356 改动仍混在一起，本批不声称已提交。facts 采集还提示
  28 个测试源在磁盘上但未入 git 索引；提交前需 `git add` 后重跑 `facts-sync --refresh && --fix`，
  否则 CI 的 `facts:check` 可能判「采集源已改动」。

## 7. 复现

```powershell
cd D:\projects\sqli-scanner
node scripts/complexity-guard.mjs
npm run typecheck:server
cd server
node --env-file=.env.test --import=./tests/_setup.mjs --test tests/jobStore.lease.test.js tests/jobStore.multiprocess.test.js tests/jobReaper.cross.test.js tests/rateLimit.shared.test.js tests/rateLimit.multiworker.test.js tests/rateLimit.multiprocess.test.js tests/rateLimitStore.test.js tests/fileLock.test.js tests/scanManager.scanId.test.js tests/scanRoutes.claim.test.js tests/scanWorkerManager.test.js tests/scanWorker.real.test.js
npm test
cd ..
npm run gate:fast
```

手工观察多进程共享限速：

```powershell
cd server
$env:SQLI_JOB_STORE='1'; $env:SQLI_MULTI_WORKER='1'; $env:RATE_LIMIT_SCAN_MAX='2'; node server/index.js
# 同一 token 连续 POST /api/scan/start 3 次，第 3 次应为 429；
# <ledger>/rate-limit.json 只含 h: 摘要键，不含 token 原文。
```

## 8. 结论

D356-4 已关闭：同一任务在多个进程下只有一个 claim 成功；全局 running 由账本派生，不随进程数
放大；启动 sweep 不再误杀活着的 owner；paused 与崩溃任务有可区分的回收语义；REST 的账本 id 与
引擎 scanId 同身份；显式开启 `SQLI_MULTI_WORKER=1` 时启动限速跨进程共享。`gate:fast` 26/26、
全量测试 4554/4548/0 fail 已收口，D356 整批可关闭，但上述边界（请求级幂等、跨进程停止、复用池）
不得在对外口径里被说成已实现。
