# D357 · 幂等键放进扫描创建的原子操作（JobStore）

> 状态：**默认路径（2026-12-27 起）** —— `SQLI_JOBSTORE` 不设即走账本，`SQLI_JOBSTORE=0` 退回
> claim 文件补偿链路（旧链路保留为 opt-out，回滚一个变量即可）。
> 实现接在 D356 的任务账本 `server/src/services/jobStore.js` 上（不是新账本）：
> `claimJobWithKey()` 在**同一把文件锁内**完成「按键查已有任务 → 目标一致性 → 查重 → 并发额度 → 追加 start」，
> 键的绑定与「任务已创建」是同一条 append。判据 `server/tests/jobStore.idempotencyKey.test.js`（6 例）+
> `server/tests/mcp.jobStoreDefault.test.js`（4 例，开关默认值/否值解析）。
> 真 stdio 两条冒烟（2026-12-27）：默认路径 `reused=false → true`、账本只有 keyHash、**不写 claim 文件**；
> `SQLI_JOBSTORE=0` 路径 `reused=false → true`、账本 0 行、claim 文件落盘（两条都验，回滚不是纸面承诺）。
> 下面保留完整设计（含未做的部分：状态机改写、PID 心跳回收之外的清理策略、旧 claim 文件迁移）。

## 1. 现在还剩什么洞

MCP 侧 `mcpIdempotency.js` 的三段式：

1. 写 `state=starting` 的占用声明（pid + startedAt）；
2. `scanManager.start()`；
3. 改写成 `state=ready` + scanId。

崩溃点只有一处会漏：**第 2 步已完成、第 3 步未完成**。恢复时靠台账认领（同 URL、5s 容差）兜，
如果台账还没归档（长扫描、或崩溃发生在归档前），认不回 ⇒ 同键会再扫一次。

根因不在 MCP：**「scanId 存在」这件事只活在进程内存里**（`ScanManager.scans` Map），
台账是扫描**结束**时才写的结果记录。任何「先建扫描、再记账」的两段写入，都天然有窗口。

## 2. 目标不变式

> 给定幂等键 K，同一台机器上「K 对应的那次扫描已经创建」与「K→scanId 已持久化」必须原子成立：
> 任一时刻崩溃，重启后要么看到 K→scanId（复用），要么看到「K 从未开始」（可以安全重扫），
> **不存在第三种状态**。

## 3. 做法：JobStore 建扫描即落盘

### 3.1 存储布局

```
server/data/jobs/
  {scanId}.json          # 每个扫描一个文件（创建即写、结束再改写终态）
  index.jsonl            # 追加索引：{k: 键哈希, s: scanId, t: 创建时间}（可选，加速按键查）
```

`{scanId}.json` 内容：

```json
{ "version": 1, "scanId": "...", "keyHash": "sha256(K)|null", "targetHash": "sha256(METHOD URL)",
  "state": "created|running|finished|failed", "pid": 1234, "createdAt": "...", "updatedAt": "..." }
```

写入方式沿用现有 `writeRecord` 的做法：**临时文件 + rename**（同目录、同卷，POSIX/NTFS 都是原子替换）。

### 3.2 接口

```js
// engine/ScanManager
async start(input, opts = {})            // 既有签名不变
// 新增：opts.idempotencyKey / opts.targetHash / opts.jobStore
//   若 jobStore 给了 key：start() 内部在「生成了 scanId、尚未启动任何请求」的那一刻
//   先 jobStore.create({scanId, keyHash, targetHash})（原子写），成功后才继续往下跑。

// services/jobStore
create({scanId, keyHash, targetHash})    // O_EXCL：同 keyHash 已存在则抛 CONFLICT 并带上已有 scanId
findByKey(keyHash)                       // 返回 {scanId, state} | null
markState(scanId, state)                 // 结束时改写终态
```

MCP 侧随之简化：`run(key, target, start)` 变成「先 `findByKey` → 命中且 scan 存在则复用 →
否则 `start({idempotencyKey})`」，**不再需要 claim 文件与台账认领**（可保留为降级路径）。

### 3.3 崩溃矩阵（每一行都必须有判据）

| 崩溃时机 | 重启后看到 | 行为 |
| --- | --- | --- |
| create 之前 | 无记录 | 安全重扫 |
| create 写了一半 | 只有 `.tmp` 残留 | 忽略 tmp；无记录 ⇒ 重扫（rename 保证不会读到半截 JSON） |
| create 完成、引擎尚未发请求 | `state=created` | **可安全重扫**：状态机允许 created→failed 后重建，或直接复用该 scanId 重新拉起 |
| 扫描进行中 | `state=running` + pid 已死 | 标记 `failed(stale)`，同键重扫（在诊断里注明「上次中断」） |
| 扫描完成、台账已归档 | `state=finished` | 复用 scanId |
| 扫描完成、台账未归档 | `state=finished` + 无台账行 | 复用 scanId（报告文件在 reports/ 下，按 scanId 可找） |

关键差异：**created/running 是引擎自己写的状态**，不再依赖「台账认领」去猜。

## 4. 为什么建议单独一批做

1. 改的是 `ScanManager.start()` —— 每次扫描的必经路径，D354/D356 的并发、限流、Worker 都挂在这条链上；
   一次改动要重跑 `requestGate`、`scanClient`、`worker` 三组判据，不适合和其它主题混在一个提交里。
2. 需要新的存储生命周期：目录权限、清理策略（谁删旧 job？）、与台账 index.jsonl 的一致性。
3. 需要迁移：已有 `server/data/mcp-idempotency/*.json` 与台账里的历史扫描如何对齐（可只对新扫描生效，
   旧记录继续走补偿链路，两套并存一个版本后删除）。
4. 需要新增「崩溃注入」判据：真子进程 + `SIGKILL` 在 create 之后/之前两处打点，验证重启后的行为符合 3.3。

## 5. 验收口（实现时照这个写判据）

- `jobStore.test.js`：create 原子性（同 key 并发只有一次成功 + 另一个拿到已有 scanId）、tmp 残留不影响读、终态改写。
- `scanManager.idempotency.test.js`：start 传 key 时，create 失败（目录只读）⇒ **扫描不启动**（fail-closed），
  而不是先跑后记。
- `crash.window.test.js`：子进程在 create 后立刻 `process.exit(9)`，父进程重启同键 ⇒ 不产生第二个 scanId。
- MCP 层：现有 13 条判据全部保留（降级路径仍要能用），另加「jobStore 可用时不再写 claim 文件」。

## 6. 与现有补偿链路的关系

不冲突，是替换关系：

| 阶段 | 幂等来源 | 崩溃窗口 |
| --- | --- | --- |
| 现在 | MCP 文件 claim + 台账认领 + 幽灵兜底 | 「start 完、ready 未写」一瞬 |
| JobStore 之后 | 引擎创建扫描时原子落盘 | 0（create 前崩溃 = 没开始） |

过渡期建议：`SQLI_JOBSTORE=1` 开关，先在本机与 CI 跑一段时间，两套判据同时绿再删旧路径。