// ============================================================================
// ledgerQueue.js —— [D355] 台账落盘的串行异步队列
//
// 为什么需要队列而不是直接 `recordScanAsync(...)` 就完事：
//   ① **顺序**：两次扫描几乎同时终结时，index.jsonl 的追加行、保留策略的索引重写
//      必须按「谁先完成谁先落」排好；并发跑会让 prune 读到写了一半的索引，把刚记的
//      那条当成"重复登记"或"多余行"。
//   ② **背压**：盘慢（机械盘/网络盘）时不能无上限地把 10MB 报告堆在内存里等着写，
//      超限要显式丢弃并计数 —— 丢一条审计比 OOM 好，且必须看得见（D355 的"写盘失败可观测"）。
//   ③ **失败隔离**：一条落盘失败不能把后面的队列带崩，也不能让扫描终结路径抛错。
//
// 口径：
//   · 单并发（FIFO），任务内部自己 `await`；队列只负责「不重入、不并发、不丢错误」。
//   · 失败**不 reject**：返回 `{ok:false, error}` 并计数。扫描已完成，落盘失败只该是一条告警。
//   · 计数经 /api/health 的 `ledger.queue` 暴露（只放计数，不放路径/目标）。
// ============================================================================
import { logger } from '../core/logger.js';

/** 队列上限：每条任务可能持有一份大报告，32 条 × 10MB 会直接把进程顶爆。 */
export const MAX_PENDING = 8;

/** @typedef {{pending:number, inFlight:number, completed:number, failed:number, dropped:number, lastError:null|string, lastScanId:null|string, lastDurationMs:number|null, maxDurationMs:number}} QueueStats */

/** @type {QueueStats} */
const stats = {
  pending: 0, inFlight: 0, completed: 0, failed: 0, dropped: 0,
  lastError: null, lastScanId: null, lastDurationMs: null, maxDurationMs: 0,
};

/** 串行链：永远 resolve（失败已在任务内吞掉），保证后面的任务照常跑。 */
/** @type {Promise<void>} */
let chain = Promise.resolve();

/**
 * 把一次落盘任务排进队列。
 * @param {string} scanId 仅用于统计与告警定位
 * @param {() => Promise<unknown>} task 真正的落盘动作（通常是 `recordScanAsync` 的绑定）
 * @returns {Promise<{ok: boolean, result?: unknown, error?: string, dropped?: boolean}>}
 */
export function enqueueLedgerWrite(scanId, task) {
  if (typeof task !== 'function') throw new TypeError('enqueueLedgerWrite: task 必须是函数');
  // 只按「排队未开始」计容量：正在写的那条已经脱离了排队状态，把它算进来会让队列
  // 实际只能存 MAX-1 条（测试抓出来的 off-by-one）。
  if (stats.pending >= MAX_PENDING) {
    stats.dropped += 1;
    stats.lastError = 'queue-overloaded';
    stats.lastScanId = scanId;
    logger.warn(`[ledger] 落盘队列已满（${MAX_PENDING}），丢弃 ${scanId} 的台账（审计缺口，需排查磁盘）`);
    return Promise.resolve({ ok: false, error: 'queue-overloaded', dropped: true });
  }
  stats.pending += 1;
  const startedAt = Date.now();
  const run = chain.then(async () => {
    stats.pending -= 1;
    stats.inFlight = 1;
    try {
      const result = await task();
      stats.completed += 1;
      stats.lastScanId = scanId;
      stats.lastDurationMs = Date.now() - startedAt;
      if (stats.lastDurationMs > stats.maxDurationMs) stats.maxDurationMs = stats.lastDurationMs;
      return { ok: true, result };
    } catch (e) {
      const msg = String((e && /** @type {Error} */ (e).message) || e);
      stats.failed += 1;
      stats.lastError = msg;
      stats.lastScanId = scanId;
      stats.lastDurationMs = Date.now() - startedAt;
      logger.warn(`[ledger] 扫描 ${scanId} 台账落盘失败：${msg}`);
      return { ok: false, error: msg };
    } finally {
      stats.inFlight = 0;
    }
  });
  chain = run.then(() => undefined, () => undefined);
  return run;
}

/**
 * 等待队列排空（测试、进程优雅退出、`ledger flush` 用）。
 * 超时不抛错：返回 false，调用方自行决定是否告警（进程退出不该被一条慢盘卡死）。
 * @param {{timeoutMs?: number}} [opts]
 * @returns {Promise<boolean>} true=已排空
 */
export async function flushLedgerWrites({ timeoutMs = 5000 } = {}) {
  let timer = null;
  const timeout = new Promise((resolve) => {
    // ⚠ 不能 unref：调用方正 await 这个超时，队列卡住时若定时器不保活，
    // 事件循环会直接空转退出（实测 CI 报 "Promise resolution is still pending but
    // the event loop has already resolved"）。正常完成路径下面会 clearTimeout。
    timer = setTimeout(() => resolve('timeout'), timeoutMs);
  });
  const done = chain.then(() => 'done');
  const winner = await Promise.race([done, timeout]);
  if (timer) clearTimeout(timer);
  return winner === 'done';
}

/**
 * 队列水位（health/测试读取）。
 * @returns {QueueStats}
 */
export function ledgerQueueStats() {
  return { ...stats };
}

/**
 * [D358] 落盘队列失败率（纯函数，零 I/O 可测）——「写盘失败可观测」从计数升级为比例：
 * 分母只含**已终结**任务（completed+failed+dropped），pending/inFlight 还没结论，计入
 * 会把失败率稀释成「正在写就不算失败」。分子含 failed 与 dropped（两者都是审计缺口）。
 * 分母为 0（尚未写盘）返回 0，不是 NaN；结果夹在 [0,1] 并保留 4 位小数（浮点噪声不进 health）。
 * @param {{completed:number, failed:number, dropped:number}} s
 * @returns {number}
 */
export function queueFailureRate(s) {
  const total = s.completed + s.failed + s.dropped;
  if (!(total > 0)) return 0;
  const rate = (s.failed + s.dropped) / total;
  return Math.round(Math.min(1, Math.max(0, rate)) * 1e4) / 1e4;
}

/**
 * health 专用视图：**只放计数与错误类别**。
 *
 * 为什么不直接把 `ledgerQueueStats()` 塞进 /health：`lastError` 是 Node 的原始错误串，
 * 形如 `ENOENT: no such file or directory, open 'D:\...\ledger\x\report.json'` ——
 * health 是无鉴权端点，回显路径既泄露磁盘布局也违反既有「只放布尔/计数」口径。
 * 所以这里把错误压成类别，具体消息只留在服务端日志。
 * @returns {object}
 */
export function ledgerQueueHealth() {
  return {
    pending: stats.pending,
    inFlight: stats.inFlight,
    completed: stats.completed,
    failed: stats.failed,
    dropped: stats.dropped,
    // [D358] 失败率与上面的计数同源同刻（同一次调用读同一 stats 对象），不是另算一份快照
    failureRate: queueFailureRate(stats),
    lastDurationMs: stats.lastDurationMs,
    maxDurationMs: stats.maxDurationMs,
    lastError: stats.lastError === null ? null
      : (stats.lastError === 'queue-overloaded' ? 'queue-overloaded' : 'write-failed'),
  };
}

/** 测试隔离：清空计数与链（**只在测试里用**，生产进程没有"重置队列"的语义）。 */
export function _resetLedgerQueueForTest() {
  stats.pending = 0; stats.inFlight = 0; stats.completed = 0; stats.failed = 0; stats.dropped = 0;
  stats.lastError = null; stats.lastScanId = null; stats.lastDurationMs = null; stats.maxDurationMs = 0;
  chain = Promise.resolve();
}

export default {
  enqueueLedgerWrite, flushLedgerWrites, ledgerQueueStats, ledgerQueueHealth, queueFailureRate, MAX_PENDING,
};
