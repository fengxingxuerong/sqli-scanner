// ============================================================================
// jobReaper.js —— [D356-3] 心跳过期回收
//
// 解决什么问题：`sweepOrphanJobs()` 只在启动时按 owner 收尾（进程死了、owner 变了）。
// 进程还活着、但某个扫描卡死（事件停了、心跳不再更新）时，任务会永久停在 running：
//   · `GET /api/jobs` 永远显示 running，客户端以为还能等；
//   · 并发额度只在终结事件里释放，卡死扫描会一直占着槽。
//
// 做法：定时读任务账本，找出「本进程 owner + running + heartbeatAt 超过阈值」的任务：
//   1. 先向 eventBus 发 `scan_error(code=SCAN_TIMEOUT)`；`trackScanTerminal` 按既有错误终态
//      幂等释放并发槽、注销 scope，并把任务收尾为 error（error=心跳超时文案）；
//   2. 再调 manager.stop()，让引擎/Worker 真正停下；
//   3. 若没有监听者（例如账本里残留、内存里已无扫描），直接补一条 finish，保证不悬挂。
//
// 为什么只收本进程 owner：别的进程可能还在正常写心跳。跨进程死亡由启动 sweep 负责；
// [D356-4] 跨进程租约过期由 `listExpiredLeases` + `finishExpiredJob` 收尾（只改账本，
// 不跨进程杀引擎）；本进程仍走事件 + manager.stop 的完整路径。
// ============================================================================
import * as eventBus from '../core/eventBus.js';
import { ErrorCode } from '../core/errors.js';
import { logger } from '../core/logger.js';
import {
  currentOwner,
  finishExpiredJob,
  listExpiredLeases,
  listStaleJobs,
  recordJobFinish,
  staleAfterMs,
} from './jobStore.js';

/**
 * @typedef {{scans?: Map<string, {status?: string}>, stop?: (scanId: string) => unknown}} ReaperManager
 * @typedef {{manager?: ReaperManager, bus?: {emit: Function}, intervalMs?: number, maxAgeMs?: number, now?: () => number, log?: {warn: Function}}} ReaperOpts
 * @typedef {object} ReaperCtx
 * @property {ReaperManager|undefined} manager
 * @property {{emit: Function}} bus
 * @property {number} intervalMs
 * @property {number} maxAgeMs
 * @property {() => number} now
 * @property {{warn: Function}} log
 * @property {{checks: number, lastRunAt: string|null, lastSwept: number, totalSwept: number, lastForeignSwept: number, totalForeignSwept: number}} stats
 * @property {NodeJS.Timeout|null} timer
 * @property {boolean} ticking
 */

/**
 * 发超时终态事件；返回是否有人在听（有治理监听者就由它写 finish + 释放槽）。
 * @param {ReaperCtx} ctx
 * @param {import('./jobStore.js').Job} job
 * @returns {boolean}
 */
function emitTimeout(ctx, job) {
  const message = `任务心跳超过 ${ctx.maxAgeMs}ms 未更新（最后 ${job.heartbeatAt}）`;
  try {
    const bus = /** @type {any} */ (ctx.bus);
    const had = typeof bus.listenerCount === 'function' ? bus.listenerCount(job.jobId) > 0 : false;
    ctx.bus.emit(job.jobId, 'scan_error', { scanId: job.jobId, code: ErrorCode.SCAN_TIMEOUT, message });
    return had;
  } catch (e) {
    ctx.log.warn(`任务超时事件发送失败（${job.jobId}）：${e?.message || e}`);
    return false;
  }
}

/**
 * 让引擎/Worker 真正停下；服务实现可能是同步或 Promise，失败不反噬回收器。
 * @param {ReaperCtx} ctx
 * @param {string} scanId
 * @returns {void}
 */
function stopLocal(ctx, scanId) {
  try {
    const p = ctx.manager?.stop?.(scanId);
    if (p && typeof (/** @type {any} */ (p).catch) === 'function') {
      /** @type {any} */ (p).catch(() => {});
    }
  } catch (e) {
    ctx.log.warn(`任务超时后停止扫描失败（${scanId}）：${e?.message || e}`);
  }
}

/**
 * 没有 trackScanTerminal 监听者时，直接收尾，保证任务不悬挂。
 * 走到这里时 heartbeat 刚由 listStaleJobs 在同一轮同步读里判过过期，中间没有 await，
 * 不会与 beat 写盘交错；不再重放一遍账本（否则 N 个过期任务 = N 次全量重放）。
 * @param {ReaperCtx} ctx
 * @param {import('./jobStore.js').Job} job
 * @param {boolean} handled
 * @returns {void}
 */
function finishIfUnhandled(ctx, job, handled) {
  if (handled) return;
  try {
    recordJobFinish({ jobId: job.jobId, status: 'error', error: 'heartbeat-timeout' });
  } catch (e) {
    ctx.log.warn(`任务超时收尾失败（${job.jobId}）：${e?.message || e}`);
  }
}

/**
 * 回收一个任务；返回是否真的处理了。
 * @param {ReaperCtx} ctx
 * @param {import('./jobStore.js').Job} job
 * @returns {boolean}
 */
function reapOne(ctx, job) {
  const local = ctx.manager?.scans?.get?.(job.jobId);
  // 暂停是合法长态：没有事件、也不该有心跳；恢复后首个事件会重新 beat。
  if (local?.status === 'paused') return false;
  const handled = emitTimeout(ctx, job);
  if (local) stopLocal(ctx, job.jobId);
  finishIfUnhandled(ctx, job, handled);
  return true;
}

/** @param {ReaperCtx} ctx */
function sweepForeign(ctx) {
  let swept = 0;
  const jobs = listExpiredLeases({
    excludeOwner: currentOwner(),
    maxAgeMs: ctx.maxAgeMs,
    now: ctx.now(),
  });
  for (const job of jobs) {
    try {
      if (finishExpiredJob({
        jobId: job.jobId,
        now: ctx.now(),
        status: 'interrupted',
        error: 'lease-expired',
        maxAgeMs: ctx.maxAgeMs,
      })) swept++;
    } catch (e) {
      ctx.log.warn(`跨进程租约回收失败（${job.jobId}）：${e?.message || e}`);
    }
  }
  return swept;
}

/** @param {ReaperCtx} ctx */
function tick(ctx) {
  if (ctx.ticking) return;
  ctx.ticking = true;
  try {
    const stale = listStaleJobs({ maxAgeMs: ctx.maxAgeMs, now: ctx.now() });
    let swept = 0;
    for (const job of stale) {
      try {
        if (reapOne(ctx, job)) swept++;
      } catch (e) {
        ctx.log.warn(`任务心跳回收失败（${job.jobId}）：${e?.message || e}`);
      }
    }
    const foreign = sweepForeign(ctx);
    ctx.stats.checks++;
    ctx.stats.lastRunAt = new Date(ctx.now()).toISOString();
    ctx.stats.lastSwept = swept;
    ctx.stats.totalSwept += swept;
    ctx.stats.lastForeignSwept = foreign;
    ctx.stats.totalForeignSwept += foreign;
  } catch (e) {
    ctx.log.warn(`任务心跳回收轮询失败：${e?.message || e}`);
  } finally {
    ctx.ticking = false;
  }
}

/** @param {ReaperCtx} ctx */
function startTimer(ctx) {
  if (ctx.timer) return;
  ctx.timer = setInterval(() => tick(ctx), ctx.intervalMs);
  ctx.timer.unref?.();
}

/** @param {ReaperCtx} ctx */
function stopTimer(ctx) {
  if (ctx.timer) clearInterval(ctx.timer);
  ctx.timer = null;
}

/**
 * 创建一个回收器（不自动启动，便于测试直接调 tick）。
 * @param {ReaperOpts} [opts]
 * @returns {{start: () => void, stop: () => void, tick: () => void, health: () => object}}
 */
export function createJobReaper(opts = {}) {
  /** @type {ReaperCtx} */
  const ctx = {
    manager: opts.manager,
    bus: opts.bus || eventBus,
    intervalMs: opts.intervalMs && opts.intervalMs > 0 ? opts.intervalMs : 15_000,
    maxAgeMs: opts.maxAgeMs && opts.maxAgeMs > 0 ? opts.maxAgeMs : staleAfterMs(),
    now: opts.now || Date.now,
    log: opts.log || logger,
    stats: {
      checks: 0,
      lastRunAt: null,
      lastSwept: 0,
      totalSwept: 0,
      lastForeignSwept: 0,
      totalForeignSwept: 0,
    },
    timer: null,
    ticking: false,
  };
  return {
    start: () => startTimer(ctx),
    stop: () => stopTimer(ctx),
    tick: () => tick(ctx),
    health: () => ({ enabled: true, intervalMs: ctx.intervalMs, maxAgeMs: ctx.maxAgeMs, ...ctx.stats }),
  };
}

/** @type {ReturnType<typeof createJobReaper>|null} */
let singleton = null;

/**
 * 启动进程级单例（重复调用会先停旧的）。
 * @param {ReaperOpts} [opts]
 * @returns {ReturnType<typeof createJobReaper>}
 */
export function startJobReaper(opts = {}) {
  if (singleton) singleton.stop();
  singleton = createJobReaper(opts);
  singleton.start();
  return singleton;
}

/** 停止单例（服务关闭/测试收尾）。 */
export function stopJobReaper() {
  if (!singleton) return;
  singleton.stop();
  singleton = null;
}

/**
 * health 只暴露开关与计数，不回显 scanId/路径。
 * @returns {object}
 */
export function jobReaperHealth() {
  if (!singleton) {
    return {
      enabled: false,
      intervalMs: 0,
      maxAgeMs: staleAfterMs(),
      checks: 0,
      lastRunAt: null,
      lastSwept: 0,
      totalSwept: 0,
      lastForeignSwept: 0,
      totalForeignSwept: 0,
    };
  }
  return singleton.health();
}
