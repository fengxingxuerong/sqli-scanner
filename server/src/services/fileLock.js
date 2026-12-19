// ============================================================================
// fileLock.js —— [D356-4] 跨进程临界区（同机、共享文件系统）
//
// 为什么不用第三方锁：本仓服务端依赖刻意极简，而这里只需要「同一份任务账本上的
// 读-判-写」不交错。`wx` 打开是操作系统级原子操作，足以覆盖单机多 API/Worker。
//
// 约定：
//   · 锁文件内容只放 pid + 时间，便于排障；锁本身不承载业务状态；
//   · 持有者崩溃会留下锁文件，超过 staleMs 自动清掉（正常临界区都是毫秒级）；
//   · 等待用 Atomics.wait 做同步短睡，避免把 Express 请求变成忙等。
//
// 边界：这是**同机**文件锁。多主机共享 NFS 时 `wx` 语义并不可靠，D356-4 只承诺单机
// 多 Worker；跨主机需要外部租约服务（见文档）。
// ============================================================================
import { closeSync, openSync, renameSync, statSync, unlinkSync, writeFileSync } from 'node:fs';
import { AppError, ErrorCode } from '../core/errors.js';

const SLEEP = new Int32Array(new SharedArrayBuffer(4));

/**
 * 尝试获取锁；失败时按 2ms 退避，直到超时。
 * @param {string} lockPath
 * @param {number} timeoutMs
 * @param {number} staleMs
 * @returns {number} 已打开的 fd
 */
function acquire(lockPath, timeoutMs, staleMs) {
  const startedAt = Date.now();
  for (;;) {
    try {
      const fd = openSync(lockPath, 'wx');
      try {
        writeFileSync(fd, JSON.stringify({ pid: process.pid, at: new Date().toISOString() }));
      } catch {
        /* 只写排障信息，失败不影响锁 */
      }
      return fd;
    } catch (e) {
      if (/** @type {any} */ (e)?.code !== 'EEXIST') throw e;
      if (tryClearStale(lockPath, staleMs)) continue;
      if (Date.now() - startedAt >= timeoutMs) throw lockTimeout(lockPath, e);
      Atomics.wait(SLEEP, 0, 0, 2);
    }
  }
}

/**
 * EEXIST 后尝试清掉过期锁。返回 true = 可立刻重试（锁已不存在或已清掉）。
 * ⚠ unlink 失败（文件被占用 / 宿主删除守卫拒绝）必须返回 false 交给调用方走退避+超时：
 *   旧实现在 catch 里无条件 continue（跳过超时判定），会变成同步死循环把事件循环钉死
 *   （2026-12-19 实测：锁文件 unlink 被拒后 api-range-lab 引擎卡死、后续请求 60s 超时）。
 * @param {string} lockPath
 * @param {number} staleMs
 * @returns {boolean}
 */
function tryClearStale(lockPath, staleMs) {
  let st;
  try {
    st = statSync(lockPath);
  } catch {
    return true; // 锁刚被释放/删除
  }
  if (Date.now() - st.mtimeMs <= staleMs) return false;
  try {
    unlinkSync(lockPath);
    return true;
  } catch {
    // unlink 被拒（宿主删除守卫 / 短暂占用）：已确认过期，改名挪走同样能释放锁路径；
    // 固定覆盖 .stale 落点，不累积垃圾。改名也失败才交给调用方超时/退避。
    try {
      renameSync(lockPath, `${lockPath}.stale`);
      return true;
    } catch {
      return false;
    }
  }
}

/** @param {string} lockPath @param {unknown} cause */
function lockTimeout(lockPath, cause) {
  return new AppError(ErrorCode.UNKNOWN, `获取文件锁超时：${lockPath}`, cause);
}

/**
 * 在文件锁内执行同步函数；异常会原样抛出，锁一定释放。
 * @template T
 * @param {string} lockPath
 * @param {() => T} fn
 * @param {{timeoutMs?: number, staleMs?: number}} [opts]
 * @returns {T}
 */
export function withFileLock(lockPath, fn, opts = {}) {
  const timeoutMs = opts.timeoutMs && opts.timeoutMs > 0 ? opts.timeoutMs : 2000;
  const staleMs = opts.staleMs && opts.staleMs > 0 ? opts.staleMs : 10_000;
  const fd = acquire(lockPath, timeoutMs, staleMs);
  try {
    return fn();
  } finally {
    release(lockPath, fd);
  }
}

/**
 * 异步版文件锁：临界区里要 `await`（例如 MCP 启动扫描）时用。
 * 等待用 setTimeout 让出事件循环；不能复用同步 acquire 的 Atomics.wait——
 * 同一进程内两个并发调用会被第一个 await 卡住，形成自锁。
 * @template T
 * @param {string} lockPath
 * @param {() => Promise<T>} fn
 * @param {{timeoutMs?: number, staleMs?: number}} [opts]
 * @returns {Promise<T>}
 */
export async function withFileLockAsync(lockPath, fn, opts = {}) {
  const timeoutMs = opts.timeoutMs && opts.timeoutMs > 0 ? opts.timeoutMs : 2000;
  const staleMs = opts.staleMs && opts.staleMs > 0 ? opts.staleMs : 10_000;
  const fd = await acquireAsync(lockPath, timeoutMs, staleMs);
  try {
    return await fn();
  } finally {
    release(lockPath, fd);
  }
}

/**
 * 异步获取：轮询间隔 2ms，超时/陈旧判定与同步版一致。
 * @param {string} lockPath
 * @param {number} timeoutMs
 * @param {number} staleMs
 * @returns {Promise<number>}
 */
async function acquireAsync(lockPath, timeoutMs, staleMs) {
  const startedAt = Date.now();
  for (;;) {
    try {
      const fd = openSync(lockPath, 'wx');
      try {
        writeFileSync(fd, JSON.stringify({ pid: process.pid, at: new Date().toISOString() }));
      } catch {
        /* 只写排障信息，失败不影响锁 */
      }
      return fd;
    } catch (e) {
      if (/** @type {any} */ (e)?.code !== 'EEXIST') throw e;
      if (tryClearStale(lockPath, staleMs)) continue;
      if (Date.now() - startedAt >= timeoutMs) throw lockTimeout(lockPath, e);
      await new Promise((resolve) => setTimeout(resolve, 2));
    }
  }
}

/**
 * 释放锁：关闭 fd + 删除锁文件。
 * unlink 被拒（宿主批量删除守卫 / Windows 文件被短暂占用）时改用原子改名释放锁路径：
 * 固定覆盖 .old 落点，不累积垃圾；不释放的话残留锁会让后续 claim 全部超时。
 * @param {string} lockPath @param {number} fd
 */
function release(lockPath, fd) {
  try {
    closeSync(fd);
  } catch {
    /* 已关闭 */
  }
  try {
    unlinkSync(lockPath);
  } catch {
    try {
      renameSync(lockPath, `${lockPath}.old`);
    } catch {
      /* 已被 stale 清理 */
    }
  }
}
