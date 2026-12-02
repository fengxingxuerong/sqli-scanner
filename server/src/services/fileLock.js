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
import { closeSync, openSync, statSync, unlinkSync, writeFileSync } from 'node:fs';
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
      try {
        const st = statSync(lockPath);
        if (Date.now() - st.mtimeMs > staleMs) {
          unlinkSync(lockPath);
          continue;
        }
      } catch {
        continue; // 锁刚被释放/删除，立刻重试
      }
      if (Date.now() - startedAt >= timeoutMs) {
        throw new AppError(ErrorCode.UNKNOWN, `获取文件锁超时：${lockPath}`, e);
      }
      Atomics.wait(SLEEP, 0, 0, 2);
    }
  }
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
    try {
      closeSync(fd);
    } catch {
      /* 已关闭 */
    }
    try {
      unlinkSync(lockPath);
    } catch {
      /* 已被 stale 清理 */
    }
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
      try {
        const st = statSync(lockPath);
        if (Date.now() - st.mtimeMs > staleMs) {
          unlinkSync(lockPath);
          continue;
        }
      } catch {
        continue; // 锁刚被释放/删除，立刻重试
      }
      if (Date.now() - startedAt >= timeoutMs) {
        throw new AppError(ErrorCode.UNKNOWN, `获取文件锁超时：${lockPath}`, e);
      }
      await new Promise((resolve) => setTimeout(resolve, 2));
    }
  }
}

/** @param {string} lockPath @param {number} fd */
function release(lockPath, fd) {
  try {
    closeSync(fd);
  } catch {
    /* 已关闭 */
  }
  try {
    unlinkSync(lockPath);
  } catch {
    /* 已被 stale 清理 */
  }
}
