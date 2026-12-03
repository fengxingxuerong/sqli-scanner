// ============================================================================
// rateLimitStore.js —— [D356-4] 多进程共享的固定窗口计数器
//
// 单进程时 rateLimit.js 的 Map 足够；多个 API 进程共用一个 token 时，各自的 Map 会
// 把 10 次/分钟放大成 10×N。这里把窗口状态落在共享 JSON 文件里：
//   · 文件锁内「读 → 清过期 → 计数 → 写」，跨进程不会同时读到同一个 count；
//   · key 已是 token 的 SHA-256 摘要（见 rateLimit.tokenKeyOf），文件里不出现原文；
//   · 临界区只有几行 JSON，10 次/分钟的量级对扫描启动延迟可忽略。
//
// 失败策略：锁/写失败由调用方回落进程内计数（fail-open）。限流是防滥用，不是扫描
// 正确性的前置条件；不能因为账本盘只读就把所有启动请求 500。
// ============================================================================
import { mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { withFileLock } from '../services/fileLock.js';

/**
 * @typedef {{windowStart: number, count: number}} WindowEntry
 * @typedef {{hit: (key: string, now: number) => WindowEntry}} Counter
 */

/**
 * 读取窗口状态；坏文件/首次运行按空表处理。
 * @param {string} file
 * @returns {Record<string, WindowEntry>}
 */
function readState(file) {
  try {
    const raw = JSON.parse(readFileSync(file, 'utf8'));
    return raw && typeof raw === 'object' ? raw : {};
  } catch {
    return {};
  }
}

/**
 * 原子写：先写临时文件再 rename，避免读到半截 JSON。
 * @param {string} file
 * @param {Record<string, WindowEntry>} state
 * @returns {void}
 */
function writeState(file, state) {
  mkdirSync(dirname(file), { recursive: true });
  const tmp = `${file}.${process.pid}.${Date.now()}.tmp`;
  writeFileSync(tmp, JSON.stringify(state), 'utf8');
  renameSync(tmp, file);
}

/**
 * 创建一个共享文件计数器。
 * @param {string} file
 * @param {number} windowMs
 * @returns {Counter}
 */
export function createFileCounter(file, windowMs) {
  return {
    hit(key, now) {
      return withFileLock(`${file}.lock`, () => {
        const state = readState(file);
        for (const [k, v] of Object.entries(state)) {
          if (!v || v.windowStart + windowMs <= now) delete state[k];
        }
        const cur = state[key];
        if (!cur || cur.windowStart + windowMs <= now) {
          state[key] = { windowStart: now, count: 1 };
        } else {
          cur.count += 1;
        }
        writeState(file, state);
        return { ...state[key] };
        // 临界区只有几行 JSON（亚毫秒级），但**抢锁者自身的调度延迟**不由临界区决定：
        // 三个 Node 进程冷启动、或紧跟在前端覆盖率跑批之后的机器负载，实测能把 500ms
        // 打穿 → fail-open 回落进程内计数 → rateLimit.multiprocess 的「count 必须为 3」
        // 偶发不成立（D363 在 gate:close 里连红两次、单独跑三次全绿，就是这个形态）。
        // 5s 留的是"还没被调度上"的余量；真卡死仍会 fail-open，失败策略不变。
      }, { timeoutMs: 5000, staleMs: 5000 });
    },
  };
}
