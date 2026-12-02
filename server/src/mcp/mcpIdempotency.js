// ============================================================================
// mcpIdempotency.js —— [D357] 跨进程 / 重启级 run_scan 幂等索引
//
// 进程内 Map 只能挡住同一 MCP 会话的重试；宿主重启或多开一个 MCP 进程就会重复开扫。
// 这里把「键 → scanId」落到同机文件：
//   · 键和目标只存 SHA-256，不落原始 URL/Token（目标可能含凭据或客户地址）；
//   · `withFileLockAsync` 把「查记录 → 启动扫描 → 写记录」串成临界区，两个进程同键并发
//     只有一个真正 start，另一个读回 scanId；
//   · 记录跨进程/重启保留，直到运维清理目录（默认 server/data/mcp-idempotency）。
//
// 边界（不吹）：文件锁只承诺同机共享文件系统；进程在「引擎已启动、记录尚未落盘」之间
// 崩溃的窗口无法靠文件事务消除——恢复后同键会再 start 一次。要彻底消除需要引擎侧
// 持久化事务或把幂等键写进 JobStore 的 scan 创建原子操作，留后续批次。
// ============================================================================
import { createHash, randomUUID } from 'node:crypto';
import { mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { withFileLockAsync } from '../services/fileLock.js';
import { AppError, ErrorCode } from '../core/errors.js';

const DEFAULT_DIR = fileURLToPath(new URL('../../data/mcp-idempotency', import.meta.url));
const KEY_MAX = 128;

/**
 * @param {{dir?: string, timeoutMs?: number, staleMs?: number}} [opts]
 * @returns {{dir: string, run: (key: string, target: string, start: () => Promise<string>) => Promise<{scanId: string, reused: boolean}>}}
 */
export function createMcpIdempotencyStore(opts = {}) {
  const dir = opts.dir || process.env.SQLI_MCP_IDEMPOTENCY_DIR || DEFAULT_DIR;
  const timeoutMs = opts.timeoutMs && opts.timeoutMs > 0 ? opts.timeoutMs : 30_000;
  const staleMs = opts.staleMs && opts.staleMs > 0 ? opts.staleMs : 120_000;

  return {
    dir,
    async run(key, target, start) {
      const normalized = normalizeKey(key);
      ensureDir(dir);
      const keyHash = sha256(normalized);
      const targetHash = sha256(String(target || ''));
      const file = join(dir, `${keyHash}.json`);
      const lock = join(dir, `${keyHash}.lock`);
      return withFileLockAsync(
        lock,
        async () => {
          const prior = readRecord(file, keyHash);
          if (prior) {
            if (prior.targetHash !== targetHash) {
              throw new AppError(ErrorCode.INVALID_PARAM, 'idempotencyKey 已绑定其他目标；换目标请换键');
            }
            return { scanId: prior.scanId, reused: true };
          }
          const scanId = await start();
          if (typeof scanId !== 'string' || !scanId) {
            throw new AppError(ErrorCode.UNKNOWN, '启动扫描未返回有效 scanId，幂等记录未写入');
          }
          writeRecord(file, { version: 1, keyHash, targetHash, scanId, createdAt: new Date().toISOString() });
          return { scanId, reused: false };
        },
        { timeoutMs, staleMs },
      );
    },
  };
}

/** 目录延迟创建：不用幂等键的 MCP 会话不应因 data 目录只读而启动失败。 */
function ensureDir(dir) {
  try {
    mkdirSync(dir, { recursive: true });
  } catch (e) {
    throw new AppError(ErrorCode.UNKNOWN, '创建 MCP 幂等目录失败（可用 SQLI_MCP_IDEMPOTENCY_DIR 指向可写目录）', e);
  }
}

/** @param {string} key @returns {string} */
function normalizeKey(key) {
  if (typeof key !== 'string' || !key.trim()) {
    throw new AppError(ErrorCode.INVALID_PARAM, 'idempotencyKey 必须是非空字符串');
  }
  if (key.length > KEY_MAX) {
    throw new AppError(ErrorCode.INVALID_PARAM, `idempotencyKey 不能超过 ${KEY_MAX} 字符`);
  }
  return key;
}

/** @param {string} value @returns {string} */
function sha256(value) {
  return createHash('sha256').update(value).digest('hex');
}

/**
 * @param {string} file
 * @param {string} keyHash
 * @returns {{scanId: string, targetHash: string} | null}
 */
function readRecord(file, keyHash) {
  let text;
  try {
    text = readFileSync(file, 'utf8');
  } catch (e) {
    if (/** @type {any} */ (e)?.code === 'ENOENT') return null;
    throw new AppError(ErrorCode.UNKNOWN, '读取 MCP 幂等记录失败', e);
  }
  let record;
  try {
    record = JSON.parse(text);
  } catch (e) {
    throw new AppError(ErrorCode.UNKNOWN, 'MCP 幂等记录损坏，请检查/清理该键文件', e);
  }
  if (!record || record.keyHash !== keyHash || typeof record.scanId !== 'string' || !record.scanId) {
    throw new AppError(ErrorCode.UNKNOWN, 'MCP 幂等记录损坏，请检查/清理该键文件');
  }
  return record;
}

/**
 * 先写临时文件再 rename：避免进程被杀时留下半截 JSON 被下一次读成“损坏”。
 * @param {string} file
 * @param {object} record
 */
function writeRecord(file, record) {
  const tmp = `${file}.${process.pid}.${randomUUID()}.tmp`;
  writeFileSync(tmp, JSON.stringify(record), 'utf8');
  renameSync(tmp, file);
}
