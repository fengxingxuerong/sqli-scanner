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
// [2026-12-25] 两阶段记录，关掉「引擎已启动、记录未落盘」的崩溃窗口：
//   ① 先写 state=starting 的**占用声明**（含 pid 与 startedAt），再 start；
//   ② start 成功后改写成 state=ready + scanId。
//   中途崩溃时文件停在 starting：
//     · 归属进程仍活着且未过期 ⇒ 报 ENGINE_BUSY(retryable)，让调用方用**同一个键**稍后重试，
//       而不是换键重扫（换键 = 真的扫两遍）；
//     · 进程已死或已过期 ⇒ 先按 startedAt 去台账找「那次可能已经起来的扫描」认领（adopt），
//       找到就补成 ready 复用；找不到才重新 start（此时才可能重复，但窗口已缩到崩溃那一瞬）。
//   边界（不吹）：文件锁只承诺同机共享文件系统；认领依赖台账行已落盘（归档延迟时可能认不回），
//   adopt 失败即退回重新 start；跨主机/NFS 不承诺。
// ============================================================================
import { createHash, randomUUID } from 'node:crypto';
import { mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { withFileLockAsync } from '../services/fileLock.js';
import { AppError, ErrorCode } from '../core/errors.js';

const DEFAULT_DIR = fileURLToPath(new URL('../../data/mcp-idempotency', import.meta.url));
const KEY_MAX = 128;
const DEFAULT_CLAIM_TTL_MS = 120_000;
// 「幽灵记录」判定门槛：记录里的 scanId 在内存与台账都查不到，且记录已老过这个时长，才允许重扫。
// 取 10 分钟是为了避开「另一个 MCP 进程刚启动扫描、台账还没归档」的正常窗口。
const DEFAULT_PHANTOM_AFTER_MS = 600_000;

/**
 * @param {{dir?: string, timeoutMs?: number, staleMs?: number, claimTtlMs?: number, phantomAfterMs?: number}} [opts]
 * @returns {{dir: string, run: (key: string, target: string, start: () => Promise<string>,
 *   o?: {adopt?: (sinceIso: string) => Promise<string|null>, exists?: (scanId: string) => Promise<boolean>|boolean}) =>
 *   Promise<{scanId: string, reused: boolean, adopted?: boolean, replacedPhantom?: boolean}>}}
 */
export function createMcpIdempotencyStore(opts = {}) {
  const dir = opts.dir || process.env.SQLI_MCP_IDEMPOTENCY_DIR || DEFAULT_DIR;
  const timeoutMs = opts.timeoutMs && opts.timeoutMs > 0 ? opts.timeoutMs : 30_000;
  const staleMs = opts.staleMs && opts.staleMs > 0 ? opts.staleMs : 120_000;
  const claimTtlMs = opts.claimTtlMs && opts.claimTtlMs > 0 ? opts.claimTtlMs : DEFAULT_CLAIM_TTL_MS;
  const phantomAfterMs = opts.phantomAfterMs && opts.phantomAfterMs > 0 ? opts.phantomAfterMs : DEFAULT_PHANTOM_AFTER_MS;

  return {
    dir,
    async run(key, target, start, o = {}) {
      const normalized = normalizeKey(key);
      ensureDir(dir);
      const keyHash = sha256(normalized);
      const targetHash = sha256(String(target || ''));
      const file = join(dir, `${keyHash}.json`);
      const lock = join(dir, `${keyHash}.lock`);
      return withFileLockAsync(
        lock,
        () => executeLocked({ file, keyHash, targetHash, start, adopt: o.adopt, exists: o.exists, claimTtlMs, phantomAfterMs }),
        { timeoutMs, staleMs },
      );
    },
  };
}

/**
 * 临界区本体：有 ready 记录直接复用；有未落定的 claim 先判定归属；都没有才真正 start。
 * @param {{file: string, keyHash: string, targetHash: string, start: () => Promise<string>,
 *          adopt?: (sinceIso: string) => Promise<string|null>,
 *          exists?: (scanId: string) => Promise<boolean>|boolean, claimTtlMs: number,
 *          phantomAfterMs: number}} p
 * @returns {Promise<{scanId: string, reused: boolean, adopted?: boolean, replacedPhantom?: boolean}>}
 */
async function executeLocked({ file, keyHash, targetHash, start, adopt, exists, claimTtlMs, phantomAfterMs }) {
  const prior = readRecord(file, keyHash);
  if (prior) {
    if (prior.targetHash !== targetHash) {
      throw new AppError(ErrorCode.INVALID_PARAM, 'idempotencyKey 已绑定其他目标；换目标请换键');
    }
    if (prior.state === 'ready') {
      // [2026-12-25] 幽灵记录兜底：记录里的 scanId 可能已经不存在（进程崩溃在归档之前、
      // 台账被清理、报告目录被删）。把死 id 一直返回给调用方，等于让 wait_for_scan 永远 404。
      // 存在性判据由调用方注入；没注入就保持旧行为（默认信任记录）。
      if (!exists || (await exists(prior.scanId))) return { scanId: prior.scanId, reused: true };
      // 查不到不等于没了：多开一个 MCP 进程时，对方刚 start、台账还没归档，本进程内存也看不到。
      // 所以只在记录**足够老**时才判定为幽灵并重扫；新鲜记录继续信任（宁可按旧 id 走，也不重扫）。
      if (!isStaleRecord(prior, phantomAfterMs)) return { scanId: prior.scanId, reused: true };
      const replaced = await startAndRecord({ file, keyHash, targetHash, start });
      return { ...replaced, replacedPhantom: true };
    }
    const fromClaim = await resolveClaim({ file, keyHash, targetHash, prior, adopt, claimTtlMs });
    if (fromClaim) return fromClaim;
  }
  return startAndRecord({ file, keyHash, targetHash, start });
}

/**
 * 处理「上次停在 claim」的情况。返回非空 = 已有结论（复用/报忙）；返回 null = 可以重新 start。
 * @returns {Promise<{scanId: string, reused: boolean, adopted?: boolean} | null>}
 */
async function resolveClaim({ file, keyHash, targetHash, prior, adopt, claimTtlMs }) {
  const startedAt = typeof prior.startedAt === 'string' ? prior.startedAt : '';
  const ageMs = startedAt ? Date.now() - Date.parse(startedAt) : Number.POSITIVE_INFINITY;
  // 归属进程还活着且没超时 ⇒ 它可能正在 start，重复调用必须等一下，而不是再扫一遍
  if (isPidAlive(prior.pid) && ageMs >= 0 && ageMs < claimTtlMs) {
    throw busyError(prior.pid, Math.round(ageMs / 1000));
  }
  if (typeof adopt === 'function' && startedAt) {
    let adopted = null;
    try {
      adopted = await adopt(startedAt);
    } catch {
      adopted = null; // 认领是尽力而为：台账读失败不该让整次调用失败
    }
    if (typeof adopted === 'string' && adopted) {
      writeRecord(file, readyRecord(keyHash, targetHash, adopted, { adoptedFrom: prior.pid ?? null }));
      return { scanId: adopted, reused: true, adopted: true };
    }
  }
  return null;
}

/**
 * 先落 claim、再 start、成功后改写成 ready。start 抛错时删掉 claim（那次没起来，重试要能重来）。
 * @param {{file: string, keyHash: string, targetHash: string, start: () => Promise<string>}} p
 */
async function startAndRecord({ file, keyHash, targetHash, start }) {
  writeRecord(file, {
    version: 2,
    keyHash,
    targetHash,
    state: 'starting',
    pid: process.pid,
    startedAt: new Date().toISOString(),
  });
  let scanId;
  try {
    scanId = await start();
  } catch (e) {
    removeRecord(file);
    throw e;
  }
  if (typeof scanId !== 'string' || !scanId) {
    removeRecord(file);
    throw new AppError(ErrorCode.UNKNOWN, '启动扫描未返回有效 scanId，幂等记录未写入');
  }
  writeRecord(file, readyRecord(keyHash, targetHash, scanId));
  return { scanId, reused: false };
}

/** @param {string} keyHash @param {string} targetHash @param {string} scanId @param {object} [extra] */
function readyRecord(keyHash, targetHash, scanId, extra = {}) {
  return {
    version: 2,
    keyHash,
    targetHash,
    state: 'ready',
    scanId,
    createdAt: new Date().toISOString(),
    ...extra,
  };
}

/**
 * @param {number|undefined} pid
 * @param {number} ageSec
 * @returns {AppError & {retryable: boolean}}
 */
function busyError(pid, ageSec) {
  const err = new AppError(
    ErrorCode.ENGINE_BUSY,
    `idempotencyKey 上一次启动尚未落定（pid ${pid ?? '未知'}，已 ${ageSec}s）：` +
      '请用**同一个键**稍后重试；换键会真的把同一目标再扫一遍',
  );
  /** @type {any} */ (err).retryable = true;
  return /** @type {any} */ (err);
}

/** 记录是否老到可以判为幽灵（createdAt 不可解析时按「不老」处理，宁可复用不重扫）。 */
function isStaleRecord(record, phantomAfterMs) {
  const created = Date.parse(String(record.createdAt || ''));
  if (!Number.isFinite(created)) return false;
  return Date.now() - created >= phantomAfterMs;
}

/** 进程存活探测：EPERM 说明进程在、只是没权限发信号，同样算活。 */
function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return /** @type {any} */ (e)?.code === 'EPERM';
  }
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
 * @returns {{targetHash: string, state: 'ready', scanId: string, pid?: number, startedAt?: string}
 *   | {targetHash: string, state: 'starting', scanId?: string, pid?: number, startedAt?: string}
 *   | null}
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
  if (!record || record.keyHash !== keyHash) {
    throw new AppError(ErrorCode.UNKNOWN, 'MCP 幂等记录损坏，请检查/清理该键文件');
  }
  // 旧版（v1）没有 state 字段，语义就是 ready
  const state = record.state === 'starting' ? 'starting' : 'ready';
  if (state === 'ready' && (typeof record.scanId !== 'string' || !record.scanId)) {
    throw new AppError(ErrorCode.UNKNOWN, 'MCP 幂等记录损坏，请检查/清理该键文件');
  }
  return { ...record, state };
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

/** 删 claim 时容忍不存在：并发/重复清理不该变成业务错误。 */
function removeRecord(file) {
  try {
    rmSync(file, { force: true });
  } catch {
    /* 删不掉就让下一次按 starting 处理，不会丢正确性 */
  }
}