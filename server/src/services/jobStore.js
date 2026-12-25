// ============================================================================
// jobStore.js —— [D356] 任务账本（append-only）+ 崩溃收尾
//
// 解决什么问题：扫描任务的生命周期此前只存在于内存（ScanManager.scans）。进程一重启：
//   · 正在跑的任务凭空消失，API 查不到、客户端只能看到 404；
//   · 已经完成的任务只剩台账（那是"结果"，不是"任务状态"，没有 error/中断等语义）。
// 现在每次扫描的 start / 心跳 / 终结都追加一行到 <data>/jobs.jsonl：
//   · **重启后可查**：新进程重放日志即可回答"上次跑到哪了"；
//   · **崩溃不会永久 running**：启动时把 owner 不是本进程的 running 任务收尾成 interrupted。
//
// 为什么不做快照/压实（与 triage 不同）：
//   每个任务只有 3 类事件（start、节流后的 beat、finish），1000 次扫描约 3000 行 / <1MB，
//   全量重放 < 5ms；而写路径一旦引入"读全量 → 重写快照"，就把 D355 裁决踩过的跨进程丢更新
//   重新引回来。压实留给真正有多 Worker 写同一份日志的时候（D356-4）再按 offset 做。
//
// [D356-4] 多 Worker 租约：
//   · start/beat 带 `leaseUntil`；只有租约持有者能执行；
//   · `claimJob()` 在文件锁内「查重 + 数全局 running + 追加 start」一次完成，多个 API 进程
//     同时抢同一个 jobId 时只有一个能成功；
//   · 启动 sweep 只收「owner 进程已死」的任务，活着但租约过期的任务交给 reaper；
//   · finish 幂等：终态任务不会被迟到的 stop/error 再写一次，避免跨进程重复释放。
//
// 口径：
//   · owner = 每次进程启动生成的 bootId（含 pid + 时间 + 随机），重启必然变化；
//   · 时间一律 ISO 字符串（与台账/裁决一致），排序按 startedAt；
//   · 只记目标 origin+path（剥掉 userinfo），不记凭据、不记配置。
// ============================================================================
import { appendFileSync, mkdirSync, readFileSync } from 'node:fs';
import { createHash, randomUUID } from 'node:crypto';
import { dirname, join, resolve as pathResolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { withFileLock } from './fileLock.js';

const HERE = dirname(fileURLToPath(import.meta.url));
const DEFAULT_LEDGER_DIR = pathResolve(HERE, '../../data/ledger');

/** 本进程的 bootId：pid + 启动时刻 + 随机后缀，保证每次启动都不同。 */
const BOOT_ID = `${process.pid}-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;

/** @typedef {'running'|'completed'|'error'|'stopped'|'interrupted'} JobStatus */
/** @typedef {{jobId: string, status: JobStatus, owner: string, target: string|null, startedAt: string, updatedAt: string, heartbeatAt: string, leaseUntil?: string|null, leaseId?: string|null, paused?: boolean, endedAt: string|null, error: string|null, keyHash?: string|null}} Job */

/**
 * 共享账本目录（rateLimit 等多进程设施复用同一目录，避免各写各的）。
 * @returns {string}
 */
function ledgerDir() {
  return process.env.SQLI_LEDGER_DIR ? pathResolve(process.env.SQLI_LEDGER_DIR) : DEFAULT_LEDGER_DIR;
}

/**
 * 存储文件：默认 <ledger>/jobs.jsonl；`SQLI_JOBS_FILE` 可覆盖（测试隔离用）。
 * @returns {string}
 */
function storePath() {
  if (process.env.SQLI_JOBS_FILE) return pathResolve(process.env.SQLI_JOBS_FILE);
  return join(ledgerDir(), 'jobs.jsonl');
}

/**
 * 与任务账本同目录的共享文件（限速窗口等多进程设施用）。
 * @param {string} name
 * @returns {string}
 */
export function ledgerFile(name) {
  return join(dirname(storePath()), name);
}

/** 关闭开关：测试全局置 0，避免每个用例都往仓库 data 目录里写任务账本。 */
function enabled() {
  return process.env.SQLI_JOB_STORE !== '0';
}

/**
 * 心跳过期阈值（毫秒）。默认 5 分钟：远大于默认单请求超时（30s），又不会让
 * "进程活着、任务卡死"永久停在 running。`SQLI_JOB_STALE_MS` 可覆盖。
 * @returns {number}
 */
export function staleAfterMs() {
  const n = Number(process.env.SQLI_JOB_STALE_MS);
  return Number.isFinite(n) && n > 0 ? n : 300_000;
}

/**
 * 租约长度（毫秒）。默认与心跳过期阈值一致：5 分钟。
 * 租约太长会拖慢崩溃后的额度恢复；太短会把事件循环偶发卡顿误判成死亡。
 * @returns {number}
 */
export function jobLeaseMs() {
  const n = Number(process.env.SQLI_JOB_LEASE_MS);
  return Number.isFinite(n) && n > 0 ? n : staleAfterMs();
}

/**
 * owner 里的 pid 是否还活着。owner 不是本仓 bootId 形状（测试/外部注入）时按“无法证明活着”
 * 处理 —— 交给租约/启动 sweep，不会永远卡在 running。
 * @param {string} owner
 * @returns {boolean}
 */
function ownerAlive(owner) {
  const pid = Number(String(owner || '').split('-')[0]);
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return /** @type {any} */ (e)?.code === 'EPERM';
  }
}

/**
 * 任务租约是否过期（running 才有意义）。
 * 旧账本没有 leaseUntil，回落到 heartbeatAt + 阈值，保证升级后仍能收尾。
 * @param {Job} job
 * @param {number} now
 * @param {number} [maxAgeMs]
 * @returns {boolean}
 */
function leaseExpired(job, now, maxAgeMs) {
  if (job.status !== 'running') return false;
  const lease = Date.parse(String(job.leaseUntil || ''));
  if (Number.isFinite(lease)) return lease <= now;
  const beat = Date.parse(job.heartbeatAt || job.startedAt);
  return !(beat > now - (maxAgeMs || staleAfterMs()));
}

/**
 * [D356-4] 是否能按租约收尾：paused 只有在 owner 进程已死时才允许收（否则是合法长态）。
 * @param {Job} job
 * @param {number} now
 * @param {number} [maxAgeMs]
 * @returns {boolean}
 */
function canExpire(job, now, maxAgeMs) {
  if (job.status !== 'running') return false;
  if (job.paused && ownerAlive(job.owner)) return false;
  return leaseExpired(job, now, maxAgeMs);
}

/** @param {string} status @returns {boolean} */
function isTerminal(status) {
  return status !== 'running';
}


/** 本进程 owner（bash 风格的 `SQLI_JOB_OWNER` 覆盖留给集成测试/多进程演练）。 */
export function currentOwner() {
  return process.env.SQLI_JOB_OWNER || BOOT_ID;
}

/** 测试隔离：改 owner 模拟"另一个进程"或"重启后新进程"。 */
export function _setOwnerForTest(owner) {
  if (owner) process.env.SQLI_JOB_OWNER = owner;
  else delete process.env.SQLI_JOB_OWNER;
}

/**
 * 目标收敛：剥掉 userinfo 与 query，避免把凭据写进任务账本。
 * @param {unknown} url
 * @returns {string|null}
 */
function safeTarget(url) {
  const text = String(url || '');
  if (!text) return null;
  try {
    const u = new URL(text);
    return `${u.origin}${u.pathname}`;
  } catch {
    return text.split('?')[0].split('#')[0].replace(/\/\/[^/@]*@/, '//');
  }
}

/**
 * 追加一条事件（O_APPEND）。写失败不抛：任务账本是可观测性设施，不能因为磁盘问题
 * 把扫描启动/终结路径带崩；但 [D356-4] claim 需要知道是否真的写进去了，故返回布尔。
 * @param {object} ev
 * @returns {boolean}
 */
function appendEvent(ev) {
  if (!enabled()) return false;
  try {
    const file = storePath();
    mkdirSync(dirname(file), { recursive: true });
    appendFileSync(file, JSON.stringify({ ...ev, owner: ev.owner || currentOwner() }) + '\n', 'utf8');
    return true;
  } catch {
    return false;
  }
}

/**
 * @param {Map<string, Job>} jobs
 * @param {any} ev
 * @returns {void}
 */
function applyStart(jobs, ev) {
  jobs.set(ev.jobId, {
    jobId: ev.jobId,
    status: 'running',
    owner: String(ev.owner || ''),
    target: ev.target || null,
    startedAt: ev.at,
    updatedAt: ev.at,
    heartbeatAt: ev.at,
    leaseUntil: ev.leaseUntil || null,
    leaseId: ev.leaseId || null,
    paused: false,
    endedAt: null,
    error: null,
    // [D357] 幂等键只存哈希；老日志没有这个字段 ⇒ null（旧任务不参与按键复用）
    keyHash: typeof ev.keyHash === 'string' && ev.keyHash ? ev.keyHash : null,
  });
}

/** @param {Job} prev @param {any} ev @returns {void} */
function applyBeat(prev, ev) {
  prev.heartbeatAt = ev.at;
  prev.updatedAt = ev.at;
  if (ev.leaseUntil) prev.leaseUntil = ev.leaseUntil;
}

/** @param {Job} prev @param {any} ev @returns {void} */
function applyPause(prev, ev) {
  prev.paused = Boolean(ev.paused);
  prev.updatedAt = ev.at;
}

/** @param {Job} prev @param {any} ev @returns {void} */
function applyFinish(prev, ev) {
  prev.status = /** @type {JobStatus} */ (ev.status || 'interrupted');
  prev.updatedAt = ev.at;
  prev.endedAt = ev.at;
  prev.error = ev.error ? String(ev.error) : null;
  prev.leaseUntil = null;
  prev.paused = false;
}

/**
 * 把一条事件应用到任务表（拆出来只为压复杂度：readJobs 里的分支已经贴软上限）。
 * @param {Map<string, Job>} jobs
 * @param {any} ev
 * @returns {void}
 */
function applyJobEvent(jobs, ev) {
  if (!ev || typeof ev.jobId !== 'string') return;
  const prev = jobs.get(ev.jobId);
  if (ev.t === 'start') applyStart(jobs, ev);
  else if (ev.t === 'beat' && prev && prev.status === 'running') applyBeat(prev, ev);
  else if (ev.t === 'pause' && prev && prev.status === 'running') applyPause(prev, ev);
  else if (ev.t === 'finish' && prev) applyFinish(prev, ev);
}

/**
 * 重放日志得到任务表（last-write-wins；半行/坏行跳过 —— 崩溃时最后一行可能是半截）。
 * @returns {Map<string, Job>}
 */
function readJobs() {
  /** @type {Map<string, Job>} */
  const jobs = new Map();
  let raw = '';
  try {
    raw = readFileSync(storePath(), 'utf8');
  } catch {
    return jobs;
  }
  for (const line of raw.split('\n')) {
    if (!line.trim()) continue;
    try {
      applyJobEvent(jobs, JSON.parse(line));
    } catch {
      /* 半行/坏行：跳过 */
    }
  }
  return jobs;
}

/**
 * 登记任务开始（不带全局配额判定；配额入口是 `claimJob`）。
 * @param {{jobId: string, target?: unknown, leaseMs?: number}} p
 * @returns {void}
 */
export function recordJobStart({ jobId, target, leaseMs }) {
  if (!jobId) return;
  const at = Date.now();
  appendEvent({
    t: 'start',
    jobId,
    at: new Date(at).toISOString(),
    target: safeTarget(target),
    leaseUntil: new Date(at + (leaseMs || jobLeaseMs())).toISOString(),
    leaseId: `${currentOwner()}-${randomUUID()}`,
  });
}

/**
 * [D356-4] 原子认领一个任务 + 全局并发额度。
 *
 * 文件锁内一次完成「查重 → 数所有进程的 running → 追加 start」：
 *   · 同一个 jobId 只能被认领一次（无论旧状态是否终态，scanId 不复用）；
 *   · 达到 maxConcurrent 时拒绝；已过期租约先收尾为 interrupted，额度不会漏；
 *   · paused 任务仍占额度，不按租约过期回收（暂停是合法长态）。
 *
 * @param {{jobId: string, target?: unknown, maxConcurrent?: number, leaseMs?: number, now?: number}} p
 * @returns {boolean} true=认领成功（或账本关闭，仅靠进程内额度）
 */
export function claimJob({ jobId, target, maxConcurrent, leaseMs, now }) {
  return claimLocked({ jobId, target, maxConcurrent, leaseMs, now }).ok;
}

/**
 * [D357] 带幂等键的认领：**同一把文件锁内**完成「按键查已有任务 → 目标一致性 → 查重 → 并发额度 → 追加 start」。
 * 键的绑定与「任务已创建」是同一条 append，因此崩溃后要么看到绑定（复用），要么看不到（可安全重扫），
 * 不存在「扫描已起、键未记」的窗口。
 *
 * @param {{jobId: string, target?: unknown, maxConcurrent?: number, leaseMs?: number, now?: number,
 *          keyHash?: string, rebind?: boolean}} p
 * @returns {{ok: boolean, existingJobId?: string|null,
 *   reason?: 'busy'|'key-bound'|'key-target-mismatch'|'job-exists'|'locked'}}
 */
export function claimJobWithKey({ jobId, target, maxConcurrent, leaseMs, now, keyHash, rebind = false }) {
  if (!jobId) return { ok: false, reason: 'locked' };
  return claimLocked({ jobId, target, maxConcurrent, leaseMs, now, keyHash, rebind });
}

/**
 * 认领的公共骨架：账本关闭时退化为「仅进程内」，保持旧语义。
 * @param {{jobId: string, target?: unknown, maxConcurrent?: number, leaseMs?: number, now?: number,
 *          keyHash?: string, rebind?: boolean}} p
 * @returns {{ok: boolean, existingJobId?: string|null,
 *   reason?: 'busy'|'key-bound'|'key-target-mismatch'|'job-exists'|'locked'}}
 */
function claimLocked({ jobId, target, maxConcurrent, leaseMs, now, keyHash, rebind }) {
  if (!enabled()) return { ok: true };
  const file = storePath();
  const at = now || Date.now();
  try {
    mkdirSync(dirname(file), { recursive: true });
    return withFileLock(`${file}.lock`, () => claimInLock(readJobs(), { jobId, target, maxConcurrent, leaseMs, at, keyHash, rebind }));
  } catch {
    // 抢锁失败时宁可拒绝启动，也不放一个无法记账的任务过去（多 Worker 下会重复执行）。
    return { ok: false, reason: 'locked' };
  }
}

/**
 * 锁内决策（纯函数 + 唯一的 append 副作用）。
 * @param {Map<string, any>} jobs
 * @param {{jobId: string, target?: unknown, maxConcurrent?: number, leaseMs?: number, at: number,
 *          keyHash?: string, rebind?: boolean}} p
 * @returns {{ok: boolean, existingJobId?: string|null, reason?: 'busy'|'key-bound'|'key-target-mismatch'|'job-exists'|'locked'}}
 */
function claimInLock(jobs, { jobId, target, maxConcurrent, leaseMs, at, keyHash, rebind }) {
  if (keyHash) {
    const blocked = checkKeyBinding(jobs, { keyHash, target, at, rebind });
    if (blocked) return blocked;
  }
  if (jobs.has(jobId)) return { ok: false, reason: 'job-exists' };
  const quota = checkQuota(jobs, { maxConcurrent, at });
  if (quota) return quota;
  return appendStart({ jobId, target, at, leaseMs, keyHash });
}

/**
 * 键绑定检查：已被别的任务占用时给出结论（复用 / 换目标 / 刚结束不可抢）。
 * @param {Map<string, any>} jobs
 * @param {{keyHash: string, target?: unknown, at: number, rebind?: boolean}} p
 * @returns {{ok: boolean, existingJobId?: string|null, reason?: 'key-bound'|'key-target-mismatch'} | null} null=可以继续
 */
function checkKeyBinding(jobs, { keyHash, target, at, rebind }) {
  const bound = findBoundByKey(jobs, keyHash);
  if (!bound) return null;
  const sameTarget = !bound.target || !target || String(bound.target) === String(safeTarget(target));
  if (!sameTarget) return { ok: false, reason: 'key-target-mismatch', existingJobId: bound.jobId };
  // 回收只允许在旧任务确实不在跑时（终态，或租约已过期且归属进程已死）
  const recyclable = bound.status !== 'running' || canExpire(bound, at);
  if (!rebind || !recyclable) return { ok: false, reason: 'key-bound', existingJobId: bound.jobId };
  return null;
}

/**
 * 全局并发额度：顺手把过期租约收尾成 interrupted，额度不会漏。
 * @param {Map<string, any>} jobs
 * @param {{maxConcurrent?: number, at: number}} p
 * @returns {{ok: boolean, reason: 'busy'} | null} null=可以继续
 */
function checkQuota(jobs, { maxConcurrent, at }) {
  let active = 0;
  for (const job of jobs.values()) {
    if (job.status !== 'running') continue;
    if (canExpire(job, at)) {
      appendEvent({ t: 'finish', jobId: job.jobId, at: new Date(at).toISOString(), status: 'interrupted', error: 'lease-expired' });
      continue;
    }
    active++;
  }
  if (Number.isInteger(maxConcurrent) && /** @type {number} */ (maxConcurrent) > 0 && active >= /** @type {number} */ (maxConcurrent)) {
    return { ok: false, reason: 'busy' };
  }
  return null;
}

/** 追加 start 事件：认领成功与否以「真的写进去了」为准。
 * @param {{jobId: string, target?: unknown, at: number, leaseMs?: number, keyHash?: string}} p
 * @returns {{ok: boolean, reason?: 'locked'}}
 */
function appendStart({ jobId, target, at, leaseMs, keyHash }) {
  const ok = appendEvent({
    t: 'start',
    jobId,
    at: new Date(at).toISOString(),
    target: safeTarget(target),
    leaseUntil: new Date(at + (leaseMs || jobLeaseMs())).toISOString(),
    leaseId: `${currentOwner()}-${randomUUID()}`,
    ...(keyHash ? { keyHash } : {}),
  });
  return ok ? { ok: true } : { ok: false, reason: 'locked' };
}

/** @param {Map<string, any>} jobs @param {string} keyHash */
function findBoundByKey(jobs, keyHash) {
  let best = null;
  for (const job of jobs.values()) {
    if (job.keyHash !== keyHash) continue;
    // 用 >= 而不是 >：同一毫秒内 rebind 过两条时，ISO 时间戳会完全相同，
    // 此时必须取**后插入**的那条（Map 迭代顺序 = 日志顺序），否则重启后又指回旧 jobId。
    if (!best || String(job.startedAt) >= String(best.startedAt)) best = job;
  }
  return best;
}

/**
 * [D357] 按键查已有任务（重启后同键复用 / 幽灵判定都用它）。
 * @param {string} keyHash
 * @returns {{jobId: string, status: string, target: string|null, startedAt: string, owner: string} | null}
 */
export function findJobByKeyHash(keyHash) {
  if (!keyHash) return null;
  return findBoundByKey(readJobs(), keyHash);
}

/**
 * 心跳（调用方负责节流；这里不做时间判断，保持纯函数语义）。
 * 每次心跳同时续租，租约是跨进程“这个任务还活着”的唯一凭据。
 * @param {string} jobId
 * @param {{leaseMs?: number}} [opts]
 * @returns {void}
 */
export function recordJobBeat(jobId, opts = {}) {
  if (!jobId) return;
  const at = Date.now();
  appendEvent({
    t: 'beat',
    jobId,
    at: new Date(at).toISOString(),
    leaseUntil: new Date(at + (opts.leaseMs || jobLeaseMs())).toISOString(),
  });
}

/**
 * [D356-4] 记录暂停/恢复，供跨进程回收器区分“合法长态”与“卡死”。
 * @param {string} jobId
 * @param {boolean} paused
 * @returns {void}
 */
export function recordJobPause(jobId, paused) {
  if (!jobId) return;
  appendEvent({ t: 'pause', jobId, at: new Date().toISOString(), paused: Boolean(paused) });
}

/**
 * 登记任务终结（幂等）。终态任务不会被迟到的 stop/error 再写一次；
 * 多 Worker 各自收到同一终态事件时，只有第一条 finish 生效。
 * @param {{jobId: string, status: JobStatus, error?: unknown}} p
 * @returns {void}
 */
export function recordJobFinish({ jobId, status, error }) {
  if (!jobId) return;
  const file = storePath();
  const row = {
    t: 'finish',
    jobId,
    at: new Date().toISOString(),
    status,
    error: error ? String(error).slice(0, 500) : null,
  };
  if (!enabled()) return;
  try {
    mkdirSync(dirname(file), { recursive: true });
    withFileLock(`${file}.lock`, () => {
      const prev = readJobs().get(jobId);
      if (prev && isTerminal(prev.status)) return;
      appendEvent(row);
    });
  } catch {
    // 锁不可用（只读盘/超时）：退回 append-only，宁可多一行也不让任务卡在 running。
    appendEvent(row);
  }
}

/**
 * 启动时收尾「owner 进程已经死了」的 running 任务。
 *
 * [D356-4] 与 D356-1 的差异：**不再把所有别的 owner 都当成死的**。多 Worker 同机部署时，
 * 另一个 API 进程可能正在正常扫描；启动 sweep 只看 owner 里的 pid 是否还活着：
 *   · pid 已消失 → 崩溃进程，立即收尾（保留重启后马上可查的旧行为）；
 *   · pid 还活着 → 不碰，租约过期交给 `jobReaper`；
 *   · owner 不是本仓 bootId 形状（测试/外部注入）→ 无法证明活着，按崩溃处理。
 *
 * @param {{owner?: string, reason?: string}} [opts]
 * @returns {string[]} 被收尾的 jobId
 */
export function sweepOrphanJobs(opts = {}) {
  if (!enabled()) return [];
  const owner = opts.owner || currentOwner();
  const swept = [];
  for (const job of readJobs().values()) {
    if (job.status !== 'running' || job.owner === owner) continue;
    if (ownerAlive(job.owner)) continue;
    // 锁内幂等：两个 API 进程同时启动、同时看到同一个死 owner 时只写一条 finish。
    // 这里不直接 appendEvent —— 启动 sweep 也要服从 recordJobFinish 的终态判重。
    recordJobFinish({ jobId: job.jobId, status: 'interrupted', error: opts.reason || 'owner-gone' });
    swept.push(job.jobId);
  }
  return swept;
}

/**
 * 单个任务（不存在返回 null）。
 * @param {string} jobId
 * @returns {Job|null}
 */
export function getJob(jobId) {
  if (!enabled() || !jobId) return null;
  return readJobs().get(jobId) || null;
}

/**
 * 任务列表（按 startedAt 倒序，最多 limit 条）。
 * @param {{limit?: number}} [opts]
 * @returns {Job[]}
 */
export function listJobs(opts = {}) {
  if (!enabled()) return [];
  const raw = opts.limit;
  const limit = Number.isInteger(raw) && /** @type {number} */ (raw) > 0 ? /** @type {number} */ (raw) : 50;
  return [...readJobs().values()]
    .sort((a, b) => String(b.startedAt).localeCompare(String(a.startedAt)))
    .slice(0, limit);
}

/**
 * 列出**本进程 owner** 下、心跳超过 maxAgeMs 没更新的 running 任务（D356-3 口径）。
 *
 * 跨进程的租约过期另由 `listExpiredLeases` 负责；这里保留按 owner 过滤，是为了让
 * 本进程能先发事件、停引擎，再做兜底 finish。
 * @param {{owner?: string, maxAgeMs?: number, now?: number}} [opts]
 * @returns {Job[]}
 */
export function listStaleJobs(opts = {}) {
  if (!enabled()) return [];
  const owner = opts.owner || currentOwner();
  const maxAgeMs = opts.maxAgeMs || staleAfterMs();
  const now = opts.now || Date.now();
  const cutoff = now - maxAgeMs;
  const out = [];
  for (const job of readJobs().values()) {
    if (job.status !== 'running' || job.owner !== owner) continue;
    const beat = Date.parse(job.heartbeatAt || job.startedAt);
    if (!(beat > cutoff)) out.push(job);
  }
  return out.sort((a, b) => String(a.heartbeatAt).localeCompare(String(b.heartbeatAt)));
}

/**
 * [D356-4] 所有 owner 下租约已过期的 running 任务（跨进程回收用）。
 * paused 是合法长态，不在这里判死；旧账本无 leaseUntil 时回落 heartbeat 阈值。
 * @param {{excludeOwner?: string, maxAgeMs?: number, now?: number}} [opts]
 * @returns {Job[]}
 */
export function listExpiredLeases(opts = {}) {
  if (!enabled()) return [];
  const now = opts.now || Date.now();
  const out = [];
  for (const job of readJobs().values()) {
    if (job.status !== 'running') continue;
    if (opts.excludeOwner && job.owner === opts.excludeOwner) continue;
    if (canExpire(job, now, opts.maxAgeMs)) out.push(job);
  }
  return out.sort((a, b) => String(a.heartbeatAt).localeCompare(String(b.heartbeatAt)));
}

/**
 * [D356-4] 原子收尾一个已过期租约；多个回收器同时看到同一任务时只有一个成功。
 * 这是“多 Worker 不重复执行/不重复释放”的账本闸门：锁内重读，租约已被续则放弃。
 * @param {{jobId: string, now?: number, status?: JobStatus, error?: unknown, maxAgeMs?: number}} p
 * @returns {boolean} 是否由本次调用写成终态
 */
export function finishExpiredJob({ jobId, now, status = 'interrupted', error = 'lease-expired', maxAgeMs }) {
  if (!enabled() || !jobId) return false;
  const file = storePath();
  const at = now || Date.now();
  try {
    mkdirSync(dirname(file), { recursive: true });
    return withFileLock(`${file}.lock`, () => {
      const job = readJobs().get(jobId);
      if (!job || !canExpire(job, at, maxAgeMs)) return false;
      return appendEvent({
        t: 'finish',
        jobId,
        at: new Date(at).toISOString(),
        status,
        error: error ? String(error).slice(0, 500) : null,
      });
    });
  } catch {
    return false;
  }
}

/**
 * [D357] 幂等键 → 账本里只存哈希。调用方（MCP 层）与这里必须用同一个函数，
 * 否则同一把键会算成两个哈希、幂等静默失效。
 * @param {string} key
 * @returns {string}
 */
export function hashIdempotencyKey(key) {
  return createHash('sha256').update(String(key || '')).digest('hex');
}

export default {
  recordJobStart,
  recordJobBeat,
  recordJobPause,
  recordJobFinish,
  claimJob,
  claimJobWithKey,
  findJobByKeyHash,
  hashIdempotencyKey,
  sweepOrphanJobs,
  getJob,
  listJobs,
  listStaleJobs,
  listExpiredLeases,
  finishExpiredJob,
  staleAfterMs,
  jobLeaseMs,
  ledgerFile,
  currentOwner,
};
