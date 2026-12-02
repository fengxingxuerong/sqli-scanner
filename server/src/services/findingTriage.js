// ============================================================================
// findingTriage.js —— [D125 2026-10-22] 渗透交付的人工裁决（confirmed / 误报 / 接受风险）
//
// 为什么需要：扫描器只能回答「引擎认为有没有」，交付前还要回答「人是否认可」。此前
// 报告里只有引擎命中，没有地方记录「这条已人工复现」「这条是误报」「客户接受风险」——
// 顾问只能在外部的表格里另记一份，复扫后两份记录必然漂移。
//
// 设计要点：
//   · **稳定指纹**：pointId / vuln.id 每次扫描都会重新生成（scanDiff.js 已踩过这个坑），
//     裁决按「方法 + 目标 origin+path + 位置 + 参数 + 技术」匹配 ⇒ 同一目标复扫后仍生效。
//   · **独立存储**：裁决是人的判断，不属于某一次扫描快照；存在 <ledger>/triage.json，
//     台账保留策略删扫描目录时不连带删除裁决。
//   · **只读合并**：报告读取时把裁决合并进副本，不改内存里的 s.report；导出/MCP/HTML
//     因此走同一条「attachTriage」路径，不会出现「界面有、导出没有」的两套口径。
//   · 裁决**不改变** verdict、exit code、风险等级或漏洞条数 —— 它是标注，不是重新检测。
// ============================================================================
import { appendFileSync, mkdirSync, readFileSync, renameSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve as pathResolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { AppError, ErrorCode } from '../core/errors.js';
import { logger } from '../core/logger.js';

const HERE = dirname(fileURLToPath(import.meta.url));
const DEFAULT_LEDGER_DIR = pathResolve(HERE, '../../data/ledger');
const STORE_VERSION = 2;
const NOTE_MAX = 2000;
/**
 * [D355] 日志超过这个字节数就把「快照 + 日志」压成新快照（只写快照，不截断日志）。
 * 256KB ≈ 1200 条裁决；压实后 readStore 只需重放 offset 之后的尾巴。
 */
const COMPACT_BYTES = 256 * 1024;

/** @typedef {'open'|'confirmed'|'false_positive'|'accepted_risk'} TriageStatus */
/** @typedef {{status: TriageStatus, note: string, updatedAt: string|null}} TriageView */

const TRIAGE_STATUSES = /** @type {TriageStatus[]} */ (['open', 'confirmed', 'false_positive', 'accepted_risk']);

const STATUS_LABEL = {
  open: '待确认',
  confirmed: '已确认',
  false_positive: '误报',
  accepted_risk: '接受风险',
};

/**
 * 裁决状态的中文展示文本（报告/CSV/Markdown/HTML 共用，避免三种格式各写一套）。
 * @param {unknown} status
 * @returns {string}
 */
export function triageStatusText(status) {
  return STATUS_LABEL[/** @type {TriageStatus} */ (status)] || STATUS_LABEL.open;
}

/**
 * 裁决备注的纯文本形态（缺省空串；截断交给报告层已有的长度控制）。
 * @param {object|null|undefined} vuln
 * @returns {string}
 */
export function triageNoteText(vuln) {
  return String((vuln && vuln.triage && vuln.triage.note) || '');
}

/**
 * 裁决存储文件：默认 <ledger>/triage.json；SQLI_TRIAGE_FILE 可显式覆盖（测试隔离用）。
 * @returns {string}
 */
function storePath() {
  if (process.env.SQLI_TRIAGE_FILE) return pathResolve(process.env.SQLI_TRIAGE_FILE);
  const dir = process.env.SQLI_LEDGER_DIR ? pathResolve(process.env.SQLI_LEDGER_DIR) : DEFAULT_LEDGER_DIR;
  return join(dir, 'triage.json');
}

/**
 * 裁决日志（append-only）：每条裁决一行 JSON，O_APPEND 追加。
 * 为什么不跟快照放一个文件：旧实现每次 PATCH 都「读全量 → 改一条 → 重写全量」，
 * 两个进程（桌面端 + CLI、或两个服务实例）同时裁决时后写的那份会覆盖先写的那些条目。
 * @returns {string}
 */
function logPath() {
  return `${storePath()}.log.jsonl`;
}

/**
 * 读快照（triage.json）。旧版快照没有 `logBytes`，按 0 处理 ⇒ 日志从头重放（向后兼容）。
 * @returns {{findings: Record<string, object>, logBytes: number}}
 */
function readSnapshot() {
  const empty = { findings: /** @type {Record<string, object>} */ ({}), logBytes: 0 };
  try {
    const parsed = JSON.parse(readFileSync(storePath(), 'utf8'));
    if (!parsed || typeof parsed !== 'object' || !parsed.findings || typeof parsed.findings !== 'object') return empty;
    const logBytes = Number.isInteger(parsed.logBytes) && parsed.logBytes >= 0 ? parsed.logBytes : 0;
    return { findings: parsed.findings, logBytes };
  } catch (e) {
    if (e && /** @type {NodeJS.ErrnoException} */ (e).code !== 'ENOENT') {
      logger.warn(`[triage] 读取裁决存储失败，按空存储继续（${e?.message || e}）`);
    }
    return empty;
  }
}

/**
 * 读日志尾巴（从 offset 起，最多 limit 字节）。
 *
 * 容错口径：日志是**别的进程也在写**的文件，末尾可能是半行；解析失败的行直接跳过。
 * 半行会在下次追加补全后自然变成合法行 —— 所以这里不能抛，也不能把整个存储判为损坏。
 * @param {number} offset 已并入快照的字节数
 * @param {number} [limit] 只读这么多字节（压实时固定住"我合并到哪"）
 * @returns {Array<{key: string, cleared?: boolean, rec?: object, updatedAt?: string}>}
 */
function readLogTail(offset, limit = Infinity) {
  /** @type {Buffer} */
  let buf;
  try {
    buf = readFileSync(logPath());
  } catch (e) {
    if (e && /** @type {NodeJS.ErrnoException} */ (e).code !== 'ENOENT') {
      logger.warn(`[triage] 读取裁决日志失败，按空日志继续（${e?.message || e}）`);
    }
    return [];
  }
  const start = Math.min(Math.max(0, offset), buf.length);
  const end = Math.min(buf.length, start + limit);
  const events = [];
  for (const line of buf.subarray(start, end).toString('utf8').split('\n')) {
    if (!line.trim()) continue;
    try {
      const ev = JSON.parse(line);
      if (ev && typeof ev.key === 'string') events.push(ev);
    } catch {
      /* 半行/损坏行：跳过（见上方容错口径） */
    }
  }
  return events;
}

/**
 * 把一条事件合并进 findings（last-write-wins；`cleared` = 回到 open 且无备注）。
 * @param {Record<string, object>} findings
 * @param {{key: string, cleared?: boolean, rec?: object, updatedAt?: string}} ev
 * @returns {void}
 */
function applyEvent(findings, ev) {
  if (ev.cleared) delete findings[ev.key];
  else if (ev.rec && typeof ev.rec === 'object') findings[ev.key] = ev.rec;
}

/**
 * 读裁决存储 = 快照 + 重放日志尾巴。文件缺失/损坏时返回空存储（裁决是增强数据，不能把报告读取带崩）。
 * @returns {{version: number, findings: Record<string, object>}}
 */
function readStore() {
  const snap = readSnapshot();
  const findings = /** @type {Record<string, object>} */ ({ ...snap.findings });
  for (const ev of readLogTail(snap.logBytes)) applyEvent(findings, ev);
  return { version: STORE_VERSION, findings };
}

/**
 * 原子写快照（同目录临时文件 + rename），避免进程中断留下半份 JSON。
 * `logBytes` = 这份快照已经并进去的日志字节数；日志本身**不截断**（见 compactIfNeeded）。
 * @param {{findings: Record<string, object>}} store
 * @param {number} logBytes
 * @returns {void}
 */
function writeStore(store, logBytes) {
  const file = storePath();
  mkdirSync(dirname(file), { recursive: true });
  const tmp = `${file}.tmp-${process.pid}`;
  writeFileSync(tmp, JSON.stringify({ version: STORE_VERSION, findings: store.findings, logBytes }, null, 2), 'utf8');
  renameSync(tmp, file);
}

/**
 * 追加一条事件（O_APPEND：跨进程各写各的，不覆盖彼此的条目）。
 * @param {{key: string, cleared?: boolean, rec?: object, updatedAt?: string}} ev
 * @returns {void}
 */
function appendEvent(ev) {
  const file = logPath();
  mkdirSync(dirname(file), { recursive: true });
  appendFileSync(file, JSON.stringify(ev) + '\n', 'utf8');
}

/**
 * 已并入快照的日志字节数缓存（按路径失效）。
 *
 * 为什么必须缓存：压实判断在**每次写入**都要跑，若每次都解析一遍 1000 条的快照，
 * 写一条裁决的成本就从 O(1) 变成 O(库大小)——实测 1.30ms/次，比旧的全量重写还慢。
 * 进程内缓存后每写一次只剩一次 append + 一次 stat。
 * @type {{path: string, bytes: number}|null}
 */
let offsetCache = null;

/**
 * 当前快照已并入的日志字节数（首次访问时读一次快照）。
 * @returns {number}
 */
function mergedOffset() {
  const path = storePath();
  if (!offsetCache || offsetCache.path !== path) {
    offsetCache = { path, bytes: readSnapshot().logBytes };
  }
  return offsetCache.bytes;
}

/** 测试隔离：清掉 offset 缓存（换文件/删文件后必须调用）。 */
export function _resetTriageCacheForTest() {
  offsetCache = null;
}

/**
 * [D355] 日志攒到 COMPACT_BYTES 就把「快照 + 日志」压成新快照。
 *
 * 三条安全约束：
 *   ① 只合并**自己读到的前缀**（limit 固定住大小），压实期间别的进程追加的尾巴不会被吞；
 *   ② 不截断日志 —— 截断需要跨进程锁，收益（体积）不抵风险（丢别人刚写的行）；
 *      offset 已把重放开销压回常数级，日志本身按裁决条数线性增长（≈200B/条）。
 *   ③ 写快照走 tmp+rename，两个进程同时压实最多是同一份内容互相覆盖，不产生半份文件。
 *
 * 重放口径：这里从 0 全量重放（而不是从 offset 续），因为事件语义是 last-write-wins，
 * 全量重放与增量重放结果一致；这样即使别的进程推进过快照、本进程的 offset 过期也不会算错。
 * @returns {void}
 */
function compactIfNeeded() {
  /** @type {number} */
  let size = 0;
  try {
    size = statSync(logPath()).size;
  } catch {
    return;
  }
  if (size - mergedOffset() < compactThreshold()) return;
  const findings = /** @type {Record<string, object>} */ ({ ...readSnapshot().findings });
  for (const ev of readLogTail(0)) applyEvent(findings, ev);
  writeStore({ findings }, size);
  offsetCache = { path: storePath(), bytes: size };
}

/**
 * 压实阈值；`SQLI_TRIAGE_COMPACT_BYTES` 可覆盖（测试用小阈值逼出压实路径）。
 * @returns {number}
 */
function compactThreshold() {
  const v = Number(process.env.SQLI_TRIAGE_COMPACT_BYTES);
  return Number.isFinite(v) && v > 0 ? v : COMPACT_BYTES;
}

/**
 * 目标 URL 收敛到 origin + pathname：去掉 query/hash，避免复扫换了参数原值就换指纹。
 * @param {unknown} url
 * @returns {string}
 */
function normalizeUrl(url) {
  const text = String(url || '');
  try {
    const u = new URL(text);
    return `${u.origin}${u.pathname}`;
  } catch {
    return text.split('?')[0].split('#')[0];
  }
}

/**
 * 取第一个非空值；全空时返回最后一个（用作默认值）。
 * @param {unknown[]} values
 * @returns {unknown}
 */
function firstNonEmpty(values) {
  for (const v of values) if (v != null && v !== '') return v;
  return values[values.length - 1];
}

/**
 * 稳定 finding 指纹：方法 + 目标 + 位置 + 参数 + 技术。
 * 与 scanDiff.js 的 location:param:technique 同源，额外带目标与方法，避免跨站/跨动词串味。
 * @param {object} report
 * @param {object} vuln
 * @param {object} [point]
 * @returns {string}
 */
export function findingKeyOf(report, vuln, point) {
  const p = point || ((report && report.points) || []).find((x) => x.id === vuln.pointId) || {};
  const target = (report && report.target) || {};
  const url = firstNonEmpty([p.actionUrl, p.url, vuln.url, target.baseUrl, target.url, '?']);
  const method = String(firstNonEmpty([p.method, target.method, 'GET'])).toUpperCase();
  const location = firstNonEmpty([p.location, vuln.location, '?']);
  const param = firstNonEmpty([p.param, vuln.param, '?']);
  return `${method} ${normalizeUrl(url)}|${location}|${param}|${vuln.technique || '?'}`;
}

/**
 * 统计各裁决状态（报告 summary.triage）。
 * @param {Array<object>} vulns
 * @returns {{total:number, open:number, confirmed:number, falsePositive:number, acceptedRisk:number}}
 */
function countTriage(vulns) {
  const out = { total: 0, open: 0, confirmed: 0, falsePositive: 0, acceptedRisk: 0 };
  for (const v of vulns || []) {
    const status = (v && v.triage && v.triage.status) || 'open';
    out.total += 1;
    if (status === 'confirmed') out.confirmed += 1;
    else if (status === 'false_positive') out.falsePositive += 1;
    else if (status === 'accepted_risk') out.acceptedRisk += 1;
    else out.open += 1;
  }
  return out;
}

/**
 * 把存储里的裁决合并进报告副本：每条 vuln 带 findingKey + triage，summary 带计数。
 * 纯只读；返回新报告对象，不修改调用方持有的内存报告。
 * @param {object|null} report
 * @returns {object|null}
 */
export function attachTriage(report) {
  if (!report || typeof report !== 'object') return report;
  const store = readStore();
  const pointsById = new Map(((report.points) || []).map((p) => [p.id, p]));
  const vulns = (report.vulns || []).map((v) => {
    const key = findingKeyOf(report, v, pointsById.get(v.pointId));
    const rec = Object.prototype.hasOwnProperty.call(store.findings, key) ? store.findings[key] : null;
    const triage = rec
      ? { status: rec.status, note: String(rec.note || ''), updatedAt: rec.updatedAt || null }
      : { status: 'open', note: '', updatedAt: null };
    return { ...v, findingKey: key, triage };
  });
  return {
    ...report,
    vulns,
    summary: { ...(report.summary || {}), triage: countTriage(vulns) },
  };
}

/**
 * 校验裁决状态（未知状态直接 400，不做静默降级）。
 * @param {unknown} status
 * @returns {TriageStatus}
 */
function validateStatus(status) {
  if (typeof status !== 'string' || !TRIAGE_STATUSES.includes(/** @type {TriageStatus} */ (status))) {
    throw new AppError(ErrorCode.INVALID_PARAM, `无效的裁决状态：${String(status)}`);
  }
  return /** @type {TriageStatus} */ (status);
}

/**
 * 校验并归一化备注（trim + 长度上限）。
 * @param {unknown} note
 * @returns {string}
 */
function validateNote(note) {
  if (note != null && typeof note !== 'string') throw new AppError(ErrorCode.INVALID_PARAM, '备注必须是字符串');
  const text = String(note == null ? '' : note).trim();
  if (text.length > NOTE_MAX) throw new AppError(ErrorCode.INVALID_PARAM, `备注过长（上限 ${NOTE_MAX} 字符）`);
  return text;
}

/**
 * 在报告里定位 finding（id 或稳定 findingKey 二者皆可）。
 * @param {object} report
 * @param {string} findingId
 * @returns {{vuln: object, point: object|undefined, key: string}}
 */
function locateFinding(report, findingId) {
  const pointsById = new Map(((report.points) || []).map((p) => [p.id, p]));
  const vuln = (report.vulns || []).find((v) => v.id === findingId || v.findingKey === findingId);
  if (!vuln) throw new AppError(ErrorCode.SCAN_NOT_FOUND, '未找到该漏洞（findingId 不存在或已过期）');
  const point = pointsById.get(vuln.pointId);
  return { vuln, point, key: vuln.findingKey || findingKeyOf(report, vuln, point) };
}

/**
 * 构造落盘记录（只存最后状态与定位信息，便于排查）。
 * @param {object} p
 * @param {TriageStatus} p.status
 * @param {string} p.note
 * @param {string} p.updatedAt
 * @param {string} p.scanId
 * @param {object} p.report
 * @param {object|undefined} p.point
 * @param {object} p.vuln
 * @returns {object}
 */
function triageRecord({ status, note, updatedAt, scanId, report, point, vuln }) {
  const target = (report && report.target) || {};
  return {
    status,
    note,
    updatedAt,
    lastScanId: String(scanId || ''),
    target: firstNonEmpty([target.url, target.baseUrl, null]),
    method: String(firstNonEmpty([point && point.method, target.method, 'GET'])).toUpperCase(),
    location: firstNonEmpty([point && point.location, vuln.location, null]),
    param: firstNonEmpty([point && point.param, vuln.param, null]),
    technique: vuln.technique || null,
  };
}

/**
 * 写入一条人工裁决（按稳定指纹 upsert；status=open 且备注为空 ⇒ 删除该条）。
 * @param {object} p
 * @param {object} p.report 报告（可用 attachTriage 后的形态）
 * @param {string} p.scanId
 * @param {string} p.findingId vuln.id 或 findingKey
 * @param {unknown} p.status
 * @param {unknown} [p.note]
 * @returns {{findingKey: string, triage: TriageView}}
 */
export function setFindingTriage({ report, scanId, findingId, status, note }) {
  if (!report || typeof report !== 'object') throw new AppError(ErrorCode.SCAN_NOT_FOUND, '扫描不存在或已结束');
  const triageStatus = validateStatus(status);
  const text = validateNote(note);
  const { vuln, point, key } = locateFinding(report, findingId);
  const updatedAt = new Date().toISOString();
  // [D355] 写路径只追加一行：不再「读全量 → 改一条 → 重写全量」。
  // 旧写法在同进程内是同步的、不会互相插队，但跨进程（桌面端 + CLI / 双实例）必然丢更新。
  if (triageStatus === 'open' && !text) {
    appendEvent({ key, cleared: true, updatedAt });
  } else {
    appendEvent({ key, rec: triageRecord({ status: triageStatus, note: text, updatedAt, scanId, report, point, vuln }), updatedAt });
  }
  compactIfNeeded();
  return { findingKey: key, triage: { status: triageStatus, note: text, updatedAt } };
}
