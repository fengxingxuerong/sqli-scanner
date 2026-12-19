// ============================================================================
// services/sqlmapReportStore.js —— [D412] sqlmap 报告快照落盘
//
// 背景：sqlmap 桥的记录只在内存里留 60s（RECORD_TTL_MS，结束后回收），过期后
//   GET /api/sqlmap/:id/report|export、/status、/diff 全部 SCAN_NOT_FOUND ——
//   用户从历史页再点开那条 sqlmap 报告，导出就断链；报告页「AI 分析」同样
//   只能查到内置引擎的内存/台账报告，对 sqlmap 报告恒 404。
//
// 做法：桥在终态（completed / error / killed）把报告快照落盘到
//   <ledger 根目录>/_sqlmap-reports/<scanId>.json（`SQLI_SQLMAP_REPORT_DIR` 可覆盖）。
//   内存记录回收后，`SqlmapBridge.getReport` / 路由 / AI 报告回退读这份快照。
// 口径：
//   · 快照与台账同源脱敏：只留 target.{url,method}（不落 cookie/headers/body 等凭据），
//     url 内嵌凭据与日志里的 Cookie/Authorization 行统一打码（redactPersistedReport /
//     redactPocText）。和内置引擎「落盘已脱敏」的承诺同口径。
//   · 落盘失败只 warn 不抛：持久化是增强，不能把扫描结果/主链路带崩。
//   · 条数上限 `SQLMAP_SNAPSHOT_MAX`（默认 100）：超出按修改时间淘汰最旧的，
//     避免长期运行把磁盘写满。
// ============================================================================
import {
  mkdirSync, writeFileSync, renameSync, existsSync, readFileSync, readdirSync, statSync, unlinkSync,
} from 'node:fs';
import { dirname, join, resolve as pathResolve } from 'node:path';
import { ledgerRootDir } from './scanLedger.js';
import { redactPersistedReport, redactPocText } from './reportRedaction.js';
import { logger } from '../core/logger.js';

// scanId 来自路由参数 / 命令行，必须挡住路径分隔符与 ..（与 scanLedger.safeScanId 同语义）
const SAFE_ID = /^[A-Za-z0-9_-]{1,64}$/;
const DEFAULT_MAX = 100;
const MAX_SPAN = 1000;

/**
 * 快照目录：显式 `SQLI_SQLMAP_REPORT_DIR` > 台账根目录下的 `_sqlmap-reports/`。
 * 读环境变量而不缓存（测试可在运行期切换目录）。
 * @returns {string}
 */
export function sqlmapReportStoreDir() {
  const override = String(process.env.SQLI_SQLMAP_REPORT_DIR || '').trim();
  if (override) return pathResolve(override);
  return join(ledgerRootDir(), '_sqlmap-reports');
}

/**
 * 快照保留条数上限（`SQLMAP_SNAPSHOT_MAX`，非法值按默认 100，硬上限 1000）。
 * @returns {number}
 */
function snapshotCap() {
  const n = Number.parseInt(String(process.env.SQLMAP_SNAPSHOT_MAX || '').trim(), 10);
  if (!Number.isInteger(n) || n <= 0) return DEFAULT_MAX;
  return Math.min(n, MAX_SPAN);
}

/**
 * scanId → 快照文件路径；非法 id 返回 null（不抛错，调用方按「没有快照」处理）。
 * @param {unknown} scanId
 * @returns {string|null}
 */
function snapshotFile(scanId) {
  const id = String(scanId ?? '');
  if (!SAFE_ID.test(id)) return null;
  return join(sqlmapReportStoreDir(), `${id}.json`);
}

/** @param {unknown} v @returns {Array<any>} 非数组一律当空数组 */
function asArray(v) {
  return Array.isArray(v) ? v : [];
}

/**
 * 快照里 target 只留 {url, method}：cookie / headers / body 等凭据字段不进落盘面。
 * @param {unknown} target 桥记录的 target（可能带凭据字段）
 * @returns {{url: string, method: string}}
 */
function snapshotTarget(target) {
  const t = target && typeof target === 'object' ? /** @type {any} */ (target) : {};
  return { url: String(t.url || ''), method: String(t.method || 'GET') };
}

/**
 * 日志文本过凭据打码（Cookie/Authorization 行、URL 内嵌 user:pass@），非对象日志原样保留。
 * @param {Array<any>} logs
 * @returns {Array<any>}
 */
function redactSnapshotLogs(logs) {
  return logs.map((l) => (l && typeof l === 'object'
    ? { ...l, text: redactPocText(String(l.text ?? '')) }
    : l));
}

/**
 * 生成落盘用的脱敏快照（纯函数）：只保留报告渲染/AI 必需的字段，
 * target 只留 {url, method}，日志文本过凭据打码。
 * @param {object} report 桥报告（{engine,status,logs,vulns,target,startedAt,finishedAt}）
 * @returns {object}
 */
export function buildSqlmapSnapshot(report) {
  const r = /** @type {any} */ (report || {});
  const safe = redactPersistedReport({
    engine: 'sqlmap',
    status: String(r.status || 'unknown'),
    logs: asArray(r.logs),
    vulns: asArray(r.vulns),
    target: snapshotTarget(r.target),
    startedAt: r.startedAt || null,
    finishedAt: r.finishedAt || null,
  });
  safe.logs = redactSnapshotLogs(safe.logs);
  return safe;
}

/**
 * 淘汰超出上限的旧快照（按 mtime 升序删最旧）。单条失败不影响其余。
 * @param {string} dir
 * @param {number} cap
 * @returns {void}
 */
function pruneSnapshots(dir, cap) {
  try {
    const files = readdirSync(dir).filter((f) => f.endsWith('.json'));
    if (files.length <= cap) return;
    const byTime = files
      .map((f) => ({ f, t: statSync(join(dir, f)).mtimeMs }))
      .sort((a, b) => a.t - b.t);
    for (const { f } of byTime.slice(0, files.length - cap)) {
      try { unlinkSync(join(dir, f)); } catch { /* 单条删不掉：下一轮再淘汰 */ }
    }
  } catch (e) {
    logger.warn(`sqlmap 快照清理失败：${e?.message ?? e}`);
  }
}

/**
 * 落盘一次 sqlmap 报告快照（原子写：临时文件 + rename）。失败只 warn，返回 null。
 * @param {string} scanId
 * @param {object} report 桥报告
 * @returns {string|null} 快照文件路径（失败/非法 id 为 null）
 */
export function saveSqlmapReportSnapshot(scanId, report) {
  const file = snapshotFile(scanId);
  if (!file || !report || typeof report !== 'object') return null;
  try {
    const dir = dirname(file);
    mkdirSync(dir, { recursive: true });
    const tmp = `${file}.${process.pid}.tmp`;
    writeFileSync(tmp, JSON.stringify(buildSqlmapSnapshot(report)), 'utf-8');
    renameSync(tmp, file);
    pruneSnapshots(dir, snapshotCap());
    return file;
  } catch (e) {
    logger.warn(`sqlmap 报告快照落盘失败（${scanId}）：${e?.message ?? e}`);
    return null;
  }
}

/**
 * 读取 sqlmap 报告快照；文件不存在/非法 id/内容损坏都返回 null（回退是增强，不是主链路）。
 * @param {string} scanId
 * @returns {object|null}
 */
export function readSqlmapReportSnapshot(scanId) {
  const file = snapshotFile(scanId);
  if (!file || !existsSync(file)) return null;
  try {
    const parsed = JSON.parse(readFileSync(file, 'utf-8'));
    return parsed && typeof parsed === 'object' ? parsed : null;
  } catch (e) {
    logger.warn(`sqlmap 报告快照解析失败（${scanId}）：${e?.message ?? e}`);
    return null;
  }
}