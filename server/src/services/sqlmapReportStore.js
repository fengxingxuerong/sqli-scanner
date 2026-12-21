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
  copyFileSync, rmSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve as pathResolve, sep } from 'node:path';
import { ledgerRootDir } from './scanLedger.js';
import { redactPersistedReport, redactPocText } from './reportRedaction.js';
import { logger } from '../core/logger.js';

// scanId 来自路由参数 / 命令行，必须挡住路径分隔符与 ..（与 scanLedger.safeScanId 同语义）
const SAFE_ID = /^[A-Za-z0-9_-]{1,64}$/;
const SAFE_ARTIFACT = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const DEFAULT_MAX = 100;
const MAX_SPAN = 1000;
const ARTIFACT_MAX_FILES = 20;
const ARTIFACT_MAX_BYTES = 50 * 1024 * 1024;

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
 * [D426] 产物目录：<快照目录>/artifacts/<scanId>/，与快照同生命周期（淘汰快照时一并删）。
 * @param {string} scanId
 * @returns {string|null} 非法 id 返回 null
 */
function artifactDir(scanId) {
  const id = String(scanId ?? '');
  if (!SAFE_ID.test(id)) return null;
  return join(sqlmapReportStoreDir(), 'artifacts', id);
}

/** 递归收集 sqlmap 输出目录下 dump/ 里的 .sqlite3 文件（session.sqlite 不在 dump/ 下，不会命中）。 */
function collectSqliteDumpFiles(dir, depth = 0, out = []) {
  if (depth > 4 || out.length >= ARTIFACT_MAX_FILES) return out;
  let entries;
  try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return out; }
  for (const e of entries) {
    const full = join(dir, e.name);
    if (e.isDirectory()) collectSqliteDumpFiles(full, depth + 1, out);
    else if (e.isFile() && e.name.toLowerCase().endsWith('.sqlite3') && /(^|[\\/])dump([\\/]|$)/i.test(full)) out.push(full);
    if (out.length >= ARTIFACT_MAX_FILES) break;
  }
  return out;
}

/** 产物文件名清洗（保留扩展名，防止路径穿越/怪字符进 Content-Disposition）。 */
function safeArtifactName(raw) {
  const base = String(raw ?? '').split(/[\\/]/).pop() || 'dump.sqlite3';
  const cleaned = base.replace(/[^A-Za-z0-9._-]/g, '_').replace(/^\.+/, '');
  const withExt = cleaned.toLowerCase().endsWith('.sqlite3') ? cleaned : `${cleaned}.sqlite3`;
  return withExt.slice(0, 120) || 'dump.sqlite3';
}

/** 为重名产物分配唯一文件名并登记，保证同一扫描内不互相覆盖。 */
function allocateArtifactName(used, baseName) {
  let name = baseName;
  for (let i = 2; used.has(name); i++) name = baseName.replace(/\.sqlite3$/i, `-${i}.sqlite3`);
  used.add(name);
  return name;
}

/**
 * 复制单个 SQLite 产物并返回公开元数据；超限/复制失败返回 null（不中断其余文件）。
 * @returns {{id: string, name: string, kind: 'sqlite', size: number, database: string|null, tables: string[]}|null}
 */
function captureOneArtifact(src, destDir, baseName, hint, used) {
  let st;
  try { st = statSync(src); } catch { return null; }
  if (!st.isFile() || st.size <= 0) return null;
  if (st.size > ARTIFACT_MAX_BYTES) {
    logger.warn(`sqlmap 拖库产物超过 ${ARTIFACT_MAX_BYTES} 字节上限，已跳过落盘：${baseName}`);
    return null;
  }
  const name = allocateArtifactName(used, baseName);
  try {
    copyFileSync(src, join(destDir, name));
  } catch (e) {
    logger.warn(`sqlmap 拖库产物复制失败（${name}）：${e?.message ?? e}`);
    return null;
  }
  return {
    id: name, name, kind: 'sqlite', size: st.size,
    database: hint?.database ? String(hint.database) : null,
    tables: Array.isArray(hint?.tables) ? hint.tables.map(String).slice(0, 200) : [],
  };
}

/**
 * [D426] 把 sqlmap 本轮写出的 SQLite 拖库文件复制进持久产物目录，返回可公开的元数据列表。
 * 单文件超 50MB / 单轮超 20 个跳过并 warn；复制失败不影响报告落盘。
 * @param {string} scanId
 * @param {string} outDir 桥接传给 --output-dir 的临时目录
 * @param {{artifacts?: Array<{file?: string, database?: string, tables?: string[]}>}} [hints] 解析器从日志拿到的产物线索
 * @returns {Array<{id: string, name: string, kind: 'sqlite', size: number, database: string|null, tables: string[]}>}
 */
export function captureSqlmapArtifacts(scanId, outDir, hints = {}) {
  const destDir = artifactDir(scanId);
  if (!destDir || typeof outDir !== 'string' || !outDir || !existsSync(outDir)) return [];
  const files = collectSqliteDumpFiles(outDir);
  if (!files.length) return [];
  const hintList = Array.isArray(hints?.artifacts) ? hints.artifacts : [];
  const used = new Set();
  const captured = [];
  try { mkdirSync(destDir, { recursive: true }); } catch (e) {
    logger.warn(`sqlmap 产物目录创建失败（${scanId}）：${e?.message ?? e}`);
    return [];
  }
  for (const src of files) {
    const baseName = safeArtifactName(src);
    const hint = hintList.find((h) => safeArtifactName(h?.file) === baseName);
    const meta = captureOneArtifact(src, destDir, baseName, hint, used);
    if (meta) captured.push(meta);
  }
  return captured;
}

/**
 * [D426] 解析某次扫描的 SQLite 产物绝对路径（仅当 scanId/artifactId 安全且文件在产物目录内）。
 * @param {string} scanId
 * @param {string} artifactId
 * @returns {string|null}
 */
export function resolveSqlmapArtifactPath(scanId, artifactId) {
  const dir = artifactDir(scanId);
  const id = String(artifactId ?? '');
  if (!dir || !SAFE_ARTIFACT.test(id) || id.includes('..')) return null;
  const full = pathResolve(dir, id);
  const root = pathResolve(dir) + sep;
  if (!full.startsWith(root)) return null;
  try { return existsSync(full) && statSync(full).isFile() ? full : null; } catch { return null; }
}

/**
 * [D426] 清理桥接创建的临时输出目录（仅允许 os.tmpdir() 下 sqli-scanner-sqlmap-* 命名）。
 * @param {string} outDir
 */
export function cleanupSqlmapOutDir(outDir) {
  if (typeof outDir !== 'string' || !outDir) return;
  const resolved = pathResolve(outDir);
  const tmpPrefix = pathResolve(tmpdir()) + sep;
  if (!resolved.startsWith(tmpPrefix) || !/^sqli-scanner-sqlmap-/.test(resolved.slice(tmpPrefix.length))) return;
  try { rmSync(resolved, { recursive: true, force: true }); } catch (e) {
    logger.warn(`sqlmap 临时输出目录清理失败：${e?.message ?? e}`);
  }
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
    result: r.result && typeof r.result === 'object' ? r.result : null,
    artifacts: asArray(r.artifacts),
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
      // [D426] 快照淘汰时一并删掉它的 SQLite 产物目录，避免磁盘只增不减
      try { rmSync(join(dir, 'artifacts', f.replace(/\.json$/, '')), { recursive: true, force: true }); } catch { /* 忽略 */ }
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