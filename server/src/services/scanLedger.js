// ============================================================================
// scanLedger.js —— 扫描台账（Goal Brief: scan-audit-ledger）
//
// 每次扫描导出/完成时把「可追溯快照」落盘到 <dataDir>/ledger/<scanId>/：
//   meta.json     扫描开始/结束时间、目标、注入点数、payload 命中数、结论、配置摘要
//   report.json   完整报告（含全部 payload 与 trace）
//   report.html   交付版 HTML
//   report.md     交付版 Markdown
//   poc/          逐条可复放请求（*.txt，-r 可直接导入）
// 追加写 meta.jsonl（全局索引行），供 `ledger list` / `ledger show <id>` 检索。
// 目录默认：SEA 单文件引擎 → <exe 目录>/data/ledger；node 跑源码 → 模块上两级。
// 优先级 --data-dir > SQLI_LEDGER_DIR > 形态默认值（见 ledgerDir()）。
// ============================================================================
import {
  mkdirSync, writeFileSync, appendFileSync, existsSync, readFileSync, readdirSync, rmSync, renameSync,
  // [D231] 尾部块读：只取索引末尾几 KB~MB，不必把整个索引读进内存
  openSync, fstatSync, readSync, closeSync,
  // [D386] 数据安全：原子替换 / 索引尾部损坏自愈 / 备份
  copyFileSync, statSync, ftruncateSync, fsyncSync,
  // [D355] 异步落盘通道：writeFile/mkdir 走线程池，事件循环在等待期间可以继续跑
  promises as fsp,
} from 'node:fs';
import { join, dirname, resolve as pathResolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { AppError, ErrorCode } from '../core/errors.js';
// [P0-SEC 2026-11-02] 台账落盘统一脱敏：报告/文档/PoC 三处必须同源，
// 否则「导出已打码、台账仍明文」会变成第二条凭据泄露路径。
import { redactPersistedReport, redactPocText } from './reportRedaction.js';
import { isSeaRuntime } from '../core/sqlJsLoader.js';

const HERE = dirname(fileURLToPath(import.meta.url));

/**
 * [DATADIR 2026-11-05] 形态默认值（优先级链的最后一档）：
 *   SEA 单文件引擎 → <exe 目录>/data/ledger（绿色包/桌面随包落盘，不再跑到 exe 上两级）；
 *   node 跑源码     → 模块上两级（保持原口径，绝不能落到 node.exe 所在目录）。
 * @param {{isSea?: boolean, execPath?: string, moduleDir?: string}} [opts] 测试注入缝
 * @returns {string}
 */
export function defaultLedgerDir(opts = {}) {
  const sea = opts.isSea ?? isSeaRuntime();
  return sea
    ? pathResolve(dirname(opts.execPath || process.execPath), 'data/ledger')
    : pathResolve(opts.moduleDir || HERE, '../../data/ledger');
}

// CLI `--data-dir` 的显式值（最高优先级）。相对路径在 setter 内按当前工作目录解析。
let cliDirOverride = '';
/** @param {string} dir */
export function setLedgerDirOverride(dir) {
  cliDirOverride = dir ? pathResolve(dir) : '';
}
/** 测试用：清空显式覆盖，避免用例互相污染。 */
export function _resetLedgerDirOverride() {
  cliDirOverride = '';
}

/**
 * [D412] 当前生效的台账根目录（`--data-dir` > `SQLI_LEDGER_DIR` > 形态默认值，调用即确保存在）。
 * 给同仓其它持久化面（如 sqlmap 报告快照）复用同一套目录约定，避免各自猜路径。
 * @returns {string}
 */
export function ledgerRootDir() {
  return ledgerDir();
}

let legacyWarned = false;
/**
 * [DATADIR 2026-11-05] 旧默认位置（exe 上两级）已有台账、新默认位置为空时，提示一次而不搬数据。
 * 只在走"形态默认值"时检查——显式 --data-dir / SQLI_LEDGER_DIR 说明用户已经知道路径，不再打扰。
 * @param {string} dir 当前生效目录
 */
function warnLegacyLedgerOnce(dir) {
  if (legacyWarned || cliDirOverride || process.env.SQLI_LEDGER_DIR) return;
  if (!isSeaRuntime()) return;
  legacyWarned = true;
  const legacy = pathResolve(dirname(process.execPath), '../../data/ledger');
  if (legacy !== dir && existsSync(join(legacy, 'index.jsonl')) && !existsSync(join(dir, 'index.jsonl'))) {
    console.warn(
      `[ledger] 检测到旧位置有台账（${legacy}），新默认位置为空（${dir}）；` +
      '不会自动迁移，请用 --data-dir 指回旧位置或手动搬运。',
    );
  }
}

/**
 * 台账目录：`--data-dir`（CLI 显式） > `SQLI_LEDGER_DIR`（环境变量） > 形态默认值。
 * @returns {string}
 */
function ledgerDir() {
  const d = cliDirOverride || process.env.SQLI_LEDGER_DIR || defaultLedgerDir();
  if (!cliDirOverride && !process.env.SQLI_LEDGER_DIR) warnLegacyLedgerOnce(d);
  mkdirSync(d, { recursive: true });
  return d;
}

/**
 * [P0-SEC 2026-11-02] report.json 内容统一来源：优先调用方预渲染 JSON，但**必须重新解析并脱敏**；
 * 解析失败/缺省则回退到已脱敏的报告对象。
 * @param {unknown} docsJson
 * @param {object} safeReport
 * @returns {string}
 */
function buildReportJson(docsJson, safeReport) {
  if (typeof docsJson === 'string' && docsJson) {
    try {
      return JSON.stringify(redactPersistedReport(JSON.parse(docsJson)), null, 2);
    } catch {
      /* 预渲染 JSON 损坏 ⇒ 回退安全报告 */
    }
  }
  return JSON.stringify(safeReport, null, 2);
}

/**
 * [D355] 阶段一：脱敏 + scanId 收敛（**纯 CPU，不落盘**）。
 *
 * 为什么拆成两段而不是一个函数：服务端异步落盘要在「脱敏」与「序列化」之间让出一拍，
 * 否则两段 CPU 会合并成一条长阻塞（实测 20MB：脱敏 37ms + 序列化 43ms = 一条 80ms 长条）。
 * 落盘内容本身只由下面两个纯函数决定，同步/异步通道不会各写一套口径。
 * @param {object} report 报告（已 attachPoc 的形态，见 recordScan 说明）
 * @returns {{safeReport: object, scanId: string}}
 */
function prepareSnapshot(report) {
  if (!report || typeof report !== 'object') throw new AppError(ErrorCode.INVALID_PARAM, 'recordScan: report required');
  // [P0-SEC 2026-11-02] 台账是**长期留存**的第二份报告：内存里/导出时脱敏过，不代表落盘这份也脱敏。
  // [FIX 2026-09-18] scanId 会拼进落盘路径，必须收敛为单层目录名（`../x` 可在根目录之外建目录）。
  const safeReport = redactPersistedReport(report);
  const scanId = safeScanId(safeReport.scanId || safeReport.id || `scan-${Date.now()}`);
  return { safeReport, scanId };
}

/**
 * [D355] 单条漏洞的 PoC 落盘条目（同一 payload 去重后编 m 号）。
 * 拆出来只为压复杂度：编号规则与 ReportGenerator._pocEntries 一致（poc-N-M-point.txt）。
 * @param {object} v 已脱敏的漏洞条目
 * @param {number} n 漏洞序号（1 起）
 * @returns {Array<{name: string, content: string}>}
 */
function pocEntriesForVuln(v, n) {
  const point = String(v.pointId ?? '-');
  const list = Array.isArray(v.payloads) && v.payloads.length ? v.payloads : [v.poc.payload];
  const content = redactPocText(String(v.poc.raw || v.poc.curl || ''));
  const seen = new Set();
  const out = [];
  let m = 0;
  for (const pl of list) {
    const p = String(pl ?? '');
    if (!p || seen.has(p)) continue;
    seen.add(p);
    m += 1;
    out.push({ name: `poc/poc-${n}-${m}-${point}.txt`, content });
  }
  return out;
}

/**
 * [D355] 汇总 poc/ 下的全部条目（`n` 只在真正挂了 poc 的漏洞上递增，与旧实现一致）。
 * @param {object} safeReport
 * @returns {Array<{name: string, content: string}>}
 */
function buildPocEntries(safeReport) {
  const out = [];
  let n = 0;
  for (const v of safeReport.vulns || []) {
    if (!v || !v.poc) continue;
    n += 1;
    out.push(...pocEntriesForVuln(v, n));
  }
  return out;
}

/**
 * [D355] meta 里的统计与风险字段（抽出来压复杂度：此处全是 `||` / `?:` 分支）。
 * @param {object} safeReport
 * @returns {object}
 */
function buildLedgerStats(safeReport) {
  const vulns = safeReport.vulns || [];
  return {
    points: (safeReport.points || []).length,
    vulns: vulns.length,
    payloadHits: vulns.reduce((acc, v) => acc + (Array.isArray(v.payloads) ? v.payloads.length : 0), 0),
    // [goal-FIX 2026-09-16] verdict 口径修正：vulns>0 时 summary.verdict 仍是阴性口径
    verdict: vulns.length > 0 ? 'vulnerability_detected' : (safeReport.summary?.verdict || 'no_vulnerability_detected'),
    // [2026-09-29] History 页由 `GET /api/scans` 供数，UI 要显示风险等级色标
    highestRisk: highestRisk(vulns),
  };
}

/**
 * [D355] meta.json 的字段（同时是 index.jsonl 的一行）。
 * @param {object} safeReport
 * @param {string} scanId
 * @param {string[]} files 除 meta.json 之外的文件清单
 * @returns {object}
 */
function buildLedgerMeta(safeReport, scanId, files) {
  return {
    scanId,
    target: safeReport.target?.url || safeReport.target?.baseUrl || '-',
    method: safeReport.target?.method || 'GET',
    startedAt: safeReport.startedAt || safeReport.meta?.startedAt || null,
    finishedAt: safeReport.finishedAt || new Date().toISOString(),
    ...buildLedgerStats(safeReport),
    dbms: safeReport.dbms || null,
    // 与旧实现同口径：meta.json 自身也计入 files，且排最后
    files: [...files, 'meta.json'],
    recordedAt: new Date().toISOString(),
  };
}

/**
 * [D355] 阶段二：把已脱敏的报告摊成「一串待写文件」（**纯 CPU，不落盘**）。
 * @param {object} safeReport 已脱敏报告
 * @param {string} scanId 已收敛的目录名
 * @param {{html?:string, markdown?:string, json?:string}} docs 预渲染文档
 * @returns {{entries: Array<{name: string, content: string}>, files: string[], meta: object}}
 */
function buildArtifactEntries(safeReport, scanId, docs) {
  /** @type {Array<{name: string, content: string}>} */
  const entries = [];
  if (docs.html) entries.push({ name: 'report.html', content: redactPocText(docs.html) });
  if (docs.markdown) entries.push({ name: 'report.md', content: redactPocText(docs.markdown) });
  entries.push({ name: 'report.json', content: buildReportJson(docs.json, safeReport) });
  entries.push(...buildPocEntries(safeReport));

  const files = entries.map((e) => e.name);
  const meta = buildLedgerMeta(safeReport, scanId, files);
  entries.push({ name: 'meta.json', content: JSON.stringify(meta, null, 2) });
  return { entries, files: meta.files, meta };
}

// ============================================================================
// [D386] 数据安全：原子写、索引尾部损坏自愈与备份
//
// 旧实现直接 writeFileSync/appendFileSync 落盘：进程在写入中途被强杀/断电时
// report.json/meta.json 可能只写了一半；index.jsonl 尾部可能留下半行 JSON，
// 下一次追加会把新记录黏在半行后面，变成永久损坏行（历史列表丢记录）。
// 现在：
//   · 台账文件一律「同目录临时文件 + rename」原子替换；
//   · 追加索引前检查尾字节：若上一条没有换行结尾（半行），先备份残留片段再截断；
//   · 破坏性重写（prune）前滚动备份 index.jsonl.bak；
//   · ledgerSummary 附带完整性计数供 /api/health 与诊断中心读取。
// ============================================================================
const INDEX_FILE = 'index.jsonl';
const INDEX_BACKUP = 'index.jsonl.bak';

/**
 * 原子写单文件：先写同目录临时文件再 rename 覆盖目标。
 * 中途崩溃只会留下 .tmp 临时文件，目标文件保持完整旧版本。
 * @param {string} target
 * @param {string} content
 */
function writeFileAtomicSync(target, content) {
  const tmp = `${target}.tmp-${process.pid}`;
  try {
    writeFileSync(tmp, content, 'utf-8');
    renameSync(tmp, target);
  } catch (e) {
    try { rmSync(tmp, { force: true }); } catch { /* 清理失败不掩盖原始错误 */ }
    throw e;
  }
}

/**
 * 原子写异步版（线程池 IO）。
 * @param {string} target
 * @param {string} content
 */
async function writeFileAtomicAsync(target, content) {
  const tmp = `${target}.tmp-${process.pid}`;
  try {
    await fsp.writeFile(tmp, content, 'utf-8');
    await fsp.rename(tmp, target);
  } catch (e) {
    try { await fsp.rm(tmp, { force: true }); } catch { /* 同上 */ }
    throw e;
  }
}

/**
 * 备份并原子重写索引（prune 专用）：先滚动备份 index.jsonl.bak，再写临时文件后 rename。
 * 任一步抛错由调用方捕获并保持原索引不动。
 * @param {string} dir 台账根目录
 * @param {string} content 新索引全文
 */
function rewriteIndexWithBackup(dir, content) {
  backupIndex(dir);
  const tmp = join(dir, 'index.jsonl.prune.tmp');
  writeFileSync(tmp, content, 'utf-8');
  renameSync(tmp, join(dir, INDEX_FILE));
}

/**
 * 滚动备份索引到 index.jsonl.bak（原子替换）。备份失败只告警不抛——
 * 备份是额外保险，不应阻断主流程（调用方还会保留原索引直到新索引写成功）。
 * @param {string} dir 台账根目录
 * @returns {string|null} 备份路径；无索引或失败返回 null
 */
function backupIndex(dir) {
  const idx = join(dir, INDEX_FILE);
  if (!existsSync(idx)) return null;
  const bak = join(dir, INDEX_BACKUP);
  const tmp = `${bak}.tmp-${process.pid}`;
  try {
    copyFileSync(idx, tmp);
    renameSync(tmp, bak);
    return bak;
  } catch (e) {
    try { rmSync(tmp, { force: true }); } catch { /* ignore */ }
    consoleWarn(`台账索引备份失败（${e?.message ?? e}）`);
    return null;
  }
}

/**
 * 修复索引尾部半行（append 中途崩溃遗留）：截断到最后一个完整换行，残留片段写入
 * index.jsonl.corrupt-<时间>.bak 供取证。返回被截掉的字节数（0=索引完好）。
 * @param {string} file index.jsonl 路径
 * @returns {number}
 */
function healTornTailSync(file) {
  let size;
  try { size = statSync(file).size; } catch { return 0; }
  if (size <= 0) return 0;
  const fd = openSync(file, 'r+');
  try {
    const last = Buffer.allocUnsafe(1);
    readSync(fd, last, 0, 1, size - 1);
    if (last[0] === 0x0a) return 0;
    const windowBytes = 64 * 1024;
    const start = Math.max(0, size - windowBytes);
    const tail = Buffer.allocUnsafe(size - start);
    readSync(fd, tail, 0, tail.length, start);
    const nl = tail.lastIndexOf(0x0a);
    const cut = nl === -1 ? start : start + nl + 1;
    const tornLen = size - cut;
    if (tornLen > 0) {
      try {
        const stamp = new Date().toISOString().replace(/[:.]/g, '-');
        appendFileSync(join(dirname(file), `index.jsonl.corrupt-${stamp}.bak`), tail.subarray(nl + 1), 'utf-8');
      } catch { /* 留证失败不阻断修复 */ }
    }
    ftruncateSync(fd, cut);
    try { fsyncSync(fd); } catch { /* 某些文件系统不支持 fsync，忽略 */ }
    consoleWarn(`台账索引尾部半行已自愈：备份并截断 ${tornLen} 字节`);
    return tornLen;
  } finally {
    closeSync(fd);
  }
}

/**
 * 同步写盘（CLI 路径）：目录建好、按序原子写、result 不变。
 * @param {string} scanId 已收敛的单层目录名
 * @param {Array<{name: string, content: string}>} entries
 * @returns {string} 台账目录
 */
function writeArtifactsSync(scanId, entries) {
  const dir = join(ledgerDir(), scanId);
  mkdirSync(join(dir, 'poc'), { recursive: true });
  for (const e of entries) {
    const p = join(dir, e.name);
    mkdirSync(dirname(p), { recursive: true });
    writeFileAtomicSync(p, e.content);
  }
  return dir;
}

/**
 * 异步写盘（服务端路径）：每个文件一次 `await`，等待期间事件循环可以继续跑。
 * 注意这里**不合并**成大文件写 —— 分文件 await 才能把长条切成多段短阻塞。
 * 每个文件仍是临时文件 + rename 原子替换，避免半截报告。
 * @param {string} scanId 已收敛的单层目录名
 * @param {Array<{name: string, content: string}>} entries
 * @returns {Promise<string>} 台账目录
 */
async function writeArtifactsAsync(scanId, entries) {
  const dir = join(ledgerDir(), scanId);
  await fsp.mkdir(join(dir, 'poc'), { recursive: true });
  for (const e of entries) {
    const p = join(dir, e.name);
    await fsp.mkdir(dirname(p), { recursive: true });
    await writeFileAtomicAsync(p, e.content);
  }
  return dir;
}

/** 追加全局索引一行；追加前自愈尾部半行，避免新记录与损坏尾巴粘连。 */
function appendIndexRow(meta) {
  const dir = ledgerDir();
  const idx = join(dir, INDEX_FILE);
  try { healTornTailSync(idx); } catch (e) { consoleWarn(`台账索引尾部检查失败（继续追加）：${e?.message ?? e}`); }
  appendFileSync(idx, JSON.stringify(meta) + '\n', 'utf-8');
}

/**
 * 保留策略收尾：失败只 warn 不传播（清理历史不能把"记录本次"带崩）。
 * @param {string} scanId 仅用于日志定位
 * @returns {object|null} prune 结果；异常时为 null
 */
function pruneAfterRecord(scanId) {
  try {
    return pruneLedger({ dir: ledgerDir() });
  } catch (e) {
    consoleWarn(`台账保留策略执行失败（不影响本次落盘，${scanId}）：${e?.message ?? e}`);
    return null;
  }
}

/**
 * 台账登记（同步）：把一次扫描的完整快照写入 ledger。
 * @param {object} report 已导出形态的报告。**必须传 ReportGenerator.attachPoc() 的返回值**：
 *   poc 是惰性挂载且不可变的（_attachPoc 返回新对象），直接传原始 report 会让下面
 *   `if (!v.poc) continue` 全部命中 → poc/ 恒为空（2026-09-18 实测 163 次真实台账 0 个 poc 文件）。
 * @param {{html?:string, markdown?:string, json?:string}} [docs] 预渲染文档；缺省时只落 report.json
 * @param {{redactAuth?:boolean}} [opts] 预留（PoC 脱敏由 ReportGenerator 侧决定，此处不重复处理）
 * @returns {{dir:string, scanId:string, files:string[], pruned:object|null}} prune 结果（未配策略时为对象，异常时为 null）
 */
export function recordScan(report, docs = {}, opts = {}) {
  void opts; // 预留参数：脱敏在 ReportGenerator 完成，此处不参与，显式声明以免误读
  const { safeReport, scanId } = prepareSnapshot(report);
  const plan = buildArtifactEntries(safeReport, scanId, docs);
  const dir = writeArtifactsSync(scanId, plan.entries);
  appendIndexRow(plan.meta);
  // [D355] 保留策略默认关闭（两个环境变量都未设 ⇒ pruneLedger 直接返回、一个目录都不删）
  return { dir, scanId, files: plan.files, pruned: pruneAfterRecord(scanId) };
}

/** [D355] 让出一拍宏任务（把两段 CPU 切成两条短阻塞）。 */
function yieldToLoop() {
  return new Promise((resolve) => setImmediate(resolve));
}

/**
 * [D355] 台账登记（异步）：语义与 `recordScan` 逐字相同，只是把 IO 让给线程池。
 *
 * 为什么服务端要走这条：REST 进程里落一次 10MB 台账，同步版是一次 100ms+ 的长条
 * （实测 20MB：脱敏 37ms + 序列化 43ms + 写盘 28ms），期间 SSE 推送、状态轮询全部停摆。
 * 异步版把「写盘」移出主线程，并在脱敏与序列化之间显式让出一拍，长条被切成两段短阻塞。
 *
 * ⚠ 脱敏与 JSON.stringify 仍是主线程 CPU（各自与报告大小成正比），本函数只能保证
 *   **不叠加**成一条长阻塞，不能把它们变没 —— 要彻底消除需要把整个快照搬进 Worker（属 D356）。
 * @param {object} report 同 recordScan
 * @param {{html?:string, markdown?:string, json?:string}} [docs] 同 recordScan
 * @param {{redactAuth?:boolean}} [opts] 同 recordScan
 * @returns {Promise<{dir:string, scanId:string, files:string[], pruned:object|null}>}
 */
export async function recordScanAsync(report, docs = {}, opts = {}) {
  void opts;
  const { safeReport, scanId } = prepareSnapshot(report);
  // 脱敏（CPU）到此为止；先把控制权交回事件循环，再做序列化，两段不再累加
  await yieldToLoop();
  const plan = buildArtifactEntries(safeReport, scanId, docs);
  const dir = await writeArtifactsAsync(scanId, plan.entries);
  appendIndexRow(plan.meta);
  return { dir, scanId, files: plan.files, pruned: pruneAfterRecord(scanId) };
}

/** [D231] 尾部块读的初始字节数（约 2700 行台账；不够时按 TAIL_GROW 倍扩） */
const TAIL_CHUNK_BYTES = 1024 * 1024;
/** [D231] 尾块不够 limit 条时的扩容倍率 */
const TAIL_GROW = 4;

/**
 * [D231] 读文件末尾至多 maxBytes 字节。
 * `atHead` 为真表示已读到文件头（首行完整）；否则首行被字节边界截断，调用方必须丢弃它
 * （UTF-8 多字节被切断时 `toString('utf8')` 会得到替换字符）。
 * @param {string} file
 * @param {number} maxBytes
 * @returns {{text: string, atHead: boolean}}
 */
function readTailChunk(file, maxBytes) {
  const fd = openSync(file, 'r');
  try {
    const size = fstatSync(fd).size;
    const start = Math.max(0, size - maxBytes);
    const len = size - start;
    const buf = Buffer.allocUnsafe(len);
    if (len > 0) readSync(fd, buf, 0, len, start);
    return { text: buf.toString('utf8'), atHead: start === 0 };
  } finally {
    closeSync(fd);
  }
}

/**
 * [D231] 从一段（可能被截头的）索引文本里反向取至多 limit 条有效登记。
 * 与旧实现 `split('\n').filter(Boolean).map(parse).filter(Boolean).slice(-limit).reverse()`
 * 同义：空行跳过、坏行跳过、falsy 行丢弃，结果按新→旧。
 * @param {string} text
 * @param {boolean} atHead 片段是否覆盖文件头
 * @param {number} limit
 * @returns {object[]}
 */
function parseTailRows(text, atHead, limit) {
  const out = [];
  let end = text.length;
  while (end > 0 && out.length < limit) {
    const nl = text.lastIndexOf('\n', end - 1);
    const start = nl === -1 ? 0 : nl + 1;
    const line = text.slice(start, end);
    const isHeadLine = start === 0;
    end = isHeadLine ? 0 : start - 1;
    // 截断片段的首行可能缺前半截，不可信 ⇒ 丢弃并结束（不是"解析失败"，无法从本片段补）
    if (isHeadLine && !atHead) break;
    if (!line) continue;
    try {
      const row = JSON.parse(line);
      if (row) out.push(row);
    } catch { /* 坏行跳过，同旧实现的 catch → null → filter(Boolean) */ }
  }
  return out;
}

/**
 * [D231] 全量解析路径：与 D231 之前的实现逐字等价（含 `slice(-limit)` 的反直觉语义）。
 * 两个调用点：limit 非正（语义特殊）、尾块扩容异常（防御退化）。
 * @param {string} idx 索引文件路径
 * @param {number} limit
 * @returns {object[]}
 */
function fullScanRows(idx, limit) {
  const rows = readFileSync(idx, 'utf-8')
    .split('\n')
    .filter(Boolean)
    .map((l) => { try { return JSON.parse(l); } catch { return null; } })
    .filter(Boolean);
  return rows.slice(-limit).reverse();
}

/**
 * 台账检索：列出全部登记（取最新的 limit 条，新→旧）。
 * [D413] 可选 offset（默认 0）：跳过最新的前 offset 条，实现分页；不传 / ≤0 时
 * 与旧实现逐字等价（含非正 limit 的 `slice(-limit)` 语义不变 —— 见 §C 守卫用例）。
 * @param {number} [limit]
 * @param {number} [offset]
 * @returns {object[]}
 */
export function listScans(limit = 50, offset = 0) {
  const idx = join(ledgerDir(), 'index.jsonl');
  if (!existsSync(idx)) return [];
  // limit 非正时保持**旧路径**：`rows.slice(-limit)` 对 0/负数的语义反直觉
  // （`slice(-0)` === `slice(0)` ⇒ 全量；`limit=-5` ⇒ 从第 5 条起），
  // 这里不动它，避免悄悄改变调用方看到的结果。
  if (!(Number(limit) > 0)) return fullScanRows(idx, limit);
  const lim = Math.floor(Number(limit));
  const skip = Number.isFinite(Number(offset)) ? Math.max(0, Math.floor(Number(offset))) : 0;
  // 预取 skip+lim 条再切片：与新→旧全量列表 slice(skip, skip+lim) 等价（守卫用例钉住）
  const want = lim + skip;
  // [D231] 只读尾部字节块：旧实现把整个索引（本机实测 5.8MB / 15605 行）读进来
  // 再 split + 逐行 JSON.parse，每次历史列表 API 同步阻塞 30~40ms，且随台账线性恶化。
  // 现按块从尾部读，凑够 want 条即停；块不够就按 TAIL_GROW 扩容，最坏退化为全量读。
  let chunk = TAIL_CHUNK_BYTES;
  for (;;) {
    const { text, atHead } = readTailChunk(idx, chunk);
    const rows = parseTailRows(text, atHead, want);
    if (rows.length >= want || atHead) return skip > 0 ? rows.slice(skip, skip + lim) : rows;
    const next = chunk * TAIL_GROW;
    // 防御：块不再增长（倍率配错 / 数值溢出）时退化全量读 —— 绝不在原地空转
    if (!(next > chunk)) {
      const all = fullScanRows(idx, want);
      return skip > 0 ? all.slice(skip, skip + lim) : all;
    }
    chunk = next;
  }
}

/** [D413] 有效登记条数缓存：按索引文件路径 + size + mtimeMs 失效（台账只追加，换文件/追加都会变） */
let _countCache = { key: '', entries: 0 };

/**
 * [D413] 台账全量有效登记条数（按 scanId 去重；坏行不计入，与 ledgerSummary().entries 同口径）。
 * `GET /api/scans` 的 `total` 需要全量计数，但 D231 之后列表只读尾部 —— 不能为了一个
 * 数字每请求把 5.8MB 索引全量 JSON.parse 一遍，故按文件 stat 缓存结果。
 * 索引缺失 / 不可读返回 0（不抛，监控看到的是 0 而不是接口 500）。
 * @returns {number}
 */
export function countScans() {
  try {
    const idx = join(ledgerDir(), INDEX_FILE);
    if (!existsSync(idx)) return 0;
    const st = statSync(idx);
    const key = `${idx}|${st.size}|${st.mtimeMs}`;
    if (_countCache.key === key) return _countCache.entries;
    const seen = new Set();
    for (const line of readFileSync(idx, 'utf-8').split('\n')) {
      if (!line.trim()) continue;
      try {
        const row = JSON.parse(line);
        const id = String(row?.scanId ?? '');
        if (id) seen.add(id);
      } catch { /* 坏行不计入，与 ledgerSummary 同口径 */ }
    }
    _countCache = { key, entries: seen.size };
    return seen.size;
  } catch {
    return 0;
  }
}

/**
 * [FIX 2026-09-18] 校验 scanId 不得逃出 ledger 根目录。
 * 背景：getScan 的 scanId 直接来自 CLI 参数（`cli.js ledger show <scanId>`），完全用户可控；
 * recordScan 的 scanId 来自报告。二者都会拼进路径，`../x` 可越界读写（实测 recordScan 能
 * 在 ledger 目录之外建目录）。此处收敛为「单层目录名」语义：拒绝分隔符、`..`、绝对路径。
 * @param {unknown} scanId
 * @returns {string} 安全的单层目录名
 * @throws {Error} 非法 scanId
 */
function safeScanId(scanId) {
  const s = String(scanId ?? '');
  if (!s || s === '.' || s === '..' || /[\\/]/.test(s) || path_isAbsolute(s) || s.includes('\0')) {
    throw new AppError(ErrorCode.SCAN_ID_INVALID, `scanLedger: 非法 scanId（不得包含路径分隔符或 ..）：${s.slice(0, 80)}`);
  }
  return s;
}

/**
 * 台账检索：读取单次扫描的 meta + 文件清单。
 * [FIX 2026-09-18] files 统一使用 `/` 分隔（此前用 join 产出平台分隔符，Windows 下为
 * `poc\poc-1-1-p1.txt`，与 recordScan 写入 meta.files 的 `poc/poc-1-1-p1.txt` 口径不一致，
 * 导致消费方按 `startsWith('poc/')` 过滤时恒为空）。
 */
export function getScan(scanId) {
  const id = safeScanId(scanId);
  const dir = join(ledgerDir(), id);
  const metaPath = join(dir, 'meta.json');
  if (!existsSync(metaPath)) return null;
  let meta;
  try {
    meta = JSON.parse(readFileSync(metaPath, 'utf-8'));
  } catch (e) {
    // [D386] 损坏的 meta.json 按「不可读」处理，不让单个坏目录把列表/详情接口打成 500
    consoleWarn(`台账 meta.json 解析失败（${id}）：${e?.message ?? e}`);
    return null;
  }
  if (!meta || typeof meta !== 'object') return null;
  const files = [];
  (function walk(d) {
    for (const ent of readdirSync(d, { withFileTypes: true })) {
      const p = join(d, ent.name);
      // withFileTypes 直接给出类型，不再靠 readdirSync 抛 ENOTDIR 反推（对符号链接/权限
      // 异常更稳）。符号链接按目录处理会跟随，故先判 isDirectory 再判 isSymbolicLink。
      if (ent.isDirectory()) walk(p);
      else if (ent.isSymbolicLink() && isDirEntry(p)) walk(p);
      else files.push(relPosix(dir, p));
    }
  })(dir);
  return { meta, dir, files };
}

/** 相对根目录的 POSIX 风格相对路径（统一 `/`，跨平台一致） */
function relPosix(root, p) {
  return p.slice(root.length + 1).split(/[\\/]/).join('/');
}

/** 路径是否为绝对路径（避免直接依赖 path.isAbsolute 的平台歧义） */
function path_isAbsolute(p) {
  return /^([a-zA-Z]:[\\/]|[\\/])/.test(p);
}

/** 判定符号链接目标是否为目录（仅符号链接分支使用） */
function isDirEntry(p) {
  try {
    return readdirSync(p) !== undefined;
  } catch {
    return false;
  }
}

/**
 * 读取台账里的完整报告（report.json）。
 *
 * 为什么需要：台账早就存在（CLI / 一键扫描都写），而 **REST/Web 侧完全没接** ——
 * 引擎的扫描上下文在完成后 30s 就被回收（ScanManager._retire），于是
 * `GET /api/scan/:id/report` 在真实交付里迟早会变成"扫描不存在或已结束"：
 * 使用者刷新页面、换台机器、或者只是隔夜再点开那条 finding，数据就没了
 * （History 页当时显示的是浏览器 localStorage，不是服务端）。
 * 本函数就是那条回退读取路径：读不到返回 null，不抛错——回退是增强，不是主链路。
 * @param {string} scanId
 * @returns {object|null} 台账中保存的报告（recordScan 落盘时已是 attachPoc 之后的形态）
 */
export function readReport(scanId) {
  let id;
  try {
    id = safeScanId(scanId);
  } catch {
    return null; // 非法 id 与"没这条记录"同形：调用方按未找到处理，不额外暴露判据
  }
  const p = join(ledgerDir(), id, 'report.json');
  if (!existsSync(p)) return null;
  try {
    const parsed = JSON.parse(readFileSync(p, 'utf-8'));
    return parsed && typeof parsed === 'object' ? parsed : null;
  } catch (e) {
    consoleWarn(`台账 report.json 解析失败（${id}）：${e.message}`);
    return null;
  }
}

// ============================================================================
// 台账保留策略（retention）—— 2026-09-29
//
// 背景：每次 recordScan 都追加一行 index.jsonl 并落一整个目录（meta/report/html/md/poc），
// 长期跑的实例只会单调增长，无上限也无淘汰（TODO「接口靶场遗留项」第 5 条）。
//
// 三条设计取舍：
//   ① **默认关闭**：删用户扫描产物是有损操作，不能因为升了个版本就静默清历史。
//      只有显式设 SCAN_LEDGER_MAX / SCAN_LEDGER_MAX_DAYS 才淘汰，未设 ⇒ 零行为变化。
//   ② **目录与索引必须同批消失**：只删目录不删索引 ⇒ 列表里还在、点开 404；
//      只删索引不删目录 ⇒ 磁盘不释放。二者在同一次 prune 内成对处理。
//   ③ **先原子重写索引、再删目录**：顺序刻意倒过来（看似该先删数据再记账）。
//      理由看失败模式——
//        先删目录：目录删成功而索引重写失败 ⇒ 列表里有、读不到 ⇒ **半份数据**（最坏）。
//        先写索引：索引已收敛而目录删除失败 ⇒ 磁盘泄漏 + 一条孤儿目录 ⇒ 列表干净、可重试。
//      宁可泄漏也不能出现"不知道是不是删了一半"的状态。
// ============================================================================

/** 把 env 值解析成正整数；空/非法/负数一律 0（= 该维度不限制） */
function positiveInt(v) {
  const n = Number.parseInt(String(v ?? '').trim(), 10);
  return Number.isFinite(n) && n > 0 ? n : 0;
}

/**
 * 当前生效的保留策略（环境变量驱动）。
 * @returns {{max:number, maxDays:number}} 0 = 不限制
 */
export function retentionPolicy() {
  return {
    max: positiveInt(process.env.SCAN_LEDGER_MAX),
    maxDays: positiveInt(process.env.SCAN_LEDGER_MAX_DAYS),
  };
}

/**
 * 台账记录的可排序时间戳（毫秒）。取不到时间字段 ⇒ -Infinity（视作最老，最优先被淘汰）。
 * ⚠️ 不能兜底成 Date.now()/0：前者会让它永远最新（永远不淘汰 = 泄漏），
 *    后者会让"没时间戳的新条目"被误杀。取负无穷的代价只是它排在最前被清 —— 缺时间戳者先走。
 * @param {object} row 索引行
 * @returns {number}
 */
function entryTs(row) {
  const raw = row?.finishedAt ?? row?.recordedAt ?? row?.startedAt;
  const t = Date.parse(String(raw ?? ''));
  return Number.isFinite(t) ? t : -Infinity;
}

/**
 * 按保留策略淘汰台账条目：删目录 + 从索引移除（成对）。
 * @param {{dir?:string, policy?:{max?:number,maxDays?:number}, now?:number}} [opts]
 * @returns {{removed:number, kept:number, removedIds:string[], keptIds:string[], failed:Array<{id:string,error:string}>, skipped:boolean, reason:string}}
 */
/**
 * 解析台账索引：有效行按 scanId 去重（同 scanId 保留最后一次登记），坏行原样保留
 * （不参与判定，由调用方重写索引时回写）。[D344] 自 pruneLedger 拆出：按「解析索引」
 * 与「执行淘汰策略」分职责——pruneLedger 在复杂度棘轮基线上只许持平或变浅。
 * @param {string} idxPath 索引文件路径
 * @returns {{rows: Array<Record<string, unknown>>, others: string[], hasDuplicate: boolean}}
 */
function parseLedgerIndex(idxPath) {
  const rawLines = readFileSync(idxPath, 'utf-8').split('\n');
  const byId = new Map();
  const order = [];
  const others = [];
  let rowCount = 0; // 有效 JSON 行数（去重前）—— 与去重后行数对比得出「是否有重复登记」
  for (const line of rawLines) {
    if (!line.trim()) continue; // 空行不回写
    let row = null;
    try {
      row = JSON.parse(line);
    } catch {
      others.push(line);
      continue;
    }
    if (!row || typeof row !== 'object') { others.push(line); continue; }
    const id = String(row.scanId ?? '');
    if (!id) { others.push(line); continue; }
    rowCount += 1;
    if (byId.has(id)) byId.set(id, row); // 后写的更新 ⇒ 保留最后一次登记
    else { byId.set(id, row); order.push(id); }
  }
  const rows = order.map((id) => byId.get(id));
  return { rows, others, hasDuplicate: rowCount > rows.length };
}

export function pruneLedger(opts = {}) {
  /** @type {{removed:number, kept:number, removedIds:string[], keptIds:string[], failed:Array<{id:string,error:string}>, skipped:boolean, reason:string, dryRun?:boolean, dryRunIds?:string[]}} */
  const res = { removed: 0, kept: 0, removedIds: [], keptIds: [], failed: [], skipped: false, reason: '' };
  const dir = opts.dir || ledgerDir();
  const policy = opts.policy || retentionPolicy();
  const max = positiveInt(policy?.max);
  const maxDays = positiveInt(policy?.maxDays);

  if (!max && !maxDays) {
    res.skipped = true;
    res.reason = 'no-limit'; // 未配策略 = 不淘汰
    return res;
  }
  const idxPath = join(dir, 'index.jsonl');
  if (!existsSync(idxPath)) {
    res.skipped = true;
    res.reason = 'no-index';
    return res;
  }

  // 解析索引（去重 + 坏行保留，见 parseLedgerIndex）。顺带修掉"重复登记"——
  // recordScan 是 appendFileSync，同一 scanId 再记一次会多一行，重写是唯一能收敛它的时机。
  const { rows, others, hasDuplicate } = parseLedgerIndex(idxPath);

  const keep = new Set(rows.map((r) => String(r.scanId)));
  // ① 天数维度：早于 cutoff 的直接出局
  if (maxDays) {
    const nowMs = Number.isFinite(opts.now) ? Number(opts.now) : Date.now();
    const cutoff = nowMs - maxDays * 86400000;
    for (const r of rows) {
      if (entryTs(r) < cutoff) keep.delete(String(r.scanId));
    }
  }
  // ② 条数维度：天数筛剩下的里按时间降序只留最新 max 条
  if (max && keep.size > max) {
    const survivors = rows
      .filter((r) => keep.has(String(r.scanId)))
      .sort((a, b) => entryTs(b) - entryTs(a));
    for (const r of survivors.slice(max)) keep.delete(String(r.scanId));
  }

  const keepLines = rows.filter((r) => keep.has(String(r.scanId))).map((r) => JSON.stringify(r));
  const dropIds = rows.map((r) => String(r.scanId)).filter((id) => !keep.has(id));
  // ⚠️ 早退条件不能只看 dropIds：重复登记的行只能靠"重写索引"收敛，
  //    此时一条都不用删、却必须重写。少了 `hasDuplicate` 这一项，索引里的重复项永远去不掉。
  if (!dropIds.length && !hasDuplicate) {
    res.kept = keep.size;
    res.keptIds = [...keep];
    res.reason = 'nothing-to-drop';
    // [D344] dry-run 也走这条早退：形状与下方 dry-run 分支一致（调用方不用特判）。
    if (opts.dryRun) { res.dryRun = true; res.dryRunIds = []; }
    return res;
  }

  // [D344] --dry-run：只算不删——在原子重写**之前**返回，索引与目录零写入。
  // 预览与真实删除走同一段 keep/drop 计算（同源），不会出现「预览一套、实删另一套」。
  if (opts.dryRun) {
    res.dryRun = true;
    res.dryRunIds = dropIds;
    res.kept = keep.size;
    res.keptIds = [...keep];
    res.reason = dropIds.length ? 'dry-run' : 'nothing-to-drop';
    return res;
  }

  // ③ 先备份再原子替换索引（rename 失败 ⇒ 索引保持原样，一个目录都不删）
  try {
    rewriteIndexWithBackup(dir, [...others, ...keepLines].map((l) => `${l}\n`).join(''));
  } catch (e) {
    res.skipped = true;
    res.reason = `rewrite-index-failed: ${e?.message ?? e}`;
    res.kept = keep.size;
    consoleWarn(`台账索引重写失败，本次未删除任何历史目录（${res.reason}）`);
    return res;
  }

  // ④ 再删目录：单条失败不算失败（记进 failed 供运维追），不影响其余条目
  for (const id of dropIds) {
    try {
      rmSync(join(dir, safeScanId(id)), { recursive: true, force: true });
      res.removed += 1;
      res.removedIds.push(id);
    } catch (e) {
      res.failed.push({ id, error: String(e?.message ?? e) });
    }
  }
  res.kept = keep.size;
  res.keptIds = [...keep];
  return res;
}

/**
 * 取 vulns 里的最高风险等级。
 * 只认四档规范值 —— 未知/缺字段一律跳过（返回 null），不猜也不兜底：
 * 前端 `t('risk.' + lower)` 拿到规范外的值会渲染出 i18n key 原文，比显示"—"更难看。
 * @param {Array<{riskLevel?:string}>} vulns
 * @returns {string|null}
 */
const RISK_ORDER = ['Low', 'Medium', 'High', 'Critical'];
export function highestRisk(vulns) {
  let best = null;
  for (const v of vulns || []) {
    const r = v?.riskLevel;
    if (!r || !RISK_ORDER.includes(r)) continue;
    if (best === null || RISK_ORDER.indexOf(r) > RISK_ORDER.indexOf(best)) best = r;
  }
  return best;
}

/** 台账根目录（响应里如实标注数据落在哪，便于归档与取证） */
export function ledgerRoot() {
  return ledgerDir();
}

/**
 * [D344] 台账概况（/api/health 消费）：**只含计数**，不含绝对路径 —— healthRoutes 的
 * 字段口径（历史上 /sqlmap/status 因回显脚本绝对路径被列为信息泄露 P2-6，同一个坑
 * 不在公开只读端点上重踩一次）。entries 按 scanId 去重，与 listScans / pruneLedger
 * 的判定同口径（坏行不计入）；索引缺失或不可读时 entries=null——台账异常不该把
 * health 端点拖成 500，监控看到的应是「台账不可读」而不是「服务不可用」。
 * @returns {{entries: number|null, retention: {max: number|null, maxDays: number|null}}}
 */
export function ledgerSummary() {
  const policy = retentionPolicy();
  /**
   * @type {{entries: number|null, retention: {max: number|null, maxDays: number|null},
   *   integrity: {badLines: number, tornTail: boolean, duplicateLines: number, backupPresent: boolean}}}
   */
  const out = {
    entries: null,
    retention: { max: policy.max ?? null, maxDays: policy.maxDays ?? null },
    integrity: { badLines: 0, tornTail: false, duplicateLines: 0, backupPresent: false },
  };
  try {
    const dir = ledgerDir();
    const idxPath = join(dir, INDEX_FILE);
    out.integrity.backupPresent = existsSync(join(dir, INDEX_BACKUP));
    if (!existsSync(idxPath)) return out;
    const raw = readFileSync(idxPath, 'utf-8');
    out.integrity.tornTail = raw.length > 0 && !raw.endsWith('\n');
    const seen = new Set();
    let validLines = 0;
    let badLines = 0;
    for (const line of raw.split('\n')) {
      if (!line.trim()) continue;
      try {
        const row = JSON.parse(line);
        const id = String(row?.scanId ?? '');
        if (id) { seen.add(id); validLines += 1; } else { badLines += 1; }
      } catch { badLines += 1; /* 坏行不计入，与 prune 同口径 */ }
    }
    out.entries = seen.size;
    out.integrity.badLines = badLines;
    out.integrity.duplicateLines = Math.max(0, validLines - seen.size);
  } catch { /* 读不了就如实回 null，不抛 */ }
  return out;
}

function consoleWarn(msg) {
  try {
    console.warn(`[scanLedger] ${msg}`);
  } catch {
    /* 无控制台（打包进 sidecar）时忽略 */
  }
}

export default { recordScan, listScans, countScans, getScan, readReport, ledgerRoot, ledgerSummary, pruneLedger, retentionPolicy, highestRisk };
