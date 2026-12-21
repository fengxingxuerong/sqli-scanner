// ============================================================================
// engine/sqlmapResultParser.js —— [D426] sqlmap 枚举/拖库输出结构化
//
// 背景：D425 已把 sqlmap 全量参数接通，但 --dbs/--tables/--columns/--dump
//   的结果只存在于原始日志里，报告不能按库/表/字段/行展示，前端提取数据 Tab
//   对 sqlmap 恒为空。
//
// 口径：
//   · 流式按行解析 sqlmap 控制台块（Database/Table/[N tables]/[N columns]/[N entries]
//     + ASCII 网格），只保存结构化结果；原始日志仍按原上限独立保留。
//   · 行数/单元格有上限（默认 200 行/表、1000 字符/格），完整数据以 sqlmap 自己
//     写出的 SQLite 产物为准（--dump-format=SQLITE，由桥接层按需自动补）。
//   · 本模块只做纯解析 + Markdown/HTML 片段渲染，不碰磁盘、不启动进程。
// ============================================================================

const MAX_ROWS_PER_TABLE = 200;
const MAX_CELL_CHARS = 1000;
const MAX_TABLES = 2000;
const MAX_COLUMNS = 4000;
const GRID_BORDER = /^\+[-+]+\+$/;

/** @param {unknown} v @returns {string} */
function clean(v) {
  return String(v ?? '').trim();
}

/** 数据库/表名归一：sqlmap 对 SQLite 等输出 `<current>`，保留原文不猜真实库名。 */
function normDb(v) {
  return clean(v) || '<current>';
}

/** 去掉首尾引号（sqlmap 的 current user/database 行形如 `'root'@'localhost'` 或 `'db'`）。 */
function stripQuotes(s) {
  return clean(s).replace(/^'(.*)'$/, '$1').trim();
}

/** @param {string} line @returns {string[]|null} */
function parseGridRow(line) {
  const m = /^\|(.*)\|$/.exec(line.trim());
  if (!m) return null;
  return m[1].split('|').map((cell) => cell.trim());
}

/** @param {string} value @returns {string} */
function clampCell(value) {
  const s = String(value ?? '');
  return s.length > MAX_CELL_CHARS ? `${s.slice(0, MAX_CELL_CHARS)}…` : s;
}

/** 初始化空结构化结果。 @returns {any} */
function emptyResult() {
  return {
    info: { dbms: null, currentDb: null, currentUser: null, hostname: null, isDba: null },
    databases: [],
    tables: [],
    columns: [],
    dumps: [],
    artifacts: [],
    counts: { databases: 0, tables: 0, columns: 0, dumpTables: 0, dumpRows: 0 },
  };
}

/** 解析一行非网格行：元信息 / 块头 / 制品提示；返回是否命中。 */
function feedMetaLine(st, line, block, artifactSink) {
  let m = line.match(/^back-end DBMS:\s*(.+)$/i);
  if (m) { st.info.dbms = clean(m[1]); return true; }
  m = line.match(/^current database:\s*(.+)$/i);
  if (m) { st.info.currentDb = stripQuotes(m[1]); return true; }
  m = line.match(/^current user:\s*(.+)$/i);
  if (m) { st.info.currentUser = stripQuotes(m[1]); return true; }
  m = line.match(/^hostname:\s*(.+)$/i);
  if (m) { st.info.hostname = stripQuotes(m[1]); return true; }
  m = line.match(/^current user is DBA:\s*(True|False)/i);
  if (m) { st.info.isDba = m[1].toLowerCase() === 'true'; return true; }

  m = line.match(/^Database:\s*(.+)$/);
  if (m) {
    block.db = normDb(m[1]);
    block.table = null;
    block.mode = null;
    block.expected = 0;
    block.gridHeader = null;
    block.gridSeenRows = 0;
    return true;
  }
  m = line.match(/^Table:\s*(.+)$/);
  if (m) {
    block.table = clean(m[1]);
    block.mode = null;
    block.gridHeader = null;
    block.gridSeenRows = 0;
    return true;
  }

  m = line.match(/^\[(\d+)\s+(tables?|columns?|entries?)\]$/i);
  if (m) {
    const unit = m[2].toLowerCase();
    block.mode = unit.startsWith('table') ? 'tables' : unit.startsWith('column') ? 'columns' : 'dump';
    block.expected = Number(m[1]) || 0;
    block.gridHeader = null;
    block.gridSeenRows = 0;
    return true;
  }

  m = line.match(/table '([^']+)\.([^']+)' dumped to SQLITE database '(.+?)'/i);
  if (m) {
    const file = clean(m[3]).split(/[\\/]/).pop() || '';
    if (file) artifactSink(file, normDb(m[1]), clean(m[2]));
    return true;
  }
  return false;
}

/** 把一次完整网格块归入当前块（tables 单列 / columns 表头+体 / dump 表头+体）。 */
function commitGrid(st, block, seen, rawLines, rowCap) {
  const rows = rawLines.map(parseGridRow).filter(Boolean);
  if (!rows.length) return;
  if (block.mode === 'tables') {
    for (const row of rows) {
      const name = row[0];
      if (name) addTable(st, seen, block.db || '<current>', name);
    }
    block.mode = null;
    return;
  }
  if (!block.gridHeader) {
    block.gridHeader = rows[0];
    return;
  }
  if (block.mode === 'columns') {
    for (const row of rows) {
      const name = row[0];
      if (name) addColumn(st, seen, block.db || '<current>', block.table || '<unknown>', name, row[1] || null);
    }
    block.mode = null;
    return;
  }
  if (block.mode === 'dump') fillDump(st, block, rows, rowCap);
}

function addTable(st, seen, database, name) {
  if (st.tables.length >= MAX_TABLES || seen.tables.has(`${database}\0${name}`)) return;
  seen.tables.add(`${database}\0${name}`);
  st.tables.push({ database, name });
}

function addColumn(st, seen, database, table, name, type) {
  const key = `${database}\0${table}\0${name}`;
  if (st.columns.length >= MAX_COLUMNS || seen.columns.has(key)) return;
  seen.columns.add(key);
  st.columns.push({ database, table, name, type });
}

function ensureDump(st, block) {
  const database = block.db || '<current>';
  const table = block.table || '<unknown>';
  const key = `${database}\0${table}`;
  let entry = st.dumps.find((d) => `${d.database}\0${d.table}` === key);
  if (!entry) {
    entry = { database, table, columns: [], rows: [], rowCount: 0, truncated: false };
    st.dumps.push(entry);
  }
  return entry;
}

function fillDump(st, block, rows, rowCap) {
  const entry = ensureDump(st, block);
  if (!entry.columns.length) entry.columns = block.gridHeader.map(clampCell);
  for (const row of rows) {
    block.gridSeenRows += 1;
    if (entry.rows.length >= rowCap) continue;
    const obj = {};
    for (let i = 0; i < entry.columns.length; i++) obj[entry.columns[i]] = clampCell(row[i] ?? '');
    entry.rows.push(obj);
  }
  entry.rowCount = Math.max(block.expected, block.gridSeenRows);
  entry.truncated = entry.rows.length < entry.rowCount;
  block.mode = null;
}

/** 记录 SQLite 产物线索（同名文件只保留一份，并累加从日志看到的表名）。 */
function recordArtifact(st, seen, file, database, table) {
  let a = st.artifacts.find((x) => x.file === file);
  if (!a) {
    a = { file, database, tables: [] };
    st.artifacts.push(a);
    seen.artifacts.add(file);
  }
  if (table && !a.tables.includes(table)) a.tables.push(table);
}

/** 数据库列表块的一行 `[*] name`；返回 true 表示该行已被消费（含列表异常中断）。 */
function consumeDatabaseLine(st, seen, state, s) {
  if (state.remaining <= 0) return false;
  const dm = s.match(/^\[\*\]\s+(.+)$/);
  if (!dm) { state.remaining = 0; return false; }
  const name = clean(dm[1]);
  if (name && !seen.databases.has(name)) { seen.databases.add(name); st.databases.push(name); }
  state.remaining -= 1;
  return true;
}

/** 跨行的数据库列表在 feed 里共享计数；用对象承载便于 helper 原地更新。 */
function databaseListState() {
  return { remaining: 0 };
}

class SqlmapResultCollector {
  constructor(opts = {}) {
    this.rowCap = Number.isInteger(opts.rowCap) && opts.rowCap > 0 ? opts.rowCap : MAX_ROWS_PER_TABLE;
    this.st = emptyResult();
    this.seen = { tables: new Set(), columns: new Set(), artifacts: new Set(), databases: new Set() };
    this.block = { db: null, table: null, mode: null, expected: 0, gridHeader: null, gridSeenRows: 0 };
    this.dbList = databaseListState();
    this.grid = null;
  }

  _finishGrid() {
    if (!this.grid) return;
    const rawLines = this.grid;
    this.grid = null;
    if (this.block.mode) commitGrid(this.st, this.block, this.seen, rawLines, this.rowCap);
  }

  _onBorder() {
    if (this.grid) {
      this._finishGrid();
      // columns/dump 的网格是「边框-表头-边框-数据行-边框」：表头网格闭合后
      // mode 仍在且 gridHeader 已就位 ⇒ 立刻重开网格接住数据行；tables/数据体收尾后 mode 已清空
      if (this.block.mode && this.block.gridHeader) this.grid = [];
    } else if (this.block.mode) {
      this.grid = [];
    }
  }

  feed(rawLine) {
    const s = String(rawLine ?? '').trimEnd();
    if (!s) return;
    if (consumeDatabaseLine(this.st, this.seen, this.dbList, s)) return;
    const dm = s.match(/available databases \[(\d+)\]:$/i);
    if (dm) { this.dbList.remaining = Number(dm[1]) || 0; return; }
    if (GRID_BORDER.test(s.trim())) { this._onBorder(); return; }
    if (this.grid) { this.grid.push(s); return; }
    feedMetaLine(this.st, s, this.block, (file, db, table) => recordArtifact(this.st, this.seen, file, db, table));
  }

  finish() { this._finishGrid(); }

  snapshot() {
    const st = this.st;
    const dumpsRows = st.dumps.reduce((n, d) => n + d.rows.length, 0);
    return {
      info: { ...st.info },
      databases: [...st.databases],
      tables: st.tables.map((t) => ({ ...t })),
      columns: st.columns.map((c) => ({ ...c })),
      dumps: st.dumps.map((d) => ({ ...d, columns: [...d.columns], rows: d.rows.map((r) => ({ ...r })) })),
      artifacts: st.artifacts.map((a) => ({ ...a, tables: [...a.tables] })),
      counts: {
        databases: st.databases.length,
        tables: st.tables.length,
        columns: st.columns.length,
        dumpTables: st.dumps.length,
        dumpRows: dumpsRows,
      },
    };
  }
}

/**
 * 流式收集 sqlmap 枚举/拖库输出。[D426]
 * @param {{rowCap?: number}} [opts]
 */
export function createSqlmapResultCollector(opts = {}) {
  return new SqlmapResultCollector(opts);
}

/**
 * 一次性解析整份日志（测试 / 旧报告补解析用）。
 * @param {Array<string|{text?: string}>} logs
 * @param {{rowCap?: number}} [opts]
 */
export function parseSqlmapStructured(logs, opts = {}) {
  const c = createSqlmapResultCollector(opts);
  for (const l of Array.isArray(logs) ? logs : []) {
    c.feed(typeof l === 'string' ? l : l?.text ?? '');
  }
  c.finish();
  return c.snapshot();
}

/** 结构化结果是否有可展示内容。 */
export function hasSqlmapStructured(result) {
  if (!result || typeof result !== 'object') return false;
  const nonEmpty = (v) => Array.isArray(v) && v.length > 0;
  if (['databases', 'tables', 'columns', 'dumps', 'artifacts'].some((k) => nonEmpty(result[k]))) return true;
  const info = result.info || {};
  const hasDba = info.isDba !== null && info.isDba !== undefined;
  return Boolean(info.dbms || info.currentDb || info.currentUser || info.hostname || hasDba);
}

/** @param {unknown} s */
function mdCell(s) {
  return String(s ?? '').replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}

function mdTable(headers, rows) {
  const out = ['| ' + headers.map(mdCell).join(' | ') + ' |', '|' + headers.map(() => '---').join('|') + '|'];
  for (const r of rows) out.push('| ' + r.map(mdCell).join(' | ') + ' |');
  return out;
}

function mdInfoLines(result) {
  const lines = [];
  const info = result?.info || {};
  if (info.dbms) lines.push(`- 数据库类型：${info.dbms}`);
  if (info.currentDb) lines.push(`- 当前库：${info.currentDb}`);
  if (info.currentUser) lines.push(`- 当前用户：${info.currentUser}`);
  if (info.hostname) lines.push(`- 主机名：${info.hostname}`);
  if (info.isDba !== null && info.isDba !== undefined) lines.push(`- DBA 权限：${info.isDba ? '是' : '否'}`);
  if (result?.databases?.length) lines.push(`- 数据库：${result.databases.join('、')}`);
  return lines;
}

function mdListSection(title, headers, rows) {
  if (!rows?.length) return [];
  return ['', `### ${title}`, ...mdTable(headers, rows)];
}

function mdDumpLines(dumps) {
  const lines = [];
  for (const d of Array.isArray(dumps) ? dumps : []) {
    lines.push('', `### 拖库数据：${d.database}.${d.table}`);
    lines.push(`- 共 ${d.rowCount} 行，报告内展示 ${d.rows.length} 行${d.truncated ? '（超出展示上限，完整数据见 SQLite 文件）' : ''}`);
    if (d.columns.length) lines.push('', ...mdTable(d.columns, d.rows.map((r) => d.columns.map((c) => r[c] ?? ''))));
  }
  return lines;
}

function mdArtifactLines(artifacts) {
  if (!artifacts.length) return [];
  return ['', '### SQLite 导出文件', ...artifacts.map((a) => `- ${a.name}（${a.size} 字节，SQLite）`)];
}

/**
 * 结构化结果 → Markdown 片段（追加到 sqlmap markdown 报告正文）。
 * @param {any} report
 * @returns {string[]}
 */
export function sqlmapStructuredMarkdown(report) {
  const result = report?.result;
  const artifacts = Array.isArray(report?.artifacts) ? report.artifacts : [];
  if (!hasSqlmapStructured(result) && !artifacts.length) return [];
  const lines = ['', '## 提取结果', ...mdInfoLines(result)];
  lines.push(
    ...mdListSection('表清单', ['数据库', '表'], result?.tables?.map((t) => [t.database, t.name])),
    ...mdListSection('表结构', ['数据库', '表', '列', '类型'],
      result?.columns?.map((c) => [c.database, c.table, c.name, c.type || '-'])),
    ...mdDumpLines(result?.dumps),
    ...mdArtifactLines(artifacts),
  );
  return lines;
}

/** @param {unknown} s */
function htmlEsc(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

function htmlTable(headers, rows) {
  const th = headers.map((h) => `<th>${htmlEsc(h)}</th>`).join('');
  const trs = rows.map((r) => `<tr>${r.map((c) => `<td>${htmlEsc(c)}</td>`).join('')}</tr>`).join('');
  return `<table><thead><tr>${th}</tr></thead><tbody>${trs}</tbody></table>`;
}

/**
 * 结构化结果 → HTML 片段（插入 sqlmap HTML 报告的卡片区与日志区之间）。
 * @param {any} report
 * @returns {string}
 */
export function sqlmapStructuredHtml(report) {
  const result = report?.result;
  const artifacts = Array.isArray(report?.artifacts) ? report.artifacts : [];
  if (!hasSqlmapStructured(result) && !artifacts.length) return '';
  const parts = ['<section class="result"><h2>提取结果</h2>'];
  const info = result?.info || {};
  const kv = [
    ['数据库类型', info.dbms], ['当前库', info.currentDb], ['当前用户', info.currentUser],
    ['主机名', info.hostname], ['DBA 权限', info.isDba === null || info.isDba === undefined ? '' : (info.isDba ? '是' : '否')],
  ].filter(([, v]) => typeof v === 'string' && v);
  if (kv.length) parts.push(`<p class="meta">${kv.map(([k, v]) => `${htmlEsc(k)}：${htmlEsc(v)}`).join(' · ')}</p>`);
  if (result?.databases?.length) parts.push(`<p class="meta">数据库：${htmlEsc(result.databases.join('、'))}</p>`);
  if (result?.tables?.length) {
    parts.push('<h3>表清单</h3>', htmlTable(['数据库', '表'], result.tables.map((t) => [t.database, t.name])));
  }
  if (result?.columns?.length) {
    parts.push('<h3>表结构</h3>', htmlTable(
      ['数据库', '表', '列', '类型'],
      result.columns.map((c) => [c.database, c.table, c.name, c.type || '-'])
    ));
  }
  for (const d of result?.dumps || []) {
    parts.push(`<h3>拖库数据：${htmlEsc(d.database)}.${htmlEsc(d.table)}</h3>`);
    parts.push(`<p class="meta">共 ${htmlEsc(d.rowCount)} 行，报告内展示 ${htmlEsc(d.rows.length)} 行${d.truncated ? '（超出展示上限，完整数据见 SQLite 文件）' : ''}</p>`);
    if (d.columns.length) parts.push(htmlTable(d.columns, d.rows.map((r) => d.columns.map((c) => r[c] ?? ''))));
  }
  if (artifacts.length) {
    parts.push('<h3>SQLite 导出文件</h3><ul>');
    for (const a of artifacts) parts.push(`<li>${htmlEsc(a.name)}（${htmlEsc(a.size)} 字节，SQLite）</li>`);
    parts.push('</ul>');
  }
  parts.push('</section>');
  return parts.join('\n');
}