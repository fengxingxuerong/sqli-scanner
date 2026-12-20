// ============================================================================
// services/sqlmapAiReport.js —— [D412] sqlmap 报告 → ReportAI 可消费的报告结构
//
// 背景：报告页的「AI 分析」按钮对所有报告都显示，但 POST /api/scan/:id/report/ai
//   只认 ScanManager 内存 + 台账（scanLedger）里的内置引擎报告；sqlmap 报告两处都
//   查不到 ⇒ 恒 404「扫描任务不存在」（D409 边界里记着的那条）。
//
// ReportAI 的 prompt / 边界事实族读的是内置引擎 report.json 形状（target / dbms /
// points / vulns / summary.verdict / validity）。这里做**不虚增**的纯映射：
//   · dbms 只从 sqlmap 日志的 "back-end DBMS: ..." 行推断；识别不出就是 null（不猜）
//   · 每条 sqlmap 命中 → 一条 vuln：technique/原始 Payload 原样带入；riskLevel 按
//     D411 口径固定 High（sqlmap 无分级，命中即按高危门禁）；没有引擎 trace
//     （summarizeTrace → null），prompt 会要求模型「判据缺失就写需人工确认」；
//     cvss 不填（prompt 会写「引擎未评分」，禁止模型编造分）
//   · verdict 沿用内置引擎词表：有命中 vulnerability_detected；0 命中且正常结束
//     no_vulnerability_detected；未正常结束（error/killed）inconclusive（≠ 未检出）
//   · [D421] location 按 sqlmap 摘要块位置词（GET/POST/COOKIE/HEADER）映射，不再固定 url；
//     每条命中的 Title 首条带入 title 字段（旧报告无此字段则为空串）
// ============================================================================

// sqlmap 官方 "back-end DBMS: ..." 行 → DBMS 分类（口径对齐前端 src/shared/sqlmapReport.ts 的
// inferDbms：只认这一行，识别不出保持 null）。键 = 小写子串，值 = 规范 DBMS 名；
// DB2 / H2 短词另放整词表，避免「h2」误命中其它词里的片段（对齐前端 /\bh2\b/）。
/** @type {Record<string, string>} */
const DBMS_SUBSTR = {
  'microsoft sql server': 'SQL Server',
  mssql: 'SQL Server',
  postgresql: 'PostgreSQL',
  sqlite: 'SQLite',
  oracle: 'Oracle',
  mysql: 'MySQL',
  mariadb: 'MySQL',
  tidb: 'TiDB',
  dm8: 'DM8',
  dameng: 'DM8',
  clickhouse: 'ClickHouse',
  sybase: 'Sybase',
  firebird: 'Firebird',
  informix: 'Informix',
};
/** @type {Record<string, string>} */
const DBMS_WORD = { db2: 'DB2', h2: 'H2' };

/** @param {unknown} v @returns {object} 非对象一律当空对象（不让畸形报告把映射打崩） */
function asObj(v) {
  return v && typeof v === 'object' ? /** @type {object} */ (v) : {};
}

/** @param {unknown} v @returns {Array<any>} 非数组一律当空数组 */
function asArray(v) {
  return Array.isArray(v) ? v : [];
}

/** @param {unknown} v @returns {string} 非空字符串，否则空串 */
function nonEmptyStr(v) {
  return typeof v === 'string' && v ? v : '';
}

/**
 * 从 sqlmap 日志里推断后端 DBMS（只看 "back-end DBMS: ..." 一行）；识别不出返回 null。
 * @param {Array<{text?: string}>} logs
 * @returns {string|null}
 */
export function inferSqlmapDbms(logs) {
  for (const l of asArray(logs)) {
    const m = String(l?.text || '').match(/back-end DBMS:\s*(.+)/i);
    if (!m) continue;
    const s = m[1].toLowerCase();
    for (const [hint, name] of Object.entries(DBMS_SUBSTR)) if (s.includes(hint)) return name;
    for (const [word, name] of Object.entries(DBMS_WORD)) if (new RegExp(`\\b${word}\\b`).test(s)) return name;
  }
  return null;
}

/**
 * [D421] sqlmap 位置词（GET/POST/COOKIE/(custom) HEADER…）→ 注入点位置；缺失/未知回退 url。
 * 与 engine/sqlmapBridge.js 的 mapSqlmapLocation 及前端 sqlmapReport.ts 同口径。
 * @param {unknown} raw
 * @returns {'url'|'body'|'cookie'|'header'}
 */
function pointLocation(raw) {
  const s = String(raw || '').toLowerCase();
  if (s.includes('cookie')) return 'cookie';
  if (s.includes('header')) return 'header';
  if (s.includes('post') || s.includes('put') || s.includes('patch')) return 'body';
  return 'url';
}

/**
 * 按参数去重构造注入点列表（同一参数多种技术只算一个注入点，与前端 wrapSqlmapReport 同口径）。
 * @param {Array<{param?: string, location?: string|null}>} rawVulns
 * @returns {Array<{id: string, location: string, param: string, originalValue: string, confirmed: boolean}>}
 */
function buildPoints(rawVulns) {
  const seen = new Set();
  const points = [];
  for (const v of rawVulns) {
    const param = nonEmptyStr(v?.param);
    if (!param || seen.has(param)) continue;
    seen.add(param);
    points.push({
      id: `sqlmap-point-${points.length + 1}`,
      location: pointLocation(v?.location),
      param,
      originalValue: '',
      confirmed: true,
    });
  }
  return points;
}

/**
 * 把 sqlmap 命中映射成 ReportAI prompt 认识的 vuln 字段（不补造 trace / cvss）。
 * @param {Array<{param?: string, technique?: string, raw?: string, location?: string|null, titles?: string[]}>} rawVulns
 * @param {string|null} dbms
 * @returns {Array<object>}
 */
function buildVulns(rawVulns, dbms) {
  return rawVulns.map((v, i) => {
    const param = nonEmptyStr(v?.param) || '（未知参数）';
    const technique = nonEmptyStr(v?.technique) || 'unknown';
    const raw = String(v?.raw || '');
    const loc = nonEmptyStr(v?.location);
    const title = Array.isArray(v?.titles) ? nonEmptyStr(v.titles[0]) : '';
    return {
      id: `sqlmap-${i + 1}`,
      type: 'SQL注入',
      technique,
      param,
      location: pointLocation(loc),
      locationRaw: loc,
      title,
      dbms: dbms || '未知',
      riskLevel: 'High',
      description: `sqlmap 确认参数 ${param}${loc ? `（${loc}）` : ''}存在 SQL 注入（技术：${technique}）`,
      evidence: raw.slice(0, 500),
      payloads: raw ? [raw] : [],
      source: 'sqlmap',
    };
  });
}

/**
 * 结论文案：有命中报数量；0 命中分「正常跑完」与「没跑完」两种口径，后者不得说成未检出。
 * @param {boolean} hasVulns
 * @param {number} vulnCount
 * @param {number} pointCount
 * @param {string} status
 * @param {boolean} completed
 * @returns {string}
 */
function summaryNote(hasVulns, vulnCount, pointCount, status, completed) {
  if (hasVulns) return `sqlmap 确认 ${vulnCount} 条注入发现（参数去重后 ${pointCount} 个注入点）`;
  if (completed) return 'sqlmap 已按当前配置完成扫描，未确认注入点；未覆盖的技术位/参数取决于 sqlmap 配置，不等同于目标不存在注入';
  return `sqlmap 扫描未正常结束（状态：${status}），未完成有效检测——不等于「未检出」`;
}

/**
 * 按内置引擎的 verdict / validity 词表构造结论块。
 * @param {Array<object>} vulns
 * @param {Array<object>} points
 * @param {string} status
 * @param {boolean} completed
 * @returns {{hasVulns: boolean, summary: object}}
 */
function buildSummary(vulns, points, status, completed) {
  const hasVulns = vulns.length > 0;
  const verdict = hasVulns ? 'vulnerability_detected' : (completed ? 'no_vulnerability_detected' : 'inconclusive');
  const validity = completed
    ? { status: 'ok', reliable: true, reason: '' }
    : { status: status === 'killed' ? 'stopped' : 'incomplete', reliable: false, reason: `sqlmap 未正常结束（状态：${status}）` };
  return {
    hasVulns,
    summary: { verdict, verdictNote: summaryNote(hasVulns, vulns.length, points.length, status, completed), validity },
  };
}

/**
 * sqlmap 桥报告 → ReportAI 可消费的报告对象（纯函数）。
 * @param {string} scanId
 * @param {object} raw 桥报告 / 快照（{engine,status,logs,vulns,target,startedAt,finishedAt}）
 * @returns {object} 与内置引擎 report.json 同形的调用面（供 generateAiReport 消费）
 */
export function sqlmapReportToAiReport(scanId, raw) {
  const r = /** @type {any} */ (asObj(raw));
  const logs = asArray(r.logs);
  const rawVulns = asArray(r.vulns);
  const t = /** @type {any} */ (asObj(r.target));
  const dbms = inferSqlmapDbms(logs);
  const status = String(r.status || 'unknown');
  const completed = status === 'completed';
  const vulns = buildVulns(rawVulns, dbms);
  const points = buildPoints(rawVulns);
  const { hasVulns, summary } = buildSummary(vulns, points, status, completed);
  return {
    scanId,
    engine: 'sqlmap',
    target: { id: scanId, baseUrl: String(t.url || ''), method: String(t.method || 'GET') },
    startedAt: r.startedAt || null,
    finishedAt: r.finishedAt || null,
    dbms,
    points,
    vulns,
    data: null,
    riskLevel: hasVulns ? 'High' : 'Low',
    summary,
  };
}