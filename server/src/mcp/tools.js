// ============================================================================
// tools.js —— MCP 工具层：把 ScanManager / 台账 / TargetParser 暴露为 MCP tools
//
// [D43 2026-10-11] 工具集对标 dalfox mcp 的形态（run + 进度 + 结果 + **preflight**）：
//   run_scan / get_scan_status / wait_for_scan / get_findings / get_report / save_report /
//   list_scans / stop_scan / pause_scan / resume_scan / preflight
//
// 护栏继承（红线：MCP 不是旁路）：
//   · run_scan 走 **sanitizeStart 同一条闸**（KNOWN_CFG_KEYS 白名单 + clamp），与 REST 同源；
//   · SSRF/scope 由 ScanManager→HttpClient 在请求时逐跳执行；MCP 进程默认启用严格层，
//     回环/私网需用户在宿主环境显式 SSRF_ALLOW_PRIVATE=1 或 SSRF_ALLOW_CIDRS 放行；
//   · confirmDestructive / authorized 必须**显式传入**（代理不得替用户解锁高危池/利用面）；
//   · preflight 只做可达性 + 注入点发现（零 payload 投放），是代理安全用枪的第一步。
//
// 数据源口径与 REST 相同：内存里活着的扫描读 ScanManager，上下文回收后读台账
//（scanLedger.readReport），不存在「REST 有、MCP 没有」的取数面漂移。
// ============================================================================
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { SqlmapBridge, mapSqlmapTechniques, waitForSqlmapReport } from '../engine/sqlmapBridge.js';
import { listSqlmapGatedFlags } from '../engine/sqlmapArgsPassthrough.js';
import { assertSafeHttpTarget } from '../core/httpClient.js';
import { parseScope, assertInScope } from '../core/scopeGuard.js';
import { sanitizeStart } from '../api/scanRoutes.js';
import { createTarget } from '../engine/models.js';
import { TargetParser } from '../engine/TargetParser.js';
import { listScans, readReport } from '../services/scanLedger.js';
import { claimJobWithKey, findJobByKeyHash, hashIdempotencyKey, recordJobFinish } from '../services/jobStore.js';
import { nanoid } from 'nanoid';
import { attachTriage } from '../services/findingTriage.js';
import { nextStepHints } from '../services/nextStepHints.js';
// [D367] 发现级证据充分性（PoC + repro + 定库证据 → 疑似/已确认/已证明）
import { evidenceLevelOf } from '../services/evidenceLevel.js';
import { buildMcpTarget, applyMcpTimeouts, prepareMcpArgs, runMcpPreflight } from './mcpRequest.js';
import { AppError, ErrorCode } from '../core/errors.js';
import { mcpError, findingsPage, reportPayload } from './mcpResults.js';

const AUTH_NOTE =
  '仅限授权测试：只扫描你被明确授权的目标；verdict=inconclusive（会话失效/签名被拒等）不等于「未检出」。' +
  'MCP 默认拒绝回环/私网；授权内网目标需用户在宿主进程显式放行。';

/** [D389] run_scan 拖库/定库参数（走 sanitizeStart 既有白名单；抽常量守住 buildTools 行数基线）。 */
const MCP_DUMP_SCHEMA_PROPERTIES = {
  dump: { type: 'boolean', description: '检测到注入后提取数据（拖库，显式 opt-in；可配合 dbms/unionCols/hex/knownPoint/extractScope 提升稳定性）' },
  blindDump: { type: 'boolean', description: '[D300] 盲注 opt-in 拖库标量（逐字节提，默认关；须用户明确同意，代理不得代答）' },
  dbms: { type: 'string', description: '强制目标 DBMS（如 SQLite/MySQL/MariaDB/PostgreSQL），跳过指纹并影响拖库；不传自动识别' },
  unionCols: { type: 'integer', minimum: 1, maximum: 200, description: 'UNION 列数（可选；已知列数时跳过自动二分，拖库更稳）' },
  hex: { type: 'boolean', description: '拖库时字符常量十六进制化（绕过引号/过滤，Extractor 严格读 === true）' },
  knownPoint: {
    type: 'object',
    required: ['param'],
    description: '已知注入点（对标 CLI --known-point）：跳过预筛选/闭合探测，可带 quote/paren/techniques',
    properties: {
      param: { type: 'string' },
      quote: { type: 'string', description: '闭合形态原文，如单引号/双引号' },
      paren: { type: 'string', description: '括号闭合形态，如 ))' },
      techniques: { type: 'array', items: { type: 'string' }, description: '已知可用的技术位列表' },
    },
  },
  dumpWhere: { type: 'string', description: '拖库 WHERE 片段（不含分号；与 extractScope 搭配收窄导出范围）' },
  extractScope: {
    type: 'object',
    description: '枚举/拖库动作族（对标 sqlmap --dbs/--tables/--columns/--dump/--users 等）；隐含开启 enableExtract；blindDump 只能走顶层参数',
    properties: {
      mode: { type: 'string', enum: ['dbs', 'tables', 'columns', 'dump', 'dumpAll', 'commonTables', 'commonColumns', 'search', 'currentDb', 'currentUser', 'hostname', 'isDba', 'users', 'passwords', 'schema', 'privileges', 'roles', 'count', 'banner', 'statements', 'procs'] },
      dbs: { type: 'array', items: { type: 'string' } },
      tables: { type: 'array', items: { type: 'string' } },
      cols: { type: 'array', items: { type: 'string' } },
      keyword: { type: 'string' },
      user: { type: 'string' },
      excludeDbs: { type: 'array', items: { type: 'string' } },
      excludeSysdbs: { type: 'boolean' },
    },
  },
};

const MCP_REPORT_FORMATS = ['json', 'markdown', 'md', 'html', 'csv', 'sarif', 'db-json'];
const REPORT_FORMAT_EXT = { json: '.json', markdown: '.md', md: '.md', html: '.html', csv: '.csv', sarif: '.sarif', 'db-json': '.db.json' };

/** [D357] run_scan 预算 schema（抽成常量，守住 buildTools 的有效行数基线）。 */
const MCP_BUDGET_SCHEMA = {
  type: 'object',
  description: '请求预算（可选）：ratePerSec/concurrency/requestConcurrency/totalTimeoutMs，走与 REST 相同的 sanitizeStart。',
  properties: {
    ratePerSec: { type: 'number', minimum: 0, description: '每秒请求数上限（0=不限速）' },
    concurrency: { type: 'integer', minimum: 1, maximum: 10, description: '点级并发' },
    requestConcurrency: { type: 'integer', minimum: 0, maximum: 64, description: '请求级并发上限（0=自动）' },
    totalTimeoutMs: { type: 'integer', minimum: 0, maximum: 86400000, description: '整场扫描总超时毫秒（0=不限）' },
  },
};

/** [D357] 同键重试不重复开扫；同键换目标会显式报错，不静默返回旧目标的结果。 */
const MCP_IDEMPOTENCY_SCHEMA = {
  type: 'string', maxLength: 128, description: '幂等键（同机跨进程/重启；键与目标只存 SHA-256）；同键重试返回同一 scanId',
};

/** [D357] authProfile 之后的原始请求导入：与 CLI -r / sqlmap -r 同形态。 */
const MCP_REQUEST_SCHEMA = {
  type: 'string',
  maxLength: 1000000,
  description: '原始 HTTP 请求（Burp/curl 复制）：METHOD path HTTP/1.1 + Host 头 + 空行 + body；与 url 二选一，显式 url/method/body 优先',
};
/** [D357] 认证配置：映射到既有 headers/cookie/auth 通道，不新建发送旁路。 */
const MCP_AUTH_PROFILE_SCHEMA = {
  type: 'object',
  description: '认证配置（可选）：bearer/header/cookie 走显式请求形态；basic/digest 走引擎认证（Digest 挑战-重放）。',
  properties: {
    type: { type: 'string', enum: ['basic', 'digest', 'bearer', 'header', 'cookie'] },
    token: { type: 'string', description: 'bearer token' },
    username: { type: 'string', description: 'basic/digest 用户名' },
    password: { type: 'string', description: 'basic/digest 密码（可为空）' },
    name: { type: 'string', description: 'header 模式的头名' },
    value: { type: 'string', description: 'header 模式的头值' },
    cookie: { type: 'string', description: 'cookie 模式：a=b; c=d' },
  },
  required: ['type'],
};

/**
 * 组装工具依赖（测试可注入假 ScanManager）。
 * @param {{scanManager?: object, idempotency?: Map<string, {scanId: string, target: string}>, idempotencyStore?: {run: Function}, sqlmapBridge?: object}} [deps]
 */
/**
 * @param {{scanManager?: any, idempotency?: any, idempotencyStore?: any, sqlmapBridge?: any, jobStore?: any}} [deps]
 * @returns {object}
 */
export function createToolContext(deps = {}) {
  const scanManager = deps.scanManager || null; // 由 index.js 传入（避免 import 期实例化）
  // [D357] 测试/单进程默认用内存 Map；MCP stdio 入口会注入文件存储（同机跨进程/重启）。
  return {
    scanManager,
    idempotency: deps.idempotency || new Map(),
    idempotencyStore: deps.idempotencyStore || null,
    // [D357] 引擎侧任务账本（JobStore）：给了就用「认领即落盘」的原子路径，不再写 claim 文件。
    jobStore: deps.jobStore || null,
    // [D411] sqlmap 桥可注入假实现做单测；stdio 入口不传则首次调用时惰性创建。
    sqlmapBridge: deps.sqlmapBridge || null,
  };
}

/** 报告三元取数：内存 → 台账（回收后）→ null（[D356-2] getReport 可能是 Worker RPC，故 async） */
async function loadReport(ctx, scanId) {
  let report = ctx.scanManager ? await ctx.scanManager.getReport(scanId) : null;
  if (!report) report = readReport(scanId);
  // [D125] 与 REST/导出同一份人工裁决合并逻辑（MCP 不是取数旁路）
  return report ? attachTriage(report) : null;
}

/**
 * [D125] 裁决字段的紧凑形态（抽离以守 compactVuln 复杂度基线）。
 * @param {object} v
 * @returns {{findingKey: string|null, triage: object|null}}
 */
function compactTriage(v) {
  return { findingKey: v.findingKey || null, triage: v.triage || null };
}

/** [D367] 漏洞类型紧凑形态：OWASP 2021/2025 双编号 + API Sec 2019（2023 无 Injection 类） */
function compactVulnType(t = {}) {
  return {
    nameZh: t.nameZh || null,
    nameEn: t.nameEn || null,
    cwe: t.cwe || null,
    owasp: t.owasp || null,
    owasp2025: t.owasp2025 || null,
    apiSec2019: t.apiSec2019 || null,
  };
}

/** 漏洞条目 → 代理可读的紧凑形态（与 manifest 的 findings 四要素同源口径） */
function compactVuln(v, report) {
  // [D367] 证据等级与理由必须一起给：只给「已证明」而不说为什么，正是本仓要防的门面数字。
  const ev = evidenceLevelOf(v, report);
  return {
    id: v.id,
    technique: v.technique,
    vulnType: compactVulnType(v.vulnType),
    evidenceLevel: ev.level,
    evidenceReasons: ev.reasons,
    riskLevel: v.riskLevel,
    cvss: v.cvss ? { score: v.cvss.score, severity: v.cvss.severity, vector: v.cvss.vector } : null,
    affectedParam: v.param || null,
    affectedLocation: v.location || null,
    url: v.url || null,
    method: v.method || null,
    payloads: v.payloads || [],
    poc: v.poc ? { method: v.poc.method, url: v.poc.url, payload: v.poc.payload, curl: v.poc.curl } : null,
    remediation: v.remediation || null,
    ...compactTriage(v),
  };
}

/** [D153] get_findings 响应装配：紧凑发现清单 + verdictNote + nextSteps 代理建议。 */
function findingsPayload(report) {
  const validity = report.summary?.validity || null;
  return {
    scanId: report.scanId,
    verdict: report.summary?.verdict || null,
    verdictNote:
      validity && validity.reliable === false
        ? `结论可信度=${validity.status}（不可信，见 get_report 的「结论可信度」节）`
        : null,
    dbms: report.dbms || null,
    totalVulns: (report.vulns || []).length,
    findings: (report.vulns || []).map((v) => compactVuln(v, report)),
    // [D153 2026-10-25] 代理下一步建议（纯函数，见 services/nextStepHints.js）：只引用既有
    // 披露不造新结论，把 AGENTS §2「代理最容易读错的五件事」翻成机器可消费字段。
    nextSteps: nextStepHints(report),
  };
}

/**
 * @param {object} ctx createToolContext 产物
 * @returns {Array<{name,description,inputSchema,run}>}
 */
/**
 * [D300] run_scan 的拖库意图映射：dump → enableExtract；blindDump → extractScope.blindDump
 * （与 CLI --blind-dump 同口径：后者走 sanitizeStart 的 extractScope 隐含开启 enableExtract 通道）。
 * 抽成模块级函数的原因：run_scan 的 run 箭头在复杂度基线边缘（50 行/30 圈），任何新分支都会
 * 把它顶爆硬上限——分支放这里（新函数远低于上限），箭头行数/复杂度零变化。
 */
function applyDumpIntent(cfg, args) {
  applyDumpParams(cfg, args);
  if (args.dump === true) cfg.enableExtract = true;
  if (args.blindDump === true) cfg.extractScope = { ...(cfg.extractScope || {}), blindDump: true };
}

/** [D389] 拖库/定库参数映射：只搬运 sanitizeStart 白名单里的既有键；blindDump 不接受从 extractScope 夹带。 */
function applyDumpParams(cfg, args) {
  for (const key of ['dbms', 'dumpWhere']) {
    if (typeof args[key] === 'string' && args[key].trim()) cfg[key] = args[key].trim();
  }
  if (Number.isInteger(args.unionCols)) cfg.unionCols = String(args.unionCols);
  if (args.hex === true) cfg.hex = true;
  if (args.knownPoint && typeof args.knownPoint === 'object' && !Array.isArray(args.knownPoint)) cfg.knownPoint = args.knownPoint;
  const scope = pickExtractScope(args.extractScope);
  if (scope) cfg.extractScope = { ...(cfg.extractScope || {}), ...scope };
}

function pickExtractScope(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const out = {};
  for (const key of ['mode', 'keyword', 'user']) {
    if (typeof raw[key] === 'string' && raw[key].trim()) out[key] = raw[key].trim();
  }
  for (const key of ['dbs', 'tables', 'cols', 'excludeDbs']) {
    if (Array.isArray(raw[key])) out[key] = raw[key];
  }
  if (typeof raw.excludeSysdbs === 'boolean') out.excludeSysdbs = raw.excludeSysdbs;
  return Object.keys(out).length ? out : null;
}

/**
 * [D357] run_scan 本体：幂等键检查 → 同一条 sanitizeStart → 启动 → 记忆 scanId。
 * 从 buildTools 的箭头中抽出，避免把工具对象推到复杂度门禁的硬上限。
 */
async function runScanTool(ctx, args) {
  const effective = prepareMcpArgs(args);
  const key = idempotencyKeyOf(effective.idempotencyKey);
  const target = `${String(effective.method || 'GET').toUpperCase()} ${String(effective.url || '')}`;
  const sanitized = sanitizeStart({ target: buildMcpTarget(effective), config: buildScanConfig(effective) });
  const started = await startScanOnce(ctx, key, target, sanitized, effective.url);
  return text({
    scanId: started.scanId,
    status: 'started',
    reused: started.reused,
    next: started.reused
      ? 'get_scan_status / wait_for_scan → get_findings 取漏洞'
      : 'wait_for_scan 或 get_scan_status → get_findings 取漏洞 → get_report 取完整报告',
    note: AUTH_NOTE,
  });
}

/**
 * [D357] 有 key 时把「查重 → 启动 → 落记录」交给同一临界区：
 * - 文件存储（MCP stdio）：withFileLockAsync 串行化跨进程；
 * - 内存 Map（测试/单进程）：保持原行为。
 * @param {object} ctx
 * @param {string|null} key
 * @param {string} target
 * @param {object} sanitized
 * @param {string} [url] 目标 URL，仅用于崩溃后按台账认领已启动的扫描
 * @returns {Promise<{scanId: string, reused: boolean}>}
 */
async function startScanOnce(ctx, key, target, sanitized, url) {
  if (!key) return { scanId: await ctx.scanManager.start(sanitized), reused: false };
  // [D357] 开了 JobStore 就走「认领即落盘」：键的绑定与任务创建是同一条 append，
  // 不再需要 MCP 侧 claim 文件（那条链路保留给未开开关的部署）。
  if (ctx.jobStore) return startScanWithJobStore(ctx, key, target, sanitized);
  if (ctx.idempotencyStore) {
    // [2026-12-25] 上个进程若在「start 完、记录未落」之间崩了，这里按 claim 的 startedAt
    // 去台账认领那次扫描，别把同一目标再扫一遍。
    return ctx.idempotencyStore.run(key, target, () => ctx.scanManager.start(sanitized), {
      adopt: (sinceIso) => adoptRecentScan(url, sinceIso),
      exists: (scanId) => scanStillExists(ctx, scanId),
    });
  }
  const prior = ctx.idempotency.get(key);
  if (prior) {
    if (prior.target !== target) {
      throw new AppError(ErrorCode.INVALID_PARAM, 'idempotencyKey 已绑定其他目标；换目标请换键');
    }
    return { scanId: prior.scanId, reused: true };
  }
  const scanId = await ctx.scanManager.start(sanitized);
  ctx.idempotency.set(key, { scanId, target });
  return { scanId, reused: false };
}

/**
 * [D357] 复用前确认 scanId 还活着：先看内存（在途/已退役但仍在册），再查台账（已归档）。
 * 台账读失败时**保守当作存在**——宁可让调用方看到一次 SCAN_NOT_FOUND，也不能因为读不到台账
 * 就把同一目标重扫一遍（幂等键的价值就是不重复扫）。
 * @param {object} ctx
 * @param {string} scanId
 * @returns {Promise<boolean>}
 */
async function scanStillExists(ctx, scanId) {
  try {
    if (ctx.scanManager && typeof ctx.scanManager.status === 'function' && ctx.scanManager.status(scanId)) return true;
  } catch {
    return true; // 引擎异常时同样保守处理
  }
  try {
    return (listScans(200) || []).some((r) => r && r.scanId === scanId);
  } catch {
    return true;
  }
}

/**
 * [D357] JobStore 路径：账本里按键查 → 命中且扫描还在就复用；不在则（锁内确认可回收后）重绑并启动。
 * 关键点：`claimJobWithKey` 在文件锁内完成「查键 → 目标一致性 → 查重 → 追加 start」，
 * 崩溃后不存在「扫描已起、键未记」的窗口。
 * @param {object} ctx
 * @param {string} key
 * @param {string} target
 * @param {object} sanitized
 * @returns {Promise<{scanId: string, reused: boolean}>}
 */
async function startScanWithJobStore(ctx, key, target, sanitized) {
  const keyHash = hashIdempotencyKey(key);
  const bound = findJobByKeyHash(keyHash);
  if (bound && (await scanStillExists(ctx, bound.jobId))) return { scanId: bound.jobId, reused: true };

  const scanId = nanoid(12);
  const claimed = claimJobWithKey({ jobId: scanId, target, keyHash, rebind: Boolean(bound) });
  if (!claimed.ok) return resolveClaimFailure(ctx, claimed);
  try {
    const started = await ctx.scanManager.start(sanitized, { scanId });
    // 账本里登记的是这个 scanId，引擎却给了别的 —— 绑定就错了，宁可当场失败也别留一条假绑定
    if (started !== scanId) {
      recordJobFinish({ jobId: scanId, status: 'error', error: 'scanid-mismatch' });
      throw new AppError(ErrorCode.UNKNOWN, `引擎返回的 scanId（${started}）与账本登记（${scanId}）不一致，已放弃本次绑定`);
    }
    return { scanId: started, reused: false };
  } catch (e) {
    // 启动失败要让这条绑定可回收，否则同一个键会被一次失败永久占住
    recordJobFinish({ jobId: scanId, status: 'error', error: 'start-failed' });
    throw e;
  }
}

/** 认领失败的三类原因分别怎么答：换目标=参数错；键被占=等；锁失败=忙。 */
async function resolveClaimFailure(ctx, claimed) {
  if (claimed.reason === 'key-target-mismatch') {
    throw new AppError(ErrorCode.INVALID_PARAM, 'idempotencyKey 已绑定其他目标；换目标请换键');
  }
  if (claimed.reason === 'key-bound') {
    const existing = claimed.existingJobId;
    if (existing && (await scanStillExists(ctx, existing))) return { scanId: existing, reused: true };
    throw new AppError(ErrorCode.ENGINE_BUSY, 'idempotencyKey 仍绑定在一个刚结束的任务上，请稍后用同一个键重试');
  }
  throw new AppError(ErrorCode.ENGINE_BUSY, '引擎忙：任务账本认领失败，请稍后重试');
}

/**
 * [D357] 台账认领：找同 URL、且开始时间不早于崩溃 claim（留 5s 容差）的那条扫描。
 * 只读、只认第一条；找不到就返回 null，让调用方决定是否重新 start。
 * @param {string|undefined} url
 * @param {string} sinceIso
 * @returns {Promise<string|null>}
 */
async function adoptRecentScan(url, sinceIso) {
  const since = Date.parse(String(sinceIso || ''));
  if (!url || !Number.isFinite(since)) return null;
  const rows = listScans(50) || [];
  const hit = rows.find((r) => {
    if (!r || typeof r.scanId !== 'string' || !r.scanId) return false;
    if (String(r.target || '') !== String(url)) return false;
    const at = Date.parse(String(r.startedAt || ''));
    return Number.isFinite(at) && at >= since - 5000;
  });
  return hit ? hit.scanId : null;
}

/** @param {unknown} value @returns {string|null} */
function idempotencyKeyOf(value) {
  if (value == null) return null;
  const key = String(value).trim();
  if (!key) return null;
  if (key.length > 128) throw new AppError(ErrorCode.INVALID_PARAM, 'idempotencyKey 最长 128 字符');
  return key;
}

/** @param {unknown} value @returns {number|null} */
function finiteNumber(value) {
  if (value == null || value === '') return null;
  const n = Number(value);
  return Number.isFinite(n) ? n : null;
}

/**
 * [D357] budget → 引擎真实支持的四个旋钮。maxRequests 尚未实现，刻意不暴露，
 * 避免「声明了预算但引擎不执行」的假承诺。与 top-level 超时冲突时显式报错。
 */
function applyBudget(cfg, args) {
  const b = args.budget;
  if (b == null) return;
  if (typeof b !== 'object' || Array.isArray(b)) {
    throw new AppError(ErrorCode.INVALID_PARAM, 'budget 必须是对象');
  }
  const total = finiteNumber(b.totalTimeoutMs);
  if (total != null) {
    if (cfg.totalTimeoutMs != null && Number(cfg.totalTimeoutMs) !== total) {
      throw new AppError(ErrorCode.INVALID_PARAM, 'budget.totalTimeoutMs 与 totalTimeoutMs/timeoutMs 冲突');
    }
    cfg.totalTimeoutMs = total;
  }
  for (const key of ['ratePerSec', 'concurrency', 'requestConcurrency']) {
    const value = finiteNumber(b[key]);
    if (value != null) cfg[key] = value;
  }
}

/**
 * [D357] 状态取数：内存优先，归档回落台账（字段是 scanId）。get_scan_status 与
 * wait_for_scan 共用，避免两条轮询路径对「已归档」给出不同结论。
 * @returns {object|null}
 */
function scanStatus(ctx, id) {
  const st = ctx.scanManager && typeof ctx.scanManager.status === 'function'
    ? ctx.scanManager.status(id)
    : null;
  if (st) return st;
  const row = listScans(500).find((r) => r.scanId === id);
  return row ? { ...row, status: 'finished', source: 'ledger' } : null;
}

const WAIT_TERMINAL = new Set(['completed', 'stopped', 'error', 'failed', 'interrupted', 'finished']);

/**
 * [D357] wait_for_scan：终态或超时返回；不改变引擎状态，不额外发 HTTP 请求。
 * paused 不是终态：继续等到超时，调用方可用 resume_scan 恢复。
 */
async function waitForScanTool(ctx, args) {
  const id = String(args.scanId);
  const timeoutMs = clampNumber(args.timeoutMs, 30000, 0, 300000);
  const intervalMs = clampNumber(args.pollIntervalMs, 500, 10, 5000);
  const started = Date.now();
  let st = scanStatus(ctx, id);
  for (;;) {
    if (!st) {
      const err = new AppError(ErrorCode.SCAN_NOT_FOUND, '扫描不存在或已归档');
      return text({ scanId: id, status: 'unknown', error: mcpError(err) }, { isError: true });
    }
    if (WAIT_TERMINAL.has(st.status)) {
      const payload = await withExecutionError(ctx, id, st);
      return text({ ...payload, terminal: true, timedOut: false, waitedMs: Date.now() - started, next: 'get_findings' });
    }
    const left = timeoutMs - (Date.now() - started);
    if (left <= 0) {
      return text({ ...st, terminal: false, timedOut: true, waitedMs: Date.now() - started });
    }
    await new Promise((resolve) => setTimeout(resolve, Math.min(intervalMs, left)));
    st = scanStatus(ctx, id);
  }
}

/** @param {unknown} value @param {number} def @param {number} min @param {number} max */
function clampNumber(value, def, min, max) {
  const n = finiteNumber(value);
  if (n == null) return def;
  return Math.min(Math.max(n, min), max);
}

/** [D357] wait_for_scan 工具对象独立成函数，避免 buildTools 有效行数越过复杂度基线。 */
function createWaitScanTool(ctx) {
  return {
    name: 'wait_for_scan',
    description:
      '等待扫描到终态（completed/stopped/error）或超时，避免 agent 自己轮询。' +
      '返回最后一次状态；timedOut=true 时扫描仍在跑，可继续 wait 或 get_scan_status。',
    inputSchema: {
      type: 'object',
      required: ['scanId'],
      properties: {
        scanId: { type: 'string' },
        timeoutMs: { type: 'integer', minimum: 0, maximum: 300000, description: '本次等待上限（默认 30000，0=只查一次）' },
        pollIntervalMs: { type: 'integer', minimum: 10, maximum: 5000, description: '轮询间隔（默认 500）' },
      },
    },
    run: (args) => waitForScanTool(ctx, args),
  };
}

/** [D389] save_report 工具对象独立成函数，避免 buildTools 有效行数越过复杂度基线。 */
function createSaveReportTool(ctx) {
  return {
    name: 'save_report',
    description:
      '把完整扫描报告写入本机文件并返回 savedPath（默认目录：进程工作目录下 reports/mcp；可用环境变量 SQLI_MCP_REPORT_DIR 覆盖）。' +
      '适合接入智能体后直接交付 Markdown/HTML/JSON 报告文件；fileName 只能是文件名，禁止路径分隔符与 ..。',
    inputSchema: {
      type: 'object',
      required: ['scanId'],
      properties: {
        scanId: { type: 'string' },
        format: { type: 'string', enum: MCP_REPORT_FORMATS, description: '报告格式（默认 markdown）' },
        fileName: { type: 'string', maxLength: 160, description: '自定义文件名（仅文件名，不含路径；缺省 <scanId>.<ext>）' },
      },
    },
    run: (args) => saveReportTool(ctx, args),
  };
}

/**
 * [D411] sqlmap_scan：同步等待的 sqlmap 工具。
 * 为什么同步：桥的会话不在 ScanManager / jobs 账本里，若做成异步工具，
 * get_scan_status / wait_for_scan 都要再认一套引擎，契约面会翻倍；同步工具一次返回终态
 * （内部有 timeoutMs 上限），不引入新的跨工具状态。
 * 只暴露检测型参数：拖库 / 文件读写 / OS Shell 不在 schema 里（破坏性操作走 GUI/REST 显式确认）。
 * @param {any} ctx
 */
function createSqlmapScanTool(ctx) {
  return {
    name: 'sqlmap_scan',
    description:
      '用 sqlmap 引擎扫描并同步等到终态（返回确认注入点 + 日志尾部）。与 run_scan 同一套 SSRF/scope 护栏；' +
      '默认拒绝回环/私网，需宿主显式放行。默认只暴露检测型字段；需要枚举/拖库/绕 WAF 等其余能力时用 sqlmapArgs ' +
      '附加原始参数（按 sqlmap 1.10.12 全量目录校验）。利用/代码执行类参数必须显式 confirmDestructive=true ' +
      '且服务端开启 EXPLOIT_ENABLED=1（代码执行类另需 SQLMAP_ALLOW_EVAL=1 + API 鉴权）；' +
      '替换目标/辅助 URL/爬虫/元模式/宿主写文件/--alert 恒拒绝。' +
      'risk=3 必须显式 confirmDestructive=true；命中即按高危口径回报。' + AUTH_NOTE,
    inputSchema: {
      type: 'object',
      required: ['url'],
      properties: {
        url: { type: 'string', description: '目标 URL（含注入参数，如 http://host/page?id=1）' },
        method: { type: 'string', enum: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'] },
        data: { type: 'string', description: '请求体（POST 表单串或 JSON 字符串）' },
        cookie: { type: 'string', description: 'Cookie（a=b；level>=2 时同时作为注入面）' },
        headers: { type: 'string', description: '额外请求头（k:v,k:v）' },
        level: { type: 'integer', minimum: 1, maximum: 5 },
        risk: { type: 'integer', minimum: 1, maximum: 3 },
        technique: { type: 'string', description: '技术子集：union,error,boolean,time,stacked,inline 或 BEUSTQ 字母' },
        timeoutMs: { type: 'integer', minimum: 1000, maximum: 300000, description: '本次等待上限（默认 120000）' },
        sqlmapArgs: {
          type: 'string',
          description:
            '附加 sqlmap 原始参数（空格分隔、可带引号；全量目录校验，例 "--dbs --proxy-file proxies.txt"）。' +
            '利用/代码执行类参数需显式 confirmDestructive=true（服务端仍受 EXPLOIT_ENABLED / SQLMAP_ALLOW_EVAL 门控）。',
        },
        confirmDestructive: { type: 'boolean', description: 'risk=3 高危 payload 池 / sqlmapArgs 利用或代码执行类参数的显式确认（代理不得代答）' },
        scope: { type: 'string', description: '授权范围（逗号分隔域名/CIDR/URL 前缀）' },
      },
    },
    run: (args) => runSqlmapScanTool(ctx, args),
  };
}

/** [D425] 组装 MCP sqlmap_scan 的 target 对象（从 prepareSqlmapToolInput 抽出守复杂度）。 */
function buildSqlmapToolTarget(args, url) {
  const target = { url };
  if (args.method) target.method = String(args.method).toUpperCase();
  if (args.data) target.data = String(args.data);
  if (args.cookie) target.cookie = String(args.cookie);
  if (args.headers) target.headers = String(args.headers);
  return target;
}

/** [D425] 透传 sqlmapArgs：受控参数（利用/代码执行）先要求显式 confirmDestructive=true。 */
function applySqlmapToolExtraArgs(args, cfg) {
  if (args.sqlmapArgs == null || args.sqlmapArgs === '') return null;
  const raw = String(args.sqlmapArgs);
  const gated = listSqlmapGatedFlags(raw);
  if ((gated.exploitFlags.length || gated.evalFlags.length) && args.confirmDestructive !== true) {
    const names = [...gated.exploitFlags, ...gated.evalFlags].join('/');
    return { error: { message: `sqlmapArgs 含受控参数 ${names}，需显式 confirmDestructive=true（代理不得代用户解锁）` } };
  }
  cfg.extraArgs = raw;
  return null;
}

/**
 * 参数与守卫（SSRF/scope/risk=3 确认）在启动桥之前跑完；返回 error 形态交给工具层转 isError。
 * @param {any} args
 * @returns {Promise<{input?: object, error?: object, hint?: string}>}
 */
async function prepareSqlmapToolInput(args) {
  const url = String(args.url || '').trim();
  if (!/^https?:\/\//i.test(url)) return { error: { message: 'url 必须是 http(s) 地址' } };
  const risk = args.risk == null ? 1 : Number(args.risk);
  if (risk === 3 && args.confirmDestructive !== true) {
    return { error: { message: 'risk=3 需显式 confirmDestructive=true（代理不得代用户解锁高危 payload 池）' } };
  }
  try {
    await assertSafeHttpTarget(url);
    const scopeRules = parseScope(args.scope);
    if (scopeRules.enabled) assertInScope(url, scopeRules);
    const cfg = {};
    if (args.level != null) cfg.level = Number(args.level);
    if (args.risk != null) cfg.risk = risk;
    const techniques = mapSqlmapTechniques(args.technique);
    if (techniques) cfg.techniques = techniques;
    const gatedError = applySqlmapToolExtraArgs(args, cfg);
    if (gatedError) return gatedError;
    return { input: { target: buildSqlmapToolTarget(args, url), config: { sqlmap: cfg } } };
  } catch (e) {
    return {
      error: mcpError(e),
      hint: 'MCP 默认拒绝回环/私网；授权内网目标需宿主显式放行 SSRF_ALLOW_PRIVATE=1，代理不得代解锁',
    };
  }
}

/** @param {string} scanId @param {any} report @param {boolean} timedOut @param {number} waitedMs */
function sqlmapToolResult(scanId, report, timedOut, waitedMs) {
  const logs = Array.isArray(report.logs) ? report.logs : [];
  return {
    scanId,
    engine: 'sqlmap',
    status: report.status,
    timedOut,
    waitedMs,
    vulns: (report.vulns || []).map((v) => ({
      param: v.param || null,
      technique: v.technique || 'unknown',
      raw: String(v.raw || '').slice(0, 300),
    })),
    logCount: logs.length,
    logTail: logs.slice(-20).map((l) => String(l?.text || '').slice(0, 300)),
    // [D426] 结构化枚举/拖库结果 + SQLite 产物清单（完整文件走 REST 下载 / CLI --out）
    result: report.result || null,
    artifacts: Array.isArray(report.artifacts) ? report.artifacts : [],
    next: '完整报告落盘：CLI `node server/bin/cli.js --engine sqlmap -u <url> --out <file>` 或 REST `/api/sqlmap/:id/report/export`（SQLite 产物：GET `/api/sqlmap/:id/artifacts/<name>`）',
  };
}

/** @param {any} ctx @param {any} args */
async function runSqlmapScanTool(ctx, args) {
  const prepared = await prepareSqlmapToolInput(args);
  if (prepared.error) {
    return text({ error: prepared.error, tool: 'sqlmap_scan', hint: prepared.hint }, { isError: true });
  }
  const bridge = ctx.sqlmapBridge || (ctx.sqlmapBridge = new SqlmapBridge());
  let scanId;
  try {
    scanId = bridge.start(prepared.input);
  } catch (e) {
    return text({ error: mcpError(e), tool: 'sqlmap_scan' }, { isError: true });
  }
  const limitMs = Math.min(Math.max(Number(args.timeoutMs) || 120000, 1000), 300000);
  const { report, timedOut, waitedMs } = await waitForSqlmapReport(bridge, scanId, limitMs, 200);
  if (!report) return text({ error: { message: 'sqlmap 报告丢失（任务已回收）' }, scanId }, { isError: true });
  if (timedOut) bridge.stop(scanId);
  return text(sqlmapToolResult(scanId, report, timedOut, waitedMs));
}

function buildTools(ctx) {
  return [
    {
      name: 'run_scan',
      description:
        '启动一次 SQL 注入扫描（异步，立即返回 scanId）。走与 REST 相同的配置白名单与 SSRF/scope 护栏；MCP 默认拒绝回环/私网。' +
        '目标用 url，或直接传 Burp/curl 复制的 request 原始请求；扫描进行中用 get_scan_status 轮询，结束后用 get_findings/get_report 取结果。' + AUTH_NOTE,
      inputSchema: {
        type: 'object',
        required: [],
        properties: {
          url: { type: 'string', description: '目标 URL（含注入参数，如 http://host/page?id=1）；与 request 二选一' },
          request: MCP_REQUEST_SCHEMA,
          method: { type: 'string', enum: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'] },
          body: { type: 'string', description: '请求体（JSON 对象字符串；嵌套对象自动走叶子路径发现）' },
          cookie: { type: 'string', description: '会话 Cookie（a=b; c=d），同时是注入面（level>=2 生成 cookie 注入点）' },
          headers: { type: 'string', description: '额外请求头（k:v,k:v）' },
          level: { type: 'integer', minimum: 1, maximum: 5, description: '检测等级（默认 1；2=Cookie 点，4=全部头）' },
          risk: { type: 'integer', minimum: 1, maximum: 3, description: '风险等级（3=高危池，需 confirmDestructive=true）' },
          technique: {
            type: 'string',
            description: '检测技术子集，逗号分隔：union,error,boolean,time,stacked,oob,inline,second_order',
          },
          tamper: { type: 'string', description: 'tamper 插件链（逗号分隔，如 space2comment,charencode）' },
          // [D352] 两个超时分开声明：此前只有一个 timeoutMs 却写进单请求超时，整场上限从未生效
          totalTimeoutMs: { type: 'integer', description: '整场扫描总超时毫秒（0=不限）；到点中断并返回 SCAN_TIMEOUT' },
          requestTimeoutMs: { type: 'integer', description: '单次 HTTP 请求超时毫秒（与整场总超时分开）' },
          timeoutMs: { type: 'integer', description: '整场扫描总超时毫秒（0=不限），等价 totalTimeoutMs；保留给旧调用方' },
          testParameter: { type: 'string', description: '只测指定参数（逗号分隔，对标 sqlmap -p）' },
          paramExclude: { type: 'string', description: '按正则排除参数' },
          paramFilter: { type: 'string', description: '按位置筛选（url/body/header/cookie/path）' },
          ...MCP_DUMP_SCHEMA_PROPERTIES,
          scope: { type: 'string', description: '授权范围（逗号分隔域名/CIDR/URL 前缀；不传则不启用额外 scope 白名单，SSRF 防护仍生效）' },
          confirmDestructive: { type: 'boolean', description: '高危 payload 池确认（risk=3 必需）。**必须用户明确同意后才能设 true**——代理不得代答' },
          // [D357] agent-first 预算：只暴露引擎真正支持的四个旋钮，不声明尚未实现的 maxRequests。
          budget: MCP_BUDGET_SCHEMA,
          // [D357] 同键重试不重复开扫；同键换目标会显式报错，不静默返回旧目标的结果。
          idempotencyKey: MCP_IDEMPOTENCY_SCHEMA,
          // [D357] 认证配置：basic/digest/bearer/header/cookie，走既有发送通道。
          authProfile: MCP_AUTH_PROFILE_SCHEMA,
        },
      },
      run: (args) => runScanTool(ctx, args),
    },
    {
      name: 'get_scan_status',
      description: '查询扫描运行状态（status/paused/points/vulns/dbms/elapsedMs）。上下文回收后回落台账。',
      inputSchema: { type: 'object', required: ['scanId'], properties: { scanId: { type: 'string' } } },
      run: (args) => runStatusTool(ctx, args),
    },
    createWaitScanTool(ctx),
    {
      name: 'get_findings',
      description:
        '取扫描的结构化漏洞清单（CWE/CVSS/受影响参数/PoC curl）+ nextSteps 下一步建议（[D153] 依据报告既有披露：' +
        '结论可信度/未验证面/未覆盖面/人工裁决，inconclusive 不等于「未检出」）。',
      inputSchema: {
        type: 'object',
        required: ['scanId'],
        properties: {
          scanId: { type: 'string' },
          offset: { type: 'integer', minimum: 0, description: '[D352] 分页起点（缺省 0）' },
          limit: { type: 'integer', minimum: 1, maximum: 100, description: '[D352] 每页条数（缺省 50，上限 100）' },
        },
      },
      run: (args) => runFindingsTool(ctx, args),
    },
    {
      name: 'get_report',
      description: '取完整报告文本（format=json|markdown|md|html|csv|sarif|db-json；默认 json）。超 20 万字符截断。',
      inputSchema: {
        type: 'object',
        required: ['scanId'],
        // [2026-10-12 §A3] 补 db-json（与 REST FORMAT_EXT / CLI --format 对齐；此前三缺一）
        properties: {
          scanId: { type: 'string' },
          format: { type: 'string', enum: MCP_REPORT_FORMATS },
          // [D352] 分节 / 字符窗口：旧实现超 20 万字符直接砍尾且不给游标，代理拿不到后半份
          section: { type: 'string', enum: ['summary', 'target', 'points', 'vulns', 'data', 'validity'], description: '分节读取（仅 format=json）' },
          offset: { type: 'integer', minimum: 0, description: '字符窗口起点' },
          limit: { type: 'integer', minimum: 1, description: '字符窗口长度' },
        },
      },
      run: (args) => runReportTool(ctx, args),
    },
    createSaveReportTool(ctx),
    {
      name: 'list_scans',
      description: '列出最近扫描（内存中在途的 + 台账已归档的，新→旧）。',
      inputSchema: { type: 'object', properties: { limit: { type: 'integer', minimum: 1, maximum: 200 } } },
      run: async ({ limit }) => {
        const n = Math.min(Math.max(Number(limit) || 20, 1), 200);
        const rows = listScans(n).map((r) => ({
          scanId: r.scanId, target: r.target, finishedAt: r.finishedAt, vulns: r.vulns,
          verdict: r.verdict || null, source: 'ledger',
        }));
        const inflight = [];
        if (ctx.scanManager && typeof ctx.scanManager.scans?.forEach === 'function') {
          for (const id of ctx.scanManager.scans.keys()) {
            const st = ctx.scanManager.status(id);
            if (st && !st.retired) inflight.push({ ...st, source: 'memory' });
          }
        }
        return text({ inflight, recent: rows });
      },
    },
    {
      name: 'stop_scan',
      description: '停止一次进行中的扫描（终态扫描不改写状态）。',
      inputSchema: { type: 'object', required: ['scanId'], properties: { scanId: { type: 'string' } } },
      run: async ({ scanId }) => {
        const ok = await ctx.scanManager.stop(String(scanId));
        return text({ scanId: String(scanId), stopped: ok === true, status: ctx.scanManager.status(String(scanId)) });
      },
    },
    {
      name: 'pause_scan',
      description: '暂停扫描（在请求边界生效：期间不再向目标发包）。',
      inputSchema: { type: 'object', required: ['scanId'], properties: { scanId: { type: 'string' } } },
      run: async ({ scanId }) => {
        const ok = await ctx.scanManager.pause(String(scanId));
        return text({ scanId: String(scanId), paused: ok === true, status: ctx.scanManager.status(String(scanId)) });
      },
    },
    {
      name: 'resume_scan',
      description: '恢复已暂停的扫描。',
      inputSchema: { type: 'object', required: ['scanId'], properties: { scanId: { type: 'string' } } },
      run: async ({ scanId }) => {
        const ok = await ctx.scanManager.resume(String(scanId));
        return text({ scanId: String(scanId), resumed: ok === true, status: ctx.scanManager.status(String(scanId)) });
      },
    },
    {
      name: 'preflight',
      description:
        '扫描前侦察（**零 payload 投放**）：目标可达性（1 次声明的基线请求）+ 注入点发现（URL/body/Cookie 解析，' +
        '不投放任何注入 payload）。开打前先跑这个：确认目标可达、有哪些参数、SSRF/scope 是否放行。' +
        '目标可用 url，或直接传 request 原始 HTTP 请求（method/header/cookie/body 原样保留）。',
      inputSchema: {
        type: 'object',
        required: [],
        properties: {
          url: { type: 'string', description: '目标 URL；与 request 二选一' },
          request: MCP_REQUEST_SCHEMA,
          method: { type: 'string' },
          body: { type: 'string', description: 'JSON 请求体（发现 body 叶子注入点）' },
          cookie: { type: 'string' },
          headers: { type: 'string' },
          level: { type: 'integer', minimum: 1, maximum: 5 },
          authProfile: MCP_AUTH_PROFILE_SCHEMA,
        },
      },
      run: (args) => runPreflightTool(args),
    },
  ];
}


/**
 * [D352] run_scan 的 config 字段映射（从工具闭包搬出：原内联体超复杂度软上限）。
 */
function buildScanConfig(args) {
  const cfg = {};
  if (args.level != null) cfg.level = args.level;
  if (args.risk != null) cfg.risk = args.risk;
  putCsv(cfg, 'techniques', args.technique, true);
  putTamper(cfg, args.tamper);
  // [D352] 单请求超时 / 整场总超时分流；旧 timeoutMs 保持"总超时"兼容语义（AGT-02）
  applyMcpTimeouts(cfg, args);
  putCsv(cfg, 'testParameter', args.testParameter, false);
  putString(cfg, 'paramExclude', args.paramExclude);
  putString(cfg, 'paramFilter', args.paramFilter);
  applyDumpIntent(cfg, args);
  putCsv(cfg, 'scope', args.scope, false);
  if (args.confirmDestructive === true) cfg.confirmDestructive = true;
  if (args._auth) cfg.auth = args._auth;
  applyBudget(cfg, args);
  return cfg;
}

/** 逗号分隔串 → 数组；空串/非字符串返回 null（调用方按"未声明"处理，不落空数组）。 */
function csvList(value, lower) {
  if (typeof value !== 'string' || !value.trim()) return null;
  const parts = String(value).split(',').map((x) => x.trim()).filter(Boolean);
  return lower ? parts.map((x) => x.toLowerCase()) : parts;
}

function putCsv(cfg, key, value, lower) {
  const list = csvList(value, lower);
  if (list && list.length) cfg[key] = list;
}

function putString(cfg, key, value) {
  if (typeof value === 'string' && value.trim()) cfg[key] = value;
}

/** tamper 插件链：只有显式声明才开 wafEvasion（强度固定 medium，与 CLI 口径一致）。 */
function putTamper(cfg, tamper) {
  const plugins = csvList(tamper, false);
  if (!plugins || !plugins.length) return;
  cfg.wafEvasion = { tamper: { enabled: true, plugins, intensity: 'medium' } };
}

/**
 * [D352] get_scan_status：内存态优先，归档后回落台账（台账字段是 scanId）。
 */
async function runStatusTool(ctx, args) {
  const id = String(args.scanId);
  const st = scanStatus(ctx, id);
  if (!st) {
    const err = new AppError(ErrorCode.SCAN_NOT_FOUND, '扫描不存在或已归档');
    return text({ scanId: id, status: 'unknown', error: mcpError(err) }, { isError: true });
  }
  return text(await withExecutionError(ctx, id, st));
}

/**
 * [D352] get_findings：全量返回，仅显式传 offset/limit 时切片并带游标。
 */
async function runFindingsTool(ctx, args) {
  const report = await loadReport(ctx, String(args.scanId));
  if (!report) {
    const err = new AppError(ErrorCode.SCAN_NOT_FOUND, '扫描不存在或已归档');
    return text({ error: mcpError(err) }, { isError: true });
  }
  const payload = findingsPayload(report);
  // [D352] 只有显式传 offset/limit 才切片并带游标：不传保持 D43 全量返回（老调用方零影响）
  if (args.offset != null || args.limit != null) {
    const page = findingsPage(report, args);
    payload.findings = payload.findings.slice(page.offset, page.offset + page.limit);
    payload.page = page;
  }
  return text(payload);
}

/**
 * [D352] get_report：格式校验 + 分节/字符窗口，不传游标时保持裸文本兼容。
 */
function validateReportFormat(format, fallback) {
  const fmt = typeof format === 'string' && format ? format : fallback;
  if (!MCP_REPORT_FORMATS.includes(fmt)) {
    throw new AppError(ErrorCode.INVALID_PARAM, `format 非法：${fmt}（仅支持 ${MCP_REPORT_FORMATS.join('|')}）`);
  }
  return fmt;
}

async function renderReportContent(ctx, scanId, fmt, report) {
  const out = ctx.scanManager && typeof ctx.scanManager.exportReport === 'function'
    ? await ctx.scanManager.exportReport(String(scanId), fmt, report)
    : null;
  return out == null ? JSON.stringify(report, null, 2) : String(out);
}

async function runReportTool(ctx, args) {
  const { scanId, format } = args;
  // 未知格式显式报错，不静默回落 JSON（exportReport 的兜底是 toJSON —— 对 MCP 调用方
  // 那是"要了 db-json 拿到整份报告"的静默不一致；enum 已声明，越界即调用方 bug）
  let fmt;
  try { fmt = validateReportFormat(format, 'json'); }
  catch (err) { return text({ error: mcpError(err) }, { isError: true }); }
  const report = await loadReport(ctx, String(scanId));
  if (!report) {
    const err = new AppError(ErrorCode.SCAN_NOT_FOUND, '扫描不存在或已归档');
    return text({ error: mcpError(err) }, { isError: true });
  }
  const out = await renderReportContent(ctx, scanId, fmt, report);
  // [D352] 不传 section/offset/limit → 仍是裸文本（D235 兼容）；传了 → 结构化窗口 + 游标
  const res = reportPayload(out, fmt, report, args);
  if (res.raw) return { content: [{ type: 'text', text: slimReportText(out, fmt) }] };
  return text(res.payload);
}

/** [D389] save_report 的安全文件名：只允许纯文件名（无路径分隔符/..），缺省 <scanId>.<ext>。 */
function safeReportFileName(scanId, fmt, fileName) {
  const ext = REPORT_FORMAT_EXT[fmt] || '.json';
  if (typeof fileName === 'string' && fileName.trim()) {
    const raw = fileName.trim();
    const base = path.basename(raw);
    if (base !== raw || base === '.' || base === '..' || /[\\/:*?"<>|\u0000-\u001f]/.test(base)) {
      throw new AppError(ErrorCode.INVALID_PARAM, 'fileName 只能是纯文件名，不能包含路径分隔符、.. 或非法字符');
    }
    if (base.length > 160) throw new AppError(ErrorCode.INVALID_PARAM, 'fileName 过长（最多 160 字符）');
    return base.toLowerCase().endsWith(ext.toLowerCase()) ? base : `${base}${ext}`;
  }
  const clean = String(scanId).replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 80) || 'report';
  return `${clean}${ext}`;
}

function resolveReportDir() {
  const custom = process.env.SQLI_MCP_REPORT_DIR;
  const dir = custom && custom.trim() ? custom.trim() : path.join(process.cwd(), 'reports', 'mcp');
  return path.resolve(dir);
}

async function saveReportTool(ctx, args) {
  let fmt;
  try { fmt = validateReportFormat(args.format, 'markdown'); }
  catch (err) { return text({ error: mcpError(err) }, { isError: true }); }
  const scanId = String(args.scanId || '');
  const report = await loadReport(ctx, scanId);
  if (!report) {
    const err = new AppError(ErrorCode.SCAN_NOT_FOUND, '扫描不存在或已归档');
    return text({ error: mcpError(err) }, { isError: true });
  }
  let savedPath;
  try {
    const dir = resolveReportDir();
    const name = safeReportFileName(scanId, fmt, args.fileName);
    savedPath = path.join(dir, name);
    const content = await renderReportContent(ctx, scanId, fmt, report);
    mkdirSync(dir, { recursive: true });
    writeFileSync(savedPath, content, 'utf8');
    return text({
      scanId,
      format: fmt,
      savedPath,
      reportDir: dir,
      bytes: Buffer.byteLength(content, 'utf8'),
      chars: content.length,
      savedAt: new Date().toISOString(),
    });
  } catch (err) {
    if (err instanceof AppError) return text({ error: mcpError(err) }, { isError: true });
    const wrapped = new AppError(ErrorCode.UNKNOWN, `报告保存失败：${err?.message || err}`);
    return text({ error: mcpError(wrapped) }, { isError: true });
  }
}

/**
 * [D352] preflight：真实 method/body/headers/cookie 基线 + 零 payload 的注入点发现。
 */
async function runPreflightTool(args) {
  const effective = prepareMcpArgs(args);
  const notes = [];
  // ① 可达性：1 次**调用方声明的真实形态**基线（method / body / headers / cookie 全带）
  //    [D352] 旧实现硬编码 GET：POST 目标于是"预检可达、run_scan 401"，代理据此做出的
  //    下一步决策建立在假前提上。SSRF 防护仍在 httpClient 内逐请求执行。
  let pre;
  try {
    pre = await runMcpPreflight(effective);
  } catch (e) {
    return text(
      {
        reachable: false,
        error: mcpError(e),
        hint: 'MCP 默认拒绝内网/回环目标；需由用户在宿主进程设 SSRF_ALLOW_PRIVATE=1 或显式授权 CIDR，代理不得代解锁',
      },
      { isError: true }
    );
  }
  if (Object.keys(pre.target.cookieParams || {}).length) {
    notes.push('Cookie 已作为会话携带；要测 Cookie 注入点需 run_scan 的 level>=2');
  }
  // ② 注入点发现（TargetParser 纯解析，不投 payload）：与基线请求共用同一份 target，
  //    杜绝"预检按 A 形态发现点、开打按 B 形态发包"的两套语义。
  let points = [];
  try {
    const parser = new TargetParser();
    points = (await parser.discover(createTarget(pre.target))).map((p) => ({
      location: p.location,
      param: p.param,
      originalValue: p.originalValue,
      precisionMarked: !!p.precisionMarked,
    }));
  } catch (e) {
    notes.push(`注入点发现失败：${e?.message || e}`);
  }
  return text({ reachable: true, baseline: pre.baseline, points, pointCount: points.length, notes });
}

/**
 * [D235] get_report 的文本出口：format=json 时在 MCP 层 minify —— exportReport 的 json 路径
 * （ReportGenerator.toJSON）是 pretty，那是 REST 下载面的人工可读语义；MCP 消费方是代理，
 * token 按字符计费。minify 先于截断执行，同一 20 万字符窗口装更多有效内容。
 * 非 JSON 串（自定义 exportReport 兜底等）保持原样，不做二次解释。
 * @param {unknown} out exportReport 返回的字符串（或 null 兜底后的 JSON 串）
 * @param {string} fmt get_report 的 format 参数
 * @returns {string} 可直接放进 text content 的文本（json=minify 单行；其余原样 + 截断帽）
 */
function slimReportText(out, fmt) {
  let s = String(out);
  if (fmt === 'json') {
    try { s = JSON.stringify(JSON.parse(s)); } catch { /* 非 JSON 串保持原样 */ }
  }
  if (s.length > 200000) {
    s = s.slice(0, 200000) + `\n…[截断，完整内容共 ${s.length} 字符，请用更小的 format 或分节读取]`;
  }
  return s;
}

/**
 * 工具结果包装：JSON 序列化为唯一 text content（isError 语义见 protocol.js 注释）。
 * [D235] 用 minify 而非 pretty：MCP 的消费方是 AI 代理（JSON.parse 后按语义读取），
 * token 按字符计费 —— 缩进与换行是纯开销。NDJSON 分帧只依赖信封层转义（protocol.js json()），
 * 内容层格式无关；需要人类可读输出的场合走 get_report 的 markdown/html format。
 * @param {unknown} obj
 * @param {{isError?: boolean}} [opts]
 * @returns {{content: Array<{type: string, text: string}>, isError?: boolean}}
 */
function text(obj, { isError } = {}) {
  /** @type {{content: Array<{type: string, text: string}>, isError?: boolean}} */
  const result = { content: [{ type: 'text', text: JSON.stringify(obj) }] };
  if (isError) result.isError = true;
  return result;
}

/**
 * [D352] 扫描执行失败归因随状态一并返回。
 * 场景：总超时（SCAN_TIMEOUT）或引擎异常后，ScanManager.status() 只给 status='error'，
 * 调用方看到 "error" 却不知道是"没跑完"还是"跑完了但出错"，也就无从判断能不能重试。
 * @param {object} ctx 工具上下文
 * @param {string} scanId 扫描 id
 * @param {object} st ScanManager.status() 结果
 * @returns {Promise<object>} 附带 error 字段的状态（无归因时原样返回）
 */
async function withExecutionError(ctx, scanId, st) {
  const report = ctx.scanManager && typeof ctx.scanManager.getReport === 'function'
    ? await ctx.scanManager.getReport(scanId)
    : null;
  const executionError = report && report.summary && report.summary.executionError;
  if (!executionError) return st;
  return {
    ...st,
    error: {
      code: executionError.code || 'TOOL_CALL_FAILED',
      message: String(executionError.message || ''),
      retryable: executionError.retryable === true,
    },
  };
}

/** 供 index.js：工具名 → run 闭包映射 */
export function buildToolDispatch(ctx) {
  const tools = [...buildTools(ctx), createSqlmapScanTool(ctx)];
  const byName = new Map(tools.map((t) => [t.name, t]));
  return {
    listTools: () =>
      tools.map(({ name, description, inputSchema }) => ({ name, description, inputSchema })),
    callTool: async (name, args) => {
      const tool = byName.get(name);
      if (!tool) throw new Error(`未知工具：${name}`);
      try {
        return await tool.run(args || {});
      } catch (e) {
        // 业务错误（目标不可达 / 配置被闸拒绝 / 点位筛光等）：按 MCP 语义转成 isError **结果**
        // —— 调用方（AI 代理）需要拿到可读原因并自行决定下一步，而不是收到协议层 INTERNAL。
        // 只有真正的实现 bug 才向上抛（protocol.js 兜成 INTERNAL_ERROR）。
        // [D352] 结构化错误（code/message/retryable）：代理要靠 code 判「换个参数重试」
        // 还是「这条目标压根不能打」，纯字符串 message 只能让人去猜。
        return text({ error: mcpError(e), tool: name }, { isError: true });
      }
    },
  };
}
