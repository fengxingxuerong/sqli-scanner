// ============================================================================
// oneClickSqlmap.mjs —— 一键扫描的 sqlmap 引擎分支（[D429]）
//
// 为什么补：GUI 已有「目标 URL → 选 sqlmap → 一键出报告」，MCP 有 sqlmap_scan，
// 但交付层主入口 scripts/one-click-scan.mjs 只能跑内置引擎 —— 同一个「一键出漏洞」
// 目标在 CLI 上被拆成两条命令、两套报告出口。本模块让
//   node scripts/one-click-scan.mjs -u <url> --engine sqlmap
// 产出与内置引擎**同构**的目录：report.html / report.json / report.md / manifest.json。
//
// 口径（与 bin/cli.js --engine sqlmap、GUI 保持一致）：
//   · 只支持单目标 -u（或 -r 解析出的单请求）；-d 直连与批量显式拒绝；
//   · 报告格式只支持 html/json/markdown；sarif/csv 是内置引擎渲染器，显式拒绝不静默降级；
//   · --diff-base / --fix-prompt / --repro-check / --tamper 都基于内置引擎报告结构或本地
//     tamper 注册表，sqlmap 模式一律显式拒绝（避免「要了却静默不产出」）；
//   · 退出码：completed 且有命中 → 2；completed 无命中 → 0；失败/超时/未完成 → 1
//     （sqlmap 报告无 CVSS 分级，命中即按高危门禁处理，与 CLI 同源）。
// ============================================================================
import { writeFileSync, mkdirSync, copyFileSync } from 'node:fs';
import { join, resolve, basename, isAbsolute } from 'node:path';
import {
  SqlmapBridge,
  waitForSqlmapReport,
  renderSqlmapMarkdown,
  renderSqlmapHtml,
} from '../../server/src/engine/sqlmapBridge.js';
import { buildSqlmapInput } from '../../server/bin/cli/sqlmapMode.js';
import { resolveSqlmapArtifactPath } from '../../server/src/services/sqlmapReportStore.js';
import { assertSafeHttpTarget } from '../../server/src/core/httpClient.js';
import { parseScope, assertInScope } from '../../server/src/core/scopeGuard.js';
import * as scanLedger from '../../server/src/services/scanLedger.js';
import { runDiffGate } from './diffGateRun.mjs';
import { diffManifest } from './manifestFields.mjs';
import { renderFixPrompts } from '../../server/src/services/fixPrompt.js';

const SQLMAP_FORMATS = ['html', 'json', 'markdown'];
const AUTHORIZATION_NOTE =
  '本报告仅供授权安全测试使用；未获授权对任何系统进行扫描、测试或数据提取均可能违反法律法规。';

/** @param {any} args */
export function isSqlmapEngine(args) {
  return String(args?.engine || '').toLowerCase() === 'sqlmap';
}

/**
 * [D436] 批量目标源：`--openapi <规范>` 或 `-m <URL 列表/请求集合>`。
 * @param {any} args
 * @returns {boolean}
 */
export function isSqlmapBatch(args) {
  return Boolean(args?.openapi || args?.batch);
}

/**
 * sqlmap 分支的启动前硬拒：参数组合若无法兑现就早退，绝不静默跳过。
 * @param {{args: any, opts: any}} p
 */
export function assertSqlmapOneClickSupported({ args, opts }) {
  if (args.direct) throw new Error('--engine sqlmap 不支持 -d 直连（sqlmap 需要 HTTP 目标）；直连请用内置引擎');
  if (args.tamper) {
    throw new Error('--tamper 是内置引擎的插件链；sqlmap 模式请用 --sqlmap-args "--tamper=space2comment" 透传');
  }
  if (args.reproCheck) throw new Error('--repro-check 基于内置引擎 PoC 结构，sqlmap 模式不支持');
  if (isSqlmapBatch(args)) {
    if (opts?.diffBase) throw new Error('批量 sqlmap 暂不支持 --diff-base（逐目标比对请用单目标 -u）');
    if (args.fixPrompt) throw new Error('批量 sqlmap 暂不支持 --fix-prompt（逐目标生成请用单目标 -u）');
  }
  const bad = (opts.formats || []).filter((f) => !SQLMAP_FORMATS.includes(f));
  if (bad.length) {
    throw new Error(`--engine sqlmap 不支持格式 ${bad.join(', ')}（可用：${SQLMAP_FORMATS.join('|')}；sarif/csv 是内置引擎渲染器）`);
  }
}

/**
 * [D436] sqlmap 批量退出码（纯函数）——与单目标口径对齐：
 * 任一目标未完成/失败 → 1（整批不认证为通过，优先级高于命中）；
 * 全部 completed 且有命中 → 2；全部 completed 且 0 命中 → 0。
 * @param {{total?:number, failed?:number, withVulns?:number}} summary
 * @returns {number}
 */
export function sqlmapBatchExitCode(summary) {
  if ((Number(summary?.total) || 0) === 0) return 1;
  if ((Number(summary?.failed) || 0) > 0) return 1;
  return (Number(summary?.withVulns) || 0) > 0 ? 2 : 0;
}

/**
 * [D436] 批量结果汇总（纯函数）：totals + exitCode。
 * 只统计 completed 目标的命中数；未完成目标一律记 failed（不按「未检出」认证）。
 * @param {Array<{status?:string, vulns?:number}>} entries
 */
export function summarizeSqlmapBatch(entries) {
  const list = Array.isArray(entries) ? entries : [];
  const completed = list.filter((e) => e?.status === 'completed');
  const withVulns = completed.filter((e) => (Number(e?.vulns) || 0) > 0);
  const summary = {
    total: list.length,
    completed: completed.length,
    withVulns: withVulns.length,
    vulns: completed.reduce((n, e) => n + (Number(e?.vulns) || 0), 0),
    failed: list.length - completed.length,
  };
  return { ...summary, exitCode: sqlmapBatchExitCode(summary) };
}

/**
 * [D436] 批量里单个目标的报告目录名：序号保证唯一（同主机多端点不会互相覆盖）。
 * @param {number} index 1 起的序号
 * @param {string} url 目标 URL
 * @returns {string}
 */
export function sqlmapBatchTargetDir(index, url) {
  return `${String(index).padStart(2, '0')}-${hostOf(url)}`;
}

function printInstallGuide() {
  console.error('[one-click] 未找到 sqlmap 运行时，无法执行 --engine sqlmap。三种解决方式（任选其一）：');
  console.error('  1) 用带内置 sqlmap 的便携包/桌面端（本仓库 dist-portable 产物已内置 Python + sqlmap）');
  console.error('  2) 在仓库根执行 npm run tools:prepare（下载内置 sqlmap 到 server/tools/）');
  console.error('  3) 自装 sqlmap 并设置环境变量 SQLMAP_PATH 指向 sqlmap.py（或用 SQLMAP_BIN 指向可执行文件）');
}

function hostOf(url) {
  try {
    return new URL(url).hostname.replace(/[^a-zA-Z0-9.-]/g, '_');
  } catch {
    return 'sqlmap';
  }
}

function timestamp() {
  return new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
}

/** @param {any} v */
function findingOf(v) {
  return {
    param: v?.param || null,
    location: v?.location || null,
    technique: v?.technique || null,
    titles: Array.isArray(v?.titles) ? v.titles : [],
    raw: v?.raw || null,
  };
}

function writeReports(report, formats, outDir) {
  const files = [];
  for (const fmt of formats) {
    const [name, text] = fmt === 'html'
      ? ['report.html', renderSqlmapHtml(report)]
      : fmt === 'markdown'
        ? ['report.md', renderSqlmapMarkdown(report)]
        : ['report.json', JSON.stringify(report, null, 2)];
    writeFileSync(join(outDir, name), text, 'utf-8');
    files.push(name);
  }
  return files;
}

function exportArtifacts(scanId, report, outDir, files) {
  const artifacts = Array.isArray(report?.artifacts) ? report.artifacts : [];
  if (!artifacts.length) return;
  const dir = join(outDir, 'artifacts');
  for (const a of artifacts) {
    const src = resolveSqlmapArtifactPath(scanId, a.id);
    if (!src) continue;
    try {
      mkdirSync(dir, { recursive: true });
      const dest = join(dir, a.name);
      copyFileSync(src, dest);
      files.push(join('artifacts', basename(dest)));
    } catch (e) {
      console.error(`[one-click] 导出 SQLite 产物失败（${a.name}）：${e?.message ?? e}`);
    }
  }
}

function printSqlmapBrief(report, files, outDir) {
  const vulns = Array.isArray(report.vulns) ? report.vulns : [];
  console.log('');
  console.log('═══════════════════════════════════════════════════════════════');
  console.log('  扫描结果（引擎：sqlmap）');
  console.log('═══════════════════════════════════════════════════════════════');
  console.log(`  目标      : ${report.target?.url || '-'}`);
  console.log(`  状态      : ${report.status}    确认注入点: ${vulns.length} 个`);
  if (vulns.length) {
    console.log('');
    console.log('  漏洞清单（参数 / 位置 / 技术）:');
    for (const v of vulns) {
      console.log(`    - ${v.param || '未知'}${v.location ? `（${v.location}）` : ''}：${v.technique || 'unknown'}`);
      if (Array.isArray(v.titles) && v.titles.length) console.log(`      细分类型: ${v.titles.join('；')}`);
    }
  } else {
    console.log('  未检出注入点（sqlmap 未确认 ≠ 绝对无漏洞，建议核对日志与测试等级）');
  }
  console.log('');
  console.log('  产出文件:');
  for (const f of files) console.log(`    ${f}`);
  console.log(`  目录: ${outDir}`);
  console.log('');
  console.log(`  ⚠ ${AUTHORIZATION_NOTE}`);
}

/** 目标校验（SSRF + scope）并构造桥输入；失败抛错由调用方统一回 1。 */
async function prepareTarget(args) {
  const input = buildSqlmapInput(args);
  await assertSafeHttpTarget(input.target.url);
  const scopeRules = parseScope(args.scope ? String(args.scope).split(',').map((s) => s.trim()) : []);
  if (scopeRules.enabled) assertInScope(input.target.url, scopeRules);
  return input;
}

/** 启动桥并等到终态；失败/超时返回 {code:1}，不产出假报告。 */
async function scanWithBridge(bridge, input, args) {
  let scanId;
  try {
    scanId = bridge.start(input);
  } catch (e) {
    console.error(`[one-click] sqlmap 启动失败：${e?.message || e}`);
    return { code: 1 };
  }
  const limitMs = Number(args.timeoutMs) > 0 ? Number(args.timeoutMs) : 30 * 60 * 1000;
  const { report, timedOut } = await waitForSqlmapReport(bridge, scanId, limitMs);
  if (!report) {
    console.error('[one-click] sqlmap 报告丢失（任务已回收）');
    return { code: 1 };
  }
  if (timedOut) {
    bridge.stop(scanId);
    console.error(`[one-click] sqlmap 扫描超时（--timeout ${limitMs}ms），已停止`);
    return { code: 1 };
  }
  return { scanId, report };
}

function buildManifest({ scanId, report, input, files, outDir, durationMs, diffInfo, opts }) {
  return {
    tool: 'sqli-scanner',
    generator: 'scripts/one-click-scan.mjs',
    engine: 'sqlmap',
    scanId,
    target: report.target?.url || input.target.url,
    method: report.target?.method || input.target.method || 'GET',
    status: report.status,
    startedAt: report.startedAt || null,
    finishedAt: report.finishedAt || null,
    durationMs,
    summary: { totalVulns: (report.vulns || []).length },
    findings: (report.vulns || []).map(findingOf),
    files: files.map((f) => (isAbsolute(f) ? f : join(outDir, f))),
    diff: diffManifest(diffInfo),
    gate: { failSeverities: opts.failSeverities || null },
    authorization: AUTHORIZATION_NOTE,
  };
}

/**
 * [D432] `--fix-prompt`：按台账形态的漏洞逐条生成修复提示词。
 * 默认落 `<outDir>/fix-prompts/`；显式给出目录时直接写该目录（与内置引擎同语义）。
 * 返回写入目录与份数；未启用时返回 null。
 * @param {object} ledgerReport
 * @param {any} args
 * @param {string} outDir
 * @param {string[]} files 相对/绝对路径清单（外部目录用绝对路径）
 */
function writeFixPrompts(ledgerReport, args, outDir, files) {
  if (!args.fixPrompt) return null;
  const explicit = typeof args.fixPrompt === 'string' && args.fixPrompt.trim() ? args.fixPrompt : null;
  const defaultDir = join(outDir, 'fix-prompts');
  const dir = explicit ? resolve(explicit) : defaultDir;
  const { index, items } = renderFixPrompts(ledgerReport, {
    url: ledgerReport.target.url,
    engine: 'sqlmap',
    verdict: ledgerReport.summary.verdict,
  });
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, 'README.md'), index, 'utf-8');
  for (const it of items) writeFileSync(join(dir, it.file), it.content, 'utf-8');
  const labels = [join(dir, 'README.md'), ...items.map((it) => join(dir, it.file))];
  for (const p of labels) files.push(dir === defaultDir ? join('fix-prompts', basename(p)) : p);
  return { dir, count: items.length };
}

function sqlmapExitCode(report) {
  if (report.status !== 'completed') {
    console.error(`[one-click] sqlmap 状态=${report.status}（非 completed）→ exit 1，不按「未检出」认证`);
    return 1;
  }
  return (report.vulns || []).length > 0 ? 2 : 0;
}

function toPoint(v, i) {
  return { id: `sqlmap-${i + 1}`, location: v.location || 'GET', param: v.param || null };
}

function splitTechniques(v) {
  const list = String(v.technique || 'sqlmap').split('/').map((s) => s.trim()).filter(Boolean);
  return list.length ? list : ['sqlmap'];
}

function toVuln(v, pointId, tech, id) {
  return {
    id,
    pointId,
    param: v.param || null,
    location: v.location || 'GET',
    technique: tech,
    riskLevel: 'High',
    vulnType: { key: 'sql_injection', nameZh: 'SQL 注入（sqlmap 确认）', cwe: 'CWE-89' },
    description: Array.isArray(v.titles) ? v.titles.join('；') : '',
    payloads: [],
    poc: v.raw ? { raw: v.raw } : null,
  };
}

function buildSummary(points, vulns) {
  return {
    totalPoints: points.length,
    totalVulns: vulns.length,
    byRisk: vulns.length ? { High: vulns.length } : {},
    verdict: vulns.length ? 'vulnerability_detected' : 'no_vulnerability_detected',
    validity: { status: 'reliable', reliable: true },
  };
}

function buildMeta(report, scanId, durationMs) {
  const url = report?.target?.url || '';
  return {
    scanId,
    engine: 'sqlmap',
    target: { url, baseUrl: url, method: report?.target?.method || 'GET' },
    startedAt: report?.startedAt || null,
    finishedAt: report?.finishedAt || null,
    durationMs,
    dbms: report?.result?.dbms || null,
  };
}

/**
 * [D431] sqlmap 报告 → 扫描台账/ diff 门禁使用的标准报告形态。
 *
 * sqlmap 报告只有 param/location/technique/titles，没有本地引擎的 points/vulns 分级。
 * 这里做**单向适配**（不改 sqlmap 原始报告）：
 *   · points 与注入点一一对应，pointId 固定为 `sqlmap-N`（同一次报告内稳定）；
 *   · 一条 sqlmap 命中的多技术（"boolean / error / UNION"）拆成多条漏洞，与内置引擎
 *     「一条漏洞 = 一个技术通道」同形 —— 否则技术集扩张会被 diff 误判成
 *     「旧发现已修复 + 新发现」，把「同一注入点仍在」说成修好了；
 *   · 风险统一记为 High：sqlmap 只确认「存在注入」，不给 CVSS；命中即按高危门禁处理，
 *     与 CLI `--engine sqlmap` 的退出码口径一致；
 *   · completed 视为结论可信（validity.reliable=true），其它状态不写台账。
 * @param {{report: any, scanId: string, durationMs?: number}} p
 * @returns {object}
 */
export function sqlmapReportToLedger({ report, scanId, durationMs = null }) {
  const src = Array.isArray(report?.vulns) ? report.vulns : [];
  const points = src.map(toPoint);
  const vulns = [];
  src.forEach((v, i) => {
    for (const tech of splitTechniques(v)) {
      vulns.push(toVuln(v, points[i].id, tech, `sqlmap-v${i + 1}-${vulns.length + 1}`));
    }
  });
  return {
    ...buildMeta(report, scanId, durationMs),
    riskLevel: vulns.length ? 'High' : 'Safe',
    points,
    vulns,
    summary: buildSummary(points, vulns),
  };
}

/** 写台账（失败只 warn，不影响报告已落盘）；返回是否写入成功。 */
function recordLedger(ledgerReport, report) {
  try {
    scanLedger.recordScan(ledgerReport, {
      html: renderSqlmapHtml(report),
      markdown: renderSqlmapMarkdown(report),
    });
    return true;
  } catch (e) {
    console.error(`[one-click] sqlmap 台账登记失败（不影响报告）：${e?.message || e}`);
    return false;
  }
}

function writePromptsIfRequested(args, ledgerReport, report, outDir, files) {
  if (!args.fixPrompt) return null;
  if (!ledgerReport) {
    console.error(`[one-click] sqlmap 状态=${report.status}，结论不可信，跳过 --fix-prompt`);
    return null;
  }
  return writeFixPrompts(ledgerReport, args, outDir, files);
}

/** 台账 / 修复提示词 / diff 门禁三件副作用；返回 prompts、diffInfo 或提前退出码。 */
function emitSideEffects({ args, opts, ledgerReport, report, input, outDir, files }) {
  if (opts.ledger && ledgerReport) recordLedger(ledgerReport, report);
  const prompts = writePromptsIfRequested(args, ledgerReport, report, outDir, files);
  if (!opts.diffBase) return { prompts, diffInfo: null, code: null };
  if (!ledgerReport) {
    console.error(`[one-click] sqlmap 状态=${report.status}，结论不可信，拒绝执行 diff 门禁 → exit 1`);
    return { prompts, diffInfo: null, code: 1 };
  }
  return { prompts, diffInfo: runDiffGate({ opts, report: ledgerReport, target: input.target.url, outDir, files }), code: null };
}

/**
 * [D436] 批量里单个目标的参数：摘掉批量源旗标；集合条目走与内置批量同一套
 * scanArgsFromRequest 映射（method/body/cookie/headers）。
 * @param {any} args 全局参数
 * @param {any} item 展开后的条目（URL 字符串或集合请求对象）
 * @param {'urls'|'collection'} kind 目标源形态
 * @param {(a:any, item:any)=>any} scanArgsFromRequest 集合条目 → 扫描参数（bin/cli/batchTargets.js）
 * @returns {any}
 */
function deriveBatchItemArgs(args, item, kind, scanArgsFromRequest) {
  const base = { ...args };
  delete base.openapi;
  delete base.openapiBase;
  delete base.openapiTags;
  delete base.batch;
  if (kind === 'collection' && item && typeof item === 'object') return scanArgsFromRequest(base, item);
  return { ...base, url: typeof item === 'string' ? item : String(item?.url || '') };
}

/**
 * [D436] 跑批量里的一个目标：目标校验 → sqlmap → 落盘同构报告目录（report.* + manifest + artifacts）。
 * 失败不抛出（故障隔离）：记进 entry.error，由汇总点名，不影响其它目标。
 * @param {object} p
 * @returns {Promise<object>} 汇总条目
 */
async function runSqlmapBatchItem({ bridge, args, item, index, outDir, opts, kind, scanArgsFromRequest, t0 }) {
  const itemArgs = deriveBatchItemArgs(args, item, kind, scanArgsFromRequest);
  const url = String(itemArgs.url || '');
  const entry = {
    index, url,
    method: String(itemArgs.method || 'GET').toUpperCase(),
    status: 'failed', scanId: null, vulns: 0, dir: null, error: null,
  };
  let input;
  try {
    input = await prepareTarget(itemArgs);
  } catch (e) {
    entry.error = String(e?.message || e);
    return entry;
  }
  const run = await scanWithBridge(bridge, input, args);
  if (run.code) {
    entry.error = 'sqlmap 未产出可用报告（启动失败/超时/报告丢失）';
    return entry;
  }
  const { scanId, report } = run;
  entry.scanId = scanId;
  entry.status = report.status;
  entry.vulns = (report.vulns || []).length;

  const dirName = sqlmapBatchTargetDir(index, url);
  const targetDir = join(outDir, dirName);
  mkdirSync(targetDir, { recursive: true });
  const files = writeReports(report, opts.formats, targetDir);
  exportArtifacts(scanId, report, targetDir, files);
  const durationMs = Date.now() - t0;
  const manifest = buildManifest({ scanId, report, input, files, outDir: targetDir, durationMs, diffInfo: null, opts });
  writeFileSync(join(targetDir, 'manifest.json'), JSON.stringify(manifest, null, 2), 'utf-8');
  entry.dir = dirName;

  if (report.status === 'completed' && opts.ledger) {
    recordLedger(sqlmapReportToLedger({ report, scanId, durationMs }), report);
  }
  return entry;
}

function printSqlmapBatchBrief(doc, outDir) {
  console.log('');
  console.log('═══════════════════════════════════════════════════════════════');
  console.log('  批量扫描结果（引擎：sqlmap）');
  console.log('═══════════════════════════════════════════════════════════════');
  console.log(`  目标总数  : ${doc.totals.total}    完成: ${doc.totals.completed}    失败/未完成: ${doc.totals.failed}`);
  console.log(`  命中目标  : ${doc.totals.withVulns}    确认注入点: ${doc.totals.vulns}`);
  for (const t of doc.targets) {
    const hit = t.vulns ? `  命中 ${t.vulns}` : '';
    const dir = t.dir ? `  → ${t.dir}/` : '';
    const err = t.error ? `  （${t.error}）` : '';
    console.log(`    [${t.index}] ${t.url} → ${t.status}${hit}${dir}${err}`);
  }
  console.log('');
  console.log(`  汇总清单: summary.json    目录: ${outDir}`);
  console.log(`  退出码: ${doc.exitCode}（0=全部完成且无命中 / 2=有命中 / 1=有目标未完成或失败）`);
  console.log(`  ⚠ ${AUTHORIZATION_NOTE}`);
}

/**
 * [D436] 批量 sqlmap：`--openapi <规范>` / `-m <URL 列表或请求集合>` ⇒ 逐目标一键 sqlmap，
 * 每目标一个同构报告目录（report.html/json/markdown + manifest.json + artifacts/），外加
 * 根目录 summary.json（目标清单 + 汇总 + 退出码依据）。串行执行：sqlmap 自身有并发上限，
 * 批量优先稳定、可追溯（与内置批量并发池的差异在文档里写明）。
 * @param {{args:any, opts:any, baseDir:string}} p
 * @returns {Promise<number>}
 */
async function runOneClickSqlmapBatch({ args, opts, baseDir }) {
  const bridge = new SqlmapBridge();
  if (!bridge.status().available) {
    printInstallGuide();
    return 1;
  }
  const { loadBatchInput } = await import('../../server/bin/cli/openapiInput.js');
  const { scanArgsFromRequest } = await import('../../server/bin/cli/batchTargets.js');
  let expanded;
  try {
    expanded = await loadBatchInput(args);
  } catch (e) {
    console.error(`[one-click] ${e?.message || e}`);
    return 1;
  }
  const items = Array.isArray(expanded.items) ? expanded.items : [];
  console.error(`批量目标来源：${expanded.kind === 'collection' ? `请求集合（${expanded.format}）` : 'URL 列表'} ⇒ 展开 ${items.length} 个目标`);
  for (const w of expanded.warnings || []) console.error(`  [提示] ${w}`);
  if (!items.length) {
    console.error('批量目标为空：URL 列表模式下每行须为 http(s) 地址；集合/OpenAPI 模式下未解析出可用请求。');
    return 1;
  }

  const outDir = resolve(baseDir, args.out || join('reports', `sqlmap-batch-${timestamp()}`));
  mkdirSync(outDir, { recursive: true });
  const t0 = Date.now();
  const entries = [];
  for (let i = 0; i < items.length; i += 1) {
    const entry = await runSqlmapBatchItem({
      bridge, args, item: items[i], index: i + 1, outDir, opts, kind: expanded.kind, scanArgsFromRequest, t0,
    });
    entries.push(entry);
    if (!opts.quiet) console.error(`[${i + 1}/${items.length}] ${entry.url} → ${entry.status}${entry.error ? `（${entry.error}）` : ''}`);
  }
  const summary = summarizeSqlmapBatch(entries);
  const doc = {
    tool: 'sqli-scanner',
    generator: 'scripts/one-click-scan.mjs',
    engine: 'sqlmap',
    mode: 'batch',
    source: { kind: expanded.kind, format: expanded.format || null },
    startedAt: new Date(t0).toISOString(),
    finishedAt: new Date().toISOString(),
    durationMs: Date.now() - t0,
    totals: {
      total: summary.total,
      completed: summary.completed,
      failed: summary.failed,
      withVulns: summary.withVulns,
      vulns: summary.vulns,
    },
    exitCode: summary.exitCode,
    targets: entries,
    authorization: AUTHORIZATION_NOTE,
  };
  writeFileSync(join(outDir, 'summary.json'), JSON.stringify(doc, null, 2), 'utf-8');
  printSqlmapBatchBrief(doc, outDir);
  return summary.exitCode;
}

/**
 * 执行 sqlmap 一键扫描并落盘同构报告；返回进程退出码。
 * @param {{args: any, opts: any, baseDir: string}} p
 * @returns {Promise<number>}
 */
export async function runOneClickSqlmap({ args, opts, baseDir }) {
  try {
    assertSqlmapOneClickSupported({ args, opts });
  } catch (e) {
    console.error(`[one-click] ${e?.message || e}`);
    return 1;
  }
  // [D436] --openapi / -m：多目标批量（逐目标 sqlmap + 同构报告目录 + summary.json）
  if (isSqlmapBatch(args)) return runOneClickSqlmapBatch({ args, opts, baseDir });

  const bridge = new SqlmapBridge();
  if (!bridge.status().available) {
    printInstallGuide();
    return 1;
  }

  let input;
  try {
    input = await prepareTarget(args);
  } catch (e) {
    console.error(`[one-click] ${e?.message || e}`);
    return 1;
  }

  if (!opts.quiet) {
    console.log('═══════════════════════════════════════════════════════════════');
    console.log('  sqli-scanner 一键扫描（引擎：sqlmap 深度检测）');
    console.log('═══════════════════════════════════════════════════════════════');
    console.log(`  目标      : ${input.target.url}`);
    console.log(`  请求方法  : ${input.target.method || 'GET'}`);
    console.log(`  输出格式  : ${opts.formats.join(', ')}`);
    console.log(`  ⚠ ${AUTHORIZATION_NOTE}`);
    console.log('');
  }

  const t0 = Date.now();
  const run = await scanWithBridge(bridge, input, args);
  if (run.code) return run.code;
  const { scanId, report } = run;

  const outDir = resolve(baseDir, args.out || join('reports', `${hostOf(input.target.url)}-sqlmap-${timestamp()}`));
  mkdirSync(outDir, { recursive: true });
  const files = writeReports(report, opts.formats, outDir);
  exportArtifacts(scanId, report, outDir, files);

  // [D431] 台账 + diff 门禁：只有 completed 的 sqlmap 报告才配当基线/参与认证
  const ledgerReport = report.status === 'completed'
    ? sqlmapReportToLedger({ report, scanId, durationMs: Date.now() - t0 })
    : null;
  const side = emitSideEffects({ args, opts, ledgerReport, report, input, outDir, files });
  if (side.code) return side.code;
  const { prompts, diffInfo } = side;

  const manifest = buildManifest({ scanId, report, input, files, outDir, durationMs: Date.now() - t0, diffInfo, opts });
  writeFileSync(join(outDir, 'manifest.json'), JSON.stringify(manifest, null, 2), 'utf-8');
  files.push('manifest.json');

  printSqlmapBrief(report, files, outDir);
  if (prompts) console.log(`  修复提示词: ${prompts.count} 份 → ${prompts.dir}`);
  if (diffInfo) {
    console.log('');
    console.log('  diff 门禁（--diff-base）：');
    console.log(`  基线扫描 : ${diffInfo.baseScanId}`);
    console.log(`  ${diffInfo.diff.summary}`);
    console.log(`  裁决     : exit ${diffInfo.decision.code} —— ${diffInfo.decision.reason}`);
    return diffInfo.decision.code;
  }
  return sqlmapExitCode(report);
}