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
import { join, resolve, basename } from 'node:path';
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

const SQLMAP_FORMATS = ['html', 'json', 'markdown'];
const AUTHORIZATION_NOTE =
  '本报告仅供授权安全测试使用；未获授权对任何系统进行扫描、测试或数据提取均可能违反法律法规。';

/** @param {any} args */
export function isSqlmapEngine(args) {
  return String(args?.engine || '').toLowerCase() === 'sqlmap';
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
  if (opts.diffBase) throw new Error('--diff-base 依赖内置引擎扫描台账，sqlmap 模式不支持；需要 diff 请用内置引擎');
  if (args.fixPrompt) throw new Error('--fix-prompt 基于内置引擎报告结构，sqlmap 模式不支持；可先看 report.md 的修复建议');
  if (args.reproCheck) throw new Error('--repro-check 基于内置引擎 PoC 结构，sqlmap 模式不支持');
  const bad = (opts.formats || []).filter((f) => !SQLMAP_FORMATS.includes(f));
  if (bad.length) {
    throw new Error(`--engine sqlmap 不支持格式 ${bad.join(', ')}（可用：${SQLMAP_FORMATS.join('|')}；sarif/csv 是内置引擎渲染器）`);
  }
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

function buildManifest({ scanId, report, input, files, outDir, durationMs }) {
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
    files: files.map((f) => join(outDir, f)),
    authorization: AUTHORIZATION_NOTE,
  };
}

function sqlmapExitCode(report) {
  if (report.status !== 'completed') {
    console.error(`[one-click] sqlmap 状态=${report.status}（非 completed）→ exit 1，不按「未检出」认证`);
    return 1;
  }
  return (report.vulns || []).length > 0 ? 2 : 0;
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

  const manifest = buildManifest({ scanId, report, input, files, outDir, durationMs: Date.now() - t0 });
  writeFileSync(join(outDir, 'manifest.json'), JSON.stringify(manifest, null, 2), 'utf-8');
  files.push('manifest.json');

  printSqlmapBrief(report, files, outDir);
  return sqlmapExitCode(report);
}