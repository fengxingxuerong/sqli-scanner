#!/usr/bin/env node
// ============================================================================
// one-click-scan.mjs —— 一键式扫描 + 全套结构化报告产出（交付层主入口）
// ============================================================================
// 解决什么问题（实测缺口）：
//   现状下要拿到一份完整交付物，需要「先起 REST 服务 → 再调 CLI → 或手工拼 --format」，
//   且一次只落一种格式；server/one-click-scan.mjs 更是只把结果打在 stdout、不落盘。
//   本脚本把「目标校验 → 扫描 → 全套报告落盘 → 机器可读清单」压成**一条命令**：
//
//     node scripts/one-click-scan.mjs -u "http://target/page?id=1"
//
//   产出目录（默认 reports/<host>-<时间戳>/）：
//     report.html    人读交付物（含执行摘要/漏洞清单/PoC/修复建议/WAF 交战）
//     report.json    机器可读完整报告（含逐条 PoC 证据链）
//     report.md      Markdown 交付物（可贴进工单/知识库）
//     report.sarif   SARIF 2.1.0（对接 GitHub Security / DefectDojo，可选）
//     report.csv     漏洞表 + 拖库数据（Excel 可开，可选）
//     manifest.json  本次扫描的结构化清单（元信息 + 漏洞索引 + 文件清单 + 授权声明）
//
// 设计约束：
//   - **零重复实现**：参数解析复用 server/bin/cli/args.js，配置构建复用 cli/config.js，
//     扫描编排复用 bin/cli.js 的 runSingleScan（scope 登记 / 进度事件 / 终态轮询全在其中），
//     报告渲染复用 ReportGenerator。本文件的职责只有「编排 + 落盘 + 摘要」。
//   - **不预启动 REST 服务**：直接持有 ScanManager，一条命令即可跑（对标 sqlmap 的调用形态）。
//   - 退出码对标 CI 门禁：Critical/High → 2，其余 → 0，执行失败 → 1；
//     [D329] 结论不可信/报告未完成（目标不可达、全被拦截、被总超时截断）→ 1；
//     --allow-inconclusive 只放行结论不可信，不放行执行失败/未完成，也不改判红。
// ============================================================================

import { writeFileSync, mkdirSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { join, resolve, dirname, isAbsolute, basename } from 'node:path';
import { fileURLToPath } from 'node:url';

import { ScanManager } from '../server/src/engine/ScanManager.js';
import { ReportGenerator } from '../server/src/services/ReportGenerator.js';
// [D253] 退出码唯一真源：执行失败=1（不是「未检出」），与 cli.js 同源
// [D329] 结论不可信/未完成同样并入 1（目标不可达、被拦截、报告被截断）
import { scanExitCode, scanExecutionError, scanIncompleteReason, scanInconclusiveReason } from '../server/src/services/scanExit.js';
// [D42 2026-10-11 对标 sqlmap --dump-format] 拖库数据独立产物格式化（27 条既有单测钉行为）
import { formatDumpData } from '../server/src/engine/dumpFormat.js';
// [D45 2026-10-11] diff-aware CI 门禁：diff 计算与 REST /api/scan/:id/diff 同源（scanDiff），
// 基线解析与退出码裁决在 diffGate（纯函数，单测钉死三种出口）
import { diffReports } from '../server/src/engine/scanDiff.js';
import { findBaselineScanId, resolveBaselineReport, decideDiffExit, parseFailSeverities } from '../server/src/services/diffGate.js';
import { cvssFor } from '../server/src/services/reportDelivery.js';
import { VULN_TAXONOMY } from '../server/src/services/vulnTaxonomy.js';
import { parseScope } from '../server/src/core/scopeGuard.js';
// 生效配置的兜底展示值：buildConfig 只在显式传参时写入 level/risk，
// 未传时真实生效的是 defaults（level=1 / risk=2）。若此处凭空补 1，会把「risk=2（含
// time/stacked/oob）」误报成「risk=1」，交付摘要与报告正文自相矛盾——故从同一源头取。
import { defaults as DEFAULT_CONFIG } from '../server/src/config/defaults.js';
import * as scanLedger from '../server/src/services/scanLedger.js';
import { buildConfig } from '../server/bin/cli/config.js';
import { parseArgs, applyRequestFile, resolveTamperPlugins, unknownFlagError } from '../server/bin/cli/args.js';
// [D41 2026-10-11] 配置档案：与 bin/cli.js 同源预载（--config）/落盘（--save-config），
// 防两入口口径分叉 —— one-click 是 CI 入口，静默忽略 --config 比报错危险。
import { presetFromArgv, saveConfigFile } from '../server/bin/cli/configFile.js';
import { runSingleScan } from '../server/bin/cli.js';
// [D429] --engine sqlmap：同一份「一键出报告」目录结构，引擎换成 sqlmap 深度检测
import { runOneClickSqlmap } from './lib/oneClickSqlmap.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '..');

// [D370] 全局 npm 包从 node_modules 里启动：相对 -o 与默认 reports/ 应落在**调用方 cwd**，
// 而不是包目录（否则报告写进 node_modules，用户找不到）。本地 npm run scan 不设该 env，
// 行为与仓库根一致。抽成独立函数而非内联三元：main 已有复杂度基线，不许再涨。
function outputBase(env = process.env) {
  return env.SQLI_SCANNER_CWD ? resolve(env.SQLI_SCANNER_CWD) : ROOT;
}

// [D428] 批量/OpenAPI 目标源（--openapi / -m）由核心 CLI 展开多目标并逐目标扫描；
// 一键扫描只编排单目标，这里显式转交而不是报「缺少目标」或静默只扫第一个。
const BATCH_DELEGATE_FLAGS = new Set(['--openapi', '--openapi-base', '--openapi-tags', '-m', '--batch']);
function isBatchDelegatedArgv(argv) {
  return argv.some((a) => BATCH_DELEGATE_FLAGS.has(a)
    || /^--(openapi|openapi-base|openapi-tags|batch)=/.test(a));
}

function delegateBatchArgv(argv) {
  const cli = resolve(ROOT, 'server', 'bin', 'cli.js');
  const r = spawnSync(process.execPath, [cli, ...argv], {
    stdio: 'inherit',
    windowsHide: true,
    cwd: process.env.SQLI_SCANNER_CWD || process.cwd(),
  });
  if (r.error) {
    console.error(`[sqli-scanner] ${r.error.message}`);
    process.exit(1);
  }
  process.exit(r.status ?? 1);
}

// 支持的输出格式 → 渲染函数（未知格式在入口处被拒，不做静默回退：交付物格式必须确定）
const FORMATS = ['html', 'json', 'markdown', 'sarif', 'csv'];
const DEFAULTS_FORMATS = ['html', 'json', 'markdown'];

const AUTHORIZATION_NOTE =
  '本报告仅供授权安全测试使用；未获授权对任何系统进行扫描、测试或数据提取均可能违反法律法规。';

// ---------------------------------------------------------------------------
// 自定义参数（不污染 parseArgs 的既有键表：先摘出来，其余原样交给 CLI 解析器）
// 每个值型旗标一个校验器（规则彼此解耦）；表驱动分派，新增旗标 = 加一行注册。
// ---------------------------------------------------------------------------
function parseFormatsArg(v) {
  const list = String(v || '').split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
  const bad = list.filter((f) => !FORMATS.includes(f));
  if (bad.length) return { error: `--formats 含不支持的格式：${bad.join(', ')}（支持 ${FORMATS.join('/')}）` };
  return { formats: list.length ? list : null };
}

// [D45 2026-10-11] diff-aware CI 门禁（semgrep 语义）：--diff-base <scanId|auto>，
// 只对新增发现判红（exit 2），存量发现不阻塞（exit 0），结论不可信 → exit 1。
function parseDiffBaseArg(v) {
  const s = String(v || '').trim();
  if (!s) return { error: '--diff-base 需要值：<baselineScanId> 或 auto（按目标自动找台账里最近一次同目标扫描）' };
  if (s !== 'auto' && !/^[A-Za-z0-9_-]{1,64}$/.test(s)) {
    return { error: `--diff-base 形态非法：${s}（scanId 只认 [A-Za-z0-9_-]{1,64}，或 auto）` };
  }
  return { diffBase: s };
}

// [D152 2026-10-25] 判红口径可配（对标 nuclei -severity / semgrep --error 的分级门禁）：
// 显式给出才生效，不传 = 既有语义原样（diff 模式新增即红；普通模式 Critical/High 才红）。
function parseFailSeveritiesArg(v) {
  const parsed = parseFailSeverities(String(v || ''));
  if (!parsed.ok) return { error: parsed.error };
  return { failSeverities: parsed.severities };
}

const OWN_VALUE_FLAGS = new Map([
  ['--formats', parseFormatsArg],
  ['-F', parseFormatsArg],
  ['--fail-severities', parseFailSeveritiesArg],
  ['--diff-base', parseDiffBaseArg],
]);
const OWN_BOOL_FLAGS = new Map([
  ['--no-ledger', (o) => { o.ledger = false; }],
  ['--quiet', (o) => { o.quiet = true; }],
]);

function splitOwnArgs(argv) {
  const opts = { formats: [...DEFAULTS_FORMATS], ledger: true, quiet: false, open: false };
  const rest = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const boolApply = OWN_BOOL_FLAGS.get(a);
    if (boolApply) { boolApply(opts); continue; }
    const valueParse = OWN_VALUE_FLAGS.get(a);
    if (valueParse) {
      const r = valueParse(argv[++i]);
      if (r.error) return { opts, rest, error: r.error };
      for (const [k, val] of Object.entries(r)) if (k !== 'error' && val != null) opts[k] = val;
      continue;
    }
    rest.push(a);
  }
  return { opts, rest, error: null };
}

function printHelp() {
  const techniques = Object.values(VULN_TAXONOMY).map((t) => `    ${t.key.padEnd(13)} ${t.nameZh}（${t.cwe}）`).join('\n');
  console.log(`sqli-scanner 一键扫描（扫完自动产出全套结构化报告）

用法:
  node scripts/one-click-scan.mjs -u <url> [选项]
  node scripts/one-click-scan.mjs -r <请求文件> [选项]      # 从 Burp/curl 请求导入（对标 sqlmap -r）
  node scripts/one-click-scan.mjs -d <连接串> --sql-template '<SQL 含 {INJECT}>'
  sqli-scanner --openapi <规范文件|URL> [--openapi-base <url>] [--openapi-tags <tags>]
                                                         # OpenAPI 批量（对标 sqlmap --openapi；
                                                         # 与 -m 一样转交核心 CLI 逐目标扫描/出报告）

本脚本专属选项:
  -F, --formats <list>   输出格式，逗号分隔（默认 html,json,markdown；可选 sarif,csv）
      --engine <name>    扫描引擎：local（默认，内置引擎）| sqlmap（深度检测，一键出同构报告）。
                         sqlmap 模式只支持 html/json/markdown 与单目标 -u/-r，不支持
                         --diff-base/--fix-prompt/--repro-check/--tamper/-d（会显式拒绝）
      --sqlmap-args <s>  --engine sqlmap 时透传给 sqlmap 的原始参数（如 "--dbs --tables"）
      --diff-base <id|auto>  diff 门禁（[D45] semgrep 语义：只对新增发现判红）。与基线扫描
                             比对（auto=台账中最近一次同目标扫描），新增发现 → exit 2；
                             存量仍在 → exit 0（不阻塞无关 PR）；本次结论不可信或无基线可认
                             → exit 1（拒绝认证，不假绿）。产出 diff.json + manifest.diff
      --fail-severities <list>  判红口径（[D152] 对标 nuclei -severity）：逗号分隔
                             critical/high/medium/low 子集。显式给出才生效——普通模式
                             默认 Critical/High 才 exit 2，diff 模式默认新增即红；
                             给出后两个模式都按此口径判红（低于口径的新增如实披露不判红）
  -o, --out <dir>        输出目录（默认 reports/<主机名>-<时间戳>/）
      --fix-prompt [dir] 生成「给编码代理的修复提示词」（[D176]）：每条命中一份 Markdown，
                         含为什么能注入/该怎么改/改完怎么验（复测命令 + 期望 0 命中）。
                         不带值 ⇒ <输出目录>/fix-prompts/；带值 ⇒ 直接写该目录。不自动改代码
      --repro-check [dir] 复现检查（[D177]）：把每条命中的 PoC 重放 2 次判「已复现/单次命中/
                         不可重放」，写进 report.json 的 vuln.repro 与 summary.repro；同时产出
                         repro-*.sh + repro-*.expect.json（一致才 exit 0）。一致 ≠ 漏洞仍存在
      --no-ledger        不写扫描台账快照
      --quiet            精简输出（只打最终摘要）
  -h, --help             显示本帮助

扫描选项（与 bin/cli.js 完全一致，常用项）:
  -u, --url <url>              目标 URL
  -r, --request-file <file>    请求文件（优先于 -u）
      --method <GET|POST|...>  请求方法
      --body <json>            请求体（JSON 对象字符串）
      --cookie <str>           认证 Cookie（会话透传，非注入点）
      --header <k:v,k:v>       额外请求头
      --technique <list>       检测技术子集（缺省按引擎推荐）
      --level <1-5>            检测等级（默认 1）
      --risk <1-3>             风险等级（默认 1）
      --tamper <list>          tamper 插件链（WAF 绕过）
      --scope <list>           授权范围（域名/CIDR 白名单；留空不启用额外 scope，SSRF 防护仍生效）
      --proxy <url>            代理（如 http://127.0.0.1:7890）
      --timeout <ms>           扫描超时（默认 0 = 不限）
      --test-headers           把请求头作为注入点测试
      --test-path              把 URL path 数据段作为注入点（[D154] 末段必测 + 含数字中间段 + .json 后缀段）
  -p, --test-param <p1,p2>     只测指定参数（对标 sqlmap -p；复测/CI 定向回归）
      --param-exclude <regex>  按正则排除参数（对标 sqlmap --param-exclude）
      --param-filter <places>  按位置筛选（url/body/header/cookie/path，对标 sqlmap --param-filter）
      --second-req <file>      二阶触发页整请求文件（对标 sqlmap --second-req；POST/头/Cookie 触发页）
      --ignore-code <codes>    忽略指定 HTTP 错误码（对标 sqlmap --ignore-code）
      --randomize <params>     注入请求随机化指定参数值（对标 sqlmap --randomize，防锁定）
      --dump-format <fmt>      拖库数据独立产物格式 csv/sql/html/json（对标 sqlmap --dump-format）
      --config <file.json>     从配置档案预载参数（argv > 档案 > 默认；未知键拒绝启动）
      --save-config <file>     把本次非默认参数增量落盘，下次 --config 复扫
      --dump / --dbs ...       数据提取（显式 opt-in，对标 sqlmap）
      --allow-inconclusive     结论不可信时仍按风险等级判码（默认 exit 1）：
                               不放行执行失败或超时未完成，也不改 Critical/High → 2

支持的注入类型（引擎内置技术通道）:
${techniques}

退出码: 0=完成且未发现高危 / 2=发现 Critical 或 High / 1=执行失败，或结论不可信/报告未完成
       （目标不可达、被 WAF/SSRF 守卫全拦、会话失效、被 --timeout 截断 —— 「未检出」≠「无漏洞」；
       确要按风险等级判码加 --allow-inconclusive）
       显式 --fail-severities 时按该口径判红（[D152]，详见 docs/CI-集成.md 第五节）`);
}

// ---------------------------------------------------------------------------
// 摘要打印
// ---------------------------------------------------------------------------
function riskTag(level) {
  const s = String(level || '').toLowerCase();
  if (s === 'critical') return '[严重]';
  if (s === 'high') return '[高危]';
  if (s === 'medium') return '[中危]';
  if (s === 'low') return '[低危]';
  return '[--]';
}

/**
 * [D253] 执行失败即刻拒绝：必须跑在**所有判红路径与报告落盘之前**。
 * 参数配置错误（如 --param-filter 删光点位）不是「未检出」，不能生成 0 洞交付件让 CI 判绿。
 * 抽成模块级函数，main() 只多一次调用，不给复杂度基线（63，只许持平/下降）加分支。
 * @param {object} report 扫描报告
 */
function rejectFailedScan(report) {
  if (!report) { console.error('扫描未产出报告（超时或引擎错误）'); process.exit(1); }
  const why = scanExecutionError(report);
  if (why) {
    console.error(`[one-click] 扫描执行失败（非「未检出」）：${why}`);
    process.exit(1);
  }
  const incomplete = scanIncompleteReason(report);
  if (incomplete) {
    console.error(`[one-click] 报告未完成（非「未检出」）：${incomplete} → exit 1`);
    process.exit(1);
  }
}

/**
 * [D253] AGENTS §2 阴性结论披露：verdict 与未覆盖注入面。
 * 报告里一直有这两个字段，但 CLI 第一界面只打「可信度 ok / 未检出」⇒ 被误读成「扫过没洞」。
 * 抽成独立函数，避免给 printReportBrief 的圈复杂度（贴软上限 15）再加分支。
 * @param {object} summary 报告摘要
 */
function printConclusionDisclosure(summary) {
  const verdict = summary?.verdict;
  if (verdict) console.log(`  结论      : ${verdict}${verdict === 'inconclusive' ? '（不等于「未检出」）' : ''}`);
  const uncovered = summary?.uncoveredSurfaces;
  if (Array.isArray(uncovered) && uncovered.length) {
    console.log(`  未覆盖注入面: ${uncovered.map((u) => u.surface).join(', ')}（${uncovered.length} 类，引用阴性结论须同时声明）`);
  }
}

function printReportBrief(report, files, outDir) {
  const vulns = Array.isArray(report.vulns) ? report.vulns : [];
  console.log('');
  console.log('═══════════════════════════════════════════════════════════════');
  console.log('  扫描结果');
  console.log('═══════════════════════════════════════════════════════════════');
  console.log(`  目标      : ${report.target?.baseUrl || '-'}`);
  console.log(`  扫描 ID   : ${report.scanId}`);
  console.log(`  风险等级  : ${report.riskLevel}    数据库: ${report.dbms || '未识别'}`);
  console.log(`  注入点    : ${(report.points || []).length} 个    漏洞: ${vulns.length} 条`);
  const validity = report.summary?.validity;
  if (validity) console.log(`  结论可信度: ${validity.status}${validity.reliable === false ? '（不可信，请查阅报告）' : ''}`);
  // [D253] AGENTS §2：引用阴性结论必须同时声明 verdict 与未覆盖注入面
  printConclusionDisclosure(report.summary);
  const skipped = report.summary?.skippedPoints;
  if (skipped && skipped.total) console.log(`  未测注入点: ${skipped.total} 个（原因见报告「结论可信度」小节）`);

  if (vulns.length) {
    console.log('');
    console.log('  漏洞清单（类型 / 受影响参数 / 风险）:');
    for (const v of vulns) {
      const t = v.vulnType || {};
      const param = v.affectedParam || v.param || '（未记录参数名）';
      const cvss = cvssFor(v);
      console.log(`    ${riskTag(v.riskLevel)} ${t.nameZh || v.technique} · ${t.cwe || '-'}`);
      console.log(`            受影响参数: ${param}`);
      console.log(`            技术通道  : ${v.technique}    风险: ${v.riskLevel} (CVSS ${cvss.score})`);
      if (v.poc?.curl) console.log(`            利用证明  : ${String(v.poc.curl).slice(0, 100)}${v.poc.curl.length > 100 ? '…' : ''}`);
    }
  } else {
    console.log('  未检出漏洞（注意核对「结论可信度」：未检出 ≠ 不存在）');
  }

  console.log('');
  console.log('  产出文件:');
  for (const f of files) console.log(`    ${f}`);
  console.log(`  目录: ${outDir}`);
  console.log('');
  console.log(`  ⚠ ${AUTHORIZATION_NOTE}`);
}

// ---------------------------------------------------------------------------
// 主流程
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// diff 门禁执行（[D45] 建线/比对 + [D152] 口径透传）：找基线 → 读基线 → diff → 裁决 → 落盘。
// 失败路径直接 exit 1（拒绝认证，不假绿）；成功返回 diffInfo 供 manifest 与退出码消费。
// ---------------------------------------------------------------------------
function runDiffGate({ opts, report, target, outDir, files }) {
  const rows = scanLedger.listScans(500);
  const curTarget = report.target?.url || report.target?.baseUrl || target;
  const baseScanId = findBaselineScanId({
    diffBase: opts.diffBase,
    currentScanId: report.scanId,
    currentTarget: curTarget,
    rows,
  });
  if (!baseScanId) {
    console.error(
      `[diff-gate] 找不到基线扫描（--diff-base ${opts.diffBase}` +
      `${opts.diffBase === 'auto' ? '：台账中无同目标历史扫描' : ''}）。` +
      '\n  门禁拒绝在无基线时认证「无新增」——先跑一次建立基线（同一目标 URL），或显式给出基线 scanId。'
    );
    process.exit(1);
  }
  const baseReport = resolveBaselineReport({ baseScanId, scanManager: null });
  if (!baseReport) {
    console.error(`[diff-gate] 基线扫描 ${baseScanId} 的报告不可读（台账缺失/损坏）——门禁拒绝认证`);
    process.exit(1);
  }
  const diff = diffReports(baseReport, report);
  // [D152] 显式判红口径透传：不传时 decideDiffExit 维持 [D45] 原语义（新增即红）
  const decision = decideDiffExit({ diff, newReport: report, failSeverities: opts.failSeverities });
  const diffInfo = { baseScanId, diff, decision };
  writeFileSync(join(outDir, 'diff.json'), JSON.stringify(diff, null, 2), 'utf-8');
  files.push('diff.json');
  return diffInfo;
}

// [D152] 普通模式退出码：显式口径 → 聚合等级**或任一漏洞**命中即红（Medium-only 的发现集
// 也能被显式口径抓住）；不传 → 维持原语义（聚合风险 Critical/High 才红）。
// [D329] 判码统一走 scanExit.js 唯一真源：未完成始终 1，结论不可信默认 1（可显式放行）；
// **阳性命中优先**（已确证 Critical/High 时仍判 2，只提示「其余注入面未验证」）。
function printUntrustedNotice(report, allowInconclusive, code) {
  if (allowInconclusive || code === 0) return;
  const why = scanInconclusiveReason(report);
  if (!why) return;
  if (code === 2) console.error(`[one-click] 注意：${why}（已命中 ${report.riskLevel}，判码仍为 2）`);
  else {
    console.error(`[one-click] 结论不可信（未检出 ≠ 无漏洞）：${why} → exit 1`);
    console.error('            确认目标可达/认证有效后重扫；确要按风险等级判码可加 --allow-inconclusive');
  }
}

function exitBySeverityGate({ report, failSeverities, allowInconclusive }) {
  const code = scanExitCode(report, { allowInconclusive, failSeverities });
  printUntrustedNotice(report, allowInconclusive, code);
  process.exit(code);
}

/**
 * [D245 对标 sqlmap --dump-file] 解析拖库独立产物的落盘路径与清单名。
 * 抽成函数的理由：`main` 的行数与圈复杂度都贴基线，三元嵌套直接写会超。
 * @param {any} cfg 扫描配置（读 dumpFile / dumpFormat）
 * @param {string} outDir 输出目录
 * @returns {{path: string, name: string}} 绝对落盘路径 + 清单里记的名字
 */
function resolveDumpPath(cfg, outDir) {
  if (!cfg.dumpFile) {
    const p = join(outDir, `dump.${cfg.dumpFormat}`);
    return { path: p, name: basename(p) };
  }
  // 绝对路径：清单记完整路径（用户要知道写哪去了）；相对名：落在 outDir 内
  if (isAbsolute(cfg.dumpFile)) return { path: cfg.dumpFile, name: cfg.dumpFile };
  return { path: join(outDir, cfg.dumpFile), name: cfg.dumpFile };
}

/**
 * 入口参数预载与用法硬拒（自 main 提取，顺序与退出码不变）：
 * --config 预载 → --format/-f 硬拒 → parseArgs → 未知开关硬拒。
 * 用法错误一律 exit 1（执行失败）；2 专属 Critical/High 检出，CI 不得误读。
 * @param {string[]} rest splitOwnArgs 摘除本脚本专属开关后的剩余 argv
 * @returns {object} parseArgs 解析结果（已叠加 --config 预载）
 */
function loadPresetAndParseArgs(rest) {
  // [D41 2026-10-11] --config 预载（与 bin/cli.js 同一助手/同一硬拒），argv 显式开关仍优先
  let preset;
  try {
    preset = presetFromArgv(rest, parseArgs);
  } catch (e) {
    console.error(`[one-click] ${e?.message || e}`);
    process.exit(1);
  }
  // [realcap 2026-12-13] --format/-f 是 bin/cli.js 的单格式开关，一键扫描用
  // -F/--formats；此前它被 parseArgs 收下却无人消费，静默按默认格式产出。
  if (rest.includes('--format') || rest.includes('-f')) {
    console.error('[one-click] --format 在一键扫描不生效，请用 -F/--formats 指定输出格式');
    process.exit(1);
  }
  const args = parseArgs(rest, preset);
  // [UNKNOWN-FLAG 2026-09-25] 与 bin/cli.js 同一道硬拒：一键扫描是给 CI/工单用的入口，
  //   拼错的开关若被静默吞掉（尤其 --scope / --authorized），退出码 0 就成了假安全。
  const flagErr = unknownFlagError(args);
  if (flagErr) {
    console.error(flagErr);
    process.exit(1);
  }
  return args;
}

// [D429] --engine sqlmap 走独立入口：main（内置引擎）函数体/分支数已贴复杂度基线，
// 不在这里加分支；分派放在文件底部，与批量转交同一层。
function hasSqlmapEngineArgv(argv) {
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--engine' && String(argv[i + 1] || '').toLowerCase() === 'sqlmap') return true;
    if (/^--engine=sqlmap$/i.test(a)) return true;
  }
  return false;
}

async function runSqlmapEntry(argv) {
  const { opts, rest, error } = splitOwnArgs(argv);
  if (error) { console.error(error); process.exit(1); }
  if (rest.includes('-h') || rest.includes('--help')) { printHelp(); process.exit(0); }
  const args = loadPresetAndParseArgs(rest);
  if (args.saveConfigFile) {
    try {
      const n = saveConfigFile(args.saveConfigFile, args, parseArgs);
      console.log(`  [save-config] 已写 ${args.saveConfigFile}（${n} 个非默认参数）。`);
    } catch (e) {
      console.error(`  [save-config] 写入失败：${args.saveConfigFile}（${e?.message || e}）`);
      process.exit(2);
    }
  }
  if (args.requestFile && !applyRequestFile(args)) { console.error('请求文件解析失败'); process.exit(1); }
  if (!args.url && !args.direct) {
    console.error('缺少目标：请用 -u <url>（或用 -r/-d）。\n');
    printHelp();
    process.exit(1);
  }
  process.exit(await runOneClickSqlmap({ args, opts, baseDir: outputBase() }));
}

async function main() {
  const argv = process.argv.slice(2);
  const { opts, rest, error } = splitOwnArgs(argv);
  if (error) { console.error(error); process.exit(1); }

  if (rest.includes('-h') || rest.includes('--help')) { printHelp(); process.exit(0); }

  const args = loadPresetAndParseArgs(rest);
  // [D41] --save-config：把本次实际生效参数增量落盘后照常扫描（与 bin/cli.js 同语义）
  if (args.saveConfigFile) {
    try {
      const n = saveConfigFile(args.saveConfigFile, args, parseArgs);
      console.log(`  [save-config] 已写 ${args.saveConfigFile}（${n} 个非默认参数）。复扫：node scripts/one-click-scan.mjs --config ${args.saveConfigFile}`);
    } catch (e) {
      console.error(`  [save-config] 写入失败：${args.saveConfigFile}（${e?.message || e}）`);
      process.exit(2);
    }
  }
  // -r 优先于 -u（与 bin/cli.js 同语义）：先应用请求文件再校验目标
  if (args.requestFile && !applyRequestFile(args)) { console.error('请求文件解析失败'); process.exit(1); }
  if (!args.url && !args.direct) {
    console.error('缺少目标：请用 -u <url>（或用 -r/-d）。\n');
    printHelp();
    process.exit(1);
  }
  if (args.tamper) {
    try { args.tamperResolved = await resolveTamperPlugins(args.tamper); }
    catch (e) { console.error(`tamper 插件加载失败：${e.message}`); process.exit(1); }
  }

  const target = args.direct ? `直连:${args.direct}` : args.url;
  const cfg = buildConfig(args);
  const scopeRules = parseScope(args.scope ? String(args.scope).split(',').map((s) => s.trim()) : []);

  if (!opts.quiet) {
    console.log('═══════════════════════════════════════════════════════════════');
    console.log('  sqli-scanner 一键扫描');
    console.log('═══════════════════════════════════════════════════════════════');
    console.log(`  目标      : ${target}`);
    console.log(`  请求方法  : ${args.method || 'GET'}`);
    console.log(`  检测配置  : level=${cfg.level ?? DEFAULT_CONFIG.level} · risk=${cfg.risk ?? DEFAULT_CONFIG.risk} · 技术=${cfg.techniques ? cfg.techniques.join('/') : '引擎按 risk 自动选池'}`);
    console.log(`  测试范围  : ${scopeRules.enabled ? scopeRules.raw.join(', ') : '未配置额外 scope 白名单（SSRF 防护仍生效）'}`);
    console.log(`  输出格式  : ${opts.formats.join(', ')}`);
    console.log(`  ⚠ ${AUTHORIZATION_NOTE}`);
    console.log('');
  }

  const sm = new ScanManager();
  const t0 = Date.now();
  const report = await runSingleScan(sm, args.direct || args.url, args);
  rejectFailedScan(report);

  // ---- 报告落盘 ----
  const ts = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
  const hostOf = (() => {
    try { return new URL(args.url).hostname.replace(/[^a-zA-Z0-9.-]/g, '_'); } catch { return 'direct'; }
  })();
  const outDir = resolve(outputBase(), args.out || join('reports', `${hostOf}-${ts}`));
  mkdirSync(outDir, { recursive: true });

  const rg = new ReportGenerator();
  const renderers = {
    html: [['report.html', () => rg.toHTML(report)]],
    json: [['report.json', () => rg.toJSON(report)]],
    markdown: [['report.md', () => rg.toMarkdown(report)]],
    sarif: [['report.sarif', () => rg.toSARIF(report)]],
    csv: [['report.csv', () => rg.toCSV(report)]],
  };
  const files = [];
  for (const fmt of opts.formats) {
    for (const [name, render] of renderers[fmt]) {
      writeFileSync(join(outDir, name), render(), 'utf-8');
      files.push(name);
    }
  }

  // [D42 2026-10-11 对标 sqlmap --dump-format] 拖库数据独立产物：config.dumpFormat（csv/sql/html/json）
  // 配置且有拖库数据时写 dump.<ext>。此前 dumpFormat 四个格式化函数与 27 条测试早已存在，
  // 但链路从未接通（Extractor.js 头部注释自证「ctx.config.dumpFormat 都未被接线」）。
  // 边界：只影响**独立产物文件**，报告内嵌的拖库区（数据提取树 / report.csv 内嵌表）不变。
  if (cfg.dumpFormat) {
    const rows = report.data?.rows || {};
    const tables = Object.entries(rows).filter(([, arr]) => Array.isArray(arr) && arr.length);
    if (tables.length) {
      const parts = tables.map(([table, arr]) =>
        String(formatDumpData(arr, Object.keys(arr[0]), table, cfg.dumpFormat))
      );
      let content = parts.join('\n');
      if (cfg.dumpFormat === 'csv') content = '\uFEFF' + content; // Excel BOM（与 report.csv 同口径）
      // [D245 对标 sqlmap --dump-file] 落盘路径可配：绝对路径直接用，相对名落在 --out 内；
      // 缺省仍是 dump.<ext>（行为零变化）。解析抽成函数 —— main 的行数/圈复杂度都贴基线。
      const dp = resolveDumpPath(cfg, outDir);
      writeFileSync(dp.path, content, 'utf-8');
      files.push(dp.name);
    }
  }

  // [D45 2026-10-11] diff-aware CI 门禁（semgrep 语义）：--diff-base 给出时，与基线扫描
  // 比 diff（与 REST /api/scan/:id/diff 同源 scanDiff 模块），**只对新增发现判红**——
  // 存量发现已暴露在基线里，不该阻塞无关 PR。结论不可信（validity.reliable=false）→ exit 1
  //（不判红也不假绿：verdict=inconclusive ≠ 未检出）。无基线可认 → exit 1（拒绝认证）。
  const diffInfo = opts.diffBase ? runDiffGate({ opts, report, target, outDir, files }) : null;

  // ---- 结构化清单（机器消费入口：CI / 工单系统 / 汇总看板）----
  const pocReport = (() => { try { return rg.attachPoc(report); } catch { return report; } })();
  const manifest = {
    tool: 'sqli-scanner',
    generator: 'scripts/one-click-scan.mjs',
    scanId: report.scanId,
    target: report.target?.baseUrl || target,
    method: report.target?.method || args.method || 'GET',
    scope: scopeRules.enabled ? '显式授权范围' : '未配置额外 scope 白名单（SSRF 防护仍生效）',
    startedAt: report.startedAt || null,
    finishedAt: report.finishedAt || null,
    durationMs: Date.now() - t0,
    riskLevel: report.riskLevel,
    dbms: report.dbms || null,
    summary: {
      totalPoints: (report.points || []).length,
      totalVulns: (report.vulns || []).length,
      byRisk: report.summary?.byRisk || null,
      byTechnique: report.summary?.byTechnique || null,
      validity: report.summary?.validity || null,
      dbmsEvidence: report.summary?.dbmsEvidence || null,
    },
    findings: (pocReport.vulns || []).map((v) => ({
      id: v.id,
      pointId: v.pointId,
      // —— 交付四要素：漏洞类型 / 风险等级 / 受影响参数 / 利用证明 ——
      vulnType: v.vulnType || null,
      riskLevel: v.riskLevel,
      cvss: cvssFor(v),
      affectedParam: v.param || null,
      affectedLocation: v.location || null,
      affectedRequest: v.url ? `${v.method || 'GET'} ${v.url}` : null,
      technique: v.technique,
      dbms: v.dbms || null,
      payloads: v.payloads || [],
      poc: v.poc
        ? { method: v.poc.method, url: v.poc.url, payload: v.poc.payload, curl: v.poc.curl, raw: v.poc.raw }
        : null,
    })),
    files: files.map((f) => join(outDir, f)),
    // [D45] diff 门禁结果（--diff-base 给出时）：机器消费的「新增计数 + 裁决原因」
    diff: diffInfo
      ? {
          baseScanId: diffInfo.baseScanId,
          baselineVulns: diffInfo.diff.base.vulnCount,
          added: diffInfo.diff.new.length,
          fixed: diffInfo.diff.fixed.length,
          remaining: diffInfo.diff.remaining.length,
          summary: diffInfo.diff.summary,
          decision: { code: diffInfo.decision.code, reason: diffInfo.decision.reason },
        }
      : null,
    // [D152] 本次门禁的判红口径（机器消费）：null = 各模式默认（普通模式 Critical/High；
    // diff 模式新增即红）；数组 = --fail-severities 显式口径
    gate: { failSeverities: opts.failSeverities || null },
    authorization: AUTHORIZATION_NOTE,
  };
  writeFileSync(join(outDir, 'manifest.json'), JSON.stringify(manifest, null, 2), 'utf-8');
  files.push('manifest.json');

  // ---- 扫描台账（可追溯快照，`node server/bin/cli.js ledger list` 可查）----
  if (opts.ledger) {
    try {
      scanLedger.recordScan(report, {
        html: rg.toHTML(report),
        markdown: rg.toMarkdown(report),
      });
    } catch (e) { console.error(`[warn] 台账登记失败（不影响报告）：${e.message}`); }
  }

  printReportBrief(report, files, outDir);
  // [D45] --diff-base 给出时，退出码由 diff 门禁裁决（新增才判红），替代 risky 规则
  if (diffInfo) {
    console.log('');
    console.log('  diff 门禁（--diff-base）：');
    console.log(`  基线扫描 : ${diffInfo.baseScanId}`);
    console.log(`  ${diffInfo.diff.summary}`);
    console.log(`  裁决     : exit ${diffInfo.decision.code} —— ${diffInfo.decision.reason}`);
    process.exit(diffInfo.decision.code);
  }
  exitBySeverityGate({ report, failSeverities: opts.failSeverities, allowInconclusive: args.allowInconclusive });
}

if (isBatchDelegatedArgv(process.argv.slice(2))) {
  delegateBatchArgv(process.argv.slice(2));
} else if (hasSqlmapEngineArgv(process.argv.slice(2))) {
  runSqlmapEntry(process.argv.slice(2)).catch((e) => {
    console.error(`sqlmap 一键扫描失败：${e?.message || e}`);
    if (process.env.DEBUG) console.error(e?.stack || '');
    process.exit(1);
  });
} else {
  main().catch((e) => {
    console.error(`一键扫描失败：${e?.message || e}`);
    if (process.env.DEBUG) console.error(e?.stack || '');
    process.exit(1);
  });
}
