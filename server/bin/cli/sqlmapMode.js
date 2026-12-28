// ============================================================================
// sqlmapMode.js —— [D411] CLI `--engine sqlmap`：命令行直连 sqlmap 桥
//
// 为什么补：D409 把 sqlmap 做成图形化一键出报告，但入口只在 GUI / REST（/api/sqlmap/*）；
// 智能体和 CI 用的 CLI 只能跑内置引擎（MCP 侧由 sqlmap_scan 工具补齐）。本模块让
// `node bin/cli.js --engine sqlmap -u <url>` 走同一个 SqlmapBridge（不另起一套调用）。
//
// 口径：
//   · 只支持单目标（-u，或经 -r 解析后的单请求）；-m/-l 批量与 -d 直连显式拒绝；
//   · 护栏同 REST：assertSafeHttpTarget（SSRF）+ --scope 授权范围；
//   · 退出码沿用 CLI 语义：completed 且有命中 → 2；completed 无命中 → 0；
//     失败/被停/超时/结论不可用 → 1（sqlmap 报告无分级，命中即按高危门禁处理）。
// ============================================================================
import { writeFileSync, mkdirSync, copyFileSync } from 'node:fs';
import { resolve, join } from 'node:path';
import { SqlmapBridge, mapSqlmapTechniques, waitForSqlmapReport, renderSqlmapMarkdown, renderSqlmapHtml } from '../../src/engine/sqlmapBridge.js';
import { resolveSqlmapArtifactPath } from '../../src/services/sqlmapReportStore.js';
import { assertSafeHttpTarget } from '../../src/core/httpClient.js';
import { parseScope, assertInScope } from '../../src/core/scopeGuard.js';

/**
 * [2026-12-23] --ignore-code 归一：多值取第一个合法状态码；非法/越界返回 undefined。
 * 单独成函数是为了守住 buildSqlmapInput 的复杂度基线（新分支不再堆进主函数）。
 * @param {any} raw CLI 原始值
 * @returns {number|undefined}
 */
function resolveIgnoreCode(raw) {
  const first = String(raw ?? '').split(',')[0];
  const n = Number(first);
  return Number.isInteger(n) && n >= 100 && n <= 599 ? n : undefined;
}

/**
 * [D436] 结构头对象 → sqlmap `--headers` 可接受的单行串（字面量 \n 分隔）。
 * 来源：`-r` 请求文件解析出的 headerObj、批量集合条目的 headers。
 * sqlmap 认字面量 `\n` 作分隔（option.py：`if "\\n" in conf.headers: split("\\n")`），
 * 桥侧拒绝真实 CR/LF（防请求头注入）⇒ 用字面量 \n 拼，两端都满足；头值里的真实换行压成空格。
 * @param {Record<string, any>|null|undefined} headerObj
 * @returns {string|undefined}
 */
export function sqlmapHeadersFromObj(headerObj) {
  if (!headerObj || typeof headerObj !== 'object') return undefined;
  const lines = Object.entries(headerObj)
    .filter(([k, v]) => k && v !== undefined && v !== null)
    .map(([k, v]) => `${k}: ${String(v).replace(/[\r\n]+/g, ' ')}`);
  return lines.length ? lines.join('\\n') : undefined;
}

/**
 * [D436] 目标头来源优先级：显式 --header 原文 > -r/批量集合解析出的结构头 headerObj。
 * 抽成独立函数：buildSqlmapInput 的圈复杂度贴软上限，不往主函数里堆分支。
 * @param {any} args CLI args
 * @returns {string|undefined}
 */
export function resolveSqlmapHeaders(args) {
  if (args.headers) return String(args.headers);
  if (args.headerObj) return sqlmapHeadersFromObj(args.headerObj);
  return undefined;
}

/**
 * 由 CLI args 构造 SqlmapBridge.start 的输入（纯函数，便于单测）。
 * @param {any} args
 * @returns {{target: object, config: {sqlmap: object}}}
 */
export function buildSqlmapInput(args) {
  const cfg = {};
  if (args.level) cfg.level = Number(args.level);
  if (args.risk) cfg.risk = Number(args.risk);
  const techniques = mapSqlmapTechniques(args.technique);
  if (techniques) cfg.techniques = techniques;
  if (args.httpTimeoutMs) cfg.timeoutMs = Number(args.httpTimeoutMs);
  if (args.sqlmapArgs !== undefined) {
    if (typeof args.sqlmapArgs !== 'string' || !args.sqlmapArgs.trim()) {
      throw new Error('--sqlmap-args 缺少参数值（例如 --sqlmap-args "--dbs --tables"）');
    }
    cfg.extraArgs = args.sqlmapArgs;
  }
  // [2026-12-23] --ignore-code 必须进桥：401 基线的登录接口（如 Juice Shop /rest/user/login）
  // 在 sqlmap 侧会直接 CRITICAL 退出，报告却是 completed/0 漏洞 —— 不传这个参数就是静默漏报。
  // 桥目前只接受单个状态码，多值（401,403）取第一个合法值；更复杂的组合走 --sqlmap-args。
  const ignoreCode = resolveIgnoreCode(args.ignoreCode);
  if (ignoreCode !== undefined) cfg.ignoreCode = ignoreCode;
  const target = { url: String(args.url || '').trim() };
  if (args.method) target.method = String(args.method).toUpperCase();
  if (args.body) target.data = String(args.body);
  if (args.cookie) target.cookie = String(args.cookie);
  const headers = resolveSqlmapHeaders(args);
  if (headers) target.headers = headers;
  return { target, config: { sqlmap: cfg } };
}

/** @param {{status:string, logs?:Array, vulns?:Array}} report @param {string} fmt */
function renderSqlmapReport(report, fmt) {
  if (fmt === 'html') return renderSqlmapHtml(report);
  if (fmt === 'markdown' || fmt === 'md') return renderSqlmapMarkdown(report);
  return JSON.stringify(report, null, 2);
}

/**
 * 启动前校验：模式 / 格式 / 目标 / 授权范围。错误抛给 runSqlmapMode 统一回 1（早拒，不启动桥）。
 * @param {any} args
 * @returns {Promise<{fmt: string, input: object}>}
 */
async function prepareSqlmapMode(args) {
  if (args.batch || args.logFile || args.direct || args.openapi) {
    throw new Error('--engine sqlmap 仅支持单目标（-u 或 -r 请求文件）；批量 -m/-l/--openapi 与直连 -d 请用内置引擎；sqlmap 批量请用 node scripts/one-click-scan.mjs --engine sqlmap --openapi <规范> 或 -m <清单>');
  }
  const fmt = String(args.format || 'json').toLowerCase();
  if (!['json', 'markdown', 'md', 'html'].includes(fmt)) {
    throw new Error(`--engine sqlmap 不支持 --format ${fmt}（可用：json|markdown|md|html；csv/sarif 是内置引擎报告渲染器）`);
  }
  const input = buildSqlmapInput(args);
  await assertSafeHttpTarget(input.target.url);
  const scopeRules = parseScope(args.scope);
  if (scopeRules.enabled) assertInScope(input.target.url, scopeRules);
  return { fmt, input };
}

/**
 * [D426] 把本轮拖库的 SQLite 产物复制到 `--out` 旁边（`<out>.artifacts/`）。
 * 没有产物（没拖库/只枚举）时静默不做；失败只 warn，不影响报告已输出。
 * @param {string} scanId @param {any} report @param {string|undefined} out
 */
function exportSqlmapArtifacts(scanId, report, out) {
  const artifacts = Array.isArray(report?.artifacts) ? report.artifacts : [];
  if (!out || !artifacts.length) return;
  const dir = `${resolve(out)}.artifacts`;
  for (const a of artifacts) {
    const src = resolveSqlmapArtifactPath(scanId, a.id);
    if (!src) continue;
    try {
      mkdirSync(dir, { recursive: true });
      const dest = join(dir, a.name);
      copyFileSync(src, dest);
      console.error(`SQLite 产物已导出：${dest}`);
    } catch (e) {
      console.error(`[cli] 导出 SQLite 产物失败（${a.name}）：${e?.message ?? e}`);
    }
  }
}

/** @param {{status:string, vulns?:Array}} report @param {string} fmt @param {string|undefined} out */
function emitSqlmapReport(report, fmt, out) {
  const text = renderSqlmapReport(report, fmt);
  if (out) {
    writeFileSync(out, text, 'utf8');
    console.error(`报告已写入 ${out}（引擎 sqlmap，格式 ${fmt}）`);
  } else {
    console.log(text);
  }
  const vulns = report.vulns || [];
  console.error(`[sqlmap] 状态=${report.status} 确认注入点=${vulns.length}`);
  for (const v of vulns) {
    // [D421] 位置词（GET/POST/COOKIE…）一并打印，命令行与报告卡口径一致
    const loc = v.location ? `（${v.location}）` : '';
    console.error(`  - 参数 ${v.param || '未知'}${loc}：${v.technique || 'unknown'}`);
  }
}

/**
 * [D430] npm CLI 包不含内置 sqlmap：缺失时不能只抛「未找到脚本」，要给可执行的解决路径。
 */
function printSqlmapInstallGuide() {
  console.error('[cli] 未找到 sqlmap 运行时，无法执行 --engine sqlmap。三种解决方式（任选其一）：');
  console.error('  1) 用带内置 sqlmap 的便携包/桌面端（dist-portable 产物已内置 Python + sqlmap）');
  console.error('  2) 在仓库根执行 npm run tools:prepare（下载内置 sqlmap 到 server/tools/）');
  console.error('  3) 自装 sqlmap 并设置 SQLMAP_PATH 指向 sqlmap.py（或 SQLMAP_BIN 指向可执行文件）');
}

/**
 * 运行 `--engine sqlmap` 模式；返回进程退出码（调用方 process.exit）。
 * @param {any} args parseArgs 结果
 * @returns {Promise<number>}
 */
export async function runSqlmapMode(args) {
  try {
    const { fmt, input } = await prepareSqlmapMode(args);
    const bridge = new SqlmapBridge();
    // [D430] 可用性预检：与 GUI 同口径，缺失时直接给安装引导并以 1 退出
    if (!bridge.status().available) {
      printSqlmapInstallGuide();
      return 1;
    }
    // 启动失败（没装 sqlmap / 并发满 / 参数非法）必须是非零退出，不能落到"看起来正常"的 0 洞报告
    const scanId = bridge.start(input);
    const limitMs = Number(args.timeoutMs) > 0 ? Number(args.timeoutMs) : 30 * 60 * 1000;
    const { report, timedOut } = await waitForSqlmapReport(bridge, scanId, limitMs);
    if (!report) {
      console.error('[cli] sqlmap 报告丢失（任务已回收）');
      return 1;
    }
    if (timedOut) {
      bridge.stop(scanId);
      console.error(`[cli] sqlmap 扫描超时（--timeout ${limitMs}ms），已停止`);
      return 1;
    }
    emitSqlmapReport(report, fmt, args.out);
    exportSqlmapArtifacts(scanId, report, args.out);
    if (report.status !== 'completed') return 1;
    return (report.vulns || []).length > 0 ? 2 : 0;
  } catch (e) {
    console.error(`[cli] ${e?.message || e}`);
    return 1;
  }
}
