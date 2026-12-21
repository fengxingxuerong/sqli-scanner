// ============================================================================
// sqlmapBridge.js —— sqlmap 桥接器（spawn sqlmap 子进程 + 参数透传 + 日志采集）
// 功能：
//   buildArgs: 32+ sqlmap 参数透传（含 time-sec/ignore-code/exclude-sysdbs/verbose 等）
//   参数 clamp + CR/LF 拒绝 + 头值长度限制
//   子进程 spawn env 白名单（不泄露宿主机环境变量）
//   扫描记录 TTL 清理（60s）+ logs 上限（5000 条）+ 总运行时限
//   status() 不返回绝对路径（防信息泄露）
// ============================================================================

import { spawn } from 'node:child_process';
import { nanoid } from 'nanoid';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as eventBus from '../core/eventBus.js';
import { logger } from '../core/logger.js';
import { AppError, ErrorCode } from '../core/errors.js';
import { isAuthEnabled } from '../core/apiAuthState.js';
import { isExploitEnabled } from '../core/exploitFlag.js';
// [D425] sqlmap 全量选项目录校验 + 附加原始参数透传（分级门控在独立模块，避免 buildArgs 继续膨胀）
import { appendSqlmapExtraArgs, isEvalAllowed, wantsExplicitProxyConfig } from './sqlmapArgsPassthrough.js';
// [D426] sqlmap 枚举/拖库输出结构化 + 报告片段渲染（解析器独立，避免桥接继续膨胀）
import {
  createSqlmapResultCollector, sqlmapStructuredMarkdown, sqlmapStructuredHtml,
} from './sqlmapResultParser.js';
// [D412] 终态报告快照落盘：内存记录 60s 回收后报告/导出/AI 仍可回读（见 sqlmapReportStore.js）
// [D426] 追加 SQLite 拖库产物落盘/解析/临时目录清理
import {
  saveSqlmapReportSnapshot, readSqlmapReportSnapshot,
  captureSqlmapArtifacts, cleanupSqlmapOutDir,
} from '../services/sqlmapReportStore.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

// ── 加固配置 ────────────────────────────────────────────────────────────────
const LOG_CAP = (() => {
  const n = Number(process.env.SQLMAP_LOG_CAP);
  return Number.isInteger(n) && n >= 100 ? n : 5000;
})();
const RECORD_TTL_MS = 60000; // 结束后记录保留时长（给前端拉取最终报告留时间）
const MAX_RUNTIME_MS = (() => {
  const n = Number(process.env.SQLMAP_MAX_RUNTIME_MS);
  return Number.isFinite(n) && n >= 60000 ? n : 30 * 60 * 1000; // 默认 30 分钟
})();
const ARG_MAX = { url: 8192, data: 65536, cookie: 65536, headers: 65536, params: 65536, dbms: 128, tamper: 65536 };

// 长度 clamp 助手（P2-13）
const clampLen = (s, max) => (s.length > max ? s.slice(0, max) : s);
// 头值拒绝 CR/LF（P2-13：防止经 sqlmap --headers 向目标注入额外请求头）
const hasCrlf = (s) => /[\r\n]/.test(s);

// [D405/D424] 解释器 / 脚本路径解析（参数化 env/platform/dirname/cwd 便于单测）
// 顺序：显式 PYTHON_PATH / SQLMAP_PYTHON → 内置运行时（exe 旁 tools/python、源码树
// server/tools/python、cwd 下 server/tools/python）→ 平台默认 PATH 上的 python / python3。
// 内置版是官方 embeddable zip（无 site），._pth 已写入 ../sqlmap 供 sqlmap import lib.*。
export function resolveInterpreter(env = process.env, platform = process.platform, dirname = __dirname, cwd = process.cwd()) {
  const explicit = env.PYTHON_PATH || env.SQLMAP_PYTHON;
  if (explicit) return explicit;
  const rel = platform === 'win32' ? 'tools/python/python.exe' : 'tools/python/bin/python3';
  const candidates = [
    path.resolve(dirname, '../..', rel),
    path.resolve(cwd, 'server', rel),
    path.resolve(dirname, rel),
    path.resolve(cwd, rel),
  ];
  const bundled = candidates.find((p) => fs.existsSync(p));
  if (bundled) return bundled;
  // Windows 官方 Python 只有 python.exe（没有 python3.exe），桌面启动器的最小 PATH 也只带进
  // pythonw 同目录的 python.exe；默认写死 python3 会让默认环境 spawn 直接 ENOENT。
  return platform === 'win32' ? 'python' : 'python3';
}

export function resolveSqlmapScript(env = process.env, dirname = __dirname, cwd = process.cwd()) {
  if (env.SQLMAP_PATH) return env.SQLMAP_PATH;
  // 桌面端 sidecar 是 SEA 单文件 exe（__dirname = exe 所在目录），只算 ../../tools/sqlmap
  // 会落到 src-tauri/target/tools/... 永远不命中 —— 装好 sqlmap 也报「未找到脚本」。
  // 依次尝试：源码形态（server/src/engine → server/tools/sqlmap）、以仓库根为 cwd 启动的
  // 桌面端（启动器把 cwd 设在仓库根）、exe 同目录 tools/sqlmap（打包预留）。
  const candidates = [
    path.resolve(dirname, '../../tools/sqlmap/sqlmap.py'),
    path.resolve(cwd, 'server/tools/sqlmap/sqlmap.py'),
    path.resolve(dirname, 'tools/sqlmap/sqlmap.py'),
  ];
  return candidates.find((p) => fs.existsSync(p)) || candidates[0];
}

function classify(line) {
  if (/^\[!\]/.test(line)) return 'error';
  if (/^\[\+\]/.test(line)) return 'success';
  if (/^\[\*\]/.test(line)) return 'info';
  if (/^\[~\]/.test(line)) return 'debug';
  if (/^\[\-\]/.test(line)) return 'warn';
  return 'output';
}

/**
 * [D421] sqlmap 摘要块的位置词（GET / POST / COOKIE / (custom) HEADER / URI…）→ 报告统一注入点位置。
 * 未知或缺失时回退 'url'（与 D412 AI 映射口径一致；旧报告没有 location 字段时行为不变）。
 * @param {string|null|undefined} raw
 * @returns {'url'|'body'|'cookie'|'header'}
 */
export function mapSqlmapLocation(raw) {
  const s = String(raw ?? '').toLowerCase();
  if (s.includes('cookie')) return 'cookie';
  if (s.includes('header')) return 'header';
  if (s.includes('post') || s.includes('put') || s.includes('patch')) return 'body';
  return 'url';
}

/**
 * [D409] 解析 sqlmap 漏洞摘要块 → 一条漏洞发现（纯函数）。
 * 输入是 sqlmap 末尾摘要块的行（形如 `Parameter: id (GET)` 后跟若干 `Type:` / `Title:` / `Payload:`），
 * 返回 { param, technique, raw, location, titles } 或 null。technique 用 ' / ' 连接多种注入技术；
 * raw 优先取真实 Payload（比 `is vulnerable... [y/N]` 交互提示行对小白有用得多）；
 * [D421] location 取 `Parameter: id (GET)` 括号里的位置词（缺失为 null），titles 收每条 Type 的 Title。
 * @param {string[]} lines
 */
export function parseSqlmapSummaryBlock(lines = []) {
  let param = null;
  let location = null;
  const types = [];
  const titles = [];
  const payloads = [];
  for (const raw of lines) {
    const line = String(raw ?? '');
    const p = line.match(/^Parameter:\s*(.+?)\s*(?:\(([^)]+)\))?\s*$/);
    if (p) { param = p[1]; location = p[2] ? p[2].trim() : null; continue; }
    const type = line.match(/^\s+Type:\s*(.+?)\s*$/);
    if (type) { types.push(type[1]); continue; }
    const title = line.match(/^\s+Title:\s*(.+?)\s*$/);
    if (title) { titles.push(title[1]); continue; }
    const payload = line.match(/^\s+Payload:\s*(.+?)\s*$/);
    if (payload) payloads.push(payload[1]);
  }
  if (!param) return null;
  return {
    param,
    technique: types.length ? types.join(' / ') : 'unknown',
    raw: payloads.length ? payloads.join('\n') : `Parameter: ${param}`,
    location,
    titles,
  };
}

/**
 * [D409] 流式收集 sqlmap 漏洞摘要：逐行 feed，块结束时回调 onVuln。
 * 若 sqlmap 在摘要块出现前就结束/被杀，finish() 用 `is vulnerable` 提示行兜底，
 * 保证至少不丢命中；已由摘要块记录过的参数不重复报。
 * @param {(v: {param: string, technique: string, raw: string}) => void} onVuln
 */
export function createSqlmapVulnCollector(onVuln) {
  let block = [];
  const fallback = new Map();
  const flush = () => {
    if (!block.length) return;
    const v = parseSqlmapSummaryBlock(block);
    block = [];
    if (!v) return;
    fallback.delete(v.param);
    onVuln(v);
  };
  return {
    feed(line) {
      const s = String(line ?? '');
      if (/^Parameter:\s*/.test(s)) { flush(); block = [s]; return; }
      if (block.length && /^\s+(Type|Title|Payload):/.test(s)) { block.push(s); return; }
      flush();
      const m = s.match(/parameter '([^']+)' is vulnerable/i);
      if (m) fallback.set(m[1], s.trim());
    },
    finish() {
      flush();
      for (const [param, raw] of fallback) onVuln({ param, technique: 'unknown', raw });
      fallback.clear();
    },
  };
}

/**
 * [F2 2026-10-03] sqlmap 报告 diff（纯函数）：键 = param::technique。
 * 输出 added（本次新增）/ removed（基线有、本次没有）/ unchanged（两侧都有）
 * —— "修好一个点后再扫一遍"的取证语义与内置 /scan/:id/diff 一致。
 * 缺字段的条目按 '-'/'unknown' 归一，不让畸形条目崩掉整个 diff。
 * @param {Array<{param?:string|null, technique?:string}>} baseVulns
 * @param {Array<{param?:string|null, technique?:string}>} curVulns
 */
export function diffSqlmapVulns(baseVulns = [], curVulns = []) {
  const keyOf = (v) => `${v && v.param ? v.param : '-'}::${v && v.technique ? v.technique : 'unknown'}`;
  const baseKeys = new Set(baseVulns.map(keyOf));
  const curKeys = new Set(curVulns.map(keyOf));
  return {
    added: curVulns.filter((v) => !baseKeys.has(keyOf(v))),
    removed: baseVulns.filter((v) => !curKeys.has(keyOf(v))),
    unchanged: curVulns.filter((v) => baseKeys.has(keyOf(v))),
  };
}

// [D421] 报告元信息（目标/方法/起止时间/数据库）：md 与 html 导出共用，空字段不出行
function sqlmapReportMeta(report) {
  const r = report || {};
  const t = r.target || {};
  const logs = Array.isArray(r.logs) ? r.logs : [];
  let dbms = '';
  for (const l of logs) {
    const m = String(l?.text || '').match(/back-end DBMS:\s*(.+)/i);
    if (m) { dbms = m[1].trim(); break; }
  }
  return [
    ['目标', t.url],
    ['方法', t.method],
    ['开始时间', r.startedAt],
    ['结束时间', r.finishedAt],
    ['数据库', dbms],
  ].filter(([, v]) => typeof v === 'string' && v);
}

// [D421] 单条漏洞的 Markdown 详情块（位置 / 注入方式 / 细分类型 / Payload / 说明 / 修复建议）
function sqlmapVulnMarkdown(v, i) {
  const out = [
    `### ${i + 1}. 参数 ${v?.param || '未知'}${v?.location ? `（${v.location}）` : ''}`,
    '',
    `- 注入方式：${v?.technique || 'unknown'}`,
  ];
  if (Array.isArray(v?.titles) && v.titles.length) out.push(`- 细分类型：${v.titles.join('；')}`);
  if (v?.raw) {
    out.push('- Payload：', '', ...String(v.raw).split(/\r?\n/).map((s) => `    ${s}`), '');
  }
  out.push('- 说明：该参数存在 SQL 注入，攻击者可借此读取、篡改甚至删除数据库里的数据。');
  out.push('- 修复建议：改用参数化查询（预编译语句或 ORM 绑定参数），不要把用户输入直接拼接进 SQL；数据库账号只给最小权限，并在输入入口做白名单校验。');
  return out;
}

/**
 * [F2 2026-10-03] sqlmap 报告 → markdown（纯函数）。表格单元格做 | 转义
 * （报告内容来自 sqlmap 输出解析，param 可能含任意字符）。
 * [D421] 补元信息（目标/方法/时间/数据库）与逐条漏洞详情（位置/细分类型/Payload/说明/修复建议）。
 * @param {{status?:string, vulns?:Array<{param?:string|null, technique?:string, raw?:string, location?:string|null, titles?:string[]}>, logs?:Array<{text?:string}>, target?:{url?:string, method?:string}, startedAt?:string, finishedAt?:string}} report
 */
export function renderSqlmapMarkdown(report) {
  const vulns = Array.isArray(report?.vulns) ? report.vulns : [];
  const cell = (s) => String(s ?? '').replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
  const metaLines = sqlmapReportMeta(report).map(([k, v]) => `- ${k}：${v}`);
  const vulnRows = vulns
    .map((v) => `| ${cell(v?.param || '-')} | ${cell(v?.location || '-')} | ${cell(v?.technique || 'unknown')} |`)
    .join('\n');
  const lines = [
    '# sqlmap 扫描报告',
    '',
    `- 状态：${report?.status ?? 'unknown'}`,
    ...metaLines,
    `- 发现：${vulns.length} 条`,
    '',
    '| 参数 | 位置 | 技术 |',
    '|---|---|---|',
    vulnRows || '| - | - | （无发现） |',
  ];
  for (let i = 0; i < vulns.length; i++) lines.push('', ...sqlmapVulnMarkdown(vulns[i], i));
  lines.push(...sqlmapStructuredMarkdown(report));
  return lines.join('\r\n');
}

// [D421] HTML 转义（sqlmap 输出字段不可信：param / technique / raw / logs 全部过这里）
function sqlmapHtmlEsc(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

// [D421] 单条漏洞卡片：参数（位置）+ 注入方式 + 细分类型 + 白话说明 + 修复建议 + 原始行折叠
function sqlmapVulnHtml(v, i) {
  const esc = sqlmapHtmlEsc;
  const titles = Array.isArray(v?.titles) && v.titles.length
    ? `<p class="meta">细分类型：${esc(v.titles.join('；'))}</p>` : '';
  return [
    '<article class="card">',
    `<h3>#${i + 1} 参数 ${esc(v?.param || '未知')}${v?.location ? esc(`（${v.location}）`) : ''}</h3>`,
    `<p class="meta">注入方式：${esc(v?.technique || 'unknown')}</p>`,
    titles,
    '<p>这意味着什么：该参数存在 SQL 注入，攻击者可借此读取、篡改甚至删除数据库里的数据。</p>',
    '<div class="fix"><strong>修复建议：</strong>改用参数化查询（预编译语句或 ORM 绑定参数），不要把用户输入直接拼接进 SQL；数据库账号只给最小权限，并在输入入口做白名单校验。</div>',
    `<details><summary>原始命中行</summary><pre>${esc(v?.raw || '')}</pre></details>`,
    '</article>',
  ].join('\n');
}

// [D421] 报告元信息行（有哪几项渲染哪几项，值走 HTML 转义）
function sqlmapMetaHtml(report) {
  const parts = sqlmapReportMeta(report).map(([k, v]) => `${k}：${sqlmapHtmlEsc(v)}`);
  return parts.length ? `<p class="meta">${parts.join(' · ')}</p>` : '';
}

// [D421] 原始日志折叠块（无日志返回空串）
function sqlmapLogsHtml(logs) {
  if (!logs.length) return '';
  const text = logs.map((l) => sqlmapHtmlEsc(l?.text || '')).join('\n');
  return `<details class="logs-wrap"><summary>sqlmap 输出日志（${logs.length} 条）</summary><pre class="logs">${text}</pre></details>`;
}

/**
 * [D409] sqlmap 报告 → 独立 HTML（纯函数，浏览器直接打开 / 打印交付）。
 * 面向小白的「一键出漏洞报告」：每条命中给白话说明 + 修复建议 + 可折叠原始行。
 * 来自 sqlmap 输出的所有字段一律 HTML 转义（param / technique / raw / logs 不可信）。
 * [D421] 补报告元信息（目标/方法/时间/数据库）与每条的位置、细分类型。
 * @param {{status?:string, vulns?:Array<{param?:string|null, technique?:string, raw?:string, location?:string|null, titles?:string[]}>, logs?:Array<{text?:string}>, target?:{url?:string, method?:string}, startedAt?:string, finishedAt?:string}} report
 * @returns {string}
 */
export function renderSqlmapHtml(report) {
  const esc = sqlmapHtmlEsc;
  const vulns = Array.isArray(report?.vulns) ? report.vulns : [];
  const logs = Array.isArray(report?.logs) ? report.logs : [];
  const cards = vulns.length ? vulns.map(sqlmapVulnHtml).join('\n') : '<p class="none">sqlmap 未确认注入点。</p>';
  const style = 'body{font-family:-apple-system,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;background:#f5f7fb;color:#1f2937;margin:0;padding:32px 16px}'
    + 'main{max-width:860px;margin:0 auto}h1{font-size:24px;margin:0 0 6px}.meta{color:#6b7280;margin:4px 0;font-size:14px}'
    + '.card{background:#fff;border:1px solid #e5e7eb;border-left:4px solid #d32f2f;border-radius:10px;padding:16px 20px;margin:14px 0;box-shadow:0 1px 2px rgba(0,0,0,.04)}'
    + '.card h3{margin:0 0 4px;font-size:16px}.fix{background:#eef2ff;border:1px solid #dfe3ff;border-radius:8px;padding:10px 12px;margin-top:10px;font-size:14px;line-height:1.6}'
    + 'pre{background:#0f172a;color:#e2e8f0;padding:10px;border-radius:8px;overflow:auto;font-size:12px;white-space:pre-wrap;word-break:break-all;line-height:1.5}'
    + 'details{margin-top:10px}summary{cursor:pointer;color:#4f46e5;font-size:13px}.logs-wrap{margin-top:20px}'
    + '.none{background:#ecfdf5;border:1px solid #a7f3d0;border-radius:10px;padding:14px 18px}'
    + '.result{background:#fff;border:1px solid #e5e7eb;border-radius:10px;padding:16px 20px;margin:14px 0}'
    + '.result h2{font-size:18px;margin:0 0 8px}.result h3{font-size:15px;margin:14px 0 6px}'
    + '.result table{border-collapse:collapse;width:100%;font-size:13px;margin:6px 0}'
    + '.result th,.result td{border:1px solid #e5e7eb;padding:6px 8px;text-align:left;vertical-align:top;word-break:break-all}'
    + '.result th{background:#f8fafc}'
    + 'footer{margin-top:24px;color:#9ca3af;font-size:12px;text-align:center}';
  return [
    '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">',
    '<meta name="viewport" content="width=device-width, initial-scale=1">',
    `<title>sqlmap 漏洞扫描报告</title><style>${style}</style></head><body><main>`,
    `<header><h1>sqlmap 漏洞扫描报告</h1><p class="meta">状态：${esc(report?.status || 'unknown')} · 确认注入点：${vulns.length} 个</p>${sqlmapMetaHtml(report)}</header>`,
    cards,
    sqlmapStructuredHtml(report),
    sqlmapLogsHtml(logs),
    '<footer>由 sqli-scanner 图形化 sqlmap 生成 · 仅限已授权目标使用</footer>',
    '</main></body></html>',
  ].join('\n');
}

// 安全构造 sqlmap 参数（数组形式，禁用 shell，杜绝命令注入）——原逻辑 + P2-13 clamp
/** 本仓技术名 → sqlmap 字母（B/E/U/S/T/Q）。与 GUI 的 EnginePicker 选型同口径。 */
const TECH_TO_SQLMAP = { union: 'U', error: 'E', boolean: 'B', time: 'T', stacked: 'S', inline: 'Q' };

/**
 * CLI `--technique` / MCP `technique` 的逗号名单 → sqlmap 字母数组。
 * 未知名显式报错（不静默丢技术位）；已大写字母原样接受。
 * @param {string|undefined} raw
 * @returns {string[]|undefined} 无声明时 undefined（= 走 sqlmap 默认技术集）
 */
export function mapSqlmapTechniques(raw) {
  if (!raw) return undefined;
  const letters = [];
  for (const part of String(raw).split(',').map((s) => s.trim().toLowerCase()).filter(Boolean)) {
    const letter = TECH_TO_SQLMAP[part] || (/^[beustq]$/.test(part) ? part.toUpperCase() : null);
    if (!letter) throw new AppError(ErrorCode.INVALID_PARAM, `sqlmap 不支持的技术位：${part}（可用：union,error,boolean,time,stacked,inline 或 BEUSTQ 字母）`);
    if (!letters.includes(letter)) letters.push(letter);
  }
  return letters.length ? letters : undefined;
}

/**
 * [D411] 等 sqlmap 会话到终态（CLI `--engine sqlmap` 与 MCP `sqlmap_scan` 共用）。
 * 超时**不误报完成**：timedOut=true 交给调用方决定停任务并如实回报。
 * @param {SqlmapBridge} bridge
 * @param {string} scanId
 * @param {number} timeoutMs
 * @param {number} [intervalMs]
 * @returns {Promise<{report: object|null, timedOut: boolean, waitedMs: number}>}
 */
export async function waitForSqlmapReport(bridge, scanId, timeoutMs, intervalMs = 250) {
  const t0 = Date.now();
  let report = bridge.getReport(scanId);
  while (report && report.status === 'running' && Date.now() - t0 < timeoutMs) {
    await new Promise((r) => setTimeout(r, intervalMs));
    report = bridge.getReport(scanId);
  }
  return { report, timedOut: Boolean(report && report.status === 'running'), waitedMs: Date.now() - t0 };
}

/** 目标请求形态参数（从 buildArgs 抽出以守住函数体行数基线）。 */
function appendSqlmapTargetArgs(args, t) {
  if (t.method) args.push('--method', String(t.method).toUpperCase());
  if (t.data) args.push('--data', clampLen(String(t.data), ARG_MAX.data));
  if (t.cookie) args.push('--cookie', clampLen(String(t.cookie), ARG_MAX.cookie));
  if (t.headers) {
    const h = String(t.headers);
    if (hasCrlf(h)) throw new Error('headers 含 CR/LF，已拒绝（防请求头注入）');
    args.push('--headers', clampLen(h, ARG_MAX.headers));
  }
  if (Array.isArray(t.params) && t.params.length) {
    args.push('-p', clampLen(t.params.map(String).join(','), ARG_MAX.params));
  }
}

export function buildArgs(input) {
  const t = input.target || {};
  const c = (input.config && input.config.sqlmap) || {};

  if (typeof t.url !== 'string' || !/^https?:\/\//i.test(t.url)) {
    throw new Error('目标 URL 必须是 http/https');
  }

  const args = ['-u', clampLen(t.url, ARG_MAX.url)];
  appendSqlmapTargetArgs(args, t);

  const level = Number(c.level);
  if (Number.isFinite(level) && level >= 1 && level <= 5) args.push('--level', String(level));

  const risk = Number(c.risk);
  if (Number.isFinite(risk) && risk >= 1 && risk <= 3) args.push('--risk', String(risk));

  if (Array.isArray(c.techniques) && c.techniques.length) {
    // 技术字母：B(boolean) E(error) U(union) S(stacked) T(time) Q(inline/query) A(and/or，sqlmap 增加的 AND/OR 变体)
    const letters = c.techniques
      .filter((x) => /^[ABEUSTQ]$/i.test(x))
      .join('')
      .toUpperCase();
    if (letters) args.push('--technique', letters);
  }

  if (Array.isArray(c.tamper) && c.tamper.length) {
    args.push('--tamper', clampLen(c.tamper.map(String).join(','), ARG_MAX.tamper));
  }

  if (c.dbms) args.push('--dbms', clampLen(String(c.dbms), ARG_MAX.dbms));

  if (c.proxy) {
    if (!/^(https?|socks5?):\/\//i.test(c.proxy)) throw new Error('proxy 格式非法');
    args.push('--proxy', c.proxy);
  }

  const threads = Number(c.threads);
  if (Number.isFinite(threads) && threads >= 1 && threads <= 10) {
    args.push('--threads', String(threads));
  }

  // 单位换算：本仓这个字段是**毫秒**（src/shared/constants.ts:61「请求超时（毫秒）」，
  // 面板与 CLI 的 --timeout 也都是 ms），而 sqlmap 的 `--timeout` 是**秒**。
  // 权威依据取自本机那个真二进制（sqlmap 1.10.7，`sqlmap -hh` 原文）：
  //   --timeout=TIMEOUT   Seconds to wait before timeout connection (default 30)
  // 原实现把毫秒直接当秒推过去 ⇒ 面板默认 10000 变成 10000 秒 ≈ 2.8 小时，
  // 于是「单请求超时」永远不会触发，慢目标上改由本文件的 30 分钟总时限把整场扫描
  // 击杀（连已经拿到的结果一起丢）—— 用户设的值方向上还偏偏是往"更长"偏。
  const timeoutMs = Number(c.timeoutMs);
  if (Number.isFinite(timeoutMs) && timeoutMs >= 1 && timeoutMs <= 600000) {
    // 下限兜到 1 秒：sqlmap 收 `--timeout 0` 无意义，而亚秒级超时对连接也没价值
    args.push('--timeout', String(Math.max(1, Math.round(timeoutMs / 1000))));
  }
  // [P0-FIX 2026-10-03] `retry: 0` 是**有效语义**（sqlmap `--retries 0` = 不重试），不是「忽略」。
  // 旧实现写 `retry >= 1`，把 0 与负值一起丢掉 → 省略 `--retries` → sqlmap 回落**默认 3 次重试**，
  // 用户「不重试」的意图被静默推翻。而面板明写「0 表示不重试」（src/shared/types.ts），内置引擎
  // 也真支持（RequestControlSection 的 Slider min=0 + core/http/retry.js 明处理 retry=0）——
  // 只有桥接这一层没跟上，是同一字段「两份实现只修了一处」的那族漂移。
  // 用 `!= null` 先判「缺席」以区分 null/'' 与显式 0（与同函数 ignoreCode 的写法一致）。
  const retry = c.retry == null || c.retry === '' ? NaN : Number(c.retry);
  if (Number.isFinite(retry) && retry >= 0 && retry <= 10) {
    args.push('--retries', String(Math.round(retry)));
  }
  if (c.randomUA) args.push('--random-agent');

  // [sqlmap 对标] 会话/缓存控制：--flush-session（清会话重测）、--fresh-queries（绕过查询结果缓存）
  if (c.flushSession) args.push('--flush-session');
  if (c.freshQueries) args.push('--fresh-queries');
  // [sqlmap 对标] --union-cols：限定 UNION 探测列数范围（默认 1-10，经检测自动扩）
  if (c.unionCols) {
    const cols = String(c.unionCols);
    if (/^\d{1,3}(-\d{1,3})?$/.test(cols)) args.push('--union-cols', cols.slice(0, 16));
  }
  // [sqlmap 对标] --union-char：UNION SELECT 占位字符（默认 NULL，可改数字/字母）
  if (c.unionChar) {
    const ch = String(c.unionChar);
    if (/^[A-Za-z0-9]$/.test(ch)) args.push('--union-char', ch);
  }
  // [sqlmap 对标] --union-from：UNION SELECT 的 FROM 表（用于绕过过滤）
  if (c.unionFrom) {
    const from = String(c.unionFrom).slice(0, 128);
    if (/^[A-Za-z_][A-Za-z0-9_.]*$/.test(from)) args.push('--union-from', from);
  }
  // [sqlmap 对标] --smart：智能启发式（跳过非注入参数），直接透传
  if (c.smart) args.push('--smart');
  // [sqlmap 对标] 新增高频参数：--time-sec（时间盲注秒数）、--ignore-code（忽略状态码）、
  // --exclude-sysdbs（排除系统库，opt-in 对齐 sqlmap CLI，默认不加）、-v（日志详细度 0-6）
  const timeSec = Number(c.timeSec);
  if (Number.isFinite(timeSec) && timeSec >= 1 && timeSec <= 60) {
    args.push('--time-sec', String(Math.round(timeSec)));
  }
  const ignoreCode = c.ignoreCode != null ? Number(c.ignoreCode) : NaN;
  if (Number.isFinite(ignoreCode) && ignoreCode >= 100 && ignoreCode <= 599) {
    args.push('--ignore-code', String(Math.round(ignoreCode)));
  }
  if (c.excludeSysdbs === true) args.push('--exclude-sysdbs');
  // [sqlmap 对标] 低优先级 WAF 规避参数：--no-cast（禁止 CAST 包裹）、--hex（十六进制编码提取）、--no-escape（禁止字符串转义）
  if (c.noCast) args.push('--no-cast');
  if (c.hex) args.push('--hex');
  if (c.noEscape) args.push('--no-escape');
  const verbose = Number(c.verbose);
  if (Number.isFinite(verbose) && verbose >= 0 && verbose <= 6) {
    args.push('-v', String(Math.round(verbose)));
  }

  // [sqlmap 对标 v24] 补齐缺失 CLI 参数 —— 请求形态类
  // --mobile：模拟手机 UA（IM.requests.mobile 等价）；--parse-errors：解析并展示 DBMS 报错
  if (c.mobile) args.push('--mobile');
  if (c.parseErrors) args.push('--parse-errors');
  // --identify-waf：增强 WAF 识别（配合内置 WafIdentifier 结果可互验）
  if (c.identifyWaf) args.push('--identify-waf');
  // --skip-urlencode：跳过默认 URL 编码；--skip-static：跳过静态参数探测
  if (c.skipUrlencode) args.push('--skip-urlencode');
  if (c.skipStatic) args.push('--skip-static');
  // --keep-alive / --null-connection / --predict-output：性能优化三件套
  if (c.keepAlive) args.push('--keep-alive');
  if (c.nullConnection) args.push('--null-connection');
  if (c.predictOutput) args.push('--predict-output');
  // --delay：两次请求间隔秒数（0.5-30，防触发限速/封禁）
  const delay = Number(c.delay);
  if (Number.isFinite(delay) && delay > 0 && delay <= 30) {
    args.push('--delay', String(delay));
  }
  // [sqlmap 对标 v24] 会话保持类：--safe-url / --safe-freq（每 N 次请求访问安全 URL 防会话中断）
  if (c.safeUrl) {
    const u = String(c.safeUrl);
    if (/^https?:\/\//i.test(u)) args.push('--safe-url', clampLen(u, ARG_MAX.url));
  }
  const safeFreq = Number(c.safeFreq);
  if (Number.isFinite(safeFreq) && safeFreq >= 1 && safeFreq <= 100) {
    args.push('--safe-freq', String(Math.round(safeFreq)));
  }
  // [sqlmap 对标 v24] 动态 token：--csrf-url / --csrf-token（CSRF 防护目标必需）
  if (c.csrfUrl) {
    const u = String(c.csrfUrl);
    if (/^https?:\/\//i.test(u)) args.push('--csrf-url', clampLen(u, ARG_MAX.url));
  }
  if (c.csrfToken) args.push('--csrf-token', clampLen(String(c.csrfToken), 256));
  // [sqlmap 对标 v24] 枚举参数（只读无破坏性）：--current-user/--current-db/--hostname/--is-dba
  if (c.currentUser) args.push('--current-user');
  if (c.currentDb) args.push('--current-db');
  if (c.hostname) args.push('--hostname');
  if (c.isDba) args.push('--is-dba');

  const scanCfg = input.config || {};
  const prefix = typeof scanCfg.prefix === 'string' ? scanCfg.prefix.trim() : '';
  if (prefix) args.push('--prefix', prefix.length > 200 ? prefix.slice(0, 200) : prefix);
  const suffix = typeof scanCfg.suffix === 'string' ? scanCfg.suffix.trim() : '';
  if (suffix) args.push('--suffix', suffix.length > 200 ? suffix.slice(0, 200) : suffix);

  // 破坏性操作：必须显式 opt-in，并打明确告警
  const destructive = [];
  if (c.dump) destructive.push('--dump');
  // [P0 2026-09-28 接口靶场] --os-shell / --file-read 与内置引擎的 /exploit/* 是**同一个**
  // 双刃剑能力的两个入口。内置侧受 EXPLOIT_ENABLED 门控（默认关），这里曾经不受 ⇒
  // "默认部署不具备远程利用能力"这条承诺只守住了一半：调用方改走 /api/sqlmap/start
  // 传 config.sqlmap.osShell=true 就能拿到交互 shell。判据必须同源（core/exploitFlag.js）。
  if (c.osShell || c.fileRead) {
    if (!isExploitEnabled()) {
      throw new AppError(
        ErrorCode.EXPLOIT_UNAUTHORIZED,
        'sqlmap 的 --os-shell / --file-read 属利用动作，需服务端显式设置 EXPLOIT_ENABLED=1 才可用' +
          '（与内置引擎 /api/exploit/* 同一开关；未满足时直接拒绝，不静默丢弃参数）'
      );
    }
  }
  if (c.osShell) destructive.push('--os-shell');
  if (c.fileRead) {
    destructive.push('--file-read', clampLen(String(c.fileRead), 4096));
  }
  // [F2 2026-10-03 TODO 09-28 #3] --file-write / --file-dest：与 --file-read 同源门控。
  //   capabilities.fileWrite 声明的是内置引擎的能力，桥接模式此前拿不到同一交付面。
  //   语义：把**桥接进程所在机器**的本地文件经 SQL 注入写到**数据库服务器**的 fileDest
  //   （sqlmap 侧走 INTO DUMPFILE）。fileWrite 与 fileDest 必须成对 —— 只给一个是
  //   "调用方以为生效了"的静默半配置；本地文件不存在时 fail-fast —— sqlmap 只会在
  //   输出流里报错，而那时任务已经"启动成功"，调用方看到的是假象。
  if (c.fileWrite || c.fileDest) {
    if (!isExploitEnabled()) {
      throw new AppError(
        ErrorCode.EXPLOIT_UNAUTHORIZED,
        'sqlmap 的 --file-write 属利用动作，需服务端显式设置 EXPLOIT_ENABLED=1 才可用' +
          '（与内置引擎 /api/exploit/* 同一开关；未满足时直接拒绝，不静默丢弃参数）'
      );
    }
    const local = String(c.fileWrite || '').trim();
    const dest = String(c.fileDest || '').trim();
    if (!local || !dest) {
      throw new AppError(
        ErrorCode.INVALID_PARAM,
        '--file-write 必须成对：fileWrite（桥接机本地源文件路径）与 fileDest（数据库服务器上的目标路径）缺一不可'
      );
    }
    if (!fs.existsSync(local)) {
      throw new AppError(
        ErrorCode.INVALID_PARAM,
        `fileWrite 本地文件不存在：${local}（sqlmap 对此只会在输出流里报错，届时任务已"启动成功"——必须 fail-fast）`
      );
    }
    destructive.push('--file-write', clampLen(local, 4096), '--file-dest', clampLen(dest, 4096));
  }
  // --eval（Python 表达式动态求值参数）属最高危能力：会在**服务端**执行任意 Python 表达式。
  // [P0-SEC 2026-09-18] 从「显式 opt-in + 告警」升级为**默认禁用 + 双条件门控**：
  //   ① 运维显式设置 SQLMAP_ALLOW_EVAL=1（默认关）；
  //   ② 引擎必须已启用 API 鉴权（否则任意本机/同网可达者都能塞一段 Python 进来执行）。
  // 未满足时**直接拒绝**（不静默丢弃参数——静默丢弃会让调用方以为已生效）。
  if (c.evalCode) {
    if (!isEvalAllowed()) {
      throw new AppError(
        ErrorCode.INVALID_PARAM,
        'sqlmap --eval 未启用：该参数会让 sqlmap 在服务端执行 Python 表达式（等价代码执行）。' +
          '确需使用请设置 SQLMAP_ALLOW_EVAL=1，且必须同时启用 API 鉴权（SCAN_API_TOKEN）。'
      );
    }
    if (!isAuthEnabled()) {
      throw new AppError(
        ErrorCode.INVALID_PARAM,
        'sqlmap --eval 需要引擎已启用 API 鉴权：未配置 SCAN_API_TOKEN 时任何人都能提交表达式。' +
          '请设置 SCAN_API_TOKEN（或 SCAN_API_TOKEN_FILE）后重试。'
      );
    }
    logger.warn('sqlmap 启用 --eval（Python 表达式动态求值）—— 仅在已授权目标上使用');
    destructive.push('--eval', clampLen(String(c.evalCode), 4096));
  }
  if (destructive.length) {
    logger.warn(`sqlmap 启用破坏性参数：${destructive.join(' ')} —— 仅在已授权目标上使用`);
    args.push(...destructive);
  }
  // [D425] 附加原始参数（全量目录校验 + 分级门控在 sqlmapArgsPassthrough）追加在结构化参数之后
  appendSqlmapExtraArgs(args, c.extraArgs);
  // [D426] 只要本轮请求了拖库且调用方没显式指定 --dump-format，就统一写 SQLite 产物，
  // 让报告页能下载可离线查询的 .sqlite3（CSV/HTML 仍由用户显式 --dump-format 选择）
  const wantsDump = c.dump === true || args.includes('--dump') || args.includes('--dump-all');
  if (wantsDump && !args.some((a) => a === '--dump-format' || a.startsWith('--dump-format='))) {
    args.push('--dump-format=SQLITE');
  }

  args.push('--batch');
  return args;
}

/**
 * [D409] 把收集器回调接到扫描记录：按 param 去重后入列并推 sqlmap_vuln 事件。
 * 拆出 start() 外，避免 start 函数体/圈复杂度突破存量基线。
 * @param {Map<string, any>} scans
 * @param {string} scanId
 */
function createVulnSink(scans, scanId) {
  return createSqlmapVulnCollector((vuln) => {
    const r = scans.get(scanId);
    if (!r) return;
    const dup = r.vulns.some((v) => (vuln.param
      ? v.param === vuln.param
      : v.param === vuln.param && v.raw === vuln.raw));
    if (dup) return;
    r.vulns.push(vuln);
    eventBus.emit(scanId, 'sqlmap_vuln', vuln);
  });
}

/**
 * [D426] 构造 sqlmap 子进程白名单环境：只传运行所需变量 + UTF-8 管道编码；
 * 未显式给 --proxy 时用 NO_PROXY='*' 旁路系统代理（防 Windows 注册表代理劫持本机靶站）。
 * 拆出 start() 外，压住 start 函数体基线。
 */
function buildSqlmapEnv(input) {
  const wantsExplicitProxy = wantsExplicitProxyConfig(input);
  return {
    PATH: process.env.PATH || '',
    PYTHON_PATH: process.env.PYTHON_PATH || '',
    SQLMAP_PATH: process.env.SQLMAP_PATH || '',
    SQLMAP_PYTHON: process.env.SQLMAP_PYTHON || '',
    SQLMAP_LOG_CAP: process.env.SQLMAP_LOG_CAP || '',
    SQLMAP_MAX_RUNTIME_MS: process.env.SQLMAP_MAX_RUNTIME_MS || '',
    SQLMAP_MAX_CONCURRENT: process.env.SQLMAP_MAX_CONCURRENT || '',
    SQLMAP_OUTPUT_DIR: process.env.SQLMAP_OUTPUT_DIR || '',
    HOME: process.env.HOME || '',
    LANG: process.env.LANG || 'en_US.UTF-8',
    // [D426] Windows 管道下 sqlmap 默认按系统代码页输出会把中文拖库数据写坏；
    // 在 env 白名单里明确固定 UTF-8（仅 stdio 编码，不引入任何凭据/宿主环境）
    PYTHONIOENCODING: 'utf-8',
    PYTHONUTF8: '1',
    ...(wantsExplicitProxy ? {} : { NO_PROXY: '*', no_proxy: '*' }),
  };
}

/**
 * sqlmap 桥：把前端的结构化请求翻译为 sqlmap CLI 调用，流式采集输出并转为
 * 与内置引擎兼容的 eventBus 事件，供同一套 SSE 推送给前端。
 */
export class SqlmapBridge {
  constructor() {
    this.scans = new Map();
    this.maxConcurrent = Number(process.env.SQLMAP_MAX_CONCURRENT) || 2;
    this._running = 0;
  }

  // 引擎可用性探测（P2-6：不返回脚本/解释器绝对路径，防信息泄露）
  // [D424] 内置解释器是绝对路径时一并核验（文件缺失就不能报 available:true）；
  // PATH 上的命令名（python/python3）仍按既有口径信任。
  status() {
    const script = resolveSqlmapScript();
    const py = resolveInterpreter();
    try {
      fs.accessSync(script, fs.constants.R_OK);
      if (path.isAbsolute(py)) fs.accessSync(py, fs.constants.R_OK);
      return { available: true, maxConcurrent: this.maxConcurrent };
    } catch {
      return { available: false, maxConcurrent: this.maxConcurrent };
    }
  }

  start(input) {
    const script = resolveSqlmapScript();
    if (!fs.existsSync(script)) {
      // [防泄露] 不返回脚本绝对路径（状态接口已不暴露路径，启动错误同一策略）
      throw new Error('未找到 sqlmap 脚本。请用带内置运行时的安装包，或设 SQLMAP_PATH，或在仓库根运行 npm run tools:prepare。');
    }
    if (this._running >= this.maxConcurrent) {
      throw new Error(`sqlmap 并发已达上限（${this.maxConcurrent}），请先停止其它扫描或稍后再试。`);
    }
    // [D405] 参数校验提前到建会话之前：非法输入（缺 url / 非 http(s)）直接抛错给路由回非零错误码，
    // 不再先建 scanId 再回 code:0（此前只在没装 sqlmap 时被「未找到脚本」挡住，装了才暴露）。
    const args = buildArgs(input);
    const py = resolveInterpreter();

    const scanId = nanoid(12);
    const rec = this._newRecord(input);
    this.scans.set(scanId, rec);
    eventBus.create(scanId);
    // [P1-4 配套] 事件载荷不再携带完整 target（含 cookie/headers 等敏感字段），只带 URL
    eventBus.emit(scanId, 'scan_started', {
      scanId,
      engine: 'sqlmap',
      target: { url: input.target && input.target.url },
    });

    const outDir = path.join(os.tmpdir(), `sqli-scanner-sqlmap-${scanId}`);
    args.push('--output-dir', outDir);

    this._running++;
    // [F2 2026-10-03] 代理旁路：本 env 是白名单（没有 HTTP_PROXY 等）⇒ Windows 上 python
    // urllib 的 getproxies() 会**回退读注册表系统代理**，把打向本机靶站的请求转发给系统代理
    // （靶场实测：CRITICAL unable to connect to the target URL，而同一目标 node 直连全 200）。
    // 与引擎侧 proxyBypassLocal 的既有防线对齐：调用方未显式给 --proxy 时，用
    // NO_PROXY='*'（python urllib 对 '*' 全绕过，env 层优先于注册表）让 sqlmap 直连目标；
    // 显式给了 proxy 则尊重调用方（sqlmap 自己的 --proxy 处理器接管），不注入旁路。
    const child = spawn(py, [script, ...args], {
      stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true,
      env: buildSqlmapEnv(input), // 安全：仅传 sqlmap 需要的环境变量，不泄露宿主机全部 env
    });
    rec.child = /** @type {any} */ (child); // spawn 的 stdio 泛型与 rec.child 的声明不逐一匹配

    // [P1-4] 总运行时限：超时 SIGTERM 子进程并置 error（防 sqlmap 无限期占用并发槽）
    const runtimeTimer = setTimeout(() => {
      const r = this.scans.get(scanId);
      if (!r || r.state !== 'running') return;
      logger.warn(`sqlmap 扫描 ${scanId} 超过总时限 ${Math.round(MAX_RUNTIME_MS / 60000)} 分钟，强制终止`);
      try {
        this._killProcess(r.child);
      } catch {
        /* ignore */
      }
      r._forceTimedOut = true;
    }, MAX_RUNTIME_MS);
    if (typeof runtimeTimer.unref === 'function') runtimeTimer.unref();

    const emitLog = (level, text) => {
      const entry = { level, text, ts: new Date().toISOString() };
      const r = this.scans.get(scanId);
      if (r) {
        // [P1-4] logs 上限：超出截断（丢弃最旧，保留最新）
        r.logs.push(entry);
        if (r.logs.length > LOG_CAP) r.logs.splice(0, r.logs.length - LOG_CAP);
      }
      eventBus.emit(scanId, 'sqlmap_log', entry);
    };

    // [D426] 结构化结果收集器（--dbs/--tables/--columns/--dump）+ 产物线索
    const structured = createSqlmapResultCollector();
    rec._structured = structured;
    let buf = '';
    // [D409] 漏洞解析改为「收集摘要块」：旧实现只认 `is vulnerable ... [y/N]` 提示行，
    // 报告里 technique 变成 "(if any)"、raw 是交互提示，对小白毫无意义。
    const collector = createVulnSink(this.scans, scanId);
    const onChunk = (chunk) => {
      buf += chunk.toString();
      let idx;
      while ((idx = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, idx).replace(/\r$/, '');
        buf = buf.slice(idx + 1);
        if (!line.trim()) continue;
        emitLog(classify(line), line);
        collector.feed(line);
        structured.feed(line);
      }
    };

    child.stdout.on('data', onChunk);
    child.stderr.on('data', (c) => emitLog('error', c.toString().replace(/\r?\n+$/, '')));

    child.on('error', (err) => {
      emitLog('error', `启动 sqlmap 失败：${err.message}`);
      eventBus.emit(scanId, 'scan_error', { message: `启动 sqlmap 失败：${err.message}` });
      cleanupSqlmapOutDir(outDir);
      this._finish(scanId, 'error');
    });

    child.on('close', (code, signal) => {
      clearTimeout(runtimeTimer);
      collector.finish(); // [D409] 落盘残留摘要块 / 兜底提示行（停止/异常退出也不丢命中）
      const r = this.scans.get(scanId);
      // [D426] 无论完成/失败/手动停止，都收尾结构化结果并尝试带走已写出的 SQLite 产物
      this._finalizeStructured(scanId, r, structured, outDir);
      const killed = r && (r.state === 'killed' || r._forceTimedOut);
      if (!killed) {
        if (code === 0) {
          emitLog('info', 'sqlmap 正常结束（退出码 0）');
          this._finish(scanId, 'completed');
        } else if (code === null && signal) {
          this._finish(scanId, 'killed');
        } else {
          emitLog('error', `sqlmap 异常退出（退出码 ${code}）`);
          this._finish(scanId, 'error');
        }
      } else if (r) {
        this._handleKilledClose(scanId, r);
      }
      this._running = Math.max(0, this._running - 1);
    });

    return scanId;
  }

  // [D426] close 收尾：定格结构化结果，复制 SQLite 产物进持久目录，清理临时输出目录。
  _finalizeStructured(scanId, r, structured, outDir) {
    structured.finish();
    if (r) {
      r.result = structured.snapshot();
      r.artifacts = captureSqlmapArtifacts(scanId, outDir, r.result);
    }
    cleanupSqlmapOutDir(outDir);
  }

  // [D412] 新建扫描记录：只记非凭据元数据（url / method），供快照落盘与 AI 报告做上下文；
  // data/cookie/headers 等凭据字段一律不进记录，避免落盘面扩大。
  _newRecord(input) {
    const t = (input && input.target) || {};
    return {
      logs: [], vulns: [], state: 'running', child: null, startedAt: Date.now(),
      result: null, artifacts: [],
      target: {
        url: typeof t.url === 'string' ? t.url : '',
        method: typeof t.method === 'string' && t.method ? t.method.toUpperCase() : 'GET',
      },
      finishedAt: null,
    };
  }

// [D412] 报告视图：内存记录与落盘快照共用同一形状（status/logs/vulns/target/时间）。
  // startedAt 历史上是毫秒数，对外统一 ISO 字符串（无法解析时为 null）。
  _reportView(r) {
    const iso = (v) => {
      if (typeof v === 'string' && v) return v;
      const n = Number(v);
      return Number.isFinite(n) && n > 0 ? new Date(n).toISOString() : null;
    };
    return {
      engine: 'sqlmap',
      status: r.state,
      logs: r.logs,
      vulns: r.vulns,
      result: r.result || null,
      artifacts: r.artifacts || [],
      target: r.target || null,
      startedAt: iso(r.startedAt),
      finishedAt: iso(r.finishedAt),
    };
  }

  // [D416] 被标记 killed 的子进程收尾：超时按 error 走完整终态；手动停止也落盘快照，
  // 保留 collector 收尾到的命中与日志，引擎重启/记录 TTL 回收后仍可回读报告。
  _handleKilledClose(scanId, r) {
    if (r._forceTimedOut) {
      this._finish(scanId, 'error');
      return;
    }
    this._saveSnapshot(scanId, r, 'killed');
  }

  // [D416] 写终态快照（状态 + finishedAt + 脱敏落盘），_finish 与手动停止/退出共用。
  _saveSnapshot(scanId, r, state) {
    if (!r) return;
    if (state) r.state = state;
    if (!r.finishedAt) r.finishedAt = Date.now();
    // [D412] 终态快照落盘（失败只 warn，不影响事件与内存回收）：内存记录 60s 后回收，
    // 之后 /report、/export、/status、/diff 与 AI 分析都改为回读这份快照。
    saveSqlmapReportSnapshot(scanId, this._reportView(r));
  }

  _finish(scanId, state) {
    const r = this.scans.get(scanId);
    if (!r) return;
    this._saveSnapshot(scanId, r, state);
    eventBus.emit(scanId, 'scan_completed', {
      scanId,
      engine: 'sqlmap',
      state,
      vulnCount: r.vulns.length,
      logCount: r.logs.length,
    });
    // [P1-4] 记录 TTL：给前端拉取最终报告留时间后删除记录 + dispose 事件命名空间
    // （原实现 rec 永久驻留内存 → 内存泄漏）
    setTimeout(() => {
      this.scans.delete(scanId);
      eventBus.dispose(scanId);
    }, RECORD_TTL_MS).unref();
  }

  // [B-12] 两阶段终止：SIGTERM 后 5s 未退出则 SIGKILL（防 Python GIL 锁死 / 忽略信号时永远不退出）
  _killProcess(child) {
    try { child.kill('SIGTERM'); } catch { /* ignore */ }
    const killTimer = setTimeout(() => {
      try { child.kill('SIGKILL'); } catch { /* 已退出 */ }
    }, 5000);
    if (typeof killTimer.unref === 'function') killTimer.unref();
  }

  // [D416] 引擎退出前兜底：把所有仍在跑的 sqlmap 扫描落一份「部分结果」快照并终止子进程。
  // 返回被处理的 scanId 列表（供优雅关闭日志）。
  snapshotRunningScans() {
    const ids = [];
    for (const [scanId, r] of this.scans.entries()) {
      if (!r || r.state !== 'running' || !r.child) continue;
      this._saveSnapshot(scanId, r, 'killed');
      try {
        this._killProcess(r.child);
      } catch {
        /* ignore */
      }
      ids.push(scanId);
    }
    return ids;
  }

  stop(scanId) {
    const r = this.scans.get(scanId);
    if (!r || !r.child) return false;
    r.state = 'killed';
    try {
      this._killProcess(r.child);
    } catch {
      /* ignore */
    }
    eventBus.emit(scanId, 'scan_stopped', { scanId });
    // [P0-FIX] 不在此递减 _running：child.on('close') 回调（第 339 行）是唯一递减点，
    // 否则同一次扫描的并发槽被释放两次，使 maxConcurrent 限制失效。
    return true;
  }

  getReport(scanId) {
    const r = this.scans.get(scanId);
    if (r) return this._reportView(r);
    // [D412] 内存记录已回收（60s TTL）或进程重启：回退读终态快照；没有快照仍返回 null
    return readSqlmapReportSnapshot(scanId);
  }
}

export default SqlmapBridge;
