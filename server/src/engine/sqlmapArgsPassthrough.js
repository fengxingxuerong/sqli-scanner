// ============================================================================
// sqlmapArgsPassthrough.js —— [D425] sqlmap 全量选项目录校验 + 原始参数透传
//
// 背景：桥接层此前只把 ~50 个结构化字段映射成 sqlmap argv，sqlmap 1.10.12 其余
// 枚举/拖库/绕 WAF/性能参数（--dbs/--tables/--passwords/--dump-format/--proxy-file/
// --base64/--hpp/--oob-* 等）在 GUI/CLI/REST/MCP 都不可达。本模块用静态目录
// （sqlmapOptionCatalog.json，来自 lib/parse/cmdline.py 全量 274 组 / 283 个旗标）
// 校验 config.sqlmap.extraArgs，按安全级别放行/门控/拒绝，再交给 buildArgs 追加。
//
// 安全分级（与项目既有红线同源）：
//   · 禁止：替换目标/请求来源、辅助 URL、爬虫扩展（绕过 SSRF/scope）；交互/元模式；
//          宿主文件写入与 --alert 宿主动作（破坏桥接输出契约或越权落盘/执行命令）；
//          -z 短助记符（可展开任意选项，绕过分级）；--tamper 只允许内置脚本名（自定义路径等价代码执行）。
//   · 利用门控（EXPLOIT_ENABLED=1）：OS/文件读写/SQL 任意执行/注册表/UDF/清理。
//   · 代码执行双闸（SQLMAP_ALLOW_EVAL=1 + API 鉴权）：--eval/--preprocess/--postprocess。
//   · 其余（检测/枚举/拖库/绕过/性能）直接透传，只记日志。
// ============================================================================
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import catalog from './sqlmapOptionCatalog.json' with { type: 'json' };
import { AppError, ErrorCode } from '../core/errors.js';
import { logger } from '../core/logger.js';
import { isAuthEnabled } from '../core/apiAuthState.js';
import { isExploitEnabled } from '../core/exploitFlag.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const MAX_RAW_LEN = 4096;
const MAX_TOKENS = 80;
const MAX_VALUE_LEN = 4096;

// SQLMAP_ALLOW_EVAL：是否允许 sqlmap 代码执行类参数（默认关）。运行时读取，便于测试/运维动态开关。
export function isEvalAllowed() {
  const v = String(process.env.SQLMAP_ALLOW_EVAL || '').trim().toLowerCase();
  return v === '1' || v === 'true';
}

/** flag → { takesValue, canonical }；canonical 取长选项（无长选项则取唯一短选项） */
const FLAG_META = new Map();
for (const opt of catalog.options) {
  const canonical = opt.flags.find((f) => f.startsWith('--')) || opt.flags[0];
  for (const f of opt.flags) FLAG_META.set(f, { takesValue: opt.takesValue, canonical });
}

const BLOCK_GROUPS = [
  {
    reason: '目标/请求来源由桥接层统一校验 SSRF 与 scope，请用 -u 或 target.url（批量/直连请用内置引擎）',
    flags: ['--url', '-d', '-l', '-m', '-r', '--dork', '-c', '--openapi', '--openapi-base', '--openapi-tags'],
  },
  {
    reason: '辅助请求地址会绕过目标 URL 的 SSRF/scope 校验，请用结构化字段或内置引擎二阶能力',
    flags: ['--second-url', '--second-req', '--safe-url', '--safe-post', '--safe-req', '--csrf-url'],
  },
  {
    reason: '会从目标页扩展出新的请求面，绕过单目标 scope 校验',
    flags: ['--crawl', '--crawl-exclude', '--forms', '--mine-params'],
  },
  {
    reason: '交互/元模式或自检选项会让 sqlmap 退出/挂起而非执行一次扫描',
    flags: [
      '--hh', '--version', '--api', '--taskid', '--database', '--gui', '--wizard', '--tui', '--shell',
      '--update', '--purge', '--dependencies', '--check-internet', '--list-tampers', '--batch', '--crack',
      '--smoke-test', '--vuln-test', '--fp-test', '--payload-lint', '--api-test', '--yuge',
    ],
  },
  {
    reason: '会改写/覆盖宿主文件或桥接输出目录；结果导出请用 /api/sqlmap/:id/report/export 或 --out',
    flags: ['--output-dir', '-t', '--har', '--dump-file', '--report-json', '--save', '--results-file', '-s', '--tmp-dir'],
  },
  {
    reason: '命中时会在宿主执行命令（宿主动作红线），请用事件/回调或内置引擎的显式确认通道',
    flags: ['--alert'],
  },
  {
    reason: '短助记符 -z 可展开为任意 sqlmap 选项（包括被禁止或受控的参数，绕过分级），请改用完整旗标',
    flags: ['-z'],
  },
];
const BLOCKED = new Map();
for (const g of BLOCK_GROUPS) for (const f of g.flags) BLOCKED.set(f, g.reason);

const EXPLOIT_FLAGS = new Set([
  '--os-shell', '--os-cmd', '--os-pwn', '--os-smbrelay', '--os-bof', '--priv-esc',
  '--file-read', '--file-write', '--file-dest', '--sql-shell', '--sql-file', '--sql-query',
  '--udf-inject', '--shared-lib', '--msf-path', '--tmp-path',
  '--reg-read', '--reg-add', '--reg-del', '--reg-key', '--reg-value', '--reg-data', '--reg-type',
  '--cleanup',
]);
const EVAL_FLAGS = new Set(['--eval', '--preprocess', '--postprocess']);
// 显式别名（argparse 自带但不在 sqlmap 自身 add_argument 列表里）
const HELP_FLAGS = new Set(['-h', '--help', '--advanced-help']);

/** 单参数字符串分词：支持空格分隔与单/双引号；\ 只在引号/反斜杠/空白前作转义（保留 Windows 路径反斜杠）。 */
function tokenizeString(input) {
  const tokens = [];
  let cur = '';
  let quote = null;
  let has = false;
  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    const escapable = ch === '\\' && i + 1 < input.length && /["'\\\s]/.test(input[i + 1]);
    if (quote) {
      if (escapable) { cur += input[++i]; has = true; }
      else if (ch === quote) quote = null;
      else cur += ch;
      continue;
    }
    if (ch === '"' || ch === "'") { quote = ch; has = true; continue; }
    if (escapable) { cur += input[++i]; has = true; continue; }
    if (/\s/.test(ch)) {
      if (has) { tokens.push(cur); cur = ''; has = false; }
      continue;
    }
    cur += ch;
    has = true;
  }
  if (quote) throw badArgs('附加 sqlmap 参数引号未闭合');
  if (has) tokens.push(cur);
  return tokens;
}

/** @param {string} msg */
function badArgs(msg) {
  return new AppError(ErrorCode.INVALID_PARAM, msg);
}

/** 把字符串/字符串数组统一成 token 数组，并做整体长度/数量约束。 */
function normalizeTokens(raw) {
  if (raw == null || raw === '') return [];
  let tokens;
  if (Array.isArray(raw)) {
    if (!raw.every((x) => typeof x === 'string')) throw badArgs('extraArgs 数组只能包含字符串');
    tokens = raw.map((x) => x.trim()).filter(Boolean);
  } else if (typeof raw === 'string') {
    if (raw.length > MAX_RAW_LEN) throw badArgs(`附加 sqlmap 参数过长（上限 ${MAX_RAW_LEN} 字符）`);
    tokens = tokenizeString(raw);
  } else {
    throw badArgs('extraArgs 必须是字符串或字符串数组');
  }
  if (tokens.length > MAX_TOKENS) throw badArgs(`附加 sqlmap 参数过多（上限 ${MAX_TOKENS} 个 token）`);
  for (const tk of tokens) {
    if (tk.length > MAX_VALUE_LEN) throw badArgs(`附加 sqlmap 参数单个取值过长（上限 ${MAX_VALUE_LEN} 字符）`);
    if (/[\0\r\n]/.test(tk)) throw badArgs('附加 sqlmap 参数不得包含换行或 NUL 控制字符');
  }
  return tokens;
}

/** 解析一个以 - 开头的 token：拆出 flag、可选内联值（--x=v / -Xv）与规范化元信息。 */
function resolveFlagToken(token) {
  if (HELP_FLAGS.has(token)) throw badArgs(`sqlmap 参数 ${token} 不能附加透传：交互/元模式或自检选项会让 sqlmap 退出/挂起而非执行一次扫描`);
  if (!token.startsWith('-')) throw badArgs(`意外的位置参数：${token}（sqlmap 参数须以 - 开头，取值请跟在参数后或用 --flag=value）`);
  let flag = token;
  let inline;
  if (token.startsWith('--')) {
    const eq = token.indexOf('=');
    if (eq > 0) { flag = token.slice(0, eq); inline = token.slice(eq + 1); }
  } else if (!FLAG_META.has(token) && token.length > 2 && FLAG_META.get(token.slice(0, 2))?.takesValue) {
    flag = token.slice(0, 2);
    inline = token.slice(2);
  }
  const meta = FLAG_META.get(flag);
  if (!meta) throw badArgs(`未知的 sqlmap 参数：${flag}（已收录 sqlmap 1.10.12 全量 ${catalog.flagCount} 个旗标；请核对拼写）`);
  if (BLOCKED.has(meta.canonical)) {
    throw badArgs(`sqlmap 参数 ${meta.canonical} 不能附加透传：${BLOCKED.get(meta.canonical)}`);
  }
  if (!meta.takesValue && inline !== undefined) throw badArgs(`布尔参数不接受取值：${meta.canonical}`);
  return { flag: meta.canonical, takesValue: meta.takesValue, inline };
}

/** 把 token 序列解析成 [{flag, value?}] 条目（值型必须带值，支持 --flag=value / -Xv）。 */
function parseEntries(tokens) {
  const entries = [];
  for (let i = 0; i < tokens.length; i++) {
    const tk = tokens[i];
    if (!tk.startsWith('-')) throw badArgs(`意外的位置参数：${tk}（是否漏了前一个参数的值？）`);
    const r = resolveFlagToken(tk);
    if (!r.takesValue) { entries.push({ flag: r.flag }); continue; }
    let value = r.inline;
    if (value === undefined) {
      const nxt = tokens[i + 1];
      if (nxt == null || nxt.startsWith('-')) {
        throw badArgs(`sqlmap 参数 ${r.flag} 缺少取值（若值以 - 开头请写成 ${r.flag}=值）`);
      }
      value = nxt;
      i++;
    }
    if (value === '') throw badArgs(`sqlmap 参数 ${r.flag} 的取值不能为空`);
    entries.push({ flag: r.flag, value });
  }
  return entries;
}

function evalGateError(flags) {
  if (!isEvalAllowed()) {
    return badArgs(
      `sqlmap 参数 ${flags.join('/')} 未启用：该参数会让 sqlmap 在服务端执行 Python 代码（等价代码执行）。` +
        '确需使用请设置 SQLMAP_ALLOW_EVAL=1，且必须同时启用 API 鉴权（SCAN_API_TOKEN）。'
    );
  }
  return badArgs(
    `sqlmap 参数 ${flags.join('/')} 需要引擎已启用 API 鉴权：未配置 SCAN_API_TOKEN 时任何人都能提交代码。` +
      '请设置 SCAN_API_TOKEN（或 SCAN_API_TOKEN_FILE）后重试。'
  );
}

/** 定位内置 sqlmap/tamper 目录（与 sqlmapBridge 的脚本解析顺序一致，优先显式 SQLMAP_PATH 同级）。 */
function resolveTamperDir() {
  const fromEnv = process.env.SQLMAP_PATH ? path.join(path.dirname(process.env.SQLMAP_PATH), 'tamper') : null;
  const candidates = [
    ...(fromEnv ? [fromEnv] : []),
    path.resolve(__dirname, '../../tools/sqlmap/tamper'),
    path.resolve(process.cwd(), 'server/tools/sqlmap/tamper'),
    path.resolve(__dirname, 'tools/sqlmap/tamper'),
  ];
  return candidates.find((p) => fs.existsSync(p)) || null;
}

/** --tamper 只放行内置脚本名（防止传入本地 .py 路径直接加载任意 Python 代码）。 */
function assertBuiltinTamper(value) {
  const dir = resolveTamperDir();
  if (!dir) throw badArgs('无法定位内置 sqlmap tamper 目录，已拒绝 --tamper（避免加载任意本地脚本）');
  for (const raw of String(value).split(',')) {
    const name = raw.trim();
    if (!name) throw badArgs('--tamper 的脚本列表含空项');
    if (/[\\/:]/.test(name) || name.includes('..')) {
      throw badArgs(`--tamper 只允许内置 tamper 名称，拒绝路径/自定义脚本：${name}（自定义 tamper 等价加载 Python 代码）`);
    }
    const file = name.endsWith('.py') ? name : `${name}.py`;
    if (!fs.existsSync(path.join(dir, file))) {
      throw badArgs(`未知的 tamper 脚本：${name}（只允许内置 tamper 名称；自定义脚本等价代码执行，已拒绝）`);
    }
  }
}

/** 对条目里的 --tamper 做内置白名单校验（多个脚本以逗号分隔）。 */
function assertTamperEntries(entries) {
  for (const e of entries) {
    if (e.flag === '--tamper') assertBuiltinTamper(e.value);
  }
}

/** 利用/代码执行类门控 + 文件写透传成对校验；通过后返回日志用的门控旗标。 */
function assertGated(entries) {
  assertTamperEntries(entries);
  const flags = entries.map((e) => e.flag);
  const exploit = [...new Set(flags.filter((f) => EXPLOIT_FLAGS.has(f)))];
  if (exploit.length && !isExploitEnabled()) {
    throw new AppError(
      ErrorCode.EXPLOIT_UNAUTHORIZED,
      `sqlmap 参数 ${exploit.join('/')} 属利用/任意执行动作，需服务端显式设置 EXPLOIT_ENABLED=1 才可用` +
        '（与内置引擎 /api/exploit/* 同一开关；未满足时直接拒绝，不静默丢弃参数）'
    );
  }
  const w = entries.find((e) => e.flag === '--file-write');
  const d = entries.find((e) => e.flag === '--file-dest');
  if (w || d) {
    if (!w || !d) throw badArgs('附加参数里的 --file-write 与 --file-dest 必须成对出现（缺一不可）');
    if (!fs.existsSync(w.value)) throw badArgs(`--file-write 本地文件不存在：${w.value}（fail-fast，不等到运行期才报错）`);
  }
  const evalFlags = [...new Set(flags.filter((f) => EVAL_FLAGS.has(f)))];
  if (evalFlags.length) {
    if (!isEvalAllowed()) throw evalGateError(evalFlags);
    if (!isAuthEnabled()) throw evalGateError(evalFlags);
    logger.warn(`sqlmap 透传代码执行类参数：${evalFlags.join(' ')} —— 仅在已授权环境使用`);
  }
  return { exploitFlags: exploit, evalFlags };
}

/**
 * 校验并展开附加 sqlmap 参数。空值返回空数组；非法/被拒绝参数抛 AppError。
 * @param {string|string[]|null|undefined} raw
 * @returns {{tokens: string[], exploitFlags: string[], evalFlags: string[]}}
 */
export function validateSqlmapExtraArgs(raw) {
  const tokens = normalizeTokens(raw);
  if (!tokens.length) return { tokens: [], exploitFlags: [], evalFlags: [] };
  const entries = parseEntries(tokens);
  const gated = assertGated(entries);
  const out = [];
  for (const e of entries) {
    out.push(e.flag);
    if (e.value !== undefined) out.push(e.value);
  }
  return { tokens: out, ...gated };
}

/**
 * 校验后把附加参数追加到 argv；受控参数只记旗标名（不落值，防路径/表达式进日志）。
 * @param {string[]} args
 * @param {string|string[]|null|undefined} raw
 */
export function appendSqlmapExtraArgs(args, raw) {
  const checked = validateSqlmapExtraArgs(raw);
  if (!checked.tokens.length) return;
  const gated = [...checked.exploitFlags, ...checked.evalFlags];
  if (gated.length) logger.warn(`sqlmap 透传受控参数：${gated.join(' ')} —— 仅在已授权目标上使用`);
  args.push(...checked.tokens);
}

/**
 * 供 MCP 等上层在做 confirmDestructive 确认前探查门控旗标（仍会校验非法/禁止参数）。
 * @param {string|string[]|null|undefined} raw
 * @returns {{exploitFlags: string[], evalFlags: string[]}}
 */
export function listSqlmapGatedFlags(raw) {
  const tokens = normalizeTokens(raw);
  if (!tokens.length) return { exploitFlags: [], evalFlags: [] };
  const entries = parseEntries(tokens);
  assertTamperEntries(entries);
  const flags = [...new Set(entries.map((e) => e.flag))];
  return {
    exploitFlags: flags.filter((f) => EXPLOIT_FLAGS.has(f)),
    evalFlags: flags.filter((f) => EVAL_FLAGS.has(f)),
  };
}

/**
 * 是否显式配置了代理出口（结构化 proxy 或附加参数里的 --proxy/--proxy-file/--tor）。
 * 供 SqlmapBridge.start 决定是否注入 NO_PROXY='*'：附加参数指定代理时不能被系统代理旁路吞掉。
 * @param {any} input
 * @returns {boolean}
 */
export function wantsExplicitProxyConfig(input) {
  const c = (input && input.config && input.config.sqlmap) || {};
  if (c.proxy) return true;
  const raw = c.extraArgs;
  if (!raw) return false;
  const tokens = Array.isArray(raw) ? raw : String(raw).split(/\s+/);
  return tokens.some((tk) => tk === '--proxy' || tk.startsWith('--proxy=') || tk === '--proxy-file'
    || tk.startsWith('--proxy-file=') || tk === '--tor');
}