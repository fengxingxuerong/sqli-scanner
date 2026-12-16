#!/usr/bin/env node
// ============================================================================
// request-budget.probe.mjs —— 「一次扫描到底发了多少请求」离线计数探针
//
// 为什么需要它（2026-09-23 优化勘查 §C）：
// 勘查报告里那批性能结论（各检测器各自重发基线 / 回显列定位不缓存 / 二分每步重发假基准）
// 全是**静态推断**，没有一条有真实请求数。本项目纪律是「先量再改」——
// 拿直觉调参等于把优化变成赌博。本探针把它们变成可复跑的数字。
//
// 为什么不需要靶场：所有检测器最终都收敛到 `httpClient.request(opts)`
// （见 engine/Detector.js:660 `send()`）。用一个**记录型 stub** 顶替 httpClient，
// 就能在无网络、无服务、无 DB 的前提下精确数出请求数与重复数。
//
// 口径（重要，别误读）：
//   · 目标设为**安全点**（所有探测都不命中）—— 这是真实扫描里绝大多数点的形态，
//     也是请求浪费最容易被看见的场景。
//   · 测的是**检测阶段** + **提取阶段直连 HTTP 的四个代表路径**（[D237] 收 P2-3 盲区）：
//     guessColumns / extractProof(boolean) / extractInlineProof / enumerateDatabases，
//     全部经 Extractor._send 收敛到 ctx.httpClient（与检测同款 stub）。
//     响应恒为安全页 = 「目标无任何回显」的最坏提取场景（二分/布尔通道全走满）。
//   · [D378 2026-12-16] 慢通道 time/stacked/oob 计入：time/stacked 的 sleep 由 stub
//     立即返回（不真等待），只数投放请求；oob 只计投放请求（回连由目标发起，不计入）。
//   · 仍**未采样**：完整拖库路径 extractScope.extractAll（需伪造 ScanManager，保真度存疑不硬凑）、
//     WAF 自适应重跑（需真靶场）。
//   · [D237] 每个阶段附带 CPU 时间（process.cpuUsage 差值，用户+系统 ms）。
//
// [D343 2026-11-30] 从「只打印」升级为「打印 + 钉住」：
//   请求预算数字此前测完就散（perf:budget 不落基线、不进门禁）——「测了但不钉住」。
//   现在请求数是**确定性数字**（stub 响应恒定 ⇒ 同引擎代码同请求数），可以精确基线：
//     --write   跑探针 → 把请求数写进 docs/_perf-budget.json（耗时/CPU 不入基线，天然波动）
//     --check   跑探针 → 与基线比对：**上涨 = 回归 = exit 1**（门禁红）；
//               下降 = 改善 = 放行（提示用 --write 收紧基线）；
//               基线键缺失 / 检测器抛错 = 结构漂移 = exit 2（需人工重建基线）；
//               基线文件不存在 = exit 2（先 --write）。
//   判据本身可自证：--selftest 用合成数据验证 compareBudget 对「超/平/降/缺」四态都有牙。
//
// 跑法：node e2e/perf/request-budget.probe.mjs [--write|--check|--selftest]
// ============================================================================

import { UnionDetector } from '../../server/src/engine/detectors/UnionDetector.js';
import { ErrorDetector } from '../../server/src/engine/detectors/ErrorDetector.js';
import { BooleanBlindDetector } from '../../server/src/engine/detectors/BooleanBlindDetector.js';
import { InlineQueryDetector } from '../../server/src/engine/detectors/InlineQueryDetector.js';
import { NoSqlInjectionDetector } from '../../server/src/engine/detectors/NoSqlInjectionDetector.js';
import { TimeBlindDetector } from '../../server/src/engine/detectors/TimeBlindDetector.js';
import { StackedDetector } from '../../server/src/engine/detectors/StackedDetector.js';
import { OobDetector } from '../../server/src/engine/detectors/OobDetector.js';
import { oobTunnel } from '../../server/src/core/oobTunnel.js';
import { Extractor } from '../../server/src/engine/Extractor.js';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const BASELINE_PATH = join(ROOT, 'docs', '_perf-budget.json');

// ── 记录型 httpClient ──────────────────────────────────────────────────────
// 安全点响应：始终返回同一份正常页面 → 所有通道都判「未命中」→ 走完整探测流程。
const SAFE_BODY = '<html><body><table><tr><td>normal row</td></tr></table></body></html>';

function fingerprint(o) {
  const headers = o.headers
    ? JSON.stringify(Object.keys(o.headers).sort().map((k) => [k, o.headers[k]]))
    : '';
  const data = o.data === undefined || o.data === null ? '' : JSON.stringify(o.data);
  return `${(o.method || 'GET').toUpperCase()} ${o.url || ''} | ${data} | ${headers}`;
}

function createProbeClient() {
  const calls = [];
  return {
    calls,
    async request(opts) {
      calls.push({ fp: fingerprint(opts), opts });
      return { status: 200, data: SAFE_BODY, headers: {} };
    },
    // 少数路径可能直接调 get/post 之类；缺失时报错更诚实，别静默吞掉
    async get(url, o) { return this.request({ ...(o || {}), method: 'GET', url }); },
    async post(url, o) { return this.request({ ...(o || {}), method: 'POST', url }); },
  };
}

// ── payload 形态归因 ───────────────────────────────────────────────────────
// 光知道「发了 148 条」不够，要知道**花在哪**才谈得上优化。
// 规则有序匹配（先具体后宽泛），只用于归因展示，不参与任何判定。
function payloadOf(o) {
  const url = String(o.url || '');
  const m = url.match(/[?&]q=([^&]*)/);
  if (m) {
    try { return decodeURIComponent(m[1]).replace(/\+/g, ' '); } catch { return m[1]; }
  }
  if (o.data && typeof o.data === 'object' && o.data.q !== undefined) return String(o.data.q);
  if (o.data && typeof o.data === 'string' && /(^|&)q=/.test(o.data)) {
    const mm = o.data.match(/(^|&)q=([^&]*)/);
    if (mm) { try { return decodeURIComponent(mm[2]); } catch { return mm[2]; } }
  }
  const hdrs = o.headers || {};
  for (const [k, v] of Object.entries(hdrs)) {
    if (k.toLowerCase() === 'cookie') {
      const cm = String(v).match(/q=([^;]*)/);
      if (cm) return cm[1];
      continue;
    }
    if (typeof v === 'string') return v;
  }
  return '';
}

function classify(o) {
  const p = payloadOf(o);
  if (p === '1' || p === '') return '① 原值基线（q=1）';
  if (/ORDER BY \d+/i.test(p)) return '② ORDER BY 列数探测';
  if (/UNION\s+(?:ALL\s+)?SELECT/i.test(p)) return '③ UNION SELECT 试探';
  if (/AND\s+1\s*=\s*[12]|OR\s+1\s*=\s*[12]|'1'\s*=\s*'[12]'|1=1|1=2/i.test(p)) return '④ 布尔真假对';
  if (/extractvalue|updatexml|exp\s*\(|geometrycollection|polygon|multipoint|dbms_pipe|utl_inaddr|utl_http|convert\s*\(|cast\s*\(|ctxsys|xmltype|to_char|ERROR|EXCEPTION|invalid/i.test(p)) return '⑤ 报错类 payload';
  if (/SLEEP|pg_sleep|WAITFOR|BENCHMARK|heavy|randomblob/i.test(p)) return '⑥ 时间类 payload';
  if (/information_schema|sys\.|sysobjects|all_tables|pg_catalog/i.test(p)) return '⑦ 元数据读取';
  if (p === '1%' || /LIKE/i.test(p)) return '⑧ LIKE/模糊类';
  return '⑨ 其他变体';
}

function buildCtx(httpClient, overrides = {}) {
  const { config: overrideConfig, ...rest } = overrides;
  return {
    httpClient,
    target: {
      method: 'GET',
      baseUrl: 'http://mock.local/items?q=1',
      headerParams: {},
      cookieParams: {},
      config: {},
    },
    point: { id: 'p1', location: 'url', param: 'q', originalValue: '1', confirmed: false },
    dbms: 'MySQL',
    ...rest,
    config: {
      timeoutMs: 5000,
      timeThresholdMs: 800,
      level: 1,
      risk: 1,
      techniques: ['union', 'error', 'boolean', 'inline', 'nosql'],
      useRegistry: false,
      // PERF_COMPACT=1 → 量「报错模板按机制族裁剪」档（默认档不裁，见 ErrorDetector 口径注释）
      compactErrorTemplates: process.env.PERF_COMPACT === '1',
      // 关掉所有"会额外发请求"的可选项，得到**最小配置**下的请求预算
      prefilter: false,
      unionSkipGate: true,
      ...(overrideConfig || {}),
    },
  };
}

/**
 * OOB 检测器需要「隧道已启动」才肯发包；本探针只数投放请求，不真起监听/等回连。
 * 用一次性的单例替身驱动真实 OobDetector 代码，finally 恢复原型方法。
 * @returns {() => void} 恢复函数
 */
function installOobStub() {
  const keys = ['isStarted', 'resolveAddresses', 'waitForToken'];
  const hadOwn = Object.fromEntries(keys.map((k) => [k, Object.prototype.hasOwnProperty.call(oobTunnel, k)]));
  const orig = Object.fromEntries(keys.map((k) => [k, oobTunnel[k]]));
  oobTunnel.isStarted = () => true;
  oobTunnel.resolveAddresses = () => ({ http: 'http://127.0.0.1:1/oob/token', unc: '127.0.0.1\\oob\\token' });
  oobTunnel.waitForToken = async () => false;
  return () => {
    for (const k of keys) {
      if (hadOwn[k]) oobTunnel[k] = orig[k];
      else delete oobTunnel[k];
    }
  };
}

// ── 逐检测器计数 ───────────────────────────────────────────────────────────
// 第三项是 ctx overrides（可选）。time/stacked/oob 自 [D378] 起纳入慢通道预算；
// 安全页 + stub 立即返回 ⇒ 不真 sleep，请求数仍是确定性数字。
const DETECTORS = [
  ['union', UnionDetector],
  ['error', ErrorDetector],
  ['boolean', BooleanBlindDetector],
  ['inline', InlineQueryDetector],
  ['nosql', NoSqlInjectionDetector],
  ['time', TimeBlindDetector],
  ['stacked', StackedDetector],
  ['oob', OobDetector, { ctx: { config: { oob: { enabled: true, timeoutMs: 50 } } }, oobStub: true }],
];

async function runDetectorProbes() {
  const rows = [];
  /** 跨检测器共享的"重复指纹"账本：fp → [{ detector, seq }] */
  const globalSeen = new Map();
  /** 全局 payload 形态归因 */
  const globalKind = new Map();

  for (const [name, Ctor, opts = {}] of DETECTORS) {
    const client = createProbeClient();
    const det = new Ctor();
    const t0 = Date.now();
    const cpu0 = process.cpuUsage();
    let err = null;
    const restore = opts.oobStub ? installOobStub() : null;
    try {
      await det.detect(buildCtx(client, opts.ctx));
    } catch (e) {
      err = e.message;
    } finally {
      if (restore) restore();
    }
    const cpu = process.cpuUsage(cpu0);
    const ms = Date.now() - t0;

    const localCounts = new Map();
    const kindCounts = new Map();
    for (const c of client.calls) {
      localCounts.set(c.fp, (localCounts.get(c.fp) || 0) + 1);
      if (!globalSeen.has(c.fp)) globalSeen.set(c.fp, []);
      globalSeen.get(c.fp).push(name);
      const kind = classify(c.opts);
      kindCounts.set(kind, (kindCounts.get(kind) || 0) + 1);
      globalKind.set(kind, (globalKind.get(kind) || 0) + 1);
    }
    const dupWithin = [...localCounts.values()].filter((n) => n > 1).reduce((s, n) => s + (n - 1), 0);

    rows.push({
      name,
      total: client.calls.length,
      unique: localCounts.size,
      dupWithin,
      ms,
      cpuMs: Math.round((cpu.user + cpu.system) / 1000 * 10) / 10,
      err,
      kindCounts,
    });
  }
  return { rows, globalSeen, globalKind };
}

// ── 提取阶段直连路径计数（[D237] 收 P2-3 盲区之一）────────────────────────
// Extractor 的一切 HTTP 都收敛到 ctx.httpClient.request（与检测阶段同一收敛点），
// 同款 stub 即可离线计数。响应恒为安全页 ⇒ 「无任何回显」的最坏提取场景。
// 请求上界：blindMaxLen 压到 16（默认 4096，安全页下二分会走满）防长循环。
const EXTRACT_PATHS = [
  ['guessColumns', (ex, ctx) => ex.guessColumns(ctx)],
  ['extractProof', (ex, ctx) => ex.extractProof(ctx)],
  ['extractInline', (ex, ctx) => ex.extractInlineProof(ctx)],
  ['enumDatabases', (ex, ctx) => ex.enumerateDatabases(ctx)],
];

async function runExtractProbes() {
  const exRows = [];
  for (const [name, fn] of EXTRACT_PATHS) {
    const client = createProbeClient();
    const ex = new Extractor();
    const ctx = buildCtx(client, {
      config: {
        timeoutMs: 5000,
        timeThresholdMs: 800,
        level: 1,
        risk: 1,
        blindMaxLen: 16,
        prefilter: false,
        unionSkipGate: true,
        // 提取请求也吃 delay/reqRate/maxReq（P0-FIX 出口同源）；stub 不 sleep，无需设 delay
      },
    });
    const cpu0 = process.cpuUsage();
    let err = null;
    try {
      await fn(ex, ctx);
    } catch (e) {
      err = e.message;
    }
    const cpu = process.cpuUsage(cpu0);
    const localCounts = new Map();
    for (const c of client.calls) localCounts.set(c.fp, (localCounts.get(c.fp) || 0) + 1);
    const dupWithin = [...localCounts.values()].filter((n) => n > 1).reduce((s, n) => s + (n - 1), 0);
    exRows.push({
      name,
      total: client.calls.length,
      unique: localCounts.size,
      dupWithin,
      cpuMs: Math.round((cpu.user + cpu.system) / 1000 * 10) / 10,
      err,
    });
  }
  return exRows;
}

/**
 * 采集预算指标。--write / --check 用：只含**确定性数字**（请求数），
 * ms / cpuMs 是机器波动量，不入基线、不参与判定（打印照旧）。
 */
async function collectMetrics() {
  const { rows, globalSeen, globalKind } = await runDetectorProbes();
  const exRows = await runExtractProbes();
  const crossDup = [...globalSeen.entries()]
    .filter(([, who]) => new Set(who).size > 1)
    .map(([fp, who]) => ({ fp, n: who.length, who: [...new Set(who)] }))
    .sort((a, b) => b.n - a.n);
  const wasted = crossDup.reduce((s, d) => s + (d.n - 1), 0);
  const errs = [...rows, ...exRows].filter((r) => r.err).map((r) => `${r.name}: ${r.err}`);
  // [D378] 慢通道探针若没被驱动到（例如 OOB 未启动就直接抛错已被 errs 收走），
  // 0 请求会静默让基线“变便宜”——这不是节省，是没测。按结构漂移处理。
  for (const r of rows) {
    if (!r.err && r.total === 0) errs.push(`${r.name}: 0 requests（探针未驱动到检测器，基线不可信）`);
  }
  for (const r of exRows) {
    if (!r.err && r.total === 0) errs.push(`${r.name}: 0 requests（提取路径未发出请求，基线不可信）`);
  }
  return {
    rows,
    exRows,
    globalKind,
    crossDup,
    errs,
    /** 写进基线 / 参与判定的那部分（纯数字树） */
    budget: {
      detectors: Object.fromEntries(rows.map((r) => [r.name, { total: r.total, unique: r.unique, dupWithin: r.dupWithin }])),
      extract: Object.fromEntries(exRows.map((r) => [r.name, { total: r.total, unique: r.unique, dupWithin: r.dupWithin }])),
      totals: {
        detectRequests: rows.reduce((s, r) => s + r.total, 0),
        detectDupWithin: rows.reduce((s, r) => s + r.dupWithin, 0),
        extractRequests: exRows.reduce((s, r) => s + r.total, 0),
        crossDupCount: crossDup.length,
        wastedUpper: wasted,
      },
    },
  };
}

/**
 * 基线比对（纯函数，--selftest 直接测它）。
 * 判据是**预算**语义：基线是上界——上涨（比基线多花请求）= 回归；
 * 下降 = 改善（放行，提示 --write 收紧）；基线有而当前没有 = 结构漂移；
 * 当前多出的键不判红（新指标未钉住，--write 时自然收进来）。
 * @param {{budget?: object}} baseline 落盘的基线 JSON（含 budget 数字树）
 * @param {{budget?: object}} current collectMetrics().budget 形态的数字树
 * @returns {{ok: boolean, regressions: string[], improvements: string[], missing: string[]}}
 */
function compareBudget(baseline, current) {
  const base = (baseline && baseline.budget) || baseline;
  const cur = (current && current.budget) || current;
  const regressions = [];
  const improvements = [];
  const missing = [];
  const walk = (b, c, path) => {
    for (const k of Object.keys(b)) {
      const bv = b[k];
      const cv = c ? c[k] : undefined;
      const p = path ? `${path}.${k}` : k;
      if (typeof bv === 'number') {
        if (typeof cv !== 'number') { missing.push(`${p}（基线 ${bv}，当前无此指标）`); continue; }
        if (cv > bv) regressions.push(`${p}: ${cv} > 基线 ${bv}（请求预算上涨 = 回归）`);
        else if (cv < bv) improvements.push(`${p}: ${cv} < 基线 ${bv}（改善，可 --write 收紧基线）`);
      } else if (bv && typeof bv === 'object') {
        if (!cv || typeof cv !== 'object') { missing.push(`${p}（基线有此分支，当前缺失）`); continue; }
        walk(bv, cv, p);
      }
    }
  };
  walk(base || {}, cur || {}, '');
  return { ok: regressions.length === 0 && missing.length === 0, regressions, improvements, missing };
}

// ── 输出（默认模式；格式与 [D237] 时点保持一致）────────────────────────────
function printReport(m) {
  const rows = m.rows;
  const exRows = m.exRows;
  const crossDup = m.crossDup;
  const globalKind = m.globalKind;
  const totalReq = rows.reduce((s, r) => s + r.total, 0);
  const totalDup = rows.reduce((s, r) => s + r.dupWithin, 0);
  const pad = (s, n) => String(s).padEnd(n);
  const num = (s, n) => String(s).padStart(n);

  console.log('=== 单点检测请求预算（安全点 / 最小配置 / 含 time·stacked·oob 慢通道）===');
  console.log(`${pad('检测器', 10)}${num('请求数', 8)}${num('唯一', 7)}${num('自身重复', 10)}${num('耗时ms', 9)}${num('CPU ms', 9)}  备注`);
  console.log('-'.repeat(72));
  for (const r of rows) {
    console.log(
      `${pad(r.name, 10)}${num(r.total, 8)}${num(r.unique, 7)}${num(r.dupWithin, 10)}${num(r.ms, 9)}${num(r.cpuMs, 9)}  ${r.err ? 'ERR: ' + r.err : ''}`
    );
  }
  console.log('-'.repeat(64));
  console.log(`${pad('合计', 10)}${num(totalReq, 8)}${num('', 7)}${num(totalDup, 10)}`);

  console.log('');
  console.log('=== 提取阶段直连路径请求预算（安全页 = 无回显最坏场景；blindMaxLen=16）===');
  console.log(`${pad('路径', 14)}${num('请求数', 8)}${num('唯一', 7)}${num('自身重复', 10)}${num('CPU ms', 9)}  备注`);
  console.log('-'.repeat(72));
  for (const r of exRows) {
    console.log(
      `${pad(r.name, 14)}${num(r.total, 8)}${num(r.unique, 7)}${num(r.dupWithin, 10)}${num(r.cpuMs, 9)}  ${r.err ? 'ERR: ' + r.err : ''}`
    );
  }
  const exTotal = exRows.reduce((s, r) => s + r.total, 0);
  console.log('-'.repeat(72));
  console.log(`${pad('合计', 14)}${num(exTotal, 8)}`);

  // ── payload 形态归因 ───────────────────────────────────────────────────
  console.log('');
  console.log('=== 请求花在哪（按注入值形态，合计）===');
  const kindRanked = [...globalKind.entries()].sort((a, b) => b[1] - a[1]);
  for (const [kind, n] of kindRanked) {
    const pct = ((n / totalReq) * 100).toFixed(1);
    console.log(`  ${String(n).padStart(4)} 条 (${String(pct).padStart(5)}%)  ${kind}`);
  }
  console.log('');
  console.log('  分检测器明细（仅列该检测器发过的形态）：');
  for (const r of rows) {
    const parts = [...r.kindCounts.entries()]
      .sort((a, b) => b[1] - a[1])
      .map(([k, n]) => `${k.replace(/^[①②③④⑤⑥⑦⑧⑨]\s*/, '')}=${n}`);
    console.log(`    ${pad(r.name, 8)} ${parts.join('  ')}`);
  }

  // ── 跨检测器重复（这是 §C1 的直接量化）────────────────────────────────
  console.log('');
  console.log(`=== 跨检测器「字节级完全相同」的请求：${crossDup.length} 条 ===`);
  if (crossDup.length) {
    console.log('（同一份请求被 N 个检测器各发一次 → C1「共享基线未被复用」的直接证据）');
    for (const d of crossDup.slice(0, 12)) {
      console.log(`  ×${d.n}  [${d.who.join(', ')}]  ${d.fp.slice(0, 110)}`);
    }
    if (crossDup.length > 12) console.log(`  … 另有 ${crossDup.length - 12} 条`);
    const wasted = crossDup.reduce((s, d) => s + (d.n - 1), 0);
    console.log('');
    console.log(`可省请求（上界估计）= 跨检测器重复的冗余份数 = ${wasted} / ${totalReq}`
      + `（${((wasted / totalReq) * 100).toFixed(1)}%）`);
    console.log('⚠️ 这是**上界**：只有「同一份请求的响应可被复用」时才真的能省。');
    console.log('   判定可复用需先证各检测器要的 baseline 语义等价（见 docs 勘查 §C1 的待验证项）。');
  } else {
    console.log('  未发现跨检测器完全相同的请求。');
  }

  console.log('');
  console.log('=== 未采样通道（本探针不覆盖，别当成「无浪费」）===');
  console.log('  · OOB 回连 —— 由目标发起，不是本进程投放请求；只计了投放侧');
  console.log('  · time/stacked 的真实 sleep 墙钟 —— 请求数已计入，但 stub 不等待 sleep');
  console.log('  · 完整拖库路径 extractScope.extractAll（union/error 的 extractAll 全链）—— 需伪造 ScanManager，保真度存疑不硬凑（[D237] 明示不采样）');
  console.log('  · WAF 自适应重跑路径 —— 需真被拦截（§C1 提到的 +40~60 请求/点）');
  console.log('  · 请求数会随 config.level/risk 与目标响应形态变化；本表是「最小配置 + 安全点」下的下界');
}

// ── 自证（D343）：判据对「超/平/降/缺」四态都有牙 ──────────────────────────
function selftest() {
  const bad = [];
  const assert = (cond, msg) => { if (!cond) bad.push(msg); };

  const mk = (unionTotal, booleanTotal, totalsExtra = {}) => ({
    budget: {
      detectors: { union: { total: unionTotal, unique: unionTotal, dupWithin: 0 }, boolean: { total: booleanTotal, unique: booleanTotal, dupWithin: 0 } },
      extract: { guessColumns: { total: 12, unique: 12, dupWithin: 0 } },
      totals: { detectRequests: unionTotal + booleanTotal, detectDupWithin: 0, extractRequests: 12, crossDupCount: 0, wastedUpper: 0, ...totalsExtra },
    },
  });

  // ① 持平 → 放行
  const r1 = compareBudget(mk(10, 20), mk(10, 20));
  assert(r1.ok === true && r1.regressions.length === 0, '① 持平应放行，却判红：' + JSON.stringify(r1.regressions));

  // ② 上涨 → 必须红（任一指标超基线）
  const r2 = compareBudget(mk(10, 20), mk(11, 20));
  assert(r2.ok === false, '② 上涨必须判红（ok 应为 false）');
  assert(r2.regressions.some((s) => s.includes('detectors.union.total') && s.includes('11 > 基线 10')), '② 回归明细应指出 union.total 11>10：' + JSON.stringify(r2.regressions));

  // ③ totals 树里上涨也要红（detectRequests 是主指标）
  const r3 = compareBudget(mk(10, 20), mk(10, 21));
  assert(r3.ok === false && r3.regressions.some((s) => s.includes('totals.detectRequests')), '③ totals.detectRequests 上涨应判红：' + JSON.stringify(r3.regressions));

  // ④ 下降 → 放行但给改善提示
  const r4 = compareBudget(mk(10, 20), mk(9, 20));
  assert(r4.ok === true, '④ 下降（改善）应放行，不该判红');
  assert(r4.improvements.some((s) => s.includes('detectors.union.total')), '④ 下降应给出 --write 收紧提示：' + JSON.stringify(r4.improvements));

  // ⑤ 基线有、当前缺 → 结构漂移，必须红
  const r5 = compareBudget(mk(10, 20), { budget: { detectors: { union: { total: 10, unique: 10, dupWithin: 0 } }, extract: {}, totals: {} } });
  assert(r5.ok === false, '⑤ 基线键缺失应判红（结构漂移）');
  assert(r5.missing.some((s) => s.includes('detectors.boolean')), '⑤ 缺失明细应指出 boolean：' + JSON.stringify(r5.missing));

  // ⑥ 当前多出的键不判红（新指标未钉住）
  const r6 = compareBudget(mk(10, 20), mk(10, 20, { newMetric: 5 }));
  assert(r6.ok === true, '⑥ 当前多出的指标不应判红（--write 时收编）');

  if (bad.length) {
    console.error('[perf-budget] ✗ 自证失败：');
    for (const b of bad) console.error('    · ' + b);
    process.exit(1);
  }
  console.log('[perf-budget] ✓ 自证通过：持平放行 / 上涨必红 / totals 树同判 / 下降放行并提示 / 缺键必红 / 新键不拦');
}

// ── 入口 ───────────────────────────────────────────────────────────────────
const args = process.argv.slice(2);
if (args.includes('--selftest')) {
  selftest();
  process.exit(0);
}

const m = await collectMetrics();

if (m.errs.length) {
  console.error('[perf-budget] 探针执行出错（请求计数不可信，不与基线比对）：');
  for (const e of m.errs) console.error('    · ' + e);
  process.exit(2);
}

if (args.includes('--check')) {
  if (!existsSync(BASELINE_PATH)) {
    console.error(`[perf-budget] ✗ 基线不存在：${BASELINE_PATH}`);
    console.error('    先跑 node e2e/perf/request-budget.probe.mjs --write 生成基线，再提交入库。');
    process.exit(2);
  }
  const baseline = JSON.parse(readFileSync(BASELINE_PATH, 'utf8'));
  const r = compareBudget(baseline, m);
  for (const s of r.regressions) console.error('[perf-budget] ✗ 回归：' + s);
  for (const s of r.missing) console.error('[perf-budget] ✗ 结构漂移：' + s);
  for (const s of r.improvements) console.log('[perf-budget] ▼ 改善：' + s);
  if (!r.ok) {
    console.error('[perf-budget] 判据：请求数只许持平或下降；有意改动请复跑 --write 并在批次里说明原因。');
    process.exit(r.regressions.length ? 1 : 2);
  }
  console.log(`[perf-budget] ✓ 请求预算与基线持平或更省（检测 ${m.budget.totals.detectRequests} + 提取 ${m.budget.totals.extractRequests} 请求，跨检测器重复 ${m.budget.totals.crossDupCount} 条）`);
  process.exit(0);
}

if (args.includes('--write')) {
  const doc = {
    note: 'perf 请求预算基线（[D343]）。离线 stub 探针数出的**请求数**（确定性数字）：stub 响应恒定 ⇒ 同引擎代码必得同请求数。'
      + '判据（--check）：任一指标上涨 = 回归 exit 1；下降 = 改善放行（建议 --write 收紧）；'
      + '键缺失 / 探针抛错 = 结构漂移 exit 2（需人工重建基线并在批次说明）。'
      + '耗时/CPU 是波动量，不入基线。口径：安全点 + 最小配置 + blindMaxLen=16；time/stacked/oob 慢通道计入投放请求（stub 不真 sleep，回连不计），见探针头注释。',
    generatedAt: new Date().toISOString(),
    budget: m.budget,
  };
  writeFileSync(BASELINE_PATH, JSON.stringify(doc, null, 2) + '\n');
  console.log(`[perf-budget] 基线已写入 ${BASELINE_PATH}`);
}

printReport(m);
