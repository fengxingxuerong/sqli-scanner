#!/usr/bin/env node
// ============================================================================
// bench/speed-profile.mjs —— 速度基线：冷启动 + 内置引擎 / sqlmap 模式同题对比
//
// 回答三个问题，不做性能承诺：
//   1) CLI 冷启动（模块加载 + 参数解析）到底占多少；
//   2) 同一个目标，内置引擎和 `--engine sqlmap` 各自跑多久、发多少包；
//   3) 慢是慢在启动、发包策略，还是收尾。
//
// 用法：
//   node bench/speed-profile.mjs --runs=2
//   node bench/speed-profile.mjs --runs=2 --only=js-search,dvwa-low
// 前置：Juice(3000) / VAmPI(5000) / DVWA(8099) 已启动（可用 scripts/labs.mjs 或手动）。
// ============================================================================
import { spawn } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const OUT_DIR = join(ROOT, 'bench', 'results', `speed-${new Date().toISOString().replace(/[:.]/g, '-')}`);
const RAW = join(OUT_DIR, 'raw');
const args = process.argv.slice(2);
const RUNS = Math.min(4, Math.max(1, Number((args.find((a) => a.startsWith('--runs=')) || '').split('=')[1]) || 2));
const ONLY = (args.find((a) => a.startsWith('--only=')) || '').split('=')[1]?.split(',').filter(Boolean) || null;
const BASE = {
  juice: process.env.PEER_JUICE_BASE || 'http://127.0.0.1:3000',
  vampi: process.env.PEER_VAMPI_BASE || 'http://127.0.0.1:5000',
  dvwa: process.env.PEER_DVWA_BASE || 'http://127.0.0.1:8099',
};

const CASES = [
  { id: 'js-search', kind: 'vuln', url: `${BASE.juice}/rest/products/search?q=apple`, param: 'q' },
  { id: 'js-login', kind: 'vuln', method: 'POST', url: `${BASE.juice}/rest/user/login`, param: 'email', body: '{"email":"a@b.c","password":"x"}', ignoreCode: '401' },
  { id: 'vampi-path', kind: 'vuln', url: `${BASE.vampi}/users/v1/name1*`, param: 'name1', path: true },
  { id: 'dvwa-low', kind: 'vuln', url: `${BASE.dvwa}/vulnerabilities/sqli/?id=1&Submit=Submit`, param: 'id', cookie: 'security=low' },
  { id: 'dvwa-safe', kind: 'safe', url: `${BASE.dvwa}/vulnerabilities/sqli/?id=1&Submit=Submit`, param: 'id', cookie: 'security=impossible' },
];

const median = (xs) => {
  const s = [...xs].sort((a, b) => a - b);
  const m = Math.floor(s.length / 2);
  return s.length % 2 ? s[m] : Math.round((s[m - 1] + s[m]) / 2);
};

function runCli(argv, timeout = 240000) {
  return new Promise((resolveP) => {
    const t0 = Date.now();
    const p = spawn(process.execPath, [join(ROOT, 'server', 'bin', 'cli.js'), ...argv], { cwd: ROOT, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '';
    let done = false;
    const finish = (extra = {}) => { if (!done) { done = true; resolveP({ ms: Date.now() - t0, out, ...extra }); } };
    const timer = setTimeout(() => { try { p.kill('SIGKILL'); } catch { /* noop */ } finish({ timedOut: true }); }, timeout);
    p.stdout.on('data', (d) => { out += d.toString('utf8'); });
    p.stderr.on('data', (d) => { out += d.toString('utf8'); });
    p.on('error', (e) => { clearTimeout(timer); finish({ error: String(e) }); });
    p.on('close', (code) => { clearTimeout(timer); finish({ code }); });
  });
}

function readJson(file) {
  try { return JSON.parse(readFileSync(file, 'utf8')); } catch { return null; }
}

function nativeArgs(c, outFile) {
  const a = ['-u', c.url, '-p', c.param, '--level', '2', '--risk', '1',
    '--technique', 'union,error,boolean,time,stacked', '--timeout', '150000',
    '--format', 'json', '--out', outFile];
  if (c.path) a.push('--test-path');
  if (c.cookie) a.push('--cookie', c.cookie);
  if (c.method === 'POST') a.push('--method', 'POST', '--body', c.body);
  return a;
}

function sqlmapArgs(c, outFile) {
  const a = ['--engine', 'sqlmap', '-u', c.url,
    '--level', '2', '--risk', '1', '--technique', 'union,error,boolean,time,stacked',
    '--format', 'json', '--out', outFile];
  if (c.ignoreCode) a.push('--ignore-code', c.ignoreCode);
  if (c.cookie) a.push('--cookie', c.cookie);
  if (c.method === 'POST') a.push('--method', 'POST', '--body', c.body);
  return a;
}

async function onceNative(c, tag) {
  const file = join(RAW, `native-${c.id}-${tag}.json`);
  const r = await runCli(nativeArgs(c, file));
  const rep = readJson(file);
  const started = Date.parse(rep?.startedAt || '');
  const finished = Date.parse(rep?.finishedAt || '');
  return {
    ms: r.ms,
    code: r.code,
    vulns: rep?.vulns?.length ?? null,
    requests: rep?.summary?.validity?.counts?.total ?? null,
    durationMs: Number.isFinite(started) && Number.isFinite(finished) ? finished - started : null,
    timedOut: !!r.timedOut,
  };
}

async function onceSqlmap(c, tag) {
  const file = join(RAW, `sqlmap-${c.id}-${tag}.json`);
  const r = await runCli(sqlmapArgs(c, file));
  const rep = readJson(file);
  return {
    ms: r.ms,
    code: r.code,
    vulns: Array.isArray(rep?.vulns) ? rep.vulns.length : null,
    requests: null, // sqlmap 报告不含请求计数
    durationMs: null,
    timedOut: !!r.timedOut,
    status: rep?.status || null,
  };
}

async function coldStart(n = 5) {
  const xs = [];
  for (let i = 0; i < n; i++) {
    const r = await runCli(['--version'], 60000);
    xs.push(r.ms);
  }
  return { medianMs: median(xs), runs: xs };
}

async function targetUp(url) {
  try {
    const r = await fetch(url, { signal: AbortSignal.timeout(6000) });
    return r.status < 500;
  } catch { return false; }
}

async function main() {
  mkdirSync(RAW, { recursive: true });
  const selected = CASES.filter((c) => !ONLY || ONLY.includes(c.id));
  for (const c of selected) {
    // POST 用例不能用 GET 探活（目标会 500/405）；退到同一 origin 的根路径
    const probe = c.method === 'POST' ? new URL(c.url).origin + '/' : c.url.replace(/\*$/, '');
    if (!(await targetUp(probe))) {
      console.log(`[speed] [SKIP] 目标不可达：${c.url}`);
      return 0;
    }
  }
  const cold = await coldStart();
  console.log(`[speed] 冷启动中位：${cold.medianMs}ms（${cold.runs.join('/')}）`);

  const rows = [];
  for (const c of selected) {
    process.stdout.write(`[speed] ${c.id} … `);
    const native = [];
    const sqlmap = [];
    for (let i = 0; i < RUNS; i++) {
      native.push(await onceNative(c, `run${i + 1}`));
      sqlmap.push(await onceSqlmap(c, `run${i + 1}`));
    }
    const row = {
      id: c.id, kind: c.kind,
      native: {
        ms: median(native.map((x) => x.ms)),
        vulns: native[native.length - 1].vulns,
        requests: native[native.length - 1].requests,
        durationMs: native[native.length - 1].durationMs,
        timedOut: native.some((x) => x.timedOut),
      },
      sqlmap: {
        ms: median(sqlmap.map((x) => x.ms)),
        vulns: sqlmap[sqlmap.length - 1].vulns,
        status: sqlmap[sqlmap.length - 1].status,
        timedOut: sqlmap.some((x) => x.timedOut),
      },
    };
    rows.push(row);
    console.log(`内置 ${row.native.ms}ms(${row.native.requests ?? '?'}req) · sqlmap ${row.sqlmap.ms}ms(${row.sqlmap.vulns ?? '?'}vuln)`);
    writeFileSync(join(OUT_DIR, 'partial.json'), JSON.stringify({ cold, rows }, null, 2), 'utf8');
  }

  const meta = { date: new Date().toISOString(), runs: RUNS, coldStartMs: cold.medianMs, coldRuns: cold.runs, rows };
  writeFileSync(join(OUT_DIR, 'summary.json'), JSON.stringify(meta, null, 2), 'utf8');
  writeFileSync(join(OUT_DIR, 'summary.md'), render(meta), 'utf8');
  console.log(`[speed] 产物：${OUT_DIR}`);
  return 0;
}

function render(meta) {
  const lines = [
    '# 速度基线：冷启动 + 内置引擎 vs sqlmap 模式',
    '',
    `- 日期：${meta.date}`,
    `- CLI 冷启动中位：**${meta.coldStartMs}ms**（${meta.coldRuns.join(' / ')}ms）`,
    `- 轮次：每例 ${meta.runs} 次，取中位`,
    '',
    '| 用例 | 类型 | 内置引擎 | 请求数 | 引擎内耗时 | sqlmap 模式 | sqlmap 命中 | 差（sqlmap-内置） |',
    '|---|---|---:|---:|---:|---:|---:|---:|',
    ...meta.rows.map((r) => `| ${r.id} | ${r.kind} | ${r.native.ms}ms | ${r.native.requests ?? '-'} | ${r.native.durationMs ?? '-'}ms | ${r.sqlmap.ms}ms | ${r.sqlmap.vulns ?? '-'} | ${r.sqlmap.ms - r.native.ms > 0 ? '+' : ''}${r.sqlmap.ms - r.native.ms}ms |`),
    '',
    '> 内置引擎耗时含 CLI 启动；`引擎内耗时` 取报告 startedAt→finishedAt，可用来剥离启动开销。',
    '> sqlmap 模式走 sqlmapBridge 子进程，报告不含请求计数。',
    '',
  ];
  return lines.join('\n');
}

main().then((c) => { process.exitCode = c; }).catch((e) => { console.error('[speed] 失败：', e); process.exitCode = 1; });