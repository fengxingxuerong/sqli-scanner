#!/usr/bin/env node
// ============================================================================
// bench/peer-compare.mjs —— 第三方靶场 + 同类项目测试语料的三工具同条件对比
//
// 目标（只回答一件事，不外推成通用检出率）：
//   1) 同一批**第三方应用**（OWASP Juice Shop 20.3.0 / OWASP VAmPI）的已知端点，
//      sqli-scanner、sqlmap 1.10.12、ghauri 1.4.3 在相同强度下结论是否一致；
//   2) 把同类项目自带的**测试语料**（sqlmap payload XML / ghauri payload 源 /
//      SecLists / PayloadsAllTheThings）按同一字符串上下文回放到真实注入点，
//      统计哪些语料还能打出可观测信号。
//
// 口径：
//   · 三工具统一 level=2、单线程、每请求 10s 超时、1 次重试、响应式检测，不做拖库；
//   · 我方技术集 union/error/boolean/time/stacked；sqlmap BEUSTQ；ghauri 默认 BEST；
//   · 真值来自第三方应用源码（见每例 truth），不是本仓断言；
//   · 安全例若我方请求数 < 30 记为「证据不足」，不计 TN（沿用 DVWA 基准口径）；
//   · 语料回放只测「字符串单引号 + 注释收尾」一种上下文，不代表全部注入位置。
//
// 用法：
//   node bench/peer-compare.mjs --runs=2
//   node bench/peer-compare.mjs --runs=1 --skip-corpus
// ============================================================================
import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const LABS = join(ROOT, '.verify-labs');
const PEER = join(LABS, 'peer-corpus');
const STAMP = new Date().toISOString().replace(/[:.]/g, '-');
const OUT_DIR = join(ROOT, 'bench', 'results', `${STAMP}-peer`);
const RAW = join(OUT_DIR, 'raw');
const args = process.argv.slice(2);
const RUNS = Math.min(3, Math.max(1, Number((args.find((a) => a.startsWith('--runs=')) || '').split('=')[1]) || 1));
const SKIP_CORPUS = args.includes('--skip-corpus');
const ONLY = (args.find((a) => a.startsWith('--only=')) || '').split('=')[1]?.split(',').filter(Boolean) || null;
const STRICT = args.includes('--strict');
const TAG = '[peer]';

// [2026-12-24] 跨平台：Windows 用随包解释器（开发机离线可跑）；ubuntu/CI 走 PATH 的 python3。
// 可用 PEER_PYTHON / GHAURI_PY 覆盖；ghauri 未安装时由 available 检查如实 SKIP。
const IS_WIN = process.platform === 'win32';
const PY_SQLMAP = process.env.PEER_PYTHON
  || (IS_WIN ? join(ROOT, 'server', 'tools', 'python', 'python.exe') : 'python3');
const SQLMAP_PY = join(ROOT, 'server', 'tools', 'sqlmap', 'sqlmap.py');
const GHAURI_DIR = join(PEER, 'ghauri');
const GHAURI_PY = process.env.GHAURI_PY
  || join(PEER, 'ghauri-venv', IS_WIN ? 'Scripts' : 'bin', IS_WIN ? 'python.exe' : 'python');
const RUN_TIMEOUT = Number(process.env.PEER_RUN_TIMEOUT_MS) || 240000;

// 靶场地址：默认本机开发端口，CI 里用环境变量指到容器映射端口
const BASE = {
  juice: process.env.PEER_JUICE_BASE || 'http://127.0.0.1:3000',
  vampi: process.env.PEER_VAMPI_BASE || 'http://127.0.0.1:5000',
  dvwa: process.env.PEER_DVWA_BASE || 'http://127.0.0.1:8099',
  pg: process.env.PEER_PG_BASE || 'http://127.0.0.1:5055',
};

// ---------------------------------------------------------------- 用例
// truth 均来自第三方源码行；path=true 表示注入点在 URL 路径段。
const CASES = [
  {
    id: 'js-vuln-search',
    app: 'OWASP Juice Shop 20.3.0',
    kind: 'vuln',
    method: 'GET',
    url: `${BASE.juice}/rest/products/search?q=apple`,
    param: 'q',
    truth: 'build/routes/search.js:53 把 q 直接拼进 Sequelize.query 模板串（LIKE 上下文）',
  },
  {
    id: 'js-safe-ignored',
    app: 'OWASP Juice Shop 20.3.0',
    kind: 'safe',
    method: 'GET',
    url: `${BASE.juice}/rest/products/search?x=1`,
    param: 'x',
    truth: 'x 不是该路由读取的参数，服务端不参与 SQL 构造',
  },
  {
    id: 'js-vuln-login',
    app: 'OWASP Juice Shop 20.3.0',
    kind: 'vuln',
    method: 'POST',
    url: `${BASE.juice}/rest/user/login`,
    param: 'email',
    body: '{"email":"a@b.c","password":"x"}',
    truth: 'build/routes/login.js:64 把 email 直接拼进 SELECT（登录挑战 loginAdminChallenge）',
  },
  {
    id: 'vampi-vuln-user',
    app: 'OWASP VAmPI',
    kind: 'vuln',
    method: 'GET',
    url: `${BASE.vampi}/users/v1/name1*`,
    param: 'name1',
    path: true,
    truth: 'models/user_model.py:72 f-string 拼 SELECT，username 来自 URL 路径段',
  },
  {
    id: 'vampi-safe-login',
    app: 'OWASP VAmPI',
    kind: 'safe',
    method: 'POST',
    url: `${BASE.vampi}/users/v1/login`,
    param: 'username',
    body: '{"username":"test","password":"test"}',
    truth: '登录走 User.query.filter_by(username=...)，ORM 绑定',
  },
  // ---- MySQL：DVWA 官方 low / impossible 分档（第三方真值来自源码） ----
  {
    id: 'dvwa-vuln-get-low',
    app: 'DVWA (MySQL)',
    kind: 'vuln',
    method: 'GET',
    url: `${BASE.dvwa}/vulnerabilities/sqli/?id=1&Submit=Submit`,
    param: 'id',
    cookie: 'security=low',
    truth: 'vulnerabilities/sqli/source/low.php 单引号直拼 + mysqli_error 回显',
  },
  {
    id: 'dvwa-vuln-blind-low',
    app: 'DVWA (MySQL)',
    kind: 'vuln',
    method: 'GET',
    url: `${BASE.dvwa}/vulnerabilities/sqli_blind/?id=1&Submit=Submit`,
    param: 'id',
    cookie: 'security=low',
    truth: 'vulnerabilities/sqli_blind/source/low.php 单引号直拼，无错误回显',
  },
  {
    id: 'dvwa-safe-impossible',
    app: 'DVWA (MySQL)',
    kind: 'safe',
    method: 'GET',
    url: `${BASE.dvwa}/vulnerabilities/sqli/?id=1&Submit=Submit`,
    param: 'id',
    cookie: 'security=impossible',
    truth: 'vulnerabilities/sqli/source/impossible.php PDO prepare + is_numeric',
  },
  {
    id: 'dvwa-safe-blind-impossible',
    app: 'DVWA (MySQL)',
    kind: 'safe',
    method: 'GET',
    url: `${BASE.dvwa}/vulnerabilities/sqli_blind/?id=1&Submit=Submit`,
    param: 'id',
    cookie: 'security=impossible',
    truth: 'vulnerabilities/sqli_blind/source/impossible.php PDO prepare + CSRF token',
  },
  // ---- PostgreSQL：受控对照靶场（真值由构造保证，非第三方应用） ----
  {
    id: 'pg-vuln-numeric',
    app: '受控 PG 靶场',
    kind: 'vuln',
    method: 'GET',
    url: `${BASE.pg}/user?id=1`,
    param: 'id',
    truth: 'fixtures/pg-lab/server.mjs 数值上下文字符串拼接（受控）',
  },
  {
    id: 'pg-vuln-string',
    app: '受控 PG 靶场',
    kind: 'vuln',
    method: 'GET',
    url: `${BASE.pg}/user-string?name=alice`,
    param: 'name',
    truth: 'fixtures/pg-lab/server.mjs 字符串上下文拼接（受控）',
  },
  {
    id: 'pg-safe-string',
    app: '受控 PG 靶场',
    kind: 'safe',
    method: 'GET',
    url: `${BASE.pg}/safe?name=alice`,
    param: 'name',
    truth: 'fixtures/pg-lab/server.mjs 参数化 $1（受控）',
  },
];

// ---------------------------------------------------------------- 工具执行
function run(cmd, argv, opts = {}) {
  return new Promise((resolveP) => {
    const t0 = Date.now();
    const proc = spawn(cmd, argv, { cwd: opts.cwd, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '';
    let settled = false;
    const finish = (extra = {}) => {
      if (settled) return;
      settled = true;
      resolveP({ out, ms: Date.now() - t0, ...extra });
    };
    const timer = setTimeout(() => {
      try { proc.kill('SIGKILL'); } catch { /* noop */ }
      finish({ timedOut: true });
    }, opts.timeout || RUN_TIMEOUT);
    proc.stdout.on('data', (d) => { out += d.toString('utf8'); });
    proc.stderr.on('data', (d) => { out += d.toString('utf8'); });
    proc.on('error', (e) => { clearTimeout(timer); finish({ spawnError: String(e) }); });
    proc.on('close', (code) => { clearTimeout(timer); finish({ code }); });
  });
}

async function runOurs(c, tag) {
  const outFile = join(RAW, `ours-${c.id}-${tag}.json`);
  const argv = [
    join(ROOT, 'server', 'bin', 'cli.js'),
    '-u', c.url,
    '--level', '2', '--risk', '1',
    '--technique', 'union,error,boolean,time,stacked',
    '--timeout', '150000',
    '--format', 'json', '--out', outFile,
  ];
  if (c.param) argv.push('-p', c.param);
  if (c.path) argv.push('--test-path');
  if (c.cookie) argv.push('--cookie', c.cookie);
  if (c.method === 'POST') argv.push('--method', 'POST', '--body', c.body);
  const r = await run(process.execPath, argv, { cwd: ROOT });
  let rep = null;
  try { rep = JSON.parse(readFileSync(outFile, 'utf8')); } catch { /* 保留 null */ }
  const vulns = rep?.vulns || [];
  return {
    hit: vulns.length > 0,
    techniques: [...new Set(vulns.map((v) => v.technique).filter(Boolean))],
    requests: rep?.summary?.validity?.counts?.total || 0,
    verdict: rep?.summary?.verdict || null,
    dbms: rep?.summary?.dbmsEvidence?.dbms || null,
    ms: r.ms,
    timedOut: !!r.timedOut,
    raw: r.out,
  };
}

function parseSqlmap(out) {
  const techniques = [];
  const map = [
    ['boolean', /Type:\s*boolean-based blind/i],
    ['time', /Type:\s*time-based blind/i],
    ['union', /Type:\s*UNION query/i],
    ['error', /Type:\s*error-based/i],
    ['stacked', /Type:\s*stacked queries/i],
    ['inline', /Type:\s*inline quer/i],
  ];
  for (const [n, re] of map) if (re.test(out)) techniques.push(n);
  const denied = /all tested parameters do not appear to be injectable|does not seem to be injectable/i.test(out);
  return { hit: !denied && techniques.length > 0, techniques };
}

async function runSqlmap(c, tag) {
  const argv = [
    SQLMAP_PY, '-u', c.url, '--batch', '--level=2', '--risk=1', '--threads=1',
    '--technique=BEUSTQ', '--no-cast', '--timeout=10', '--retries=1', '--flush-session',
    '--ignore-code=401',
    '-p', c.param, '--output-dir', RAW,
  ];
  if (c.cookie) argv.push('--cookie', c.cookie);
  if (c.method === 'POST') argv.push('--data', c.body, '--headers', 'Content-Type: application/json');
  const r = await run(PY_SQLMAP, argv);
  writeFileSync(join(RAW, `sqlmap-${c.id}-${tag}.txt`), r.out, 'utf8');
  return { ...parseSqlmap(r.out), ms: r.ms, timedOut: !!r.timedOut, raw: r.out };
}

function parseGhauri(out) {
  const techniques = [];
  const map = [
    ['boolean', /boolean[- ]based/i],
    ['time', /time[- ]based/i],
    ['union', /union/i],
    ['error', /error[- ]based/i],
    ['stacked', /stacked/i],
  ];
  for (const [n, re] of map) if (re.test(out)) techniques.push(n);
  const hit = /is vulnerable|injectable/i.test(out) && !/does not seem to be injectable|not injectable/i.test(out);
  return { hit, techniques: hit ? techniques : [] };
}

async function runGhauri(c, tag) {
  if (c.path) {
    return { hit: false, techniques: [], ms: 0, unsupported: 'ghauri 不支持 URL 路径段注入位', raw: '' };
  }
  const argv = [
    '-m', 'ghauri.scripts.ghauri', '-u', c.url, '--batch', '--level', '2',
    '--threads', '1', '--timeout', '10', '--flush-session', '--ignore-code', '401', '-p', c.param,
  ];
  if (c.cookie) argv.push('--cookie', c.cookie);
  if (c.method === 'POST') argv.push('--data', c.body, '--headers', 'Content-Type: application/json');
  const r = await run(GHAURI_PY, argv, { cwd: GHAURI_DIR });
  writeFileSync(join(RAW, `ghauri-${c.id}-${tag}.txt`), r.out, 'utf8');
  return { ...parseGhauri(r.out), ms: r.ms, timedOut: !!r.timedOut, raw: r.out };
}

const median = (xs) => {
  const s = [...xs].sort((a, b) => a - b);
  const m = Math.floor(s.length / 2);
  return s.length % 2 ? s[m] : Math.round((s[m - 1] + s[m]) / 2);
};

async function repeat(fn, n) {
  const runs = [];
  for (let i = 0; i < n; i++) runs.push(await fn(i));
  return {
    hit: runs.filter((r) => r.hit).length > n / 2,
    techniques: [...new Set(runs.flatMap((r) => r.techniques))],
    ms: median(runs.map((r) => r.ms)),
    requests: median(runs.map((r) => r.requests || 0)),
    hitCount: runs.filter((r) => r.hit).length,
    timedOut: runs.some((r) => r.timedOut),
    unsupported: runs.find((r) => r.unsupported)?.unsupported || null,
    dbms: runs.find((r) => r.dbms)?.dbms || null,
  };
}

// ---------------------------------------------------------------- 语料
const SQL_RE = /(select|union|and|or|sleep|benchmark|waitfor|extractvalue|updatexml|concat|group_concat|case\s+when|'\s*(or|and)|--|#)/i;

function readLines(file, cap = 100000) {
  if (!existsSync(file)) return [];
  return readFileSync(file, 'utf8').split(/\r?\n/).slice(0, cap)
    .map((s) => s.trim())
    .filter((s) => s && !s.startsWith('#') && !s.startsWith('//'));
}

function uniq(list) {
  const set = new Set();
  const out = [];
  for (const x of list) {
    const k = x.toLowerCase().replace(/\s+/g, ' ');
    if (!set.has(k)) { set.add(k); out.push(x); }
  }
  return out;
}

function decodeXml(s) {
  return s.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&')
    .replace(/&quot;/g, '"').replace(/&apos;/g, "'");
}

function pick(arr, n) {
  if (arr.length <= n) return arr;
  const step = arr.length / n;
  return Array.from({ length: n }, (_, i) => arr[Math.floor(i * step)]);
}

function loadCorpora() {
  const sources = [];

  // 1) sqlmap 官方 payload XML
  const xmlDir = join(ROOT, 'server', 'tools', 'sqlmap', 'data', 'xml', 'payloads');
  let sm = [];
  if (existsSync(xmlDir)) {
    for (const f of readdirSync(xmlDir).filter((x) => x.endsWith('.xml'))) {
      const txt = readFileSync(join(xmlDir, f), 'utf8');
      for (const m of txt.matchAll(/<payload>([\s\S]*?)<\/payload>/g)) {
        const p = decodeXml(m[1]).trim();
        if (p && p.length <= 200) sm.push(p);
      }
    }
  }
  sources.push({ name: 'sqlmap 1.10.12 payload XML', kind: 'tool', list: uniq(sm) });

  // 2) ghauri payload 源（正则抽取字符串字面量，非官方导出）
  const gFile = join(GHAURI_DIR, 'ghauri', 'common', 'payloads.py');
  let gh = [];
  if (existsSync(gFile)) {
    const txt = readFileSync(gFile, 'utf8');
    for (const m of txt.matchAll(/(['"])((?:(?!\1)[^\\]|\\.){3,200})\1/g)) {
      const p = m[2].replace(/\\'/g, "'").replace(/\\"/g, '"').trim();
      if (SQL_RE.test(p) && p.length <= 200) gh.push(p);
    }
  }
  sources.push({ name: 'ghauri 1.4.3 payload 源（正则抽取）', kind: 'tool', list: uniq(gh) });

  // 3) SecLists
  const slDir = join(PEER, 'seclists', 'Fuzzing', 'Databases', 'SQLi');
  let sl = [];
  for (const f of ['Generic-SQLi.txt', 'quick-SQLi.txt', 'sqli.auth.bypass.txt', 'SQLi-Polyglots.txt']) {
    sl = sl.concat(readLines(join(slDir, f)));
  }
  sources.push({ name: 'SecLists Fuzzing/Databases/SQLi', kind: 'community', list: uniq(sl).filter((x) => x.length <= 200) });

  // 4) PayloadsAllTheThings
  const ptDir = join(PEER, 'patt', 'SQL Injection', 'Intruder');
  let pt = [];
  for (const f of ['Generic_ErrorBased.txt', 'Generic_TimeBased.txt', 'Generic_UnionSelect.txt', 'SQLi_Polyglots.txt', 'Auth_Bypass.txt']) {
    const lines = readLines(join(ptDir, f));
    pt = pt.concat(pick(lines, 250));
  }
  sources.push({ name: 'PayloadsAllTheThings SQL Injection/Intruder', kind: 'community', list: uniq(pt).filter((x) => x.length <= 200) });

  return sources;
}

async function fetchProbe(url, timeoutMs = 12000) {
  const t0 = Date.now();
  try {
    const res = await fetch(url, { signal: AbortSignal.timeout(timeoutMs), redirect: 'manual' });
    const body = await res.text();
    return { status: res.status, len: body.length, ms: Date.now() - t0 };
  } catch (e) {
    return { status: 0, len: 0, ms: Date.now() - t0, error: String(e), aborted: true };
  }
}

/** 小并发池：最多 n 个在飞。 */
async function pool(items, n, fn) {
  const out = new Array(items.length);
  let idx = 0;
  const workers = Array.from({ length: Math.min(n, items.length) }, async () => {
    for (;;) {
      const i = idx++;
      if (i >= items.length) return;
      out[i] = await fn(items[i], i);
    }
  });
  await Promise.all(workers);
  return out;
}

async function baseline(url, n = 3) {
  const rows = [];
  for (let i = 0; i < n; i++) rows.push(await fetchProbe(url));
  return {
    status: rows.map((r) => r.status).sort((a, b) => a - b)[1],
    len: median(rows.map((r) => r.len)),
    ms: median(rows.map((r) => r.ms)),
  };
}

async function replayCorpus(sources) {
  const targets = [
    { id: 'juice-shop', baselineUrl: 'http://127.0.0.1:3000/rest/products/search?q=apple', wrap: (p) => `http://127.0.0.1:3000/rest/products/search?q=${encodeURIComponent(`apple'${p}${/--|#/.test(p) ? '' : '-- -'}`)}` },
    { id: 'vampi', baselineUrl: 'http://127.0.0.1:5000/users/v1/test', wrap: (p) => `http://127.0.0.1:5000/users/v1/${encodeURIComponent(`x'${p}${/--|#/.test(p) ? '' : '-- -'}`)}` },
  ];
  const result = [];
  for (const t of targets) {
    const base = await baseline(t.baselineUrl);
    for (const s of sources) {
      let errorSig = 0, diffSig = 0, timeSig = 0, none = 0;
      const samples = { error: [], diff: [], time: [] };
      const list = pick(s.list, 120); // 每个来源最多 120 条等距取样，控制总时长
      const probes = await pool(list, 3, (p) => fetchProbe(t.wrap(p), 2000));
      for (let i = 0; i < list.length; i++) {
        const p = list[i];
        const r = probes[i];
        if (r.status >= 500) { errorSig++; if (samples.error.length < 3) samples.error.push(p); }
        else if (r.aborted || r.ms > base.ms + 1500) { timeSig++; if (samples.time.length < 3) samples.time.push(p); }
        else if (r.status === base.status && Math.abs(r.len - base.len) / Math.max(base.len, 1) > 0.15) { diffSig++; if (samples.diff.length < 3) samples.diff.push(p); }
        else none++;
      }
      result.push({
        target: t.id, source: s.name, kind: s.kind, total: s.list.length, replayed: list.length,
        errorSig, diffSig, timeSig, none, samples,
      });
      console.log(`${TAG} 语料 ${t.id} · ${s.name}：回放 ${list.length}，错误信号 ${errorSig} / 差异 ${diffSig} / 延时 ${timeSig}`);
    }
  }
  return result;
}

// ---------------------------------------------------------------- 判定与汇总
function score(rows, side) {
  let tp = 0, fn = 0, fp = 0, tn = 0, weak = 0, unsupported = 0;
  for (const r of rows) {
    const x = r[side];
    if (x.unsupported) { unsupported++; continue; }
    if (r.kind === 'vuln') x.hit ? tp++ : fn++;
    else if (x.hit) fp++;
    else if (x.weak) weak++;
    else tn++;
  }
  return { tp, fn, fp, tn, weak, unsupported };
}

async function main() {
  // 目标可达性：只检查本次选中的用例所属靶场
  const selected = CASES.filter((c) => !ONLY || ONLY.includes(c.id));
  if (!selected.length) {
    console.log(`${TAG} [SKIP] --only 没有匹配任何用例`);
    return 0;
  }
  const probeMap = new Map([
    ['juice', `${BASE.juice}/rest/products/search?q=apple`],
    ['vampi', `${BASE.vampi}/`],
    ['dvwa', `${BASE.dvwa}/`],
    ['pg', `${BASE.pg}/health`],
  ]);
  for (const [name, base] of Object.entries(BASE)) {
    if (!selected.some((c) => c.url.startsWith(base))) continue;
    const u = probeMap.get(name);
    try {
      const r = await fetch(u, { signal: AbortSignal.timeout(8000) });
      if (!r.ok && r.status >= 500) throw new Error(String(r.status));
    } catch (e) {
      console.log(`${TAG} [SKIP] 靶场不可达 ${u}：${String(e)}`);
      return 0;
    }
  }
  if (!existsSync(SQLMAP_PY) || !existsSync(PY_SQLMAP)) {
    console.log(`${TAG} [SKIP] 内置 sqlmap 运行时缺失`);
    return 0;
  }
  const ghauriOk = existsSync(GHAURI_PY) && existsSync(join(GHAURI_DIR, 'ghauri', 'scripts', 'ghauri.py'));
  mkdirSync(RAW, { recursive: true });

  const rows = [];
  for (const c of selected) {
    process.stdout.write(`${TAG} ${c.id} … `);
    const ours = await repeat((i) => runOurs(c, `run${i + 1}`), RUNS);
    const sqlmap = await repeat((i) => runSqlmap(c, `run${i + 1}`), RUNS);
    const ghauri = ghauriOk
      ? await repeat((i) => runGhauri(c, `run${i + 1}`), RUNS)
      : { hit: false, techniques: [], ms: 0, unsupported: '未安装' };
    if (c.kind === 'safe' && !ours.hit && ours.requests < 30) ours.weak = true;
    rows.push({ ...c, ours, sqlmap, ghauri });
    console.log(`我方 ${ours.hit ? 'HIT' : 'miss'}(${ours.requests}req ${ours.ms}ms) · sqlmap ${sqlmap.hit ? 'HIT' : 'miss'}(${sqlmap.ms}ms) · ghauri ${ghauri.unsupported ? 'N/A' : ghauri.hit ? 'HIT' : 'miss'}(${ghauri.ms}ms)`);
    writeFileSync(join(OUT_DIR, 'partial.json'), JSON.stringify(rows, null, 2), 'utf8');
  }

  let corpus = [];
  if (!SKIP_CORPUS) {
    console.log(`${TAG} 语料回放开始（每来源等距取样 ≤220 条）`);
    corpus = await replayCorpus(loadCorpora());
  }

  const meta = {
    date: new Date().toISOString(),
    targets: [...new Set(selected.map((c) => c.app))],
    runs: RUNS,
    oursVersion: JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8')).version,
    sqlmapVersion: '1.10.12#stable',
    ghauriVersion: '1.4.3',
    rows,
    corpus,
    summary: { ours: score(rows, 'ours'), sqlmap: score(rows, 'sqlmap'), ghauri: score(rows, 'ghauri') },
  };
  writeFileSync(join(OUT_DIR, 'summary.json'), JSON.stringify(meta, null, 2), 'utf8');
  writeFileSync(join(OUT_DIR, 'summary.md'), renderMarkdown(meta), 'utf8');
  console.log(`\n${TAG} 我方 TP=${meta.summary.ours.tp} FN=${meta.summary.ours.fn} FP=${meta.summary.ours.fp} TN=${meta.summary.ours.tn}`);
  console.log(`${TAG} sqlmap TP=${meta.summary.sqlmap.tp} FN=${meta.summary.sqlmap.fn} FP=${meta.summary.sqlmap.fp} TN=${meta.summary.sqlmap.tn}`);
  console.log(`${TAG} ghauri TP=${meta.summary.ghauri.tp} FN=${meta.summary.ghauri.fn} FP=${meta.summary.ghauri.fp} TN=${meta.summary.ghauri.tn} 不支持 ${meta.summary.ghauri.unsupported}`);
  console.log(`${TAG} 产物：${OUT_DIR}`);
  const bad = meta.summary.ours.fn + meta.summary.ours.fp > 0;
  if (STRICT && bad) {
    console.log(`${TAG} [STRICT] 我方出现漏检/误报：FN=${meta.summary.ours.fn} FP=${meta.summary.ours.fp} → exit 1`);
    return 1;
  }
  return 0;
}

function renderMarkdown(meta) {
  const tech = (x) => x.techniques.join('/') || '-';
  const cell = (x) => (x.unsupported ? '不支持' : x.hit ? `命中(${tech(x)})` : x.weak ? '未命中(证据不足)' : '未命中');
  const lines = [
    '# 同类项目对比：sqli-scanner vs sqlmap vs ghauri（第三方靶场）',
    '',
    `- 日期：${meta.date}`,
    `- 目标：${meta.targets.join('；')}`,
    `- 我方 v${meta.oursVersion}（level=2 / risk=1 / 单线程 / union+error+boolean+time+stacked）`,
    `- sqlmap ${meta.sqlmapVersion}（--level=2 --risk=1 --threads=1 --technique=BEUSTQ）`,
    `- ghauri ${meta.ghauriVersion}（--level 2 --threads 1，默认 BEST）`,
    `- 轮次：每例 ${meta.runs} 次（检出多数决、耗时中位）`,
    '',
    '| 用例 | 类型 | 预期 | 真值来源 | 我方 | 请求 | 耗时 | sqlmap | 耗时 | ghauri | 耗时 |',
    '|---|---|---|---|---|---:|---:|---|---:|---|---:|',
    ...meta.rows.map((r) => `| ${r.id} | ${r.kind} | ${r.kind === 'vuln' ? '检出' : '零检出'} | ${r.truth} | ${cell(r.ours)} | ${r.ours.requests || '-'} | ${r.ours.ms}ms | ${cell(r.sqlmap)} | ${r.sqlmap.ms}ms | ${cell(r.ghauri)} | ${r.ghauri.ms}ms |`),
    '',
    '## 汇总（6 例小样本，不可外推为通用检出率）',
    '',
    '| 工具 | TP | FN | FP | TN | 证据不足 | 不支持 |',
    '|---|---:|---:|---:|---:|---:|---:|',
    ...['ours', 'sqlmap', 'ghauri'].map((k) => `| ${k} | ${meta.summary[k].tp} | ${meta.summary[k].fn} | ${meta.summary[k].fp} | ${meta.summary[k].tn} | ${meta.summary[k].weak} | ${meta.summary[k].unsupported} |`),
    '',
  ];
  if (meta.corpus.length) {
    lines.push('## 同类项目测试语料回放（单引号字符串上下文）', '',
      '| 靶场 | 语料来源 | 去重总数 | 回放 | 报错信号 | 响应差异 | 延时信号 | 无信号 |',
      '|---|---|---:|---:|---:|---:|---:|---:|',
      ...meta.corpus.map((c) => `| ${c.target} | ${c.source} | ${c.total} | ${c.replayed} | ${c.errorSig} | ${c.diffSig} | ${c.timeSig} | ${c.none} |`),
      '');
  }
  lines.push('## 口径与边界', '',
    '- 真值来自第三方应用源码行（见用例表），不是我方断言；安全例只证明「这几条路径在本次窗口内没被检出」，不等于应用整体安全。',
    '- 三工具都只做检测，不拖库、不 os-shell；耗时是各自策略下的墙钟时间，不是逐请求成本。',
    '- ghauri 不支持 URL 路径段注入位，相关用例记「不支持」，不记为漏检。',
    '- 语料回放只覆盖「`\'` + payload + 注释收尾」这一种上下文，且每来源等距取样 ≤220 条；命中信号只代表响应可变（报错/长度/延时），不等于该 payload 在别的上下文同样有效。',
    '- 样本量小，结论只用于判断「同一批第三方端点上的行为差异」，不能当作市场宣传的检出率。',
    '');
  return lines.join('\n');
}

main().then((code) => { process.exitCode = code; }).catch((e) => {
  console.error(`${TAG} 失败：`, e);
  process.exitCode = 1;
});