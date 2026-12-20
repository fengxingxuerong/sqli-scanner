// ============================================================================
// sqlmap-compare.mjs —— [D411] 同一专属靶场与 sqlmap 同题对比（观测性质，不设门禁红线）
// [D423] 扩展为双引擎同题对比：同一轮里我方 CLI 与 sqlmap 各跑一遍，输出命中/请求数/耗时。
//
// 用法：先 `npm run lab:dedicated`，再（PATH 上要有 sqlmap）`npm run lab:dedicated:compare`。
// 判据：8 个注入点 + 3 个安全对照，与 `lab:dedicated:verify` 的靶点真值同源（targets.mjs）。
// 每个靶点给 sqlmap 相应注入面的最佳配置：
//   · Cookie 面加 --skip-urlencode（sqlmap 默认会把 payload URL 编码，靶站不解码 ⇒ 假阴性）；
//   · Header 面用 'X-Forwarded-For: 127.0.0.1*' 的 * 标记 + --level 3（sqlmap 只默认测少数头）；
//   · 二阶注入 sqlmap 不支持，单列 skip，**不算漏检**（避免拿工具设计差异冒充检出率差距）。
// 我方用 targets.mjs 的 COMMON_CLI_ARGS（BEU / level 1 / risk 1 / --rate 0 不限速）+ 靶点专属 cli。
// 双方都是本地观测：不对外宣称通用检出率。
// ============================================================================
import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { TARGETS, COMMON_CLI_ARGS } from './targets.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '..', '..');
const CLI = join(ROOT, 'server', 'bin', 'cli.js');
const BASE = process.env.DEDICATED_LAB_BASE || 'http://127.0.0.1:8140';
const OUT = resolve(HERE, 'results');
const SQLMAP_TMP = join(tmpdir(), `sqli-dedicated-sqlmap-${process.pid}`);
const q = encodeURIComponent('机械键盘');

const targets = [
  { id: 'query-num', expect: 'vulnerable', args: ['-u', `${BASE}/product?id=1`] },
  { id: 'query-str', expect: 'vulnerable', args: ['-u', `${BASE}/search?q=${q}`] },
  { id: 'form-login', expect: 'vulnerable', args: ['-u', `${BASE}/login`, '--data', 'username=alice&password=alice123', '--method', 'POST'] },
  { id: 'json-body', expect: 'vulnerable', args: ['-u', `${BASE}/api/item`, '--data', '{"id":1}', '--headers', 'Content-Type: application/json', '--method', 'POST'] },
  { id: 'cookie-uid', expect: 'vulnerable', args: ['-u', `${BASE}/profile`, '--cookie', 'uid=1', '--level', '2', '--skip-urlencode'] },
  { id: 'header-xff', expect: 'vulnerable', args: ['-u', `${BASE}/api/log`, '--headers', 'X-Forwarded-For: 127.0.0.1*', '--level', '3'] },
  { id: 'path-seg', expect: 'vulnerable', args: ['-u', `${BASE}/user/1*/profile`, '--level', '2'] },
  { id: 'second-order', expect: 'vulnerable', skip: 'sqlmap 无二阶注入通道（设计差异，不计漏检）' },
  { id: 'safe-product', expect: 'safe', args: ['-u', `${BASE}/safe/product?id=1`] },
  { id: 'safe-search', expect: 'safe', args: ['-u', `${BASE}/safe/search?q=${q}`] },
  { id: 'safe-login', expect: 'safe', args: ['-u', `${BASE}/safe/login`, '--data', 'username=alice&password=alice123', '--method', 'POST'] },
];

/** @param {string[]} args */
function runSqlmap(args) {
  return new Promise((resolve) => {
    const t0 = Date.now();
    const full = [
      '--batch', '--flush-session', '--dbms=SQLite', '--technique=BEU', '--level=1', '--risk=1',
      '--threads=4', '--timeout=10', '--retries=1', '--output-dir', SQLMAP_TMP, ...args,
    ];
    const child = spawn('sqlmap', full, {
      env: { ...process.env, PYTHONIOENCODING: 'utf-8', PYTHONUTF8: '1' },
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let out = '';
    let timedOut = false;
    const timer = setTimeout(() => { timedOut = true; try { child.kill('SIGKILL'); } catch { /* noop */ } }, 180000);
    child.stdout.on('data', (d) => { out += d.toString(); });
    child.stderr.on('data', (d) => { out += d.toString(); });
    child.on('error', (e) => { clearTimeout(timer); resolve({ hit: false, types: [], error: String(e), ms: Date.now() - t0 }); });
    child.on('close', () => {
      clearTimeout(timer);
      const types = [];
      for (const line of out.split(/\r?\n/)) {
        const m = line.match(/^\s*Type:\s*(.+)$/);
        if (m) types.push(m[1].trim());
      }
      const hit = /is vulnerable|might be injectable|is injectable/i.test(out) || types.length > 0;
      resolve({ hit, types: [...new Set(types)], ms: Date.now() - t0, timedOut });
    });
  });
}

/**
 * [D423] 我方 CLI 同题跑一遍：复用 verify.mjs 同一套参数构造（targets.mjs 真源），
 * 从 --out 报告读命中与请求数，墙钟口径与 sqlmap 侧一致（进程启动到退出）。
 * @param {object} t sqlmap 侧靶点条目（只取 id 与 expect）
 */
function runOurs(t) {
  const target = TARGETS.find((x) => x.id === t.id);
  if (!target) return Promise.resolve(null);
  return new Promise((done) => {
    const t0 = Date.now();
    const outFile = resolve(OUT, `compare-ours-${t.id}.json`);
    rmSync(outFile, { force: true });
    const url = `${BASE}${target.path}${target.query ? `?${target.query}` : ''}`;
    const extra = (target.cli || []).map((a) => (a === '__TRIGGER__' ? `${BASE}/panel?item=1` : a));
    const args = [CLI, '-u', url, '--out', outFile, ...COMMON_CLI_ARGS, ...extra];
    const child = spawn(process.execPath, args, {
      cwd: ROOT,
      env: { ...process.env, NO_PROXY: '127.0.0.1,localhost' },
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let timedOut = false;
    const timer = setTimeout(() => { timedOut = true; try { child.kill('SIGKILL'); } catch { /* noop */ } }, 180000);
    child.on('error', (e) => { clearTimeout(timer); done({ hit: false, vulns: 0, techniques: [], requests: 0, code: -1, ms: Date.now() - t0, error: String(e) }); });
    child.on('close', (code) => {
      clearTimeout(timer);
      let report = null;
      if (existsSync(outFile)) {
        try { report = JSON.parse(readFileSync(outFile, 'utf8')); } catch { report = null; }
      }
      const vulns = Array.isArray(report?.vulns) ? report.vulns : [];
      const requests = Number(report?.summary?.validity?.counts?.total) || 0;
      done({
        hit: vulns.length > 0,
        vulns: vulns.length,
        techniques: [...new Set(vulns.map((v) => v.technique).filter(Boolean))],
        requests,
        code,
        ms: Date.now() - t0,
        timedOut,
      });
    });
  });
}

const fmtOurs = (o) => (o ? `${o.hit ? 'HIT ' : 'MISS'} ${o.vulns}条[${o.techniques.join(',') || '-'}] ${o.requests}req ${o.ms}ms${o.timedOut ? ' [TIMEOUT]' : ''}` : '（无对应靶点）');

async function main() {
  mkdirSync(OUT, { recursive: true });
  rmSync(SQLMAP_TMP, { recursive: true, force: true });
  const rows = [];
  for (const t of targets) {
    const o = await runOurs(t);
    if (t.skip) {
      rows.push({ id: t.id, expect: t.expect, skipped: t.skip, ours: o });
      console.log(`SKIP sqlmap ${t.id.padEnd(13)} ${t.skip} ｜ 我方 ${fmtOurs(o)}`);
      continue;
    }
    const r = await runSqlmap(t.args);
    rows.push({ id: t.id, expect: t.expect, ...r, ours: o });
    console.log(
      `${r.hit ? 'HIT ' : 'MISS'} ${t.id.padEnd(13)} expect=${t.expect.padEnd(10)} sqlmap: types=${r.types.join(' / ') || '-'} ${r.ms}ms${r.timedOut ? ' [TIMEOUT]' : ''} ｜ 我方: ${fmtOurs(o)}`
    );
  }
  const vulns = rows.filter((r) => r.expect === 'vulnerable' && !r.skipped);
  const safe = rows.filter((r) => r.expect === 'safe');
  const tp = vulns.filter((r) => r.hit).length;
  const fn = vulns.filter((r) => !r.hit);
  const fp = safe.filter((r) => r.hit);
  // 我方：所有注入点（含 sqlmap 无通道的二阶）都算，不借 skip 抬高数字
  const oursAll = rows.filter((r) => r.expect === 'vulnerable' && r.ours);
  const oursTp = oursAll.filter((r) => r.ours.hit).length;
  const oursFp = safe.filter((r) => r.ours && r.ours.hit);
  const oursOk = rows.filter((r) => r.ours && r.ours.ms != null && !r.ours.timedOut);
  const sum = (arr, f) => arr.reduce((a, x) => a + (Number(f(x)) || 0), 0);
  const summary = {
    generatedAt: new Date().toISOString(),
    base: BASE,
    note: '本地同题观测：同靶点同技术位（BEU，level/risk=1）；我方用 targets.mjs 的 COMMON_CLI_ARGS（--rate 0 不限速）；sqlmap 给各注入面最佳配置（--dbms SQLite --threads 4）。不对外宣称通用检出率。',
    sqlmapVulnHits: `${tp}/${vulns.length}`,
    sqlmapMissed: fn.map((r) => r.id),
    sqlmapFalsePositives: fp.map((r) => r.id),
    oursVulnHits: `${oursTp}/${oursAll.length}`,
    oursMissed: oursAll.filter((r) => !r.ours.hit).map((r) => r.id),
    oursFalsePositives: oursFp.map((r) => r.id),
    oursTotalMs: sum(oursOk, (r) => r.ours.ms),
    oursTotalRequests: sum(oursOk, (r) => r.ours.requests),
    sqlmapTotalMs: sum(vulns, (r) => r.ms) + sum(safe, (r) => r.ms),
    skipped: rows.filter((r) => r.skipped).map((r) => `${r.id}: ${r.skipped}`),
    rows,
  };
  writeFileSync(resolve(OUT, 'sqlmap-compare.json'), JSON.stringify(summary, null, 2), 'utf8');
  console.log(`\nsqlmap 注入面检出 ${tp}/${vulns.length}${fn.length ? '（漏检：' + fn.map((r) => r.id).join(',') + '）' : ''}；安全对照误报 ${fp.length}/${safe.length}；合计耗时 ${summary.sqlmapTotalMs}ms`);
  console.log(`我方   注入面检出 ${oursTp}/${oursAll.length}（含二阶）${summary.oursMissed.length ? '（漏检：' + summary.oursMissed.join(',') + '）' : ''}；安全对照误报 ${oursFp.length}/${safe.length}；合计耗时 ${summary.oursTotalMs}ms / 请求 ${summary.oursTotalRequests}`);
  rmSync(SQLMAP_TMP, { recursive: true, force: true });
}

main().catch((e) => { console.error('[sqlmap-compare] 失败：', e); process.exitCode = 1; });