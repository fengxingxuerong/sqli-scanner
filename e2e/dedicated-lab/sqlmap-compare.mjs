// ============================================================================
// sqlmap-compare.mjs —— [D411] 同一专属靶场与 sqlmap 同题对比（观测性质，不设门禁红线）
//
// 用法：先 `npm run lab:dedicated`，再（PATH 上要有 sqlmap）`npm run lab:dedicated:compare`。
// 判据：8 个注入点 + 3 个安全对照，与 `lab:dedicated:verify` 的靶点真值同源。
// 每个靶点给 sqlmap 相应注入面的最佳配置：
//   · Cookie 面加 --skip-urlencode（sqlmap 默认会把 payload URL 编码，靶站不解码 ⇒ 假阴性）；
//   · Header 面用 'X-Forwarded-For: 127.0.0.1*' 的 * 标记 + --level 3（sqlmap 只默认测少数头）；
//   · 二阶注入 sqlmap 不支持，单列 skip，**不算漏检**（避免拿工具设计差异冒充检出率差距）。
// 双方都是本地观测：不对外宣称通用检出率。
// ============================================================================
import { spawn } from 'node:child_process';
import { mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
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

async function main() {
  mkdirSync(OUT, { recursive: true });
  rmSync(SQLMAP_TMP, { recursive: true, force: true });
  const rows = [];
  for (const t of targets) {
    if (t.skip) {
      rows.push({ id: t.id, expect: t.expect, skipped: t.skip });
      console.log(`SKIP ${t.id.padEnd(13)} ${t.skip}`);
      continue;
    }
    const r = await runSqlmap(t.args);
    rows.push({ id: t.id, expect: t.expect, ...r });
    console.log(`${r.hit ? 'HIT ' : 'MISS'} ${t.id.padEnd(13)} expect=${t.expect.padEnd(10)} types=${r.types.join(' / ') || '-'} ${r.ms}ms${r.timedOut ? ' [TIMEOUT]' : ''}`);
  }
  const vulns = rows.filter((r) => r.expect === 'vulnerable' && !r.skipped);
  const safe = rows.filter((r) => r.expect === 'safe');
  const tp = vulns.filter((r) => r.hit).length;
  const fn = vulns.filter((r) => !r.hit);
  const fp = safe.filter((r) => r.hit);
  const summary = {
    generatedAt: new Date().toISOString(),
    base: BASE,
    note: '本地同题观测：脚本给 sqlmap 各注入面最佳配置；不对外宣称通用检出率。',
    sqlmapVulnHits: `${tp}/${vulns.length}`,
    sqlmapMissed: fn.map((r) => r.id),
    sqlmapFalsePositives: fp.map((r) => r.id),
    skipped: rows.filter((r) => r.skipped).map((r) => `${r.id}: ${r.skipped}`),
    rows,
  };
  writeFileSync(resolve(OUT, 'sqlmap-compare.json'), JSON.stringify(summary, null, 2), 'utf8');
  console.log(`\nsqlmap 注入面检出 ${tp}/${vulns.length}${fn.length ? '（漏检：' + fn.map((r) => r.id).join(',') + '）' : ''}；安全对照误报 ${fp.length}/${safe.length}`);
  rmSync(SQLMAP_TMP, { recursive: true, force: true });
}

main().catch((e) => { console.error('[sqlmap-compare] 失败：', e); process.exitCode = 1; });
