// A/B：无过滤、但只能靠报错识别的目标（error-only）上，「error-only 即重跑」是否白烧请求。
// 用法：node scripts/labs.mjs --up=mariadb  然后  node bench/filterEvidenceAb.mjs
// 目标自己起在 8160，库表复用 pentest-lab 的 sqli_lab（products）。
// 口径：同一个目标、同一份 config 连跑两遍；只差 SQLI_FILTER_EVIDENCE=legacy（旧口径）。
// 2026-12-27 实测：旧 230 请求 / 触发 filterBypass，新 129 请求 / 不触发，检出同为 error。
import http from 'node:http';
import { createPool } from '../e2e/pentest-lab/lab-app.js';
import { ScanManager } from '../server/src/engine/ScanManager.js';

const PORT = 8160;
let requests = 0;
const pool = createPool();

const server = http.createServer(async (req, res) => {
  requests += 1;
  const u = new URL(req.url, `http://127.0.0.1:${PORT}`);
  const raw = u.searchParams.get('id') || '1';
  try {
    await pool.query(`SELECT id FROM products WHERE id = ${raw}`); // 故意拼接：只有报错可观测
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end('<html><body>ok</body></html>');
  } catch (e) {
    res.writeHead(500, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(`<html><body>SQL error: ${e.message}</body></html>`);
  }
});
await new Promise((r) => server.listen(PORT, '127.0.0.1', r));

async function runScan(mode) {
  requests = 0;
  const sm = new ScanManager();
  const scanId = await sm.start({
    url: `http://127.0.0.1:${PORT}/e?id=1`,
    config: {
      concurrency: 4, ratePerSec: 0, retry: 0, timeoutMs: 15000, enableExtract: false,
      wafEvasion: { adaptiveOnBlock: true, filterAdaptive: true, autoRetry: false },
    },
  });
  const t0 = Date.now();
  for (;;) {
    const s = sm.scans.get(scanId);
    if (s && (s.status === 'completed' || s.status === 'error')) break;
    if (Date.now() - t0 > 180000) break;
    await new Promise((r) => setTimeout(r, 30));
  }
  const rep = sm.getReport(scanId) || {};
  const techs = [...new Set((rep.vulns || []).map((v) => v.technique))];
  const adaptive = rep.summary?.wafAdaptive ?? null;
  console.log(`[${mode}] 请求=${requests} 检出=[${techs.join(',')}] 耗时=${Date.now() - t0}ms adaptive=${JSON.stringify(adaptive?.triggered)} mode=${adaptive?.mode ?? '-'} errorOnly=${adaptive?.errorOnlyPoints ?? '-'}`);
  return { requests, techs, adaptive };
}

process.env.SQLI_FILTER_EVIDENCE = 'legacy';
const a = await runScan('旧口径(error-only 即触发)');
delete process.env.SQLI_FILTER_EVIDENCE;
const b = await runScan('严格证据(默认，需 5xx+双写实证)');
delete process.env.SQLI_FILTER_EVIDENCE;
server.close();
await pool.end().catch(() => {});
console.log(`[A/B] 请求 ${a.requests} → ${b.requests}（省 ${a.requests - b.requests}）  检出 ${a.techs.join(',')} vs ${b.techs.join(',')}`);
process.exit(0);




