#!/usr/bin/env node
// ============================================================================
// scan-scale.probe.mjs —— [D430] 多参数规模扫描墙钟/请求数基线
//
// 为什么补它：D343 的 request-budget 只离线数「单个安全点」的请求数，不覆盖
// 「多参数 + 并发调度 + 本地真 HTTP 往返」的整场扫描。这里起一个 127.0.0.1
// 静态安全页，用 8 个 query 参数 + concurrency=4 跑完整 ScanManager，钉住：
//   · 请求数（确定性，超基线 = 回归，exit 1）
//   · 中位墙钟（机器相关，基线给宽上界；超限 = 回归，exit 1；同时输出 p95 观测）
//   · 误报数必须为 0（安全页出现任一漏洞 = 判据失效，exit 1）
//
// 口径：本地回环、无外部依赖、无速率限制（ratePerSec=0）、技术 union/error/boolean、
// level=1/risk=1；两轮测量取中位，请求数取两轮最大值。墙钟上界取观测值 5 倍
// （至少 10s），用于抓「数量级退化」而不是压机器噪声。
//
// 用法：
//   node e2e/perf/scan-scale.probe.mjs --write
//   node e2e/perf/scan-scale.probe.mjs --check
//   node e2e/perf/scan-scale.probe.mjs --selftest
// ============================================================================
import http from 'node:http';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ScanManager } from '../../server/src/engine/ScanManager.js';
import { judgeScale, SCAN_TIMEOUT_MS } from './scanScaleBaseline.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const BASELINE_PATH = join(ROOT, 'docs', '_perf-scale.json');
const PARAM_COUNT = 8;
const CONCURRENCY = 4;
const RUNS = 2;
const SAFE_BODY = '<html><body><table><tr><td>normal row</td></tr></table></body></html>';

function startSafeServer() {
  return new Promise((resolve, reject) => {
    const server = http.createServer((req, res) => {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end(SAFE_BODY);
    });
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve({ server, port: server.address().port }));
  });
}

function closeServer(server) {
  return new Promise((resolve) => {
    server.close(() => resolve());
    if (typeof server.closeAllConnections === 'function') server.closeAllConnections();
  });
}

function targetUrl(port) {
  const qs = Array.from({ length: PARAM_COUNT }, (_, i) => `p${i}=${i + 1}`).join('&');
  return `http://127.0.0.1:${port}/items?${qs}`;
}

async function runScan(url) {
  const sm = new ScanManager();
  const started = performance.now();
  const id = await sm.start({
    url,
    config: {
      concurrency: CONCURRENCY,
      ratePerSec: 0,
      retry: 0,
      timeoutMs: 15000,
      techniques: ['union', 'error', 'boolean'],
      enableExtract: false,
      level: 1,
      risk: 1,
      productionMode: false,
    },
  });
  for (;;) {
    const st = sm.scans.get(id);
    if (st && (st.status === 'completed' || st.status === 'error')) break;
    if (performance.now() - started > SCAN_TIMEOUT_MS) {
      sm.stop(id);
      return { elapsedMs: Math.round(performance.now() - started), requests: 0, vulns: 0, timedOut: true };
    }
    await new Promise((r) => setTimeout(r, 20));
  }
  const rep = sm.getReport(id) || {};
  return {
    elapsedMs: Math.round(performance.now() - started),
    requests: Number(rep.summary?.validity?.counts?.total) || 0,
    vulns: Array.isArray(rep.vulns) ? rep.vulns.length : 0,
    verdict: rep.summary?.verdict || null,
  };
}

function median(xs) {
  const s = [...xs].sort((a, b) => a - b);
  const m = Math.floor(s.length / 2);
  return s.length % 2 ? s[m] : Math.round((s[m - 1] + s[m]) / 2);
}

function percentile(xs, p) {
  const s = [...xs].sort((a, b) => a - b);
  if (!s.length) return 0;
  return s[Math.min(s.length - 1, Math.ceil((p / 100) * s.length) - 1)];
}

async function collectMetrics() {
  const { server, port } = await startSafeServer();
  try {
    const rounds = [];
    for (let i = 0; i < RUNS; i++) rounds.push(await runScan(targetUrl(port)));
    const requests = Math.max(...rounds.map((r) => r.requests));
    const vulns = Math.max(...rounds.map((r) => r.vulns));
    const timedOut = rounds.some((r) => r.timedOut);
    const elapsed = rounds.map((r) => r.elapsedMs);
    return {
      params: PARAM_COUNT,
      concurrency: CONCURRENCY,
      runs: RUNS,
      requests,
      medianMs: median(elapsed),
      p95Ms: percentile(elapsed, 95),
      elapsed,
      vulns,
      timedOut,
      verdicts: rounds.map((r) => r.verdict),
    };
  } finally {
    await closeServer(server);
  }
}

function selftest() {
  const base = { baseline: { maxRequests: 500, maxMedianMs: 10000, maxVulns: 0 } };
  const cur = { requests: 500, medianMs: 9000, vulns: 0, timedOut: false };
  const bad = [];
  const assert = (cond, msg) => { if (!cond) bad.push(msg); };
  assert(judgeScale(base, cur).ok, '持平应放行');
  assert(!judgeScale(base, { ...cur, requests: 501 }).ok, '请求数超限应判红');
  assert(!judgeScale(base, { ...cur, medianMs: 10001 }).ok, '耗时超限应判红');
  assert(!judgeScale(base, { ...cur, vulns: 1 }).ok, '误报应判红');
  assert(!judgeScale(base, { ...cur, timedOut: true }).ok, '超时应判红');
  assert(judgeScale(base, { ...cur, requests: 480 }).ok, '请求数下降应放行');
  assert(judgeScale({}, cur).missing.length > 0, '基线缺键应报结构漂移');
  if (bad.length) {
    console.error('[scan-scale] ✗ 自证失败：' + bad.join('；'));
    process.exit(1);
  }
  console.log('[scan-scale] ✓ 自证通过：持平/下降放行；请求数、耗时、误报、超时、缺键均有牙');
}

const args = process.argv.slice(2);
if (args.includes('--selftest')) {
  selftest();
  process.exit(0);
}

const m = await collectMetrics();
if (args.includes('--write')) {
  const doc = {
    note: '多参数规模扫描基线（[D430]）：8 个 query 参数 + concurrency=4 + 本地安全页，'
      + 'union/error/boolean + level=1/risk=1 + ratePerSec=0。maxRequests 为硬预算（只许持平/下降），'
      + 'maxMedianMs 取观测中位 5 倍（至少 10s）用于抓数量级退化；p95/elapsed 为观测值不参与判定。',
    generatedAt: new Date().toISOString(),
    baseline: {
      params: m.params,
      concurrency: m.concurrency,
      maxRequests: m.requests,
      maxMedianMs: Math.max(10000, Math.ceil((m.medianMs * 5) / 1000) * 1000),
      maxVulns: 0,
    },
    observed: {
      requests: m.requests,
      medianMs: m.medianMs,
      p95Ms: m.p95Ms,
      elapsedMs: m.elapsed,
      vulns: m.vulns,
    },
  };
  writeFileSync(BASELINE_PATH, JSON.stringify(doc, null, 2) + '\n');
  console.log(`[scan-scale] 基线已写入 ${BASELINE_PATH}（requests=${m.requests} median=${m.medianMs}ms p95=${m.p95Ms}ms）`);
  process.exit(0);
}

if (args.includes('--check')) {
  if (!existsSync(BASELINE_PATH)) {
    console.error(`[scan-scale] ✗ 基线不存在：${BASELINE_PATH}（先跑 --write）`);
    process.exit(2);
  }
  const base = JSON.parse(readFileSync(BASELINE_PATH, 'utf8'));
  const r = judgeScale(base, m);
  for (const s of r.missing) console.error('[scan-scale] ✗ 结构漂移：' + s);
  for (const s of r.regressions) console.error('[scan-scale] ✗ 回归：' + s);
  if (!r.ok) {
    console.error('[scan-scale] 判据：请求数只许持平/下降；墙钟只许在宽松上界内；安全页必须 0 误报。');
    process.exit(r.regressions.length ? 1 : 2);
  }
  console.log(`[scan-scale] ✓ 规模扫描达标：${m.params} 参数 / 并发 ${m.concurrency} / ${m.requests} 请求 / 中位 ${m.medianMs}ms（p95 ${m.p95Ms}ms）`);
  process.exit(0);
}

console.log(JSON.stringify(m, null, 2));