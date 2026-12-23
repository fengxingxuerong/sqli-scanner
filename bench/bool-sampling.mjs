#!/usr/bin/env node
// ============================================================================
// bench/bool-sampling.mjs —— 布尔通道采样档位实验（按栈策略的前置数据）
//
// 问题：SQLite 点位的 113 个请求里，多少是「采样/复核」而不是「必要探测」？
// 做法：同一批真实注入点，只跑 boolean 技术，逐档降低 blindRobust 的采样次数，
// 记录请求数/耗时/是否仍检出。任何一档掉检出或误报，就不进入默认策略。
//
// 用法：node bench/bool-sampling.mjs [--runs=1]
// 前置：Juice(3000) / VAmPI(5000) / DVWA(8099) 已启动。
// ============================================================================
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ScanManager } from '../server/src/engine/ScanManager.js';
import { defaults } from '../server/src/config/defaults.js';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const OUT = join(ROOT, 'bench', 'results', `bool-sampling-${new Date().toISOString().replace(/[:.]/g, '-')}`);
const args = process.argv.slice(2);
const RUNS = Math.min(3, Math.max(1, Number((args.find((a) => a.startsWith('--runs=')) || '').split('=')[1]) || 1));

const BASE = {
  juice: process.env.PEER_JUICE_BASE || 'http://127.0.0.1:3000',
  vampi: process.env.PEER_VAMPI_BASE || 'http://127.0.0.1:5000',
  dvwa: process.env.PEER_DVWA_BASE || 'http://127.0.0.1:8099',
};

const CASES = [
  { id: 'js-vuln', url: `${BASE.juice}/rest/products/search?q=apple`, param: 'q', kind: 'vuln' },
  { id: 'vampi-vuln', url: `${BASE.vampi}/users/v1/name1*`, param: 'name1', path: true, kind: 'vuln' },
  { id: 'dvwa-vuln', url: `${BASE.dvwa}/vulnerabilities/sqli/?id=1&Submit=Submit`, param: 'id', cookie: { security: 'low' }, kind: 'vuln' },
  { id: 'dvwa-safe', url: `${BASE.dvwa}/vulnerabilities/sqli/?id=1&Submit=Submit`, param: 'id', cookie: { security: 'impossible' }, kind: 'safe' },
];

const VARIANTS = [
  { id: 'base', cfg: {} },
  { id: 'bool2', cfg: { blindRobust: { booleanSamples: 2 } } },
  { id: 'base3', cfg: { blindRobust: { baselineSamples: 3 } } },
  { id: 'stable2', cfg: { boolStableDiffSamples: 2 } },
  { id: 'bool2+base3', cfg: { blindRobust: { booleanSamples: 2, baselineSamples: 3 } } },
];

const median = (xs) => {
  const s = [...xs].sort((a, b) => a - b);
  const m = Math.floor(s.length / 2);
  return s.length % 2 ? s[m] : Math.round((s[m - 1] + s[m]) / 2);
};

async function scanOnce(c, v) {
  const sm = new ScanManager({});
  const target = {
    url: c.url,
    cookieParams: c.cookie || {},
    config: {
      level: 2, risk: 1, concurrency: 1, retry: 0, timeoutMs: 15000,
      techniques: ['boolean'], enableExtract: false, productionMode: false,
      testParameter: [c.param],
      ...(c.path ? { testPath: true } : {}),
      // blindRobust 必须与默认值合并：只传 {booleanSamples:2} 会把 enabled/baselineSamples
      // 一起抹掉，测出来的不是"降采样"而是"关闭鲁棒判据"。
      blindRobust: { ...defaults.blindRobust, ...(v.cfg.blindRobust || {}) },
      ...(v.cfg.boolStableDiffSamples ? { boolStableDiffSamples: v.cfg.boolStableDiffSamples } : {}),
    },
  };
  const id = await sm.start(target);
  const t0 = Date.now();
  for (;;) {
    const st = sm.scans.get(id);
    if (st && (st.status === 'completed' || st.status === 'error')) break;
    if (Date.now() - t0 > 180000) { sm.stop(id); return { hit: false, requests: 0, ms: Date.now() - t0, timedOut: true }; }
    await new Promise((r) => setTimeout(r, 80));
  }
  const rep = sm.getReport(id) || {};
  return {
    hit: (rep.vulns || []).length > 0,
    requests: rep.summary?.validity?.counts?.total || 0,
    ms: Date.now() - t0,
    timedOut: false,
  };
}

async function up(url) {
  try { const r = await fetch(url, { signal: AbortSignal.timeout(5000) }); return r.status < 500; } catch { return false; }
}

async function main() {
  if (!(await up(`${BASE.juice}/rest/products/search?q=apple`))) { console.log('[sample] [SKIP] Juice 不可达'); return 0; }
  mkdirSync(OUT, { recursive: true });
  const rows = [];
  for (const c of CASES) {
    for (const v of VARIANTS) {
      const runs = [];
      for (let i = 0; i < RUNS; i++) runs.push(await scanOnce(c, v));
      const row = {
        caseId: c.id, kind: c.kind, variant: v.id,
        hit: runs.filter((r) => r.hit).length > RUNS / 2,
        requests: median(runs.map((r) => r.requests)),
        ms: median(runs.map((r) => r.ms)),
        timedOut: runs.some((r) => r.timedOut),
      };
      rows.push(row);
      console.log(`[sample] ${c.id} · ${v.id}: ${row.hit ? 'HIT' : 'miss'} ${row.requests}req ${row.ms}ms`);
    }
  }
  writeFileSync(join(OUT, 'summary.json'), JSON.stringify({ date: new Date().toISOString(), runs: RUNS, rows }, null, 2));
  console.log(`[sample] 产物：${OUT}`);
  return 0;
}

main().then((c) => { process.exitCode = c; }).catch((e) => { console.error('[sample] 失败：', e); process.exitCode = 1; });