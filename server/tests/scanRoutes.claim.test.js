// ============================================================================
// scanRoutes.claim.test.js —— [D356-4] REST 启动与跨进程认领的接线
//
// 证明两件事：
//   · 路由预生成 scanId，claim 成功后才交给引擎（账本与引擎同一个 id）；
//   · 引擎启动失败时账本收尾为 error，不会留下一个占着全局额度的 running。
// ============================================================================
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createRoutes, _scanGovernance } from '../src/api/scanRoutes.js';
import { getJob, recordJobStart } from '../src/services/jobStore.js';
import * as eventBus from '../src/core/eventBus.js';
import { AppError, ErrorCode } from '../src/core/errors.js';
import { listenAppSafe } from './support/listenSafe.js';

const DIR = mkdtempSync(join(tmpdir(), 'sqli-route-claim-'));
process.env.SQLI_JOB_STORE = '1';
process.env.SQLI_JOBS_FILE = join(DIR, 'jobs.jsonl');
process.env.SQLI_LEDGER_DIR = join(DIR, 'ledger');
process.env.SCAN_LEDGER = '0';

const started = [];
after(() => {
  for (const id of started) eventBus.dispose(id);
  delete process.env.SQLI_JOB_STORE;
  delete process.env.SQLI_JOBS_FILE;
  rmSync(DIR, { recursive: true, force: true });
});

/**
 * @param {{fail?: boolean}} [opts]
 * @returns {any}
 */
function fakeManager(opts = {}) {
  const scans = new Map();
  return {
    scans,
    lastScanId: null,
    async start(input, o = {}) {
      if (opts.fail) throw new AppError(ErrorCode.UNKNOWN, '引擎启动失败');
      const id = o.scanId;
      this.lastScanId = id;
      scans.set(id, { status: 'running', target: { url: input.url } });
      started.push(id);
      return id;
    },
    status: (id) => (scans.has(id) ? { status: 'running' } : null),
    getReport: () => null,
    reportGen: {},
  };
}

/** @param {any} sm @returns {Promise<{server:any, post:(body:object)=>Promise<any>}>} */
async function boot(sm) {
  const app = express();
  app.use(express.json());
  app.use('/api', createRoutes({ scanManager: sm }));
  const server = await listenAppSafe(app);
  const base = `http://127.0.0.1:${server.address().port}`;
  return {
    server,
    post: async (body) => {
      const res = await fetch(`${base}/api/scan/start`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      return { status: res.status, json: await res.json() };
    },
  };
}

test('[D356-4] 路由预生成 scanId：claim 先落账本，引擎拿到同一个 id，只有一条 start', async () => {
  const sm = fakeManager();
  const { server, post } = await boot(sm);
  try {
    const r = await post({ url: 'http://127.0.0.1:1/x?id=1', method: 'GET', config: {} });
    assert.equal(r.json.code, 0);
    const id = r.json.data.scanId;
    assert.equal(sm.lastScanId, id, '引擎必须使用路由 claim 的 scanId');
    const job = getJob(id);
    assert.equal(job.status, 'running');
    assert.equal(job.target, 'http://127.0.0.1:1/x');
    const rows = readFileSync(process.env.SQLI_JOBS_FILE, 'utf8').trim().split('\n').filter(Boolean);
    assert.equal(rows.filter((l) => JSON.parse(l).t === 'start').length, 1, 'trackScanTerminal 不能重复写 start');
  } finally {
    await new Promise((r) => server.close(r));
  }
});

test('[D356-4] 引擎启动失败：claim 的任务收尾为 error，额度可再次认领', async () => {
  const sm = fakeManager({ fail: true });
  const { server, post } = await boot(sm);
  try {
    const r = await post({ url: 'http://127.0.0.1:1/y?id=1', method: 'GET', config: {} });
    assert.notEqual(r.json.code, 0);
    const rows = readFileSync(process.env.SQLI_JOBS_FILE, 'utf8').trim().split('\n').filter(Boolean);
    const finishes = rows.map((l) => JSON.parse(l)).filter((e) => e.t === 'finish');
    assert.equal(finishes.length, 1, '失败必须收尾，不能留下 running');
    assert.equal(finishes[0].status, 'error');
    assert.equal(finishes[0].error, 'start-failed');
  } finally {
    await new Promise((r) => server.close(r));
  }
});

test('[D356-4] 全局额度已满：路由不启动引擎，返回 ENGINE_BUSY，且不新增 start', async () => {
  // 账本里已有 maxConcurrent 条运行中任务（模拟同机另一个 API 进程跑满全局额度）。
  for (let i = 0; i < _scanGovernance.maxConcurrent; i++) {
    recordJobStart({ jobId: `busy-${i}`, target: 'http://127.0.0.1:1/busy', leaseMs: 300_000 });
  }
  const before = readFileSync(process.env.SQLI_JOBS_FILE, 'utf8').trim().split('\n').filter(Boolean)
    .filter((l) => JSON.parse(l).t === 'start').length;
  const sm = fakeManager();
  const { server, post } = await boot(sm);
  try {
    const r = await post({ url: 'http://127.0.0.1:1/busy?id=1', method: 'GET', config: {} });
    assert.equal(r.json.code, ErrorCode.ENGINE_BUSY);
    assert.equal(sm.lastScanId, null, '全局额度满时不得启动引擎');
    const after = readFileSync(process.env.SQLI_JOBS_FILE, 'utf8').trim().split('\n').filter(Boolean)
      .filter((l) => JSON.parse(l).t === 'start').length;
    assert.equal(after, before, 'claim 失败不得往账本追加 start');
  } finally {
    await new Promise((r) => server.close(r));
  }
});
