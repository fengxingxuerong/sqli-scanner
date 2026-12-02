// ============================================================================
// jobStore.routes.test.js —— [D356] GET /api/jobs 与 /api/jobs/:id
//
// 验收「API 重启后任务可查询」的对外形态就是这个端点：账本在盘上，进程换了一茬也能读。
// 这里用最小 ScanManager stub 挂真实 scanRoutes，只测 jobs 两条路由（不启动引擎）。
// ============================================================================
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import express from 'express';
import { EventEmitter } from 'node:events';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createRoutes } from '../src/api/scanRoutes.js';
import { recordJobStart, recordJobFinish } from '../src/services/jobStore.js';

const DIR = mkdtempSync(join(tmpdir(), 'sqli-jobs-routes-'));
process.env.SQLI_JOB_STORE = '1';
process.env.SQLI_JOBS_FILE = join(DIR, 'jobs.jsonl');

let server;
let base;

/** 最小 ScanManager：jobs 路由不碰扫描逻辑，但 createRoutes 装配时会读取若干成员。 */
function stubManager() {
  const bus = new EventEmitter();
  return {
    scans: new Map(),
    reportGen: { attachPoc: (r) => r },
    getReport: () => null,
    status: () => ({ status: 'unknown' }),
    exportReport: () => null,
    events: () => bus,
  };
}

function request(path) {
  return new Promise((resolve, reject) => {
    http.get({ host: '127.0.0.1', port: base, path }, (res) => {
      let body = '';
      res.on('data', (b) => { body += b; });
      res.on('end', () => resolve({ status: res.statusCode, body: body ? JSON.parse(body) : null }));
    }).on('error', reject);
  });
}

before(async () => {
  const app = express();
  app.use('/api', createRoutes({ scanManager: stubManager(), reportToken: '' }));
  server = http.createServer(app);
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  base = server.address().port;
  recordJobStart({ jobId: 'api-1', target: 'http://a.example.com/x' });
  recordJobFinish({ jobId: 'api-1', status: 'completed' });
  recordJobStart({ jobId: 'api-2', target: 'http://b.example.com/y' });
});

after(async () => {
  await new Promise((r) => server.close(r));
  rmSync(DIR, { recursive: true, force: true });
});

test('[D356] GET /api/jobs：返回账本（含已完成与在跑）', async () => {
  const res = await request('/api/jobs');
  assert.equal(res.status, 200);
  assert.equal(res.body.code, 0);
  const ids = res.body.data.jobs.map((j) => j.jobId);
  assert.ok(ids.includes('api-1') && ids.includes('api-2'), `应包含两个任务：${ids}`);
  assert.equal(res.body.data.jobs.find((j) => j.jobId === 'api-1').status, 'completed');
});

test('[D356] GET /api/jobs/:id：单任务可查；未知 id 404', async () => {
  const ok = await request('/api/jobs/api-1');
  assert.equal(ok.status, 200);
  assert.equal(ok.body.data.status, 'completed');

  const missing = await request('/api/jobs/nope');
  assert.equal(missing.status, 404);
  assert.equal(missing.body.code, 2001);
});
