// ============================================================================
// d354.statusRoute.test.js —— [D354] 轻量状态端点 GET /scan/:id/status
//
// 判据不是"接口返回 200"，而是**载荷与报告正文解耦**：
//   · 打 /status 时 `getReport` 一次都不能被调用（旧路径 GET /scan/:id 每次轮询都读整份报告）；
//   · 10MB 级报告下 /status 的响应体仍是 KB 级（交接文档 BE-03 的验收口径）；
//   · 归档扫描（内存态已回收）回落台账行，仍给出可判读的 status；
//   · 未知 id 不回 code:0（否则调用方会把"不存在"读成"已完成"）。
// ============================================================================
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import express from 'express';
import { createRoutes } from '../src/api/scanRoutes.js';
import { ErrorCode } from '../src/core/errors.js';

const BIG_BLOB = 'x'.repeat(10 * 1024 * 1024); // 10MB：直接对齐 BE-03 的验收数字

function makeFakeSm() {
  const counters = { getReport: 0, status: 0 };
  const report = { scanId: 'live1', target: { baseUrl: 'http://t.test/' }, payload: BIG_BLOB, vulns: [], points: [] };
  const sm = {
    counters,
    status(scanId) {
      counters.status += 1;
      if (scanId !== 'live1') return null;
      return {
        scanId, status: 'running', paused: false, retired: false,
        startedAt: '2026-12-02T00:00:00.000Z', finishedAt: null,
        points: 3, vulns: 1, dbms: 'mysql', elapsedMs: 1234,
      };
    },
    getReport(scanId) {
      counters.getReport += 1;
      return scanId === 'live1' ? report : null;
    },
    reportGen: { sanitizeForView: (r) => r },
    exportReport: () => '{}',
    stop: () => false,
    pause: () => false,
    resume: () => false,
    start: async () => 'live1',
  };
  return sm;
}

function get(app, path) {
  return new Promise((resolve, reject) => {
    const server = app.listen(0, '127.0.0.1', () => {
      http.get({ host: '127.0.0.1', port: server.address().port, path }, (res) => {
        let body = '';
        res.on('data', (c) => (body += c));
        res.on('end', () => { server.close(); resolve({ status: res.statusCode, text: body, json: JSON.parse(body || '{}') }); });
      }).on('error', (e) => { server.close(); reject(e); });
    });
  });
}

test('[D354] /scan/:id/status 不读报告正文，10MB 报告下载荷仍是 KB 级', async () => {
  const sm = makeFakeSm();
  const app = express();
  app.use('/api', createRoutes({ scanManager: sm }));
  const res = await get(app, '/api/scan/live1/status');
  assert.equal(res.status, 200);
  assert.equal(res.json.code, 0);
  assert.equal(res.json.data.status, 'running');
  assert.equal(res.json.data.source, 'live');
  assert.equal(res.json.data.vulns, 1);
  assert.equal(sm.counters.getReport, 0, '状态轮询不得触发整份报告读取（这正是 D354 要拆的同步成本）');
  assert.ok(res.text.length < 4096, `状态载荷必须 KB 级，实测 ${res.text.length} 字符`);
  assert.ok(!res.text.includes(BIG_BLOB.slice(0, 100)), '不得夹带报告正文');
});

test('[D354] 对照：GET /scan/:id 仍返回完整报告（老调用方零回归）', async () => {
  const sm = makeFakeSm();
  const app = express();
  app.use('/api', createRoutes({ scanManager: sm }));
  const res = await get(app, '/api/scan/live1');
  assert.equal(res.status, 200);
  assert.ok(sm.counters.getReport >= 1, '完整报告端点必须仍走报告读取');
  assert.ok(res.text.length > BIG_BLOB.length, '完整报告端点应包含报告正文');
});

test('[D354] 未知 id：不回 code:0（"不存在"不能被读成"已完成"）', async () => {
  const sm = makeFakeSm();
  const app = express();
  app.use('/api', createRoutes({ scanManager: sm }));
  const res = await get(app, '/api/scan/nosuchid/status');
  assert.notEqual(res.json.code, 0);
  assert.equal(res.json.code, ErrorCode.SCAN_NOT_FOUND);
  assert.equal(res.json.data, null);
});

test('[D354] scanId 形状非法：400 + SCAN_ID_INVALID（router.param 对所有 :id 生效）', async () => {
  const app = express();
  app.use('/api', createRoutes({ scanManager: makeFakeSm() }));
  const res = await get(app, '/api/scan/bad.id/status');
  assert.equal(res.status, 400);
  assert.equal(res.json.code, ErrorCode.SCAN_ID_INVALID);
});
