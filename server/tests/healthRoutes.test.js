// healthRoutes 零覆盖补测：GET /health 健康检查端点
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import express from 'express';
import { healthRoutes } from '../src/api/healthRoutes.js';

function request(app, path) {
  return new Promise((resolve, reject) => {
    const server = app.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      const req = http.request({ host: '127.0.0.1', port, method: 'GET', path }, (res) => {
        let body = '';
        res.on('data', (c) => (body += c));
        res.on('end', () => {
          server.close();
          resolve({ status: res.statusCode, body: JSON.parse(body || '{}') });
        });
      });
      req.on('error', (e) => { server.close(); reject(e); });
      req.end();
    });
  });
}

test('GET /api/mcp/tools：工具清单与 stdio tools/list 同源，含 12 个 inputSchema', async () => {
  const app = express();
  app.use('/api', healthRoutes);
  const res = await request(app, '/api/mcp/tools');
  assert.equal(res.status, 200);
  assert.equal(res.body.code, 0);
  assert.equal(res.body.data.schemaVersion, '2026-12-02');
  const tools = res.body.data.tools;
  assert.equal(tools.length, 12);
  assert.deepEqual(tools.map((t) => t.name).sort(), [
    'get_findings', 'get_report', 'get_scan_status', 'list_scans', 'pause_scan',
    'preflight', 'resume_scan', 'run_scan', 'save_report', 'sqlmap_scan', 'stop_scan', 'wait_for_scan',
  ]);
  for (const tool of tools) {
    assert.ok(tool.name && tool.description, `工具必须有 name/description：${JSON.stringify(tool)}`);
    assert.equal(tool.inputSchema.type, 'object', `${tool.name} 的 inputSchema 必须是 object`);
  }
  const run = tools.find((t) => t.name === 'run_scan');
  assert.ok(run.inputSchema.properties.budget, 'run_scan 必须公开 budget schema');
  assert.ok(run.inputSchema.properties.idempotencyKey, 'run_scan 必须公开 idempotencyKey schema');
  assert.ok(run.inputSchema.properties.authProfile, 'run_scan 必须公开 authProfile schema');
  assert.ok(run.inputSchema.properties.request, 'run_scan 必须公开 request 原始请求 schema');
});

test('GET /health：返回统一响应包且 status=up', async () => {
  const app = express();
  app.use('/api', healthRoutes);
  const res = await request(app, '/api/health');
  assert.equal(res.status, 200);
  assert.equal(res.body.code, 0);
  assert.equal(res.body.data.status, 'up');
  assert.ok(res.body.data.version);
  assert.equal(res.body.message, 'ok');
});

test('GET /health：ledger 概况（[D344] 只含计数与保留策略，无路径）', async () => {
  const app = express();
  app.use('/api', healthRoutes);
  const res = await request(app, '/api/health');
  const led = res.body.data.ledger;
  assert.ok(led, '必须暴露 ledger 字段（台账默认不清历史，无限累积要在监控可见）');
  assert.ok(
    led.entries === null || Number.isInteger(led.entries),
    `entries 必须是计数或 null（索引不可读时如实 null）：${JSON.stringify(led.entries)}`
  );
  assert.ok('max' in led.retention && 'maxDays' in led.retention, 'retention 必须暴露 max/maxDays 两个维度（null=未配策略=不淘汰）');
  const flat = JSON.stringify(led);
  assert.ok(!/[A-Za-z]:[\\/]/.test(flat), '不得回显绝对路径（health 字段口径：只放布尔/计数）');
});

test('GET /health：jobs 心跳回收水位（[D356-3] 只给开关/阈值/计数，不回显 scanId/路径）', async () => {
  const app = express();
  app.use('/api', healthRoutes);
  const res = await request(app, '/api/health');
  const j = res.body.data.jobs;
  assert.ok(j, '必须暴露 jobs 字段（心跳回收有没有在跑要能从监控看到）');
  assert.equal(typeof j.enabled, 'boolean');
  for (const k of ['intervalMs', 'maxAgeMs', 'checks', 'lastSwept', 'totalSwept']) {
    assert.ok(Number.isInteger(j[k]), `${k} 必须是计数：${JSON.stringify(j[k])}`);
  }
  assert.ok(j.lastRunAt === null || typeof j.lastRunAt === 'string');
  const flat = JSON.stringify(j);
  assert.ok(!/[A-Za-z]:[\\/]/.test(flat), '心跳回收水位不得回显绝对路径');
  assert.ok(!flat.includes('scanId'), '不得在 health 暴露 scanId（无鉴权端点）');
});

test('GET /health：ledger.queue 水位（[D355] 写盘失败/丢弃可观测，且不回显路径）', async () => {
  const app = express();
  app.use('/api', healthRoutes);
  const res = await request(app, '/api/health');
  const q = res.body.data.ledger.queue;
  assert.ok(q, '必须暴露 ledger.queue（落盘失败只能靠它观测）');
  for (const k of ['pending', 'inFlight', 'completed', 'failed', 'dropped']) {
    assert.ok(Number.isInteger(q[k]), `${k} 必须是计数：${JSON.stringify(q[k])}`);
  }
  // [D358] 失败率是指标不是日志：绑定真实队列 health，0..1 的数值型，缺失即接线断裂
  assert.ok(
    typeof q.failureRate === 'number' && q.failureRate >= 0 && q.failureRate <= 1,
    `failureRate 必须是 [0,1] 数值：${JSON.stringify(q.failureRate)}`
  );
  assert.ok(q.lastError === null || typeof q.lastError === 'string', 'lastError 必须是 null 或类别串');
  assert.ok(
    q.lastError === null || q.lastError === 'queue-overloaded' || q.lastError === 'write-failed',
    `lastError 只能是类别（原始错误串含路径，只进日志）：${q.lastError}`
  );
  assert.ok(!/[A-Za-z]:[\\/]/.test(JSON.stringify(q)), '队列水位不得回显绝对路径');
  assert.ok(!('lastScanId' in q), '不得在 health 暴露 scanId（无鉴权端点，等于泄露"有人扫过什么"）');
});
