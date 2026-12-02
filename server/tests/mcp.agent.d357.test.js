// ============================================================================
// mcp.agent.d357.test.js —— D357 首批：agent-first 等待、预算与幂等
//
// 对比 Dalfox/Nuclei 的 MCP/API 形态后，先补 agent 最容易踩的三件事：
//   ① 不轮询也能等到终态；② 预算旋钮真的进 sanitizeStart；③ 同键重试不重复开扫。
// 不 mock sanitizeStart：预算必须经过真实配置白名单，才能证明“声明=生效”。
// ============================================================================
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildToolDispatch, createToolContext } from '../src/mcp/tools.js';

const parse = (result) => JSON.parse(result.content[0].text);

function manager(overrides = {}) {
  return {
    scans: new Map(),
    status: () => null,
    getReport: () => null,
    async start() { return 'fake-scan'; },
    ...overrides,
  };
}

test('[D357] wait_for_scan：running → completed，返回终态与 waitedMs', async () => {
  let n = 0;
  const sm = manager({
    status: () => ({
      scanId: 'wait-1',
      status: ++n < 3 ? 'running' : 'completed',
      paused: false,
      points: 1,
      vulns: 0,
    }),
  });
  const dispatch = buildToolDispatch(createToolContext({ scanManager: sm }));
  const out = parse(await dispatch.callTool('wait_for_scan', { scanId: 'wait-1', timeoutMs: 1000, pollIntervalMs: 10 }));
  assert.equal(out.status, 'completed');
  assert.equal(out.terminal, true);
  assert.equal(out.timedOut, false);
  assert.equal(out.next, 'get_findings');
  assert.ok(out.waitedMs >= 0);
});

test('[D357] wait_for_scan：未到终态时按 timeoutMs 返回 timedOut，不误报完成', async () => {
  const sm = manager({ status: () => ({ scanId: 'wait-2', status: 'running', paused: false }) });
  const dispatch = buildToolDispatch(createToolContext({ scanManager: sm }));
  const out = parse(await dispatch.callTool('wait_for_scan', { scanId: 'wait-2', timeoutMs: 20, pollIntervalMs: 5 }));
  assert.equal(out.status, 'running');
  assert.equal(out.terminal, false);
  assert.equal(out.timedOut, true);
});

test('[D357] run_scan budget：四个旋钮进入真实 sanitizeStart 配置', async () => {
  let started;
  const sm = manager({
    async start(input) { started = input; return 'budget-1'; },
  });
  const dispatch = buildToolDispatch(createToolContext({ scanManager: sm }));
  await dispatch.callTool('run_scan', {
    url: 'http://example.invalid/item?id=1',
    budget: { ratePerSec: 7, concurrency: 3, requestConcurrency: 9, totalTimeoutMs: 1234 },
  });
  assert.equal(started.config.ratePerSec, 7);
  assert.equal(started.config.concurrency, 3);
  assert.equal(started.config.requestConcurrency, 9);
  assert.equal(started.config.totalTimeoutMs, 1234);
});

test('[D357] run_scan idempotencyKey：同键同目标复用，换目标显式拒绝', async () => {
  let starts = 0;
  const sm = manager({
    async start() { starts += 1; return `idem-${starts}`; },
  });
  const dispatch = buildToolDispatch(createToolContext({ scanManager: sm }));
  const args = { url: 'http://example.invalid/item?id=1', idempotencyKey: 'retry-1' };
  const first = parse(await dispatch.callTool('run_scan', args));
  const second = parse(await dispatch.callTool('run_scan', args));
  assert.equal(starts, 1, '同键重试不得重复启动');
  assert.equal(second.reused, true);
  assert.equal(second.scanId, first.scanId);

  const conflict = await dispatch.callTool('run_scan', { ...args, url: 'http://example.invalid/other?id=1' });
  assert.equal(conflict.isError, true);
  assert.equal(parse(conflict).error.code, 'INVALID_PARAM');
  assert.equal(starts, 1);
});

test('[D357] run_scan budget：与 top-level totalTimeoutMs 冲突时拒绝模糊语义', async () => {
  const sm = manager();
  const dispatch = buildToolDispatch(createToolContext({ scanManager: sm }));
  const res = await dispatch.callTool('run_scan', {
    url: 'http://example.invalid/item?id=1',
    totalTimeoutMs: 100,
    budget: { totalTimeoutMs: 200 },
  });
  assert.equal(res.isError, true);
  assert.equal(parse(res).error.code, 'INVALID_PARAM');
});
