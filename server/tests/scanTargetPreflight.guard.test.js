import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ScanManager } from '../src/engine/ScanManager.js';
import { AppError, ErrorCode } from '../src/core/errors.js';
import { createInjectionPoint } from '../src/engine/models.js';

async function waitTerminal(sm, scanId, timeoutMs = 5000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const state = sm.scans.get(scanId);
    if (state && ['completed', 'stopped', 'error'].includes(state.status)) return state;
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
  throw new Error('scan did not reach terminal state');
}

function assertUnverifiedPoint(report, reason) {
  assert.equal(report.summary.verdict, 'inconclusive');
  assert.match(report.summary.executionError.message, reason);
  assert.equal(report.summary.validity.reliable, false);
  assert.deepEqual(report.summary.validity.inconclusivePoints, [report.points[0].id]);
  assert.equal(report.summary.unverifiedSurfaces.length, 1);
  assert.equal(report.summary.unverifiedSurfaces[0].unverified, 1);
  assert.match(report.summary.verdictNote, /1\/1/);
  assert.match(report.summary.verdictNote, /未进入检测器/);
}

test('主目标 SSRF 拒绝：预检即失败，未验证面按点位记录且不进入指纹', async () => {
  const sm = new ScanManager();
  let fingerprintCalls = 0;
  sm._fingerprintCached = async () => { fingerprintCalls += 1; return null; };
  const scanId = await sm.start({
    url: 'http://169.254.169.254/latest/meta-data?id=1',
    config: { techniques: ['union'], prefilter: false, validationSkip: false, concurrency: 1, ratePerSec: 100 },
  });
  const state = await waitTerminal(sm, scanId);
  const report = sm.getReport(scanId);
  assert.equal(state.status, 'error');
  assert.ok(report.finishedAt);
  assert.equal(report.points.length, 1);
  assert.equal(fingerprintCalls, 0);
  assertUnverifiedPoint(report, /SSRF 防护/);
});

test('主目标 DNS 拒绝：沿用同一预检契约，mock 出站拒绝不会继续跑检测器', async () => {
  const sm = new ScanManager();
  const point = createInjectionPoint('query', 'id', '1', {});
  sm.parser = { discover: async () => [point] };
  sm.httpClient = {
    request: async () => null,
    headRequest: async () => null,
    assertSafeTarget: async () => {
      throw new AppError(ErrorCode.INVALID_PARAM, '目标主机 missing.invalid DNS 解析失败，拒绝出站（SSRF 防护）');
    },
  };
  let detectorCalls = 0;
  sm.activeDetectors = () => [{ technique: 'union', detect: async () => { detectorCalls += 1; return {}; } }];
  const scanId = await sm.start({
    url: 'http://missing.invalid/items?id=1',
    config: { techniques: ['union'], prefilter: false, validationSkip: false, concurrency: 1, ratePerSec: 100 },
  });
  const state = await waitTerminal(sm, scanId);
  const report = sm.getReport(scanId);
  assert.equal(state.status, 'error');
  assert.equal(detectorCalls, 0);
  assertUnverifiedPoint(report, /DNS 解析失败/);
});
