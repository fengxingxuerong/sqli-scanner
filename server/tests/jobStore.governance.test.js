// ============================================================================
// jobStore.governance.test.js —— [D356] 任务账本与扫描终结路径的接线
//
// 单测只证明账本本身正确；这里证明**真实接线**：trackScanTerminal 在扫描开始/终结时
// 真的会写 start/finish（否则重启后照样查不到任务）。
// ============================================================================
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const DIR = mkdtempSync(join(tmpdir(), 'sqli-jobs-gov-'));
process.env.SQLI_JOB_STORE = '1';
process.env.SQLI_JOBS_FILE = join(DIR, 'jobs.jsonl');
process.env.SQLI_LEDGER_DIR = join(DIR, 'ledger');

const { trackScanTerminal, _scanGovernance } = await import('../src/api/scanGovernance.js');
const { getJob } = await import('../src/services/jobStore.js');
const { flushLedgerWrites } = await import('../src/services/ledgerQueue.js');

before(() => _scanGovernance.resetForTest());
after(async () => {
  await flushLedgerWrites({ timeoutMs: 2000 });
  rmSync(DIR, { recursive: true, force: true });
});

function makeSm(scanId, status = 'running') {
  const report = {
    scanId,
    target: { url: 'http://t.test/?id=1', method: 'GET' },
    startedAt: '2026-12-02T00:00:00.000Z',
    finishedAt: '2026-12-02T00:10:00.000Z',
    points: [],
    vulns: [],
    summary: { verdict: 'no_vulnerability_detected' },
  };
  return {
    scans: new Map([[scanId, { status, target: { url: 'http://t.test/?id=1' } }]]),
    reportGen: { attachPoc: (r) => r, toHTML: () => '<html></html>', toMarkdown: () => '# md' },
    getReport: (id) => (id === scanId ? report : null),
  };
}

/** 触发一次终结事件。 */
function emit(em, type) {
  em.emit('event', { type });
}

test('[D356] 扫描开始即登记任务；终结后状态为 completed', async () => {
  const scanId = 'gov-1';
  const sm = makeSm(scanId);
  const em = new EventEmitter();
  trackScanTerminal(sm, { create: () => em }, scanId, () => {});

  const started = getJob(scanId);
  assert.ok(started, 'trackScanTerminal 必须登记任务');
  assert.equal(started.status, 'running');
  assert.equal(started.target, 'http://t.test/');

  emit(em, 'scan_completed');
  const done = getJob(scanId);
  assert.equal(done.status, 'completed');
  assert.ok(done.endedAt);
});

test('[D356] 扫描失败 → 任务状态 error（不是 completed）', () => {
  const scanId = 'gov-2';
  const sm = makeSm(scanId);
  const em = new EventEmitter();
  trackScanTerminal(sm, { create: () => em }, scanId, () => {});
  emit(em, 'scan_error');
  assert.equal(getJob(scanId).status, 'error');
});

test('[D356] 订阅前已终结的竞态：仍会补一条 completed', () => {
  const scanId = 'gov-3';
  const sm = makeSm(scanId, 'completed');
  trackScanTerminal(sm, { create: () => new EventEmitter() }, scanId, () => {});
  assert.equal(getJob(scanId).status, 'completed');
});

test('[D356-3] scan_error(SCAN_TIMEOUT) → error 文案进账本；释放额度幂等，后面的 scan_stopped 不再重复释放', () => {
  const scanId = 'gov-timeout';
  const sm = makeSm(scanId);
  const em = new EventEmitter();
  let released = 0;
  trackScanTerminal(sm, { create: () => em }, scanId, () => { released++; });
  em.emit('event', {
    type: 'scan_error',
    payload: { code: 6013, message: '任务心跳超过 1000ms 未更新' },
  });
  const job = getJob(scanId);
  assert.equal(job.status, 'error');
  assert.match(job.error, /心跳超过/);
  assert.equal(released, 1);
  em.emit('event', { type: 'scan_stopped' });
  assert.equal(released, 1, '终态只能释放一次，重复事件不能把并发额度减成负数');
});
