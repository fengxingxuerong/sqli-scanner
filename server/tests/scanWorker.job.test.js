// [D356-2] Worker 崩溃 → 治理层收 job（error）+ 释放并发槽：把「不永久 running」接到 D356-1 账本
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ScanWorkerManager } from '../src/engine/worker/scanWorkerManager.js';
import { trackScanTerminal } from '../src/api/scanGovernance.js';
import { getJob } from '../src/services/jobStore.js';
import * as eventBus from '../src/core/eventBus.js';

const FAKE = fileURLToPath(new URL('./fixtures/fakeScanWorker.js', import.meta.url));

/** @param {() => boolean} cond @param {number} timeoutMs @returns {Promise<void>} */
async function waitFor(cond, timeoutMs = 5000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (cond()) return;
    await new Promise((r) => setTimeout(r, 20));
  }
  throw new Error('waitFor 超时');
}

test('[D356-2] Worker 崩溃：任务账本落 error，并发槽释放', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'worker-job-'));
  process.env.SQLI_JOB_STORE = '1';
  process.env.SQLI_JOBS_FILE = join(dir, 'jobs.jsonl');
  process.env.SCAN_LEDGER = '0';
  const sm = new ScanWorkerManager({ workerPath: FAKE });
  t.after(() => {
    sm.close();
    delete process.env.SQLI_JOBS_FILE;
    process.env.SQLI_JOB_STORE = '0';
    rmSync(dir, { recursive: true, force: true });
  });

  const scanId = await sm.start({ url: 'http://example.com/item?id=1', config: {} });
  let released = 0;
  trackScanTerminal(sm, eventBus, scanId, () => { released++; });
  assert.equal(getJob(scanId).status, 'running');

  sm._workers.get(scanId).child.send({ t: 'crash' });
  await waitFor(() => getJob(scanId).status === 'error');
  await waitFor(() => released === 1);
  assert.equal(getJob(scanId).status, 'error');
  assert.equal(released, 1, '崩溃必须释放并发槽，否则额度越跑越少');
});
