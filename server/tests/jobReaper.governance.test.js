// ============================================================================
// jobReaper.governance.test.js —— [D356-3] 回收器与真实 trackScanTerminal 的接线
//
// 证明：eventBus 上有治理监听者时，scan_error(SCAN_TIMEOUT) 由治理路径收尾并释放并发槽，
// 回收器不会重复写 finish；同时 manager.stop 被调用，扫描不会只在账本上“死”。
// ============================================================================
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { appendFileSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const DIR = mkdtempSync(join(tmpdir(), 'sqli-job-reaper-gov-'));
const FILE = join(DIR, 'jobs.jsonl');
process.env.SQLI_JOB_STORE = '1';
process.env.SQLI_JOBS_FILE = FILE;
process.env.SQLI_JOB_OWNER = 'owner-a';

const eventBus = await import('../src/core/eventBus.js');
const { trackScanTerminal, _scanGovernance } = await import('../src/api/scanGovernance.js');
const { createJobReaper } = await import('../src/services/jobReaper.js');
const { getJob } = await import('../src/services/jobStore.js');

after(() => {
  _scanGovernance.resetForTest();
  rmSync(DIR, { recursive: true, force: true });
});

test('[D356-3] 有治理监听者：scan_error(SCAN_TIMEOUT) 收尾 + 释放槽，回收器不重复写 finish', () => {
  const scanId = 'reap-gov-1';
  const sm = {
    scans: new Map([[scanId, { status: 'running', target: { url: 'http://t.test/' } }]]),
    getReport: () => null,
  };
  const stops = [];
  const manager = { ...sm, stop: (id) => { stops.push(id); return true; } };
  let released = 0;
  trackScanTerminal(sm, eventBus, scanId, () => { released++; });

  // 把心跳改成 10 秒前（trackScanTerminal 刚写了 start，这里追加一条旧 beat）
  appendFileSync(
    FILE,
    JSON.stringify({ t: 'beat', jobId: scanId, at: new Date(Date.now() - 10_000).toISOString() }) + '\n',
    'utf8'
  );
  assert.equal(getJob(scanId).status, 'running');

  const busEvents = [];
  const realBus = {
    emit: (id, type, payload) => {
      busEvents.push(type);
      eventBus.emit(id, type, payload);
    },
    listenerCount: (id) => eventBus.listenerCount(id),
  };
  const reaper = createJobReaper({ manager, bus: realBus, maxAgeMs: 1000 });
  reaper.tick();

  assert.deepEqual(busEvents, ['scan_error']);
  assert.deepEqual(stops, [scanId], '账本收尾后必须让引擎/Worker 停下');
  assert.equal(released, 1, '并发槽必须释放且只释放一次');
  const job = getJob(scanId);
  assert.equal(job.status, 'error');
  assert.match(job.error, /心跳超过/);
});
