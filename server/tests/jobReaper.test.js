// ============================================================================
// jobReaper.test.js —— [D356-3] 心跳过期回收器：事件、停扫描、账本兜底、暂停豁免
// ============================================================================
import { test, beforeEach, after } from 'node:test';
import assert from 'node:assert/strict';
import { appendFileSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const DIR = mkdtempSync(join(tmpdir(), 'sqli-job-reaper-'));
const FILE = join(DIR, 'jobs.jsonl');
process.env.SQLI_JOB_STORE = '1';
process.env.SQLI_JOBS_FILE = FILE;
process.env.SQLI_JOB_OWNER = 'owner-a';

const { createJobReaper, startJobReaper, stopJobReaper, jobReaperHealth } = await import('../src/services/jobReaper.js');
const { getJob } = await import('../src/services/jobStore.js');

function seed(jobId, { ageMs = 10_000, status = 'running' } = {}) {
  const at = new Date(Date.now() - ageMs).toISOString();
  let raw = JSON.stringify({ t: 'start', jobId, owner: 'owner-a', at, target: 'http://t.test/' }) + '\n';
  if (status !== 'running') raw += JSON.stringify({ t: 'finish', jobId, at, status }) + '\n';
  appendFileSync(FILE, raw, 'utf8');
}

function fakeBus() {
  const events = [];
  return { events, emit: (scanId, type, payload) => events.push({ scanId, type, payload }) };
}

beforeEach(() => writeFileSync(FILE, '', 'utf8'));
after(() => {
  stopJobReaper();
  rmSync(DIR, { recursive: true, force: true });
});

test('[D356-3] 过期任务：发 scan_error(SCAN_TIMEOUT)、停扫描、账本收尾 error', () => {
  seed('stale-1');
  const bus = fakeBus();
  const stops = [];
  const manager = {
    scans: new Map([['stale-1', { status: 'running' }]]),
    stop: (id) => {
      stops.push(id);
      return Promise.resolve(true);
    },
  };
  const reaper = createJobReaper({ manager, bus, maxAgeMs: 1000 });
  reaper.tick();

  assert.equal(bus.events.length, 1);
  assert.equal(bus.events[0].type, 'scan_error');
  assert.equal(bus.events[0].payload.code, 6013, 'SCAN_TIMEOUT（与总量超时同码）');
  assert.deepEqual(stops, ['stale-1'], '必须让引擎/Worker 真正停下，不能只改账本');
  const job = getJob('stale-1');
  assert.equal(job.status, 'error');
  assert.equal(job.error, 'heartbeat-timeout');
  assert.equal(reaper.health().lastSwept, 1);
});

test('[D356-3] 内存里已无扫描（账本残留）：没有监听者也能收尾', () => {
  seed('stale-orphan');
  const bus = fakeBus();
  const reaper = createJobReaper({ bus, maxAgeMs: 1000 });
  reaper.tick();
  assert.equal(bus.events[0].type, 'scan_error');
  assert.equal(getJob('stale-orphan').status, 'error');
});

test('[D356-3] paused 是合法长态：不回收、不发超时事件', () => {
  seed('paused-1');
  const bus = fakeBus();
  const manager = { scans: new Map([['paused-1', { status: 'paused' }]]) };
  const reaper = createJobReaper({ manager, bus, maxAgeMs: 1000 });
  reaper.tick();
  assert.equal(bus.events.length, 0);
  assert.equal(getJob('paused-1').status, 'running');
  assert.equal(reaper.health().lastSwept, 0);
});

test('[D356-3] 定时轮询：start 后自动收，stop 后不再跑；单例 health 可观测', async () => {
  seed('stale-timer');
  const bus = fakeBus();
  const reaper = createJobReaper({ bus, intervalMs: 20, maxAgeMs: 1000 });
  reaper.start();
  await new Promise((r) => setTimeout(r, 80));
  reaper.stop();
  assert.ok(reaper.health().checks >= 1);
  assert.equal(getJob('stale-timer').status, 'error');

  assert.equal(jobReaperHealth().enabled, false);
  startJobReaper({ bus, intervalMs: 10_000, maxAgeMs: 1000 });
  const h = jobReaperHealth();
  assert.equal(h.enabled, true);
  assert.equal(h.maxAgeMs, 1000);
  assert.equal(h.intervalMs, 10_000);
  stopJobReaper();
  assert.equal(jobReaperHealth().enabled, false);
});
