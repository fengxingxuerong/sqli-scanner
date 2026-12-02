// ============================================================================
// jobReaper.cross.test.js —— [D356-4] 跨进程租约过期回收
//
// D356-3 只收本进程 owner（怕误杀别的进程）；D356-4 用 leaseUntil 区分：
//   · 别的 owner 租约过期 → 账本收尾为 interrupted，释放全局额度；
//   · paused 是合法长态 → 不碰；
//   · 同一任务被多个回收器看到 → finishExpiredJob 原子判重，只写一次。
// ============================================================================
import { test, beforeEach, after } from 'node:test';
import assert from 'node:assert/strict';
import { appendFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const DIR = mkdtempSync(join(tmpdir(), 'sqli-reaper-cross-'));
const FILE = join(DIR, 'jobs.jsonl');
process.env.SQLI_JOB_STORE = '1';
process.env.SQLI_JOBS_FILE = FILE;
process.env.SQLI_JOB_OWNER = 'owner-a';

const { createJobReaper } = await import('../src/services/jobReaper.js');
const { getJob } = await import('../src/services/jobStore.js');

function seed(jobId, { owner = `${process.pid}-other`, ageMs = 10_000, paused = false } = {}) {
  const at = new Date(Date.now() - ageMs).toISOString();
  let raw = JSON.stringify({
    t: 'start', jobId, owner, at, target: 'http://t.test/',
    leaseUntil: new Date(Date.now() - 1000).toISOString(),
  }) + '\n';
  if (paused) raw += JSON.stringify({ t: 'pause', jobId, at, paused: true }) + '\n';
  appendFileSync(FILE, raw, 'utf8');
}

beforeEach(() => writeFileSync(FILE, '', 'utf8'));
after(() => rmSync(DIR, { recursive: true, force: true }));

test('[D356-4] 别的 owner 租约过期：账本收尾 interrupted，不发本地事件、不调本地 stop', () => {
  seed('foreign-1');
  const bus = { events: [], emit: (...args) => bus.events.push(args) };
  const stops = [];
  const manager = { scans: new Map(), stop: (id) => { stops.push(id); return true; } };
  const reaper = createJobReaper({ manager, bus, maxAgeMs: 1000 });
  reaper.tick();

  assert.equal(getJob('foreign-1').status, 'interrupted');
  assert.equal(getJob('foreign-1').error, 'lease-expired');
  assert.deepEqual(stops, [], '跨进程不能假装能停别人的引擎');
  assert.deepEqual(bus.events, [], '本地没有这个 scan，不该发 scan_error');
  assert.equal(reaper.health().lastForeignSwept, 1);
});

test('[D356-4] paused 的外进程任务不回收；同一过期任务只写一次 finish', () => {
  seed('foreign-paused', { paused: true });
  const bus = { events: [], emit: (...args) => bus.events.push(args) };
  const reaper = createJobReaper({ bus, maxAgeMs: 1000 });
  reaper.tick();
  assert.equal(getJob('foreign-paused').status, 'running');

  seed('foreign-2');
  reaper.tick();
  reaper.tick();
  const rows = readFileSync(FILE, 'utf8').trim().split('\n').filter(Boolean).map((l) => JSON.parse(l));
  assert.equal(rows.filter((r) => r.t === 'finish' && r.jobId === 'foreign-2').length, 1);
  assert.equal(getJob('foreign-2').status, 'interrupted');
});
