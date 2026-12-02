// ============================================================================
// jobStore.lease.test.js —— [D356-4] 跨进程租约、全局并发额度、启动 sweep 边界
// ============================================================================
import { test, beforeEach, after } from 'node:test';
import assert from 'node:assert/strict';
import { appendFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const DIR = mkdtempSync(join(tmpdir(), 'sqli-jobs-lease-'));
const FILE = join(DIR, 'jobs.jsonl');
process.env.SQLI_JOB_STORE = '1';
process.env.SQLI_JOBS_FILE = FILE;
process.env.SQLI_JOB_OWNER = 'owner-a';

const {
  claimJob, recordJobStart, recordJobBeat, recordJobPause, recordJobFinish,
  sweepOrphanJobs, getJob, listExpiredLeases, _setOwnerForTest,
} = await import('../src/services/jobStore.js');

const lines = () => readFileSync(FILE, 'utf8').trim().split('\n').filter(Boolean);

beforeEach(() => {
  writeFileSync(FILE, '', 'utf8');
  _setOwnerForTest('owner-a');
});

after(() => rmSync(DIR, { recursive: true, force: true }));

test('[D356-4] claim：同一 jobId 只成功一次；全局满额拒绝，终结后放行', () => {
  assert.equal(claimJob({ jobId: 'j1', target: 'http://t.test/1', maxConcurrent: 1 }), true);
  assert.equal(claimJob({ jobId: 'j2', target: 'http://t.test/2', maxConcurrent: 1 }), false, '全局额度已满');
  assert.equal(claimJob({ jobId: 'j1', target: 'http://t.test/1', maxConcurrent: 8 }), false, '同一 jobId 不得重复认领');
  assert.equal(getJob('j1').status, 'running');

  recordJobFinish({ jobId: 'j1', status: 'completed' });
  assert.equal(claimJob({ jobId: 'j2', target: 'http://t.test/2', maxConcurrent: 1 }), true, '终态任务必须释放额度');
});

test('[D356-4] 租约：心跳续租；过期租约在 claim 时被原子收尾并释放额度', () => {
  assert.equal(claimJob({ jobId: 'short', target: 'http://t.test/s', maxConcurrent: 1, leaseMs: 10 }), true);
  const before = getJob('short');
  assert.ok(Date.parse(before.leaseUntil) > Date.now(), 'start 必须带 leaseUntil');
  assert.ok(listExpiredLeases({ now: Date.now() + 20 }).some((j) => j.jobId === 'short'));

  assert.equal(claimJob({ jobId: 'next', target: 'http://t.test/n', maxConcurrent: 1, now: Date.now() + 20 }), true);
  assert.equal(getJob('short').status, 'interrupted');
  assert.equal(getJob('short').error, 'lease-expired');
  assert.equal(getJob('next').status, 'running');
});

test('[D356-4] paused 是合法长态：活着的 owner 不按租约回收，但进程死亡后可收', () => {
  _setOwnerForTest(`${process.pid}-lease`);
  assert.equal(claimJob({ jobId: 'paused', target: 'http://t.test/p', maxConcurrent: 1, leaseMs: 1 }), true);
  recordJobPause('paused', true);
  assert.deepEqual(listExpiredLeases({ now: Date.now() + 50 }), [], 'paused 且 owner 活着：不参与过期回收');
  assert.equal(claimJob({ jobId: 'other', target: 'http://t.test/o', maxConcurrent: 1, now: Date.now() + 50 }), false);
  recordJobPause('paused', false);
  assert.equal(claimJob({ jobId: 'other', target: 'http://t.test/o', maxConcurrent: 1, now: Date.now() + 50 }), true);
  _setOwnerForTest('owner-a');
});

test('[D356-4] 启动 sweep：活着的 owner 不碰；pid 已死或非 bootId owner 才收尾', () => {
  const liveOwner = `${process.pid}-live`;
  recordJobStart({ jobId: 'live', target: 'http://t.test/l', leaseMs: 300_000 });
  _setOwnerForTest(liveOwner);
  recordJobStart({ jobId: 'live2', target: 'http://t.test/l2', leaseMs: 300_000 });
  _setOwnerForTest('owner-b');

  assert.deepEqual(sweepOrphanJobs(), ['live'], 'owner-A 不是 bootId 形状，按无法证明活着处理；当前 pid 的 live2 必须保留');
  assert.equal(getJob('live').status, 'interrupted');
  assert.equal(getJob('live2').status, 'running');

  recordJobStart({ jobId: 'dead', target: 'http://t.test/d', leaseMs: 300_000 });
  // 上面 recordJobStart 用的是 owner-b；换一个明确不存在的 pid owner 种一条
  appendFileSync(FILE, JSON.stringify({
    t: 'start', jobId: 'dead-pid', owner: '99999999-dead', at: new Date().toISOString(),
    target: 'http://t.test/d', leaseUntil: new Date(Date.now() + 300_000).toISOString(),
  }) + '\n', 'utf8');
  assert.deepEqual(sweepOrphanJobs(), ['dead-pid'], '租约未过期但 pid 已消失也必须立即收尾');
});

test('[D356-4] finish 幂等：迟到的 error/stop 不会把 completed 改写，也不重复追加', () => {
  recordJobStart({ jobId: 'idem', target: 'http://t.test/i' });
  recordJobFinish({ jobId: 'idem', status: 'completed' });
  recordJobFinish({ jobId: 'idem', status: 'error', error: 'late' });
  assert.equal(getJob('idem').status, 'completed');
  assert.equal(lines().length, 2, 'start + 第一条 finish；迟到的 finish 必须被锁内判重挡掉');
});

test('[D356-4] 心跳会续租：beat 后同一租约窗口内不再过期', () => {
  recordJobStart({ jobId: 'beat', target: 'http://t.test/b', leaseMs: 30 });
  recordJobBeat('beat', { leaseMs: 60_000 });
  assert.deepEqual(listExpiredLeases({ now: Date.now() + 100 }), [], 'beat 必须把 leaseUntil 往后推');
  assert.ok(Date.parse(getJob('beat').leaseUntil) > Date.now());
});
