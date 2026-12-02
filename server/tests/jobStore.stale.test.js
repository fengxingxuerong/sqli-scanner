// ============================================================================
// jobStore.stale.test.js —— [D356-3] 心跳过期判定（只读，不负责杀扫描）
// ============================================================================
import { test, beforeEach, after } from 'node:test';
import assert from 'node:assert/strict';
import { appendFileSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const DIR = mkdtempSync(join(tmpdir(), 'sqli-jobs-stale-'));
const FILE = join(DIR, 'jobs.jsonl');
process.env.SQLI_JOB_STORE = '1';
process.env.SQLI_JOBS_FILE = FILE;
process.env.SQLI_JOB_OWNER = 'owner-a';

const { listStaleJobs, getJob, currentOwner } = await import('../src/services/jobStore.js');

/** 直接写事件行，便于构造“很久以前”的心跳。 */
function seed(jobId, { owner = 'owner-a', ageMs = 10_000, status = 'running' } = {}) {
  const at = new Date(Date.now() - ageMs).toISOString();
  let raw = JSON.stringify({ t: 'start', jobId, owner, at, target: 'http://t.test/?id=1' }) + '\n';
  if (status !== 'running') {
    raw += JSON.stringify({ t: 'finish', jobId, at, status }) + '\n';
  }
  appendFileSync(FILE, raw, 'utf8');
}

beforeEach(() => writeFileSync(FILE, '', 'utf8'));
after(() => rmSync(DIR, { recursive: true, force: true }));

test('[D356-3] 只把「本 owner + running + 心跳过期」挑出来', () => {
  assert.equal(currentOwner(), 'owner-a');
  seed('old-local', { ageMs: 10_000 });
  seed('fresh-local', { ageMs: 100 });
  seed('old-other', { owner: 'owner-b', ageMs: 10_000 });
  seed('old-finished', { ageMs: 10_000, status: 'completed' });

  const stale = listStaleJobs({ maxAgeMs: 1000 });
  assert.deepEqual(stale.map((j) => j.jobId), ['old-local']);
  assert.equal(getJob('old-local').status, 'running', '判定过期不能改状态');
});

test('[D356-3] maxAgeMs / now 都由调用方决定（便于测试与不同部署调阈值）', () => {
  seed('age-500', { ageMs: 500 });
  assert.deepEqual(listStaleJobs({ maxAgeMs: 1000 }).map((j) => j.jobId), []);
  assert.deepEqual(listStaleJobs({ maxAgeMs: 100 }).map((j) => j.jobId), ['age-500']);
  // 把“现在”往后拨 10 分钟，同一条也会过期
  assert.deepEqual(listStaleJobs({ maxAgeMs: 1000, now: Date.now() + 600_000 }).map((j) => j.jobId), ['age-500']);
});

test('[D356-3] 关闭开关时不做任何读取（测试/CLI 场景零副作用）', () => {
  seed('whatever', { ageMs: 10_000 });
  process.env.SQLI_JOB_STORE = '0';
  try {
    assert.deepEqual(listStaleJobs({ maxAgeMs: 1 }), []);
  } finally {
    process.env.SQLI_JOB_STORE = '1';
  }
});
