// ============================================================================
// jobStore.test.js —— [D356] 任务账本 + 崩溃收尾
//
// 交接文档 D356 的两条验收在这里落地：
//   · **API 重启后任务可查询**：账本是 append-only 文件，换一个 owner（新进程）重放即可读；
//   · **Worker 崩溃不会永久 running**：没有 finish 的 running 任务在启动 sweep 时变 interrupted。
// ============================================================================
import { test, beforeEach, after } from 'node:test';
import assert from 'node:assert/strict';
import { appendFileSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  recordJobStart, recordJobBeat, recordJobFinish, sweepOrphanJobs,
  getJob, listJobs, currentOwner, _setOwnerForTest,
} from '../src/services/jobStore.js';

const DIR = mkdtempSync(join(tmpdir(), 'sqli-jobs-'));
process.env.SQLI_JOBS_FILE = join(DIR, 'jobs.jsonl');
after(() => rmSync(DIR, { recursive: true, force: true }));

const storeFile = () => process.env.SQLI_JOBS_FILE;
const lines = () => (readFileSync(storeFile(), 'utf8').trim().split('\n'));

beforeEach(() => {
  try { rmSync(storeFile(), { force: true }); } catch { /* ignore */ }
  process.env.SQLI_JOB_STORE = '1';
  _setOwnerForTest('owner-A');
});

test('[D356] 生命周期：start → beat → finish 全落账，状态与时间可读', () => {
  recordJobStart({ jobId: 'j1', target: 'http://user:pass@shop.example.com/item?id=1' });
  let job = getJob('j1');
  assert.equal(job.status, 'running');
  assert.equal(job.owner, 'owner-A');
  assert.equal(job.target, 'http://shop.example.com/item', '目标必须剥掉 userinfo 与 query');

  recordJobBeat('j1');
  job = getJob('j1');
  assert.ok(job.heartbeatAt >= job.startedAt, '心跳时间必须前进');

  recordJobFinish({ jobId: 'j1', status: 'completed' });
  job = getJob('j1');
  assert.equal(job.status, 'completed');
  assert.ok(job.endedAt, '终结时间必须写入');
  assert.equal(job.error, null);
});

test('[D356] 崩溃收尾：没有 finish 的 running 任务，换 owner 后被标成 interrupted', () => {
  recordJobStart({ jobId: 'crashed', target: 'http://a.example.com/x' });
  recordJobBeat('crashed');
  assert.equal(getJob('crashed').status, 'running');

  // 模拟进程重启：新 owner
  _setOwnerForTest('owner-B');
  const swept = sweepOrphanJobs();
  assert.deepEqual(swept, ['crashed']);

  const job = getJob('crashed');
  assert.equal(job.status, 'interrupted', '崩溃任务不能永久停在 running');
  assert.equal(job.error, 'owner-gone');
});

test('[D356] 重启后可查：新 owner 不动自己的任务，也仍能读到上一个进程的历史', () => {
  recordJobStart({ jobId: 'old-1', target: 'http://a.example.com/x' });
  recordJobFinish({ jobId: 'old-1', status: 'completed' });

  _setOwnerForTest('owner-B');
  recordJobStart({ jobId: 'new-1', target: 'http://b.example.com/y' });

  assert.deepEqual(sweepOrphanJobs(), [], '本 owner 的 running 任务不得被误收尾');
  assert.equal(getJob('new-1').status, 'running');

  const jobs = listJobs({ limit: 10 });
  assert.equal(jobs.length, 2, '重启前的任务仍可查询（账本在盘上）');
  const old = jobs.find((j) => j.jobId === 'old-1');
  assert.equal(old.status, 'completed');
  assert.equal(old.owner, 'owner-A', 'owner 记录了是哪个进程跑的');
});

test('[D356] append-only：每次操作只追加一行，不重写历史', () => {
  recordJobStart({ jobId: 'j2', target: null });
  recordJobBeat('j2');
  recordJobBeat('j2');
  recordJobFinish({ jobId: 'j2', status: 'error', error: 'boom' });
  const rows = lines();
  assert.equal(rows.length, 4, 'start + 2 beat + finish');
  assert.equal(JSON.parse(rows[0]).t, 'start');
  assert.equal(JSON.parse(rows.at(-1)).status, 'error');
  assert.equal(JSON.parse(rows.at(-1)).error, 'boom');
});

test('[D356] 容错：崩溃留下的半行/坏行跳过，其余任务照常可读', () => {
  recordJobStart({ jobId: 'j3', target: null });
  appendFileSync(storeFile(), '{"t":"start","jobId":"broken', 'utf8');
  appendFileSync(storeFile(), '\nnot-json\n', 'utf8');
  assert.equal(getJob('j3').status, 'running', '坏行不能把整份账本判损坏');
});

test('[D356] 开关：SQLI_JOB_STORE=0 时全部 no-op（测试/精简部署）', () => {
  process.env.SQLI_JOB_STORE = '0';
  recordJobStart({ jobId: 'off', target: null });
  assert.equal(getJob('off'), null);
  assert.deepEqual(listJobs(), []);
  assert.deepEqual(sweepOrphanJobs(), []);
});

test('[D356] currentOwner 每次进程启动不同（bootId 含 pid+时间+随机）', () => {
  _setOwnerForTest(null);
  const a = currentOwner();
  assert.equal(a, currentOwner(), '同一个进程内保持稳定');
  assert.match(a, /^\d+-[a-z0-9]+-[a-z0-9]+$/);
});
