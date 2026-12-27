// ============================================================================
// jobStore.compact.test.js —— 任务账本压缩的保留规则
// ============================================================================
// 压缩必须满足：压缩后的日志重放出来，**保留下来的任务状态与原文完全一致**；
// 只允许丢两类东西：① 终态且超过保留期的任务；② 终态/运行中任务的中间心跳。
// 这里用一个小重放器（与 jobStore.readJobs 同语义）做等价校验，防止「压完状态变了」。
// ============================================================================
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { compactJobEvents } from '../src/services/jobLedgerCompact.js';

const DAY = 86400_000;
const now = Date.parse('2026-12-27T00:00:00.000Z');
const iso = (msAgo) => new Date(now - msAgo).toISOString();

/** @param {any[]} events @returns {Map<string,any>} */
function replay(events) {
  const jobs = new Map();
  for (const ev of events) {
    const prev = jobs.get(ev.jobId);
    if (ev.t === 'start') {
      jobs.set(ev.jobId, { status: 'running', target: ev.target ?? null, endedAt: null, error: null, keyHash: ev.keyHash ?? null, beats: 1 });
    } else if (ev.t === 'beat' && prev) prev.beats += 1;
    else if (ev.t === 'finish' && prev) {
      prev.status = ev.status || 'interrupted';
      prev.endedAt = ev.at;
    }
  }
  return jobs;
}

const events = [
  { t: 'start', jobId: 'old', at: iso(30 * DAY), target: 'http://a/' },
  { t: 'finish', jobId: 'old', at: iso(29 * DAY), status: 'completed' },
  { t: 'start', jobId: 'fresh', at: iso(2 * DAY), target: 'http://b/', keyHash: 'h1' },
  { t: 'beat', jobId: 'fresh', at: iso(2 * DAY - 1000) },
  { t: 'beat', jobId: 'fresh', at: iso(2 * DAY - 2000) },
  { t: 'finish', jobId: 'fresh', at: iso(2 * DAY - 3000), status: 'completed' },
  { t: 'start', jobId: 'run', at: iso(60_000), target: 'http://c/' },
  { t: 'beat', jobId: 'run', at: iso(50_000) },
  { t: 'beat', jobId: 'run', at: iso(40_000) },
  { t: 'beat', jobId: 'run', at: iso(30_000) },
];
const raw = `${events.map((e) => JSON.stringify(e)).join('\n')}\n`;

test('★终态过期任务整段丢弃，保留期内的与运行中的任务留下', () => {
  const { text, stats } = compactJobEvents(raw, { now, terminalMaxAgeMs: 7 * DAY });
  const lines = text.trim().split('\n').map((l) => JSON.parse(l));
  assert.equal(stats.jobsDropped, 1);
  assert.equal(stats.jobsKept, 2);
  assert.ok(!lines.some((e) => e.jobId === 'old'), '过期任务不该留下任何行');
  assert.ok(lines.some((e) => e.jobId === 'fresh' && e.keyHash === 'h1'), '幂等键哈希必须保留');
  assert.ok(lines.some((e) => e.jobId === 'run' && e.t === 'start'));
});

test('★心跳压到最后一拍，重放后的任务状态与原文一致（除被丢弃的过期任务）', () => {
  const { text, stats } = compactJobEvents(raw, { now, terminalMaxAgeMs: 7 * DAY });
  assert.equal(stats.beatsRemoved, 3, 'fresh 2 拍留 1（去 1）+ run 3 拍留 1（去 2）');
  const before = replay(events);
  const after = replay(text.trim().split('\n').map((l) => JSON.parse(l)));
  assert.equal(after.has('old'), false);
  for (const id of ['fresh', 'run']) {
    const a = before.get(id);
    const b = after.get(id);
    for (const k of ['status', 'target', 'endedAt', 'error', 'keyHash']) {
      assert.deepEqual(b[k], a[k], `${id}.${k} 应与原文重放一致`);
    }
  }
});

test('半截行/坏 JSON 丢弃并计数，未知事件类型原样保留', () => {
  const dirty = `${raw}{"t":"start","jobId":"cut"\n{"t":"mystery","jobId":"run","at":"${iso(30_000)}"}\n`;
  const { text, stats } = compactJobEvents(dirty, { now, terminalMaxAgeMs: 7 * DAY });
  assert.equal(stats.badLines, 1);
  assert.ok(text.includes('"mystery"'), '未知类型要留给重放侧忽略，不在压缩期丢');
});

test('--max-age-days=0：所有已终态任务都清掉（含刚结束的），运行中不动', () => {
  const { text, stats } = compactJobEvents(raw, { now, terminalMaxAgeMs: 0 });
  assert.equal(stats.jobsDropped, 2);
  const lines = text.trim().split('\n').map((l) => JSON.parse(l));
  assert.ok(lines.every((e) => e.jobId === 'run'));
});
