// ============================================================================
// jobStore.idempotencyKey.test.js —— [D357] 幂等键接进 D356 任务账本
//
// 判据目标（不是「函数能跑」）：
//   ① 同键第二次认领必须拿回已有 jobId，不能再建一个任务；
//   ② 同键换目标显式拒绝（换键才允许换目标）；
//   ③ 旧任务结束后可用 rebind 回收，但「还在跑」的任务绝不允许被抢；
//   ④ 账本里只出现哈希，不出现原始键；
//   ⑤ MCP 工具层接上 jobStore 后：同键两次 run_scan 只 start 一次，且不再写 claim 文件。
// ============================================================================
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  claimJobWithKey,
  findJobByKeyHash,
  hashIdempotencyKey,
  recordJobFinish,
  ledgerFile,
} from '../src/services/jobStore.js';
import { buildToolDispatch, createToolContext } from '../src/mcp/tools.js';

const KEY = 'jobstore-key-1';
const URL_A = 'http://example.invalid/a?id=1';
const URL_B = 'http://example.invalid/b?id=1';

/** 每个用例一个独立账本目录；jobStore 每次调用现读 env，所以直接改环境变量即可。 */
function withLedger(t) {
  const dir = mkdtempSync(join(tmpdir(), 'sqli-jobstore-'));
  const prev = process.env.SQLI_LEDGER_DIR;
  process.env.SQLI_LEDGER_DIR = dir;
  process.env.SQLI_JOB_STORE = '1';
  t.after(() => {
    rmSync(dir, { recursive: true, force: true });
    if (prev === undefined) delete process.env.SQLI_LEDGER_DIR;
    else process.env.SQLI_LEDGER_DIR = prev;
    delete process.env.SQLI_JOB_STORE;
  });
  return dir;
}

test('[D357] 同键第二次认领拿回已有 jobId，不新建任务', (t) => {
  withLedger(t);
  const keyHash = hashIdempotencyKey(KEY);
  const first = claimJobWithKey({ jobId: 'job-1', target: URL_A, keyHash });
  assert.equal(first.ok, true);

  const second = claimJobWithKey({ jobId: 'job-2', target: URL_A, keyHash });
  assert.equal(second.ok, false);
  assert.equal(second.reason, 'key-bound');
  assert.equal(second.existingJobId, 'job-1');
  assert.equal(findJobByKeyHash(keyHash)?.jobId, 'job-1');
});

test('[D357] 同键换目标显式拒绝（换键才能换目标）', (t) => {
  withLedger(t);
  const keyHash = hashIdempotencyKey(KEY);
  assert.equal(claimJobWithKey({ jobId: 'job-1', target: URL_A, keyHash }).ok, true);
  const other = claimJobWithKey({ jobId: 'job-2', target: URL_B, keyHash });
  assert.equal(other.ok, false);
  assert.equal(other.reason, 'key-target-mismatch');
  assert.equal(other.existingJobId, 'job-1');
});

test('[D357] 旧任务仍在跑：rebind 也不许抢', (t) => {
  withLedger(t);
  const keyHash = hashIdempotencyKey(KEY);
  claimJobWithKey({ jobId: 'job-1', target: URL_A, keyHash });
  const r = claimJobWithKey({ jobId: 'job-2', target: URL_A, keyHash, rebind: true });
  assert.equal(r.ok, false, '归属进程还活着时不能回收它的键');
  assert.equal(r.existingJobId, 'job-1');
});

test('[D357] 旧任务已结束：rebind 可回收，键改绑新任务', (t) => {
  withLedger(t);
  const keyHash = hashIdempotencyKey(KEY);
  // 两条 start 用**同一个 now** 写：强制 startedAt 完全相同，复现 CI 上的同毫秒场景
  // （曾经因为 findBoundByKey 用 `>` 比较，同毫秒时会一直指回旧 jobId）
  const T = Date.parse('2026-01-01T00:00:00.000Z');
  claimJobWithKey({ jobId: 'job-1', target: URL_A, keyHash, now: T });
  recordJobFinish({ jobId: 'job-1', status: 'error', error: 'start-failed' });
  const r = claimJobWithKey({ jobId: 'job-2', target: URL_A, keyHash, rebind: true, now: T });
  assert.equal(r.ok, true);
  assert.equal(findJobByKeyHash(keyHash)?.jobId, 'job-2', '同毫秒时必须取后插入的那条');
});

test('[D357] 账本里只有哈希，没有原始键与查询串', (t) => {
  const dir = withLedger(t);
  const keyHash = hashIdempotencyKey(KEY);
  claimJobWithKey({ jobId: 'job-1', target: URL_A, keyHash });
  const raw = readFileSync(ledgerFile ? ledgerFile('jobs.jsonl') : join(dir, 'jobs.jsonl'), 'utf8');
  assert.ok(!raw.includes(KEY), '原始幂等键不得落盘');
  assert.ok(!raw.includes('id=1'), '目标查询串不得落盘');
  assert.match(raw, /"keyHash":"[a-f0-9]{64}"/);
});

test('[D357] 工具层：接上 jobStore 后同键两次 run_scan 只 start 一次，且不写 claim 文件', async (t) => {
  const dir = withLedger(t);
  let starts = 0;
  const ctx = createToolContext({
    // 真引擎会原样返回传进去的 scanId，且 status(scanId) 能回答「还在册」——fake 照同一契约来
    scanManager: {
      start: async (_input, opts = {}) => { starts += 1; return opts.scanId || 'job-from-store'; },
      status: (id) => ({ scanId: id, status: 'running' }),
    },
    jobStore: true,
    // 故意给一个一调用就炸的 claim store：证明 jobStore 路径下根本不会走它
    idempotencyStore: { run: () => { throw new Error('不该走 claim 文件链路'); } },
  });
  const dispatch = buildToolDispatch(ctx);
  const args = { url: URL_A, idempotencyKey: KEY, config: { maxDepth: 0 } };
  const first = JSON.parse((await dispatch.callTool('run_scan', args)).content[0].text);
  const second = JSON.parse((await dispatch.callTool('run_scan', args)).content[0].text);
  assert.equal(starts, 1);
  assert.equal(first.reused, false);
  assert.equal(second.reused, true);
  assert.equal(first.scanId, second.scanId);
  // claim 文件那条链路完全没被创建（目录其实由 idempotencyStore 的注入实现决定，这里只断言没被调用）
  assert.equal(existsSync(join(dir, 'mcp-idempotency')), false);
});