// ============================================================================
// jobStore.multiprocess.test.js —— [D356-4] 真·两个 Node 进程抢同一份账本
//
// 单元测试只能证明同一进程内两个调用串行；这里 fork 两个真实子进程，同时 claim：
//   · 同一个 jobId 只能有一个成功（多 Worker 不重复执行同一任务）；
//   · maxConcurrent=1 时不同 jobId 也只能有一个成功（全局额度）。
// ============================================================================
import { test, beforeEach, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { appendFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const DIR = mkdtempSync(join(tmpdir(), 'sqli-jobs-mp-'));
const FILE = join(DIR, 'jobs.jsonl');
const CHILD = fileURLToPath(new URL('./fixtures/claimChild.mjs', import.meta.url));
const FINISH_CHILD = fileURLToPath(new URL('./fixtures/finishChild.mjs', import.meta.url));

beforeEach(() => writeFileSync(FILE, '', 'utf8'));
after(() => rmSync(DIR, { recursive: true, force: true }));

/**
 * 启动一个 claim 子进程并等它退出。
 * @param {string} jobId
 * @param {number} max
 * @param {string} owner
 * @returns {Promise<{ok:boolean}>}
 */
function claimInChild(jobId, max, owner) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CHILD], {
      env: {
        ...process.env,
        SQLI_JOB_STORE: '1',
        SQLI_JOBS_FILE: FILE,
        SQLI_JOB_OWNER: owner,
        CLAIM_JOB_ID: jobId,
        CLAIM_MAX: String(max),
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let out = '';
    let err = '';
    child.stdout.on('data', (d) => { out += String(d); });
    child.stderr.on('data', (d) => { err += String(d); });
    child.on('error', reject);
    child.on('exit', (code) => {
      if (code !== 0) return reject(new Error(`claim child exit=${code}: ${err}`));
      try {
        resolve(JSON.parse(out.trim()));
      } catch (e) {
        reject(new Error(`claim child 输出不可解析：${out} / ${e.message}`));
      }
    });
  });
}

/**
 * 启动一个收尾子进程并等它退出。
 * @param {string} jobId
 * @param {string} owner
 * @returns {Promise<{ok:boolean}>}
 */
function finishInChild(jobId, owner) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [FINISH_CHILD], {
      env: {
        ...process.env,
        SQLI_JOB_STORE: '1',
        SQLI_JOBS_FILE: FILE,
        SQLI_JOB_OWNER: owner,
        FINISH_JOB_ID: jobId,
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let out = '';
    let err = '';
    child.stdout.on('data', (d) => { out += String(d); });
    child.stderr.on('data', (d) => { err += String(d); });
    child.on('error', reject);
    child.on('exit', (code) => {
      if (code !== 0) return reject(new Error(`finish child exit=${code}: ${err}`));
      try {
        resolve(JSON.parse(out.trim()));
      } catch (e) {
        reject(new Error(`finish child 输出不可解析：${out} / ${e.message}`));
      }
    });
  });
}

test('[D356-4] 两个真实进程同时认领同一个 jobId：恰好一个成功', async () => {
  const results = await Promise.all([
    claimInChild('same-job', 8, 'mp-a'),
    claimInChild('same-job', 8, 'mp-b'),
  ]);
  assert.equal(results.filter((r) => r.ok).length, 1, `只能有一个认领者：${JSON.stringify(results)}`);
});

test('[D356-4] 两个真实进程同时认领不同 jobId：maxConcurrent=1 时也只能一个成功', async () => {
  const results = await Promise.all([
    claimInChild('quota-a', 1, 'mp-a'),
    claimInChild('quota-b', 1, 'mp-b'),
  ]);
  assert.equal(results.filter((r) => r.ok).length, 1, `全局额度只能放行一个：${JSON.stringify(results)}`);
});

test('[D356-4] 两个真实进程同时收尾同一条过期租约：只有一条 finish 生效', async () => {
  const at = new Date(Date.now() - 10_000).toISOString();
  appendFileSync(FILE, JSON.stringify({
    t: 'start', jobId: 'expired-race', owner: 'seed-owner', at,
    target: 'http://t.test/', leaseUntil: new Date(Date.now() - 1000).toISOString(),
  }) + '\n', 'utf8');

  const results = await Promise.all([
    finishInChild('expired-race', 'mp-a'),
    finishInChild('expired-race', 'mp-b'),
  ]);
  assert.equal(results.filter((r) => r.ok).length, 1, `只能有一个回收器写成功：${JSON.stringify(results)}`);
  const rows = readFileSync(FILE, 'utf8').trim().split('\n').filter(Boolean).map((l) => JSON.parse(l));
  assert.equal(rows.filter((r) => r.t === 'finish' && r.jobId === 'expired-race').length, 1);
});
