// ============================================================================
// rateLimit.multiprocess.test.js —— [D356-4] 真实子进程同时打同一个共享窗口
//
// 同进程的两个 limiter 实例不能证明 `wx` 文件锁跨进程有效。这里 spawn 三个独立 Node
// 进程，每个只加载一次 rateLimit.js，同一 key、max=2，必须恰好 2 个 200、1 个 429。
// ============================================================================
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const CHILD = fileURLToPath(new URL('./fixtures/rateHitChild.mjs', import.meta.url));
const DIR = mkdtempSync(join(tmpdir(), 'sqli-rate-mp-'));
const FILE = join(DIR, 'rate-limit.json');

after(() => rmSync(DIR, { recursive: true, force: true }));

/** @param {string} file @returns {Promise<{status:number, degraded:boolean}>} */
function runChild(file) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CHILD], {
      env: { ...process.env, RATE_FILE: file, SQLI_JOB_STORE: '0' },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let out = '';
    let err = '';
    child.stdout.on('data', (d) => { out += d; });
    child.stderr.on('data', (d) => { err += d; });
    child.on('error', reject);
    child.on('close', (code) => {
      if (code !== 0) return reject(new Error(`子进程退出 ${code}: ${err}`));
      try {
        const last = out.trim().split('\n').pop();
        // [D363] 把 fail-open 暴露成结果的一部分：锁抢不到时 rateLimit.js 会回落进程内计数，
        // 这时「恰好一个 429 + 文件 count=3」必然不成立。以前只看到一句 not ok，
        // 分不清是锁实现坏了还是机器太忙 —— 现在红的时候直接告诉你是哪一类。
        const degraded = /回落进程内计数/.test(`${out}\n${err}`);
        resolve({ status: JSON.parse(last).status, degraded });
      } catch {
        reject(new Error(`子进程输出不是 JSON: ${out} / ${err}`));
      }
    });
  });
}

test('[D356-4] 三个真实进程共享同一窗口：max=2 恰好一个 429', async () => {
  const results = await Promise.all([runChild(FILE), runChild(FILE), runChild(FILE)]);
  assert.equal(
    results.filter((r) => r.degraded).length,
    0,
    `有子进程 fail-open 回落进程内计数（共享锁在超时内没抢到），本次数字不可信：${JSON.stringify(results)}`
  );
  const statuses = results.map((r) => r.status);
  assert.equal(statuses.filter((s) => s === 200).length, 2, `200 数不对：${statuses}`);
  assert.equal(statuses.filter((s) => s === 429).length, 1, `429 数不对：${statuses}`);

  const state = JSON.parse(readFileSync(FILE, 'utf8'));
  assert.equal(state['h:multiprocess'].count, 3, '三次命中都必须落进共享文件，不能各算各的');
});
