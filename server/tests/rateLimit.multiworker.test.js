// ============================================================================
// rateLimit.multiworker.test.js —— [D356-4] SQLI_MULTI_WORKER=1 的共享限速接线
//
// 直接测 createRateLimiter({file}) 能证明文件计数本身（rateLimit.shared.test.js）；
// 这里钉住「环境开关真的把 scanStartLimiter 切到共享文件」，避免开关写了没接线。
// ============================================================================
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const DIR = mkdtempSync(join(tmpdir(), 'sqli-rate-mw-'));
process.env.SQLI_JOB_STORE = '1';
process.env.SQLI_JOBS_FILE = join(DIR, 'jobs.jsonl');
process.env.SQLI_MULTI_WORKER = '1';
process.env.RATE_LIMIT_SCAN_MAX = '2';

const { scanStartLimiter } = await import('../src/api/rateLimit.js');

after(() => {
  delete process.env.SQLI_MULTI_WORKER;
  delete process.env.RATE_LIMIT_SCAN_MAX;
  delete process.env.SQLI_JOB_STORE;
  delete process.env.SQLI_JOBS_FILE;
  rmSync(DIR, { recursive: true, force: true });
});

/**
 * @param {string} token
 * @returns {{status:number, body:any}}
 */
function hit(token) {
  const res = {
    headers: {},
    statusCode: 200,
    body: null,
    setHeader(k, v) { this.headers[k] = v; },
    status(n) { this.statusCode = n; return this; },
    json(b) { this.body = b; return this; },
  };
  let nextCalled = false;
  scanStartLimiter(
    { method: 'POST', ip: '127.0.0.1', headers: { 'x-api-token': token }, originalUrl: '/api/scan/start' },
    res,
    () => { nextCalled = true; },
  );
  return { status: nextCalled ? 200 : res.statusCode, body: res.body, headers: res.headers };
}

test('[D356-4] SQLI_MULTI_WORKER=1：scanStartLimiter 落共享文件，第 3 次同 token 429', () => {
  assert.equal(hit('token-a').status, 200);
  assert.equal(hit('token-a').status, 200);
  const third = hit('token-a');
  assert.equal(third.status, 429);
  assert.equal(third.headers['RateLimit-Remaining'], '0');

  const file = join(DIR, 'rate-limit.json');
  assert.ok(existsSync(file), '共享模式必须在账本目录落 rate-limit.json');
  const raw = readFileSync(file, 'utf8');
  assert.ok(!raw.includes('token-a'), '共享文件不得出现 token 原文');
  assert.ok(raw.includes('h:'), '共享文件应存 token 摘要键');
});

test('[D356-4] 共享窗口仍按 token 隔离：另一个 token 不被前一个的计数拖累', () => {
  assert.equal(hit('token-b').status, 200);
  assert.equal(hit('token-b').status, 200);
  assert.equal(hit('token-b').status, 429);
});
