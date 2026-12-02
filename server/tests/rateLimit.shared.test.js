// ============================================================================
// rateLimit.shared.test.js —— [D356-4] 多进程共享固定窗口
//
// 两个 limiter 实例指向同一文件，模拟两个 API 进程：同一 token 的计数必须累加，
// 不能各自从 1 开始把配额放大成 2×。
// ============================================================================
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createRateLimiter } from '../src/api/rateLimit.js';
import { listenAppSafe } from './support/listenSafe.js';

const DIR = mkdtempSync(join(tmpdir(), 'sqli-rate-shared-'));
const FILE = join(DIR, 'rate-limit.json');

after(() => rmSync(DIR, { recursive: true, force: true }));

const call = (base, path, token) =>
  fetch(`${base}${path}`, { method: 'POST', headers: token ? { 'x-api-token': token } : {} });

test('[D356-4] 两个 limiter 实例共享同一文件：同一 token 的额度不被放大', async () => {
  const a = createRateLimiter({ windowMs: 60_000, max: 2, name: 'shared-a', file: FILE });
  const b = createRateLimiter({ windowMs: 60_000, max: 2, name: 'shared-b', file: FILE });
  const app = express();
  app.post('/a', a, (_req, res) => res.json({ ok: true }));
  app.post('/b', b, (_req, res) => res.json({ ok: true }));
  const server = await listenAppSafe(app);
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    assert.equal((await call(base, '/a', 'secret-token')).status, 200);
    assert.equal((await call(base, '/b', 'secret-token')).status, 200, '第二个实例必须看到第一个实例的计数');
    const third = await call(base, '/a', 'secret-token');
    assert.equal(third.status, 429, '共享窗口下第 3 次必须 429');
    assert.equal(third.headers.get('ratelimit-remaining'), '0');
    assert.equal((await call(base, '/a', 'other-token')).status, 200, '不同 token 仍独立计额');

    const raw = readFileSync(FILE, 'utf8');
    assert.ok(!raw.includes('secret-token'), '共享文件只能存 token 摘要，不能存原文');
  } finally {
    await new Promise((r) => server.close(r));
  }
});

test('[D356-4] 共享文件不可写：回落到进程内计数，限流语义不丢', async () => {
  const blocker = join(DIR, 'blocker-file');
  writeFileSync(blocker, 'not-a-directory', 'utf8');
  const limiter = createRateLimiter({ windowMs: 60_000, max: 2, name: 'shared-fallback', file: join(blocker, 'rl.json') });
  const app = express();
  app.post('/x', limiter, (_req, res) => res.json({ ok: true }));
  const server = await listenAppSafe(app);
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    assert.equal((await call(base, '/x', 't')).status, 200);
    assert.equal((await call(base, '/x', 't')).status, 200);
    const third = await call(base, '/x', 't');
    assert.equal(third.status, 429, '文件锁失败不能把限流变成无限放行');
    assert.equal(third.headers.get('ratelimit-remaining'), '0');
  } finally {
    await new Promise((r) => server.close(r));
  }
});

test('[D356-4] 共享窗口翻新后重置计数', async () => {
  const limiter = createRateLimiter({ windowMs: 80, max: 1, name: 'shared-reset', file: join(DIR, 'reset.json') });
  const app = express();
  app.post('/x', limiter, (_req, res) => res.json({ ok: true }));
  const server = await listenAppSafe(app);
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    assert.equal((await call(base, '/x', 't')).status, 200);
    assert.equal((await call(base, '/x', 't')).status, 429);
    await new Promise((r) => setTimeout(r, 110));
    assert.equal((await call(base, '/x', 't')).status, 200, '新窗口必须重新放行');
  } finally {
    await new Promise((r) => server.close(r));
  }
});
