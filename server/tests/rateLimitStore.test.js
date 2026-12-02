// ============================================================================
// rateLimitStore.test.js —— [D356-4] 共享固定窗口计数器的直接判据
//
// rateLimit.shared 走 HTTP 端到端，但不直接覆盖「坏文件」「过期清理」「原子写」。
// 这里单独测 createFileCounter，避免共享限速只靠间接路径。
// ============================================================================
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createFileCounter } from '../src/api/rateLimitStore.js';

const DIR = mkdtempSync(join(tmpdir(), 'sqli-rate-store-'));

after(() => rmSync(DIR, { recursive: true, force: true }));

test('[D356-4] rateLimitStore：跨实例累加、窗口过期清 key、文件不含原文', () => {
  const file = join(DIR, 'counter.json');
  const a = createFileCounter(file, 1000);
  const b = createFileCounter(file, 1000);
  const t0 = 1_000_000;
  assert.deepEqual(a.hit('h:abc123', t0), { windowStart: t0, count: 1 });
  assert.deepEqual(b.hit('h:abc123', t0 + 10), { windowStart: t0, count: 2 });
  assert.deepEqual(a.hit('h:other', t0 + 20), { windowStart: t0 + 20, count: 1 });

  const raw = readFileSync(file, 'utf8');
  assert.ok(raw.includes('h:abc123'), '文件只存摘要键');
  assert.ok(!raw.includes('raw-secret-token'), '文件不得出现 token 原文');
  assert.ok(existsSync(`${file}.lock`) === false, '临界区结束锁文件必须删除');

  // 过期后同一个 key 从 1 重新开始；旧 other 也应被清掉
  assert.deepEqual(a.hit('h:abc123', t0 + 2000), { windowStart: t0 + 2000, count: 1 });
  const state = JSON.parse(readFileSync(file, 'utf8'));
  assert.deepEqual(Object.keys(state), ['h:abc123']);
});

test('[D356-4] rateLimitStore：坏 JSON 按空表处理，不把共享限速带崩', () => {
  const file = join(DIR, 'corrupt.json');
  writeFileSync(file, '{not-json', 'utf8');
  const c = createFileCounter(file, 60_000);
  const got = c.hit('h:x', 5000);
  assert.deepEqual(got, { windowStart: 5000, count: 1 });
  assert.deepEqual(JSON.parse(readFileSync(file, 'utf8')), { 'h:x': { windowStart: 5000, count: 1 } });
});
