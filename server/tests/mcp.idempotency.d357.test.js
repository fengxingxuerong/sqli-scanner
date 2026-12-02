// ============================================================================
// mcp.idempotency.d357.test.js —— [D357] 跨进程/重启级幂等
//
// 重点不是“同进程 Map 还能用”，而是：
//   ① 换一个 store 实例（模拟 MCP 重启）仍拿回同一 scanId；
//   ② 两个实例并发同键只真正 start 一次（文件锁串行化）；
//   ③ 落盘只有哈希，不出现原始键/目标 URL；
//   ④ 同键换目标仍显式拒绝，不静默复用旧目标结果。
// ============================================================================
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createMcpIdempotencyStore } from '../src/mcp/mcpIdempotency.js';
import { buildToolDispatch, createToolContext } from '../src/mcp/tools.js';
import { ErrorCode } from '../src/core/errors.js';

const parse = (result) => JSON.parse(result.content[0].text);

function tempStore(t) {
  const dir = mkdtempSync(join(tmpdir(), 'sqli-mcp-idem-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return { dir, store: createMcpIdempotencyStore({ dir, timeoutMs: 2000, staleMs: 5000 }) };
}

function manager(start = async () => 'scan-1') {
  return { start };
}

const CHILD = fileURLToPath(new URL('./fixtures/idempotencyChild.mjs', import.meta.url));

function runChild(dir, key, target) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CHILD, dir, key, target], {
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (c) => (stdout += c));
    child.stderr.on('data', (c) => (stderr += c));
    child.on('error', reject);
    child.on('exit', (code) => {
      if (code !== 0) return reject(new Error(`child exit ${code}: ${stderr}`));
      try {
        resolve(JSON.parse(stdout));
      } catch (e) {
        reject(new Error(`child stdout 不是 JSON：${stdout}`));
      }
    });
  });
}

test('[D357] 幂等记录跨实例复用它，不把原始键/目标写进文件', async (t) => {
  const { dir, store } = tempStore(t);
  let starts = 0;
  const target = 'GET http://example.invalid/item?id=1&token=super-secret';
  const first = await store.run('retry-secret-key', target, async () => {
    starts += 1;
    return 'scan-persist-1';
  });
  const restarted = createMcpIdempotencyStore({ dir, timeoutMs: 2000, staleMs: 5000 });
  const second = await restarted.run('retry-secret-key', target, async () => {
    starts += 1;
    return 'scan-should-not-start';
  });
  assert.equal(starts, 1);
  assert.equal(first.reused, false);
  assert.equal(second.reused, true);
  assert.equal(second.scanId, 'scan-persist-1');

  const files = readdirSync(dir).filter((f) => f.endsWith('.json'));
  assert.equal(files.length, 1);
  const text = readFileSync(join(dir, files[0]), 'utf8');
  assert.ok(!text.includes('retry-secret-key'), '原始幂等键不得落盘');
  assert.ok(!text.includes('super-secret'), '目标查询串不得落盘');
  assert.ok(!text.includes('example.invalid'), '目标主机不得落盘');
  assert.match(text, /"keyHash":"[a-f0-9]{64}"/);
});

test('[D357] 同键换目标显式拒绝，且不会启动第二次', async (t) => {
  const { store } = tempStore(t);
  let starts = 0;
  await store.run('bound-key', 'GET http://example.invalid/a?id=1', async () => {
    starts += 1;
    return 'scan-bound';
  });
  await assert.rejects(
    () => store.run('bound-key', 'GET http://example.invalid/b?id=1', async () => {
      starts += 1;
      return 'scan-wrong-target';
    }),
    (e) => e.code === ErrorCode.INVALID_PARAM,
  );
  assert.equal(starts, 1);
});

test('[D357] 两个 store 实例并发同键：只 start 一次，另一路读回同一 scanId', async (t) => {
  const { dir, store } = tempStore(t);
  const other = createMcpIdempotencyStore({ dir, timeoutMs: 3000, staleMs: 5000 });
  let starts = 0;
  const target = 'GET http://example.invalid/concurrent?id=1';
  const start = async () => {
    starts += 1;
    await new Promise((resolve) => setTimeout(resolve, 25));
    return 'scan-concurrent';
  };
  const [a, b] = await Promise.all([
    store.run('race-key', target, start),
    other.run('race-key', target, start),
  ]);
  assert.equal(starts, 1);
  assert.equal(a.scanId, 'scan-concurrent');
  assert.equal(b.scanId, 'scan-concurrent');
  assert.equal([a.reused, b.reused].filter(Boolean).length, 1);
});

test('[D357] 两个真实 node 进程同键并发：文件锁只放一个 start', async (t) => {
  const { dir } = tempStore(t);
  const target = 'GET http://example.invalid/os-process?id=1';
  const [a, b] = await Promise.all([
    runChild(dir, 'os-process-key', target),
    runChild(dir, 'os-process-key', target),
  ]);
  assert.equal(a.started + b.started, 1, '两个进程合计只能 start 一次');
  assert.equal(a.scanId, b.scanId);
  assert.equal([a.reused, b.reused].filter(Boolean).length, 1);
});

test('[D357] 工具层跨 context 重启仍复用同一 scanId', async (t) => {
  const { dir } = tempStore(t);
  const store = createMcpIdempotencyStore({ dir, timeoutMs: 2000, staleMs: 5000 });
  let starts = 0;
  const args = { url: 'http://example.invalid/item?id=1', idempotencyKey: 'tool-restart-key' };
  const firstDispatch = buildToolDispatch(
    createToolContext({
      scanManager: manager(async () => {
        starts += 1;
        return 'scan-tool-1';
      }),
      idempotencyStore: store,
    }),
  );
  const first = parse(await firstDispatch.callTool('run_scan', args));

  const restartedDispatch = buildToolDispatch(
    createToolContext({
      scanManager: manager(async () => {
        starts += 1;
        return 'scan-tool-2';
      }),
      idempotencyStore: store,
    }),
  );
  const second = parse(await restartedDispatch.callTool('run_scan', args));
  assert.equal(starts, 1);
  assert.equal(second.reused, true);
  assert.equal(second.scanId, first.scanId);
});
