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
import { mkdtempSync, readdirSync, readFileSync, rmSync, existsSync, writeFileSync, mkdirSync } from 'node:fs';
import { createHash } from 'node:crypto';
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

// ── [2026-12-25] 两阶段记录：关掉「start 完、记录未落盘」的崩溃窗口 ────────────
const hash = (s) => createHash('sha256').update(s).digest('hex');
const claimPath = (dir, key) => join(dir, `${hash(key)}.json`);

/** 手工造一条停在 claim 状态的记录（模拟上一个进程崩在这一步）。 */
function writeClaim(dir, key, target, { pid, ageSec }) {
  mkdirSync(dir, { recursive: true });
  writeFileSync(claimPath(dir, key), JSON.stringify({
    version: 2,
    keyHash: hash(key),
    targetHash: hash(target),
    state: 'starting',
    pid,
    startedAt: new Date(Date.now() - ageSec * 1000).toISOString(),
  }), 'utf8');
}

test('[D357] start 抛错后不留 claim：同一个键可以立刻重来', async (t) => {
  const { dir, store } = tempStore(t);
  const target = 'GET http://example.invalid/boom?id=1';
  await assert.rejects(
    () => store.run('boom-key', target, async () => { throw new Error('engine down'); }),
    /engine down/,
  );
  assert.equal(existsSync(claimPath(dir, 'boom-key')), false, '失败的那次不该留 claim 挡住重试');
  const retry = await store.run('boom-key', target, async () => 'scan-after-boom');
  assert.equal(retry.reused, false);
  assert.equal(retry.scanId, 'scan-after-boom');
});

test('[D357] 归属进程还活着且未过期 ⇒ ENGINE_BUSY(retryable)，不再开第二次', async (t) => {
  const { dir, store } = tempStore(t);
  const target = 'GET http://example.invalid/busy?id=1';
  writeClaim(dir, 'busy-key', target, { pid: process.pid, ageSec: 3 });
  let starts = 0;
  await assert.rejects(
    () => store.run('busy-key', target, async () => { starts += 1; return 'scan-should-not'; }),
    (e) => e.code === ErrorCode.ENGINE_BUSY && e.retryable === true && /同一个键/.test(e.message),
  );
  assert.equal(starts, 0, '等一等，而不是换键重扫');
});

test('[D357] 进程已死 + 台账认领命中 ⇒ 复用那次扫描，不重启', async (t) => {
  const { dir, store } = tempStore(t);
  const target = 'GET http://example.invalid/crash?id=1';
  writeClaim(dir, 'crash-key', target, { pid: 999999, ageSec: 60 });
  let starts = 0;
  let adoptSince = null;
  const first = await store.run('crash-key', target, async () => { starts += 1; return 'scan-should-not'; }, {
    adopt: async (since) => { adoptSince = since; return 'scan-adopted'; },
  });
  assert.equal(starts, 0);
  assert.equal(first.scanId, 'scan-adopted');
  assert.equal(first.reused, true);
  assert.equal(first.adopted, true);
  assert.ok(adoptSince, '必须把 claim 的 startedAt 交给认领方');

  const again = await store.run('crash-key', target, async () => { starts += 1; return 'nope'; });
  assert.equal(again.scanId, 'scan-adopted', '认领后要补成 ready，后续直接命中');
  assert.equal(starts, 0);
});

test('[D357] 进程已死但认领不到 ⇒ 才允许重新 start 并覆盖 claim', async (t) => {
  const { dir, store } = tempStore(t);
  const target = 'GET http://example.invalid/gone?id=1';
  writeClaim(dir, 'gone-key', target, { pid: 999999, ageSec: 60 });
  let starts = 0;
  const r = await store.run('gone-key', target, async () => { starts += 1; return 'scan-new'; }, {
    adopt: async () => null,
  });
  assert.equal(starts, 1);
  assert.equal(r.reused, false);
  assert.equal(r.scanId, 'scan-new');
  const text = readFileSync(claimPath(dir, 'gone-key'), 'utf8');
  assert.match(text, /"state":"ready"/);
});

test('[D357] 工具层：崩溃 claim 会被台账认领，不再把同一目标重扫', async (t) => {
  const { dir } = tempStore(t);
  const ledgerDir = mkdtempSync(join(tmpdir(), 'sqli-ledger-adopt-'));
  const prevLedger = process.env.SQLI_LEDGER_DIR;
  process.env.SQLI_LEDGER_DIR = ledgerDir;
  t.after(() => {
    rmSync(ledgerDir, { recursive: true, force: true });
    if (prevLedger === undefined) delete process.env.SQLI_LEDGER_DIR;
    else process.env.SQLI_LEDGER_DIR = prevLedger;
  });

  const url = 'http://example.invalid/adopt?id=1';
  const startedAt = new Date(Date.now() - 30_000).toISOString();
  mkdirSync(ledgerDir, { recursive: true });
  writeFileSync(join(ledgerDir, 'index.jsonl'),
    `${JSON.stringify({ scanId: 'scan-from-ledger', target: url, method: 'GET', startedAt })}\n`, 'utf8');

  const store = createMcpIdempotencyStore({ dir, timeoutMs: 2000, staleMs: 5000 });
  writeClaim(dir, 'tool-adopt-key', `GET ${url}`, { pid: 999999, ageSec: 30 });
  let starts = 0;
  const dispatch = buildToolDispatch(createToolContext({
    scanManager: manager(async () => { starts += 1; return 'scan-should-not'; }),
    idempotencyStore: store,
  }));
  const out = parse(await dispatch.callTool('run_scan', { url, idempotencyKey: 'tool-adopt-key' }));
  assert.equal(starts, 0, '台账里已有那次扫描，就不该再开一个');
  assert.equal(out.scanId, 'scan-from-ledger');
  assert.equal(out.reused, true);
});

/** 手工造一条 ready 记录（模拟「记录还在、扫描已经没了」的幽灵）。 */
function writeReady(dir, key, target, { scanId, ageMin }) {
  mkdirSync(dir, { recursive: true });
  writeFileSync(claimPath(dir, key), JSON.stringify({
    version: 2,
    keyHash: hash(key),
    targetHash: hash(target),
    state: 'ready',
    scanId,
    createdAt: new Date(Date.now() - ageMin * 60_000).toISOString(),
  }), 'utf8');
}

test('[D357] 记录刚写、别的进程还看不见 ⇒ 仍然复用，不重扫', async (t) => {
  const { dir, store } = tempStore(t);
  const target = 'GET http://example.invalid/fresh?id=1';
  writeReady(dir, 'fresh-key', target, { scanId: 'scan-fresh', ageMin: 1 });
  let starts = 0;
  const r = await store.run('fresh-key', target, async () => { starts += 1; return 'scan-new'; }, {
    exists: () => false, // 模拟：本进程内存没有、台账也还没归档
  });
  assert.equal(starts, 0, '刚写的记录必须信任——否则多开一个 MCP 进程就会重复扫');
  assert.equal(r.scanId, 'scan-fresh');
  assert.equal(r.reused, true);
});

test('[D357] 老记录指向的扫描确实没了 ⇒ 才重扫并替换，标记 replacedPhantom', async (t) => {
  const { dir, store } = tempStore(t);
  const target = 'GET http://example.invalid/phantom?id=1';
  writeReady(dir, 'phantom-key', target, { scanId: 'scan-ghost', ageMin: 30 });
  let starts = 0;
  const r = await store.run('phantom-key', target, async () => { starts += 1; return 'scan-reborn'; }, {
    exists: () => false,
  });
  assert.equal(starts, 1);
  assert.equal(r.scanId, 'scan-reborn');
  assert.equal(r.reused, false);
  assert.equal(r.replacedPhantom, true);
  const text = readFileSync(claimPath(dir, 'phantom-key'), 'utf8');
  assert.match(text, /"scanId":"scan-reborn"/);
  assert.match(text, /"state":"ready"/);
});

test('[D357] 存在性判据说有 ⇒ 老实复用', async (t) => {
  const { dir, store } = tempStore(t);
  const target = 'GET http://example.invalid/alive?id=1';
  writeReady(dir, 'alive-key', target, { scanId: 'scan-alive', ageMin: 30 });
  let starts = 0;
  const r = await store.run('alive-key', target, async () => { starts += 1; return 'nope'; }, {
    exists: async () => true,
  });
  assert.equal(starts, 0);
  assert.equal(r.scanId, 'scan-alive');
  assert.equal(r.reused, true);
});
