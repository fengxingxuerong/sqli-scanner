// ============================================================================
// ledgerQueue.test.js —— [D355] 台账落盘队列的三条不变量
//
// 队列存在的理由不是"异步"两个字，而是三件具体的事，本文件逐条钉住：
//   ① **不重入**：两次扫描几乎同时终结时，落盘必须串行（同时写 index.jsonl / 重写索引
//      会互相踩）；② **失败隔离**：一条失败不带崩后面的，也不把扫描终结路径抛红；
//   ③ **背压可见**：盘卡住时丢弃要计数（丢一条审计比 OOM 好，但不能悄悄丢）。
// ============================================================================
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  enqueueLedgerWrite, flushLedgerWrites, ledgerQueueStats, ledgerQueueHealth,
  queueFailureRate, _resetLedgerQueueForTest, MAX_PENDING,
} from '../src/services/ledgerQueue.js';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

test('[D355] 串行：同一时刻只有一个任务在跑，顺序与入队一致', async () => {
  _resetLedgerQueueForTest();
  const events = [];
  let active = 0;
  let maxActive = 0;
  const task = (id, ms) => async () => {
    active += 1;
    maxActive = Math.max(maxActive, active);
    events.push(`start:${id}`);
    await sleep(ms);
    events.push(`end:${id}`);
    active -= 1;
    return id;
  };
  const all = [
    enqueueLedgerWrite('s1', task(1, 20)),
    enqueueLedgerWrite('s2', task(2, 5)),
    enqueueLedgerWrite('s3', task(3, 5)),
  ];
  const out = await Promise.all(all);
  assert.equal(maxActive, 1, `落盘不得并发（实测最大并发 ${maxActive}）`);
  assert.deepEqual(events, ['start:1', 'end:1', 'start:2', 'end:2', 'start:3', 'end:3'], 'FIFO 被打乱');
  assert.deepEqual(out.map((r) => r.result), [1, 2, 3]);
  assert.equal(ledgerQueueStats().completed, 3);
  assert.equal(ledgerQueueStats().inFlight, 0);
  assert.equal(ledgerQueueStats().pending, 0);
});

test('[D355] 失败隔离：一条失败不 reject、不阻塞后续，且计入 failed/lastError', async () => {
  _resetLedgerQueueForTest();
  const bad = enqueueLedgerWrite('bad', async () => { throw new Error('ENOSPC: no space left'); });
  const good = enqueueLedgerWrite('good', async () => 'ok');
  const [r1, r2] = await Promise.all([bad, good]);
  assert.equal(r1.ok, false, '落盘失败必须回 {ok:false}（扫描已完成，不该抛给终结路径）');
  assert.match(String(r1.error), /ENOSPC/);
  assert.equal(r2.ok, true, '前一条失败不得带崩后一条');
  const st = ledgerQueueStats();
  assert.equal(st.failed, 1);
  assert.equal(st.completed, 1);
  assert.match(String(st.lastError), /ENOSPC/);
});

test('[D355] 背压：待写条目达到上限后显式丢弃并计数（不无上限堆 10MB 报告）', async () => {
  _resetLedgerQueueForTest();
  let release;
  const gate = new Promise((r) => { release = r; });
  // 第一条占住并发位，后面全部堆积到 pending
  const first = enqueueLedgerWrite('hold', async () => { await gate; return 'hold'; });
  await sleep(5); // 等它真的开跑（还在 pending 时会计入容量，测试就测不到纯 pending 的口径）
  const queued = [];
  for (let i = 0; i < MAX_PENDING; i++) {
    queued.push(enqueueLedgerWrite(`q${i}`, async () => i));
  }
  const overflow = await enqueueLedgerWrite('over', async () => 'never');
  assert.equal(overflow.ok, false);
  assert.equal(overflow.dropped, true);
  assert.equal(ledgerQueueStats().dropped, 1);
  assert.equal(ledgerQueueStats().lastError, 'queue-overloaded');
  release();
  await Promise.all([first, ...queued]);
  assert.equal(ledgerQueueStats().dropped, 1, '排空后丢弃计数保留（这是一笔债，不该被冲掉）');
});

test('[D355] flush：等待队列排空；空队列立即完成', async () => {
  _resetLedgerQueueForTest();
  assert.equal(await flushLedgerWrites({ timeoutMs: 200 }), true, '空队列应立即视为已排空');
  let finished = false;
  enqueueLedgerWrite('slow', async () => { await sleep(30); finished = true; });
  assert.equal(finished, false);
  assert.equal(await flushLedgerWrites({ timeoutMs: 1000 }), true);
  assert.equal(finished, true);
});

test('[D355] flush：超时返回 false（慢盘不该把进程退出卡死）', async () => {
  _resetLedgerQueueForTest();
  let release;
  const gate = new Promise((r) => { release = r; });
  enqueueLedgerWrite('hang', async () => { await gate; });
  assert.equal(await flushLedgerWrites({ timeoutMs: 30 }), false);
  release();
  await flushLedgerWrites({ timeoutMs: 1000 });
});

test('[D355] 非函数 task：立刻抛 TypeError（配错线不该变成静默跳过）', () => {
  _resetLedgerQueueForTest();
  assert.throws(() => enqueueLedgerWrite('x', /** @type {any} */ (null)), TypeError);
});

test('[D358] 失败率纯函数：分母只含已终结任务，pending/inFlight 不稀释', () => {
  assert.equal(queueFailureRate({ completed: 0, failed: 0, dropped: 0 }), 0, '未写盘返回 0，不是 NaN');
  assert.equal(queueFailureRate({ completed: 3, failed: 1, dropped: 0 }), 0.25);
  assert.equal(queueFailureRate({ completed: 0, failed: 1, dropped: 1 }), 1, '失败+丢弃都是审计缺口');
  assert.equal(queueFailureRate({ completed: 100, failed: 0, dropped: 0 }), 0);
  assert.equal(queueFailureRate({ completed: 2, failed: 1, dropped: 0 }), 0.3333, '四位小数，浮点噪声不进 health');
});

test('[D358] health 失败率与计数同源同刻（同一 stats 对象）', async () => {
  _resetLedgerQueueForTest();
  assert.equal(ledgerQueueHealth().failureRate, 0, '空队列失败率 0');
  await enqueueLedgerWrite('ok', async () => 'x');
  const h1 = ledgerQueueHealth();
  assert.equal(h1.completed, 1);
  assert.equal(h1.failureRate, 0);
  await enqueueLedgerWrite('bad', async () => { throw new Error('disk full'); });
  const h2 = ledgerQueueHealth();
  assert.equal(h2.completed, 1, '失败不带崩成功计数');
  assert.equal(h2.failed, 1);
  assert.equal(h2.failureRate, 0.5, '1 成功 / 1 失败 → 0.5');
  assert.ok(!/disk full/.test(JSON.stringify(h2)), '原始错误串不进 health');
});
