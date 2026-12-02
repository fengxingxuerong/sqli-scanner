// ============================================================================
// requestGate.test.js —— [D354] 请求级信号量的纯逻辑判据
//
// 背景：`concurrency` 一直只约束点级并发，单点内多检测器 Promise.all + 采样并发
// 让真实在飞请求 = 点级 × 检测器数 × 采样并发。本文件钉住信号量本身的四条不变量：
//   ① 单扫描上限硬约束；② 全局上限硬约束；③ 一个扫描打满额度不阻塞其它扫描；
//   ④ 排队可被 abort / 扫描退役唤醒（停止扫描不能卡在队列里）。
// 真实 HTTP 在飞计数（不是 mock Scheduler）在 requestGate.http.test.js。
// ============================================================================
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  RequestGate, UNSCOPED_KEY, autoPerScanLimit, resolveGlobalLimit, resolvePerScanLimit,
} from '../src/core/http/requestGate.js';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

test('[D354] 自动上限：点级并发 × 4，且不低于 8；显式值优先', () => {
  assert.equal(autoPerScanLimit(4), 16);
  assert.equal(autoPerScanLimit(1), 8, '低于 2 的并发也要有 8 的请求额度，否则单点并行检测器自锁');
  assert.equal(autoPerScanLimit(10), 40);
  assert.equal(autoPerScanLimit(undefined), 16, '缺省按 4 推导（与 defaults.concurrency 同源）');
  assert.equal(resolvePerScanLimit(3, 4), 3, '显式配置优先');
  assert.equal(resolvePerScanLimit(0, 4), 16, '0 = 自动');
  assert.equal(resolvePerScanLimit(-1, 4), 16, '非法值回落自动，不当作"不限"');
});

test('[D354] 全局上限：REQUEST_MAX_INFLIGHT 优先，否则跟随连接池容量', () => {
  assert.equal(resolveGlobalLimit(32, {}), 32);
  assert.equal(resolveGlobalLimit(32, { REQUEST_MAX_INFLIGHT: '8' }), 8);
  assert.equal(resolveGlobalLimit(32, { REQUEST_MAX_INFLIGHT: '0' }), 32, '0 非法 → 回落连接池，不是"不限"');
  assert.equal(resolveGlobalLimit(undefined, {}), 32);
});

test('[D354] 单扫描上限硬约束：第 N+1 个请求必须排队，释放后才放行', async () => {
  const gate = new RequestGate({ globalLimit: 10, perScanLimit: 2 });
  const r1 = await gate.acquire('s1', 2);
  const r2 = await gate.acquire('s1', 2);
  assert.equal(gate.stats().inFlight, 2);

  let third = null;
  const p3 = gate.acquire('s1', 2).then((rel) => { third = rel; });
  await sleep(10);
  assert.equal(third, null, '额度已满时必须排队，不能悄悄超发');
  assert.equal(gate.stats().queued, 1);

  r1();
  await p3;
  assert.ok(third, '释放一个槽后排队者应被放行');
  assert.equal(gate.stats().inFlight, 2, '放行后仍在配置上限内');
  r2();
  third();
  assert.equal(gate.stats().inFlight, 0);
  assert.equal(gate.stats().peakInFlight, 2, '峰值应等于上限，不能出现瞬时超发');
});

test('[D354] 全局上限跨扫描生效：两扫描各 5 额度，全局 3 时总数 ≤ 3', async () => {
  const gate = new RequestGate({ globalLimit: 3, perScanLimit: 5 });
  const a1 = await gate.acquire('a', 5);
  const a2 = await gate.acquire('a', 5);
  const b1 = await gate.acquire('b', 5);
  let extra = null;
  const p = gate.acquire('b', 5).then((rel) => { extra = rel; });
  await sleep(10);
  assert.equal(extra, null, '全局额度用尽时必须排队');
  assert.equal(gate.stats().inFlight, 3);
  a1();
  await p;
  assert.ok(extra, '任一扫描释放后全局额度应被复用');
  assert.equal(gate.stats().inFlight, 3);
  a2(); b1(); extra();
  assert.equal(gate.stats().inFlight, 0);
});

test('[D354] 扫描隔离：A 打满自己的额度不阻塞 B', async () => {
  const gate = new RequestGate({ globalLimit: 10, perScanLimit: 1 });
  const a1 = await gate.acquire('A', 1);
  let a2 = null;
  const pA = gate.acquire('A', 1).then((rel) => { a2 = rel; });
  await sleep(10);
  assert.equal(a2, null, 'A 的第二个请求应排队');
  const b1 = await gate.acquire('B', 1);
  assert.ok(b1, 'B 不应被 A 的排队挡住（不是一条全局串行队列）');
  a1(); b1();
  await pA;
  a2();
  assert.equal(gate.stats().inFlight, 0);
});

test('[D354] abort：排队中的请求被立即拒绝，且不占额度', async () => {
  const gate = new RequestGate({ globalLimit: 10, perScanLimit: 1 });
  const r1 = await gate.acquire('s1', 1);
  const ac = new AbortController();
  const p = gate.acquire('s1', 1, ac.signal);
  await sleep(5);
  assert.equal(gate.stats().queued, 1);
  ac.abort();
  await assert.rejects(p, (e) => e.name === 'AbortError' && e.code === 'ERR_CANCELED');
  assert.equal(gate.stats().queued, 0, '被拒绝的排队者必须从队列移除（否则额度永远等不到）');
  r1();
  assert.equal(gate.stats().inFlight, 0);
});

test('[D354] 已 abort 的信号：取槽当场拒绝，不进队列', async () => {
  const gate = new RequestGate({ globalLimit: 4, perScanLimit: 4 });
  const ac = new AbortController();
  ac.abort();
  await assert.rejects(gate.acquire('s1', 4, ac.signal), (e) => e.name === 'AbortError');
  assert.equal(gate.stats().inFlight, 0);
  assert.equal(gate.stats().queued, 0);
});

test('[D354] forget：扫描退役时拒绝其排队者并回收分桶', async () => {
  const gate = new RequestGate({ globalLimit: 10, perScanLimit: 1 });
  const r1 = await gate.acquire('s1', 1);
  const p = gate.acquire('s1', 1);
  await sleep(5);
  gate.forget('s1');
  await assert.rejects(p, (e) => e.name === 'AbortError');
  assert.equal(gate.stats().scans.some((s) => s.scanId === 's1'), true, '在飞未归零前条目保留（释放时才删）');
  r1();
  assert.equal(gate.stats().scans.some((s) => s.scanId === 's1'), false, '最后一个槽归还后必须删条目（长驻进程不按批次泄漏）');
});

test('[D354] 释放幂等：重复调用不多还额度', async () => {
  const gate = new RequestGate({ globalLimit: 4, perScanLimit: 4 });
  const r1 = await gate.acquire('s1', 4);
  r1();
  r1();
  r1();
  assert.equal(gate.stats().inFlight, 0);
  const r2 = await gate.acquire('s1', 4);
  assert.ok(r2);
  r2();
});

test('[D354] 未挂 scanId 的请求归入 __unscoped__ 桶，仍受全局约束', async () => {
  const gate = new RequestGate({ globalLimit: 1, perScanLimit: 8 });
  const r1 = await gate.acquire(undefined, 8);
  let second = null;
  const p = gate.acquire(undefined, 8).then((rel) => { second = rel; });
  await sleep(5);
  assert.equal(second, null);
  assert.equal(gate.stats().scans[0].scanId, UNSCOPED_KEY);
  r1();
  await p;
  second();
});
