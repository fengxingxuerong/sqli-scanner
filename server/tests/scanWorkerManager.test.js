// [D356-2] 扫描 Worker 父进程代理：状态机、报告缓存、停止/崩溃/超时（用协议替身，不跑真引擎）
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { ScanWorkerManager } from '../src/engine/worker/scanWorkerManager.js';
import * as eventBus from '../src/core/eventBus.js';

const FAKE = fileURLToPath(new URL('./fixtures/fakeScanWorker.js', import.meta.url));
const SCAN_ID = 'worker-fake-1';

/** @param {() => boolean} cond @param {number} [timeoutMs] @returns {Promise<void>} */
async function waitFor(cond, timeoutMs = 5000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (cond()) return;
    await new Promise((r) => setTimeout(r, 20));
  }
  throw new Error('waitFor 超时');
}

test('[D356-2] start：Worker 独立进程启动，镜像 running，事件进 EventBus', async (t) => {
  const sm = new ScanWorkerManager({ workerPath: FAKE });
  t.after(() => {
    sm.close();
    eventBus.dispose(SCAN_ID);
  });
  const seen = [];
  eventBus.create(SCAN_ID).on('event', (evt) => seen.push(evt.type));
  const scanId = await sm.start({ url: 'http://example.com/item?id=1', config: {} });
  assert.equal(scanId, SCAN_ID);
  assert.notEqual(sm._workers.get(scanId).pid, process.pid, 'Worker 必须是独立进程');
  assert.equal(sm.status(scanId).status, 'running');
  await waitFor(() => seen.includes('scan_started'));
  assert.deepEqual(seen.slice(0, 1), ['scan_started']);
});

test('[D356-4] 外部 scanId：路由 claim 的 id 原样进 Worker，镜像/报告都按新 id', async (t) => {
  const id = 'worker-ext-9';
  const sm = new ScanWorkerManager({ workerPath: FAKE });
  t.after(() => {
    sm.close();
    eventBus.dispose(id);
  });
  const seen = [];
  eventBus.create(id).on('event', (evt) => seen.push(evt.type));
  const scanId = await sm.start({ url: 'http://example.com/item?id=1', config: {} }, { scanId: id });
  assert.equal(scanId, id);
  assert.equal(sm.status(id).status, 'running');
  await waitFor(() => seen.includes('scan_started'));
  const rep = await sm.getReport(id);
  assert.equal(rep.scanId, id);
});

test('[D356-4] 外部 scanId 重复：不 spawn 第二个 Worker，抛 SCAN_ID_INVALID', async () => {
  const sm = new ScanWorkerManager({ workerPath: FAKE });
  sm.scans.set('dup-worker', { status: 'running', statusData: {}, report: null });
  await assert.rejects(
    () => sm.start({ url: 'http://example.com/item?id=1', config: {} }, { scanId: 'dup-worker' }),
    (e) => e.code === 1005,
  );
  assert.equal(sm._workers.size, 0, '重复校验必须发生在 spawn 之前');
  assert.equal(sm.scans.get('dup-worker').status, 'running');
});

test('[D356-2] getReport / exportReport：报告走 RPC，导出在父进程渲染', async (t) => {
  const sm = new ScanWorkerManager({ workerPath: FAKE });
  t.after(() => sm.close());
  const scanId = await sm.start({ url: 'http://example.com/item?id=1', config: {} });
  const rep = await sm.getReport(scanId);
  assert.equal(rep.scanId, SCAN_ID);
  assert.equal(rep.points.length, 1);
  const html = await sm.exportReport(scanId, 'html', rep);
  assert.ok(html && html.includes('<html'));
  assert.equal(await sm.exportReport('missing', 'json', null), null);
});

test('[D356-2] stop：RPC 返回 true，终态事件与状态镜像同步', async (t) => {
  const sm = new ScanWorkerManager({ workerPath: FAKE });
  t.after(() => sm.close());
  const scanId = await sm.start({ url: 'http://example.com/item?id=1', config: {} });
  const seen = [];
  eventBus.create(SCAN_ID).on('event', (evt) => seen.push(evt.type));
  assert.equal(await sm.stop(scanId), true);
  await waitFor(() => sm.status(scanId).status === 'stopped');
  await waitFor(() => seen.includes('scan_stopped'));
  assert.equal(await sm.pause(scanId), true);
  assert.equal(await sm.resume(scanId), true);
  assert.equal(await sm.stop('missing'), false);
});

test('[D356-2] 终态报告缓存：进程回收后 getReport 仍可读', async (t) => {
  const sm = new ScanWorkerManager({ workerPath: FAKE });
  t.after(() => sm.close());
  const scanId = await sm.start({ url: 'http://example.com/item?id=1', config: {} });
  sm._workers.get(scanId).child.send({ t: 'finish' }); // 模拟引擎完成
  await waitFor(() => sm.status(scanId).status === 'completed');
  const first = await sm.getReport(scanId);
  assert.equal(first.scanId, SCAN_ID);
  await new Promise((r) => setTimeout(r, 1300)); // 等代理回收子进程
  const second = await sm.getReport(scanId);
  assert.equal(second, first, '终态报告必须走缓存，不再依赖子进程活着');
  assert.equal(typeof second.__reportReads, 'number');
});

test('[D356-2] Worker 崩溃：发 scan_error、状态 error，不永久 running', async (t) => {
  const sm = new ScanWorkerManager({ workerPath: FAKE });
  t.after(() => sm.close());
  const scanId = await sm.start({ url: 'http://example.com/item?id=1', config: {} });
  const seen = [];
  eventBus.create(SCAN_ID).on('event', (evt) => seen.push(evt));
  sm._workers.get(scanId).child.send({ t: 'crash' });
  await waitFor(() => seen.some((e) => e.type === 'scan_error'));
  const err = seen.find((e) => e.type === 'scan_error');
  assert.match(String(err.payload.message), /Worker 异常退出/);
  assert.equal(sm.status(scanId).status, 'error');
});

test('[D356-2] 终态 TTL 回收：镜像与 Worker 一起清掉（报告回落到台账）', async (t) => {
  const sm = new ScanWorkerManager({ workerPath: FAKE, retireTtlMs: 50 });
  t.after(() => sm.close());
  const scanId = await sm.start({ url: 'http://example.com/item?id=1', config: {} });
  await sm.stop(scanId);
  await waitFor(() => sm.status(scanId).status === 'stopped');
  await new Promise((r) => setTimeout(r, 250));
  assert.equal(sm.status(scanId), null);
  assert.equal(sm.scans.has(scanId), false);
});

test('[D356-2] RPC 超时：报 AppError，不悬挂请求', async (t) => {
  process.env.FAKE_REPORT_HANG = '1';
  const sm = new ScanWorkerManager({ workerPath: FAKE, rpcTimeoutMs: 200 });
  t.after(() => {
    delete process.env.FAKE_REPORT_HANG;
    sm.close();
  });
  const scanId = await sm.start({ url: 'http://example.com/item?id=1', config: {} });
  await assert.rejects(
    () => sm._request(sm._workers.get(scanId), 'report', { scanId }, 150),
    /RPC 超时/
  );
});
