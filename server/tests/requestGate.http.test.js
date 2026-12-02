// ============================================================================
// requestGate.http.test.js —— [D354] 真实在飞请求计数探针（不打桩 Scheduler）
//
// 为什么单独一条：requestGate.test.js 只验信号量自身的逻辑，证明不了「接线在出口上」。
// 本文件用真实 HttpClient 打真实本地 HTTP 服务，由**服务端**统计同一时刻处理中的请求数
// （handler 进入 +1、响应前 -1），再把观测峰值与配置上限对齐：
//   · 单扫描上限 2 → 目标侧同时处理中的请求峰值必须 ≤ 2（排队发生在客户端，不是目标侧排队）；
//   · 全局上限 3 + 两个扫描各 5 → 两扫描合计峰值 ≤ 3；
//   · /api/health 的 requests 水位在扫描结束后归零（不漏账）。
// 判据是"目标真的没同时收到更多请求"，不是"我们以为限住了"。
// ============================================================================
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import express from 'express';
import { HttpClient } from '../src/core/httpClient.js';
import { healthRoutes } from '../src/api/healthRoutes.js';

let server;
let baseUrl;
const inflight = { now: 0, peak: 0, total: 0 };

/** 延迟 40ms 再响应，让并发窗口足够宽（否则请求太快、峰值测不出来）。 */
function slowHandler(_req, res) {
  inflight.now += 1;
  inflight.total += 1;
  if (inflight.now > inflight.peak) inflight.peak = inflight.now;
  setTimeout(() => {
    inflight.now -= 1;
    res.writeHead(200, { 'content-type': 'text/plain' }).end('ok');
  }, 40);
}

before(async () => {
  server = http.createServer(slowHandler);
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  baseUrl = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
  await new Promise((r) => server.close(r));
});

function reset() {
  inflight.now = 0;
  inflight.peak = 0;
  inflight.total = 0;
}

test('[D354] 单扫描 requestConcurrency=2 → 目标侧同时处理中的请求峰值 ≤ 2', async () => {
  reset();
  const c = new HttpClient();
  // ratePerSec=0 关闭限速：本用例要测的是并发上限，不是令牌桶
  const view = c.forScan('gate-single', 0, undefined, 2);
  const jobs = Array.from({ length: 12 }, (_, i) =>
    view.request({ method: 'GET', url: `${baseUrl}/p?id=${i}` })
  );
  const res = await Promise.all(jobs);
  assert.equal(res.length, 12);
  assert.equal(inflight.total, 12, '12 个请求都要真的发出去（排队不等于丢弃）');
  assert.ok(
    inflight.peak <= 2,
    `目标侧并发峰值必须 ≤ 配置上限 2，实测 ${inflight.peak}（>2 说明信号量没接在出口上）`
  );
  const stats = c.gateStats();
  assert.ok(stats.peakInFlight <= 2, `信号量自报峰值也应 ≤ 2，实测 ${stats.peakInFlight}`);
  assert.equal(stats.inFlight, 0, '全部完成后在飞数必须归零（漏 release = 额度被吃掉）');

});

test('[D354] 全局上限 3 + 两扫描各 5 → 合计在飞 ≤ 3', async () => {
  reset();
  const c = new HttpClient();
  // 直接压小该实例的全局上限（生产由 AGENT_MAX_SOCKETS / REQUEST_MAX_INFLIGHT 决定）
  c._requestGate.globalLimit = 3;
  const a = c.forScan('gate-a', 0, undefined, 5);
  const b = c.forScan('gate-b', 0, undefined, 5);
  const jobs = [
    ...Array.from({ length: 6 }, (_, i) => a.request({ method: 'GET', url: `${baseUrl}/a?id=${i}` })),
    ...Array.from({ length: 6 }, (_, i) => b.request({ method: 'GET', url: `${baseUrl}/b?id=${i}` })),
  ];
  await Promise.all(jobs);
  assert.equal(inflight.total, 12);
  assert.ok(inflight.peak <= 3, `两扫描合计峰值必须 ≤ 全局上限 3，实测 ${inflight.peak}`);
  assert.equal(c.gateStats().inFlight, 0);

});

test('[D354] 扫描退役（forget）后排队请求立即收场，不会挂在队列里', async () => {
  reset();
  const c = new HttpClient();
  const view = c.forScan('gate-forget', 0, undefined, 1);
  const first = view.request({ method: 'GET', url: `${baseUrl}/hold` });
  // 等第二个真的进入队列（不能靠固定 sleep 猜时序：没排上就测不到 forget 的语义）
  const second = view.request({ method: 'GET', url: `${baseUrl}/queued` });
  const deadline = Date.now() + 1000;
  while (c.gateStats().queued < 1 && Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, 5));
  }
  assert.equal(c.gateStats().queued, 1, '第二个请求应已进入请求级队列');
  // 先在 rejection 上挂好断言再触发 forget：forget 是同步拒绝，晚挂 handler 会记成 unhandledRejection
  const expectReject = assert.rejects(second, (e) => e.name === 'AbortError');
  c.forgetRequestGate('gate-forget');
  await expectReject;
  await first;
  assert.equal(c.gateStats().inFlight, 0, '退役后不得残留额度占用');
});

test('[D354] /api/health 暴露请求级水位（只放计数，不放目标）', async () => {
  reset();
  const app = express();
  app.use('/api', healthRoutes);
  const body = await new Promise((resolve, reject) => {
    const s = app.listen(0, '127.0.0.1', () => {
      http.get({ host: '127.0.0.1', port: s.address().port, path: '/api/health' }, (res) => {
        let buf = '';
        res.on('data', (d) => (buf += d));
        res.on('end', () => { s.close(); resolve(JSON.parse(buf)); });
      }).on('error', (e) => { s.close(); reject(e); });
    });
  });
  const req = body.data.requests;
  assert.ok(req, 'health 必须暴露 requests 水位（否则"限没限住"只能靠猜）');
  for (const k of ['globalLimit', 'inFlight', 'peakInFlight', 'queued', 'scans']) {
    assert.ok(k in req, `requests.${k} 缺失`);
  }
  assert.ok(Number.isInteger(req.globalLimit) && req.globalLimit >= 1);
  assert.ok(Array.isArray(req.scans));
  const flat = JSON.stringify(req);
  assert.ok(!/[A-Za-z]:[\\/]/.test(flat), '不得回显绝对路径');
  assert.ok(!/https?:\/\//.test(flat), '不得回显目标 URL（health 只放计数口径）');

});
