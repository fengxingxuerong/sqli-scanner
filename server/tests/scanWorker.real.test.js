// [D356-2] 真实 Worker 进程：完整扫一次 + 中途 kill -9 的崩溃收尾（不起 Express，只起本地 HTTP 目标）
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { ScanWorkerManager } from '../src/engine/worker/scanWorkerManager.js';

/**
 * @param {(req: http.IncomingMessage, res: http.ServerResponse) => void} handler
 * @returns {Promise<{url: string, close: () => Promise<void>}>}
 */
async function listen(handler) {
  const srv = http.createServer(handler);
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const { port } = /** @type {any} */ (srv.address());
  return {
    url: `http://127.0.0.1:${port}`,
    close: () => new Promise((r) => {
      srv.closeAllConnections?.();
      srv.close(() => r());
    }),
  };
}

/** @param {() => boolean} cond @param {number} timeoutMs @returns {Promise<void>} */
async function waitFor(cond, timeoutMs) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (cond()) return;
    await new Promise((r) => setTimeout(r, 50));
  }
  throw new Error('waitFor 超时');
}

test('[D356-2] 真实扫描在子进程完成：报告可读、导出可用、PID 与 API 不同', { timeout: 120000 }, async (t) => {
  const srv = await listen((req, res) => {
    res.writeHead(200, { 'content-type': 'text/html' });
    res.end('<html><body><a href="/item?id=1">item</a></body></html>');
  });
  const sm = new ScanWorkerManager();
  t.after(async () => { sm.close(); await srv.close(); });

  const scanId = await sm.start({
    url: `${srv.url}/item?id=1`,
    method: 'GET',
    config: { techniques: ['boolean'], level: 1, risk: 1, timeoutMs: 2000, totalTimeoutMs: 60000 },
  });
  const rec = sm._workers.get(scanId);
  assert.ok(rec.pid && rec.pid !== process.pid, '扫描必须在独立进程里跑');

  await waitFor(() => sm.status(scanId).status === 'completed', 90000);
  const rep = await sm.getReport(scanId);
  assert.equal(rep.scanId, scanId);
  assert.ok(rep.points.length >= 1, '至少发现 1 个注入点');
  const html = await sm.exportReport(scanId, 'html', rep);
  assert.ok(html && html.length > 1000);
});

test('[D356-4] 真实 Worker：外部 scanId 原样穿过 IPC，报告按同一 id 归档', { timeout: 120000 }, async (t) => {
  const srv = await listen((req, res) => {
    res.writeHead(200, { 'content-type': 'text/html' });
    res.end('<html><body><a href="/item?id=1">item</a></body></html>');
  });
  const sm = new ScanWorkerManager();
  t.after(async () => { sm.close(); await srv.close(); });

  const external = 'real-ext-1';
  const scanId = await sm.start({
    url: `${srv.url}/item?id=1`,
    method: 'GET',
    config: { techniques: ['boolean'], level: 1, risk: 1, timeoutMs: 2000, totalTimeoutMs: 60000 },
  }, { scanId: external });
  assert.equal(scanId, external, 'Worker 必须回传路由预生成的 id');
  assert.equal(sm.scans.has(external), true, '父进程镜像必须按外部 id 建槽');
  await waitFor(() => sm.status(external).status === 'completed', 90000);
  const rep = await sm.getReport(external);
  assert.equal(rep.scanId, external);
});

test('[D356-2] 扫描中 kill -9 Worker：API 侧收 scan_error，状态不再 running', { timeout: 60000 }, async (t) => {
  let requests = 0;
  const srv = await listen((req, res) => {
    requests++;
    // 慢响应：给 kill 留窗口，同时模拟真实目标的长耗时请求
    setTimeout(() => {
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<html><body>slow</body></html>');
    }, 3000);
  });
  const sm = new ScanWorkerManager();
  t.after(async () => { sm.close(); await srv.close(); });

  const errors = [];
  const scanId = await sm.start({
    url: `${srv.url}/item?id=1`,
    method: 'GET',
    config: { techniques: ['boolean'], level: 1, risk: 1, timeoutMs: 10000, totalTimeoutMs: 30000 },
  });
  const { default: eventBus } = await import('../src/core/eventBus.js');
  eventBus.create(scanId).on('event', (e) => { if (e.type === 'scan_error') errors.push(e); });
  // 等到目标真的收到请求（扫描已进入执行阶段）再杀，避免杀在引擎初始化上
  await waitFor(() => requests > 0, 15000);
  const pid = sm._workers.get(scanId).pid;
  process.kill(pid, 'SIGKILL');
  await waitFor(() => sm.status(scanId).status === 'error', 15000);
  await waitFor(() => errors.length > 0, 5000);
  assert.match(String(errors[0].payload.message), /Worker 异常退出/);
});
