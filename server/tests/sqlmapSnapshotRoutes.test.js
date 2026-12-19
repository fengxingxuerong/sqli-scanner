// [D412] sqlmap 报告快照回读：_finish 落盘 / TTL 回收后 getReport 回读 / 路由回退（report、status、export、diff）
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import express from 'express';
import { sqlmapRoutes } from '../src/api/sqlmapRoutes.js';
import { SqlmapBridge } from '../src/engine/sqlmapBridge.js';
import { saveSqlmapReportSnapshot } from '../src/services/sqlmapReportStore.js';
import { listenAppSafe } from './support/listenSafe.js';

// 隔离到临时目录：本文件所有快照写入都落在 SNAP_DIR，不碰真实台账
const SNAP_DIR = mkdtempSync(join(tmpdir(), 'sqlmap-snap-routes-'));
process.env.SQLI_SQLMAP_REPORT_DIR = SNAP_DIR;
after(() => rmSync(SNAP_DIR, { recursive: true, force: true }));

function buildApp() {
  const app = express();
  app.use(express.json());
  app.use('/sqlmap', sqlmapRoutes);
  return app;
}

/** 起临时端口发一次请求并 JSON 解析（与 sqlmapRoutes.test.js 同形）。 */
async function req(app, method, path) {
  const server = await listenAppSafe(app);
  const { port } = server.address();
  try {
    const res = await fetch(`http://127.0.0.1:${port}${path}`, { method, headers: { 'content-type': 'application/json' } });
    return { status: res.status, json: await res.json() };
  } finally {
    await new Promise((r) => server.close(r));
  }
}

const SNAPSHOT = (vulns) => ({
  engine: 'sqlmap',
  status: 'completed',
  logs: [{ level: 'info', text: 'back-end DBMS: MySQL >= 5.6', ts: 't' }],
  vulns: vulns || [{ param: 'id', technique: 'boolean-based blind', raw: 'id=1 AND 1=1' }],
  target: { url: 'http://t.example/item?id=1', method: 'GET' },
  startedAt: '2026-12-19T01:00:00.000Z',
  finishedAt: '2026-12-19T01:00:09.000Z',
});

test('★[D412] _finish：终态快照落盘；内存记录回收后 getReport 仍可回读，未知 id 仍 null', () => {
  const b = new SqlmapBridge();
  b.scans.set('snap-fin-1', {
    logs: [{ level: 'info', text: '[INFO] testing id', ts: 't' }],
    vulns: [{ param: 'id', technique: 'boolean-based blind', raw: 'id=1 AND 1=1' }],
    state: 'running', child: null, finishedAt: null,
    startedAt: Date.parse('2026-12-19T01:00:00.000Z'),
    target: { url: 'http://t.example/a?id=1', method: 'GET' },
  });
  b._finish('snap-fin-1', 'completed');
  assert.ok(existsSync(join(SNAP_DIR, 'snap-fin-1.json')), '终态必须落盘快照');
  b.scans.delete('snap-fin-1'); // 等价于 60s TTL 回收
  const rep = b.getReport('snap-fin-1');
  assert.ok(rep, '快照回读不得返回 null');
  assert.equal(rep.engine, 'sqlmap');
  assert.equal(rep.status, 'completed');
  assert.equal(rep.vulns.length, 1);
  assert.equal(rep.target.url, 'http://t.example/a?id=1');
  assert.equal(rep.startedAt, '2026-12-19T01:00:00.000Z');
  assert.ok(rep.finishedAt, 'finishedAt 应写入报告视图');
  assert.equal(b.getReport('never-existed-id'), null);
});

test('★[D412] 路由回退：内存无记录时 report / status / diff 从快照读', async () => {
  saveSqlmapReportSnapshot('snap-route-1', SNAPSHOT());
  saveSqlmapReportSnapshot('snap-route-2', SNAPSHOT([{ param: 'q', technique: 'union', raw: 'q=1 UNION SELECT 1' }]));
  const app = buildApp();

  const rep = await req(app, 'GET', '/sqlmap/snap-route-1/report');
  assert.equal(rep.json.code, 0);
  assert.equal(rep.json.data.status, 'completed');
  assert.equal(rep.json.data.vulns.length, 1);
  assert.equal(rep.json.data.engine, 'sqlmap');

  const st = await req(app, 'GET', '/sqlmap/snap-route-1/status');
  assert.equal(st.json.code, 0);
  assert.equal(st.json.data.status, 'completed');
  assert.equal(st.json.data.vulnCount, 1);
  assert.equal(st.json.data.logCount, 1);
  assert.ok(!('logs' in st.json.data) && !('vulns' in st.json.data), '轻量状态不带正文');

  const diff = await req(app, 'GET', '/sqlmap/snap-route-2/diff?base=snap-route-1');
  assert.equal(diff.json.code, 0);
  assert.equal(diff.json.data.added.length, 1);
  assert.equal(diff.json.data.removed.length, 1);
});

test('★[D412] 路由回退：export html 从快照出报告（不再 SCAN_NOT_FOUND）', async () => {
  saveSqlmapReportSnapshot('snap-route-html', SNAPSHOT());
  const server = await listenAppSafe(buildApp());
  const { port } = server.address();
  try {
    const res = await fetch(`http://127.0.0.1:${port}/sqlmap/snap-route-html/report/export?format=html`);
    assert.equal(res.status, 200);
    assert.match(res.headers.get('content-type') || '', /text\/html/);
    assert.match(res.headers.get('content-disposition') || '', /attachment; filename="sqlmap-snap-route-html\.html"/);
    const html = await res.text();
    assert.match(html, /sqlmap 漏洞扫描报告/);
    assert.match(html, /确认注入点：1 个/);
  } finally {
    await new Promise((r) => server.close(r));
  }
});

test('status：快照也没有的 id 仍是 SCAN_NOT_FOUND', async () => {
  const r = await req(buildApp(), 'GET', '/sqlmap/snap-never/status');
  assert.equal(r.json.code, 2001);
  assert.equal(r.json.data, null);
});

test('★[D416] snapshotRunningScans：退出前把 running 扫描落 killed 快照并终止子进程', () => {
  const b = new SqlmapBridge();
  let killed = 0;
  b.scans.set('exit-snap-1', {
    logs: [{ level: 'info', text: '[INFO] testing id', ts: 't' }],
    vulns: [{ param: 'id', technique: 'boolean-based blind', raw: 'id=1 AND 1=1' }],
    state: 'running', child: { kill() { killed += 1; } }, finishedAt: null,
    startedAt: Date.parse('2026-12-19T01:00:00.000Z'),
    target: { url: 'http://t.example/a?id=1', method: 'GET' },
  });
  b.scans.set('exit-snap-done', {
    logs: [], vulns: [], state: 'completed', child: null, finishedAt: Date.now(),
    startedAt: Date.now(), target: null,
  });
  const ids = b.snapshotRunningScans();
  assert.deepEqual(ids, ['exit-snap-1']);
  assert.equal(killed, 1, '运行中的子进程必须被终止');
  assert.ok(existsSync(join(SNAP_DIR, 'exit-snap-1.json')), '部分结果快照必须落盘');
  b.scans.delete('exit-snap-1'); // 等价于进程重启 / 内存回收
  const rep = b.getReport('exit-snap-1');
  assert.equal(rep.status, 'killed');
  assert.equal(rep.vulns.length, 1);
  assert.ok(rep.finishedAt, '退出快照应带 finishedAt');
  assert.equal(b.scans.get('exit-snap-done').state, 'completed', '已完成记录不应被改写');
});