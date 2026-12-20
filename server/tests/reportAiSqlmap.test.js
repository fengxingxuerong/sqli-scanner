// [D412] sqlmap 报告接入 AI 分析：适配器纯函数 + 路由回退（快照 / 桥内存）+ 404 不回归
// 注意：AI 限速为每 IP 每分钟 3 次的模块级状态，本文件 POST 用例恰好 3 个，顺序不可增删。
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { sqlmapReportToAiReport, inferSqlmapDbms } from '../src/services/sqlmapAiReport.js';
import { saveSqlmapReportSnapshot } from '../src/services/sqlmapReportStore.js';

// AI 报告外发 opt-in（同 reportAiRoutes.test.js）：打桩全局 fetch，不发真实网络请求
process.env.AI_REPORT_API_BASE = 'http://127.0.0.1:9/v1/chat/completions';
process.env.AI_REPORT_KEY_1 = 'rt-key-1';
const TMP = mkdtempSync(join(tmpdir(), 'sqlmap-ai-'));
const LEDGER_TMP = mkdtempSync(join(tmpdir(), 'sqlmap-ai-ledger-'));
process.env.SQLI_SQLMAP_REPORT_DIR = TMP;
process.env.SQLI_LEDGER_DIR = LEDGER_TMP;
after(() => {
  rmSync(TMP, { recursive: true, force: true });
  rmSync(LEDGER_TMP, { recursive: true, force: true });
});

const { createApp } = await import('../index.js');
const { bridge } = await import('../src/api/sqlmapRoutes.js');

const SNAP = {
  engine: 'sqlmap',
  status: 'completed',
  logs: [
    { level: 'info', text: '[INFO] testing URL http://t.example/item?id=1', ts: 't1' },
    { level: 'info', text: 'back-end DBMS: MySQL >= 5.6', ts: 't2' },
  ],
  vulns: [
    { param: 'id', technique: 'boolean-based blind / error-based', raw: "id=1' AND GTID_SUBSET(1,4477)-- -" },
    { param: 'name', technique: 'time-based blind', raw: "name=1' AND SLEEP(5)-- -" },
  ],
  target: { url: 'http://t.example/item?id=1', method: 'GET' },
  startedAt: '2026-12-19T01:00:00.000Z',
  finishedAt: '2026-12-19T01:00:09.000Z',
};

function request(app, method, path) {
  return new Promise((resolve, reject) => {
    const server = app.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      const req = http.request({ host: '127.0.0.1', port, method, path }, (res) => {
        let body = '';
        res.on('data', (c) => (body += c));
        res.on('end', () => {
          server.close();
          let parsed = null;
          try { parsed = JSON.parse(body || '{}'); } catch { parsed = body; }
          resolve({ status: res.statusCode, body: parsed });
        });
      });
      req.on('error', (e) => { server.close(); reject(e); });
      req.end();
    });
  });
}

test('inferSqlmapDbms：只认 back-end DBMS 行并归一化；识别不出返回 null', () => {
  assert.equal(inferSqlmapDbms([{ text: 'back-end DBMS: MySQL >= 5.6' }]), 'MySQL');
  assert.equal(inferSqlmapDbms([{ text: 'back-end DBMS: Microsoft SQL Server 2019' }]), 'SQL Server');
  assert.equal(inferSqlmapDbms([{ text: 'back-end DBMS: PostgreSQL' }]), 'PostgreSQL');
  assert.equal(inferSqlmapDbms([{ text: 'back-end DBMS: H2 2.2.224' }]), 'H2', '短词 DBMS 走整词表');
  assert.equal(inferSqlmapDbms([{ text: 'back-end DBMS: DB2' }]), 'DB2');
  assert.equal(inferSqlmapDbms([{ text: 'back-end DBMS: ch2x' }]), null, '短词不做子串误命中');
  assert.equal(inferSqlmapDbms([{ text: 'Parameter: id (GET)' }]), null);
  assert.equal(inferSqlmapDbms([{ text: 'back-end DBMS: 某个不认识的内核' }]), null);
  assert.equal(inferSqlmapDbms(null), null);
});

test('sqlmapReportToAiReport：命中 → vulnerability_detected + 高危 + 参数去重注入点', () => {
  const r = sqlmapReportToAiReport('ai-s1', SNAP);
  assert.equal(r.scanId, 'ai-s1');
  assert.equal(r.engine, 'sqlmap');
  assert.equal(r.dbms, 'MySQL');
  assert.equal(r.target.baseUrl, 'http://t.example/item?id=1');
  assert.equal(r.target.method, 'GET');
  assert.equal(r.points.length, 2, '两个参数 → 两个注入点');
  assert.equal(r.points[0].param, 'id');
  assert.equal(r.vulns.length, 2);
  assert.equal(r.vulns[0].technique, 'boolean-based blind / error-based');
  assert.equal(r.vulns[0].riskLevel, 'High');
  assert.equal(r.vulns[0].dbms, 'MySQL');
  assert.ok(r.vulns[0].payloads[0].includes('GTID_SUBSET'), 'payload 原样带入');
  assert.equal(r.summary.verdict, 'vulnerability_detected');
  assert.equal(r.summary.validity.reliable, true);
  assert.match(r.summary.verdictNote, /2 条注入发现/);
});

test('[D421] sqlmapReportToAiReport：位置词映射注入点/vuln 位置；titles 首条带入 title；缺失回退 url', () => {
  const r = sqlmapReportToAiReport('ai-s5', {
    ...SNAP,
    vulns: [
      { param: 'id', technique: 'boolean-based blind', raw: 'x', location: 'GET', titles: ['OR boolean-based blind'] },
      { param: 'pw', technique: 'time-based blind', raw: 'y', location: 'POST', titles: [] },
      { param: 'sid', technique: 'union', raw: 'z', location: 'COOKIE' },
      { param: 'old', technique: 'union', raw: 'w' },
    ],
  });
  assert.deepEqual(r.points.map((p) => p.location), ['url', 'body', 'cookie', 'url']);
  assert.equal(r.vulns[0].locationRaw, 'GET');
  assert.equal(r.vulns[0].title, 'OR boolean-based blind');
  assert.match(r.vulns[1].description, /pw（POST）/);
  assert.equal(r.vulns[2].location, 'cookie');
  assert.equal(r.vulns[3].location, 'url');
});

test('sqlmapReportToAiReport：0 命中 + completed → no_vulnerability_detected；未正常结束 → inconclusive 且不可信', () => {
  const clean = sqlmapReportToAiReport('ai-s2', { ...SNAP, vulns: [], logs: [] });
  assert.equal(clean.summary.verdict, 'no_vulnerability_detected');
  assert.equal(clean.dbms, null, '无 DBMS 行不猜库型');
  assert.match(clean.summary.verdictNote, /不等同于目标不存在注入/);

  const errored = sqlmapReportToAiReport('ai-s3', { ...SNAP, status: 'error', vulns: [] });
  assert.equal(errored.summary.verdict, 'inconclusive', '未正常结束不得算未检出');
  assert.equal(errored.summary.validity.reliable, false);
  const killed = sqlmapReportToAiReport('ai-s4', { ...SNAP, status: 'killed', vulns: [] });
  assert.equal(killed.summary.validity.status, 'stopped');
});

test('POST /api/scan/:id/report/ai（sqlmap 快照）：200 成功，边界 verdict 来自适配报告', async () => {
  saveSqlmapReportSnapshot('ai-snap-1', SNAP);
  const origFetch = globalThis.fetch;
  const prompts = [];
  globalThis.fetch = async (url, init) => {
    prompts.push(String(init?.body || ''));
    return { ok: true, status: 200, json: async () => ({ choices: [{ message: { content: '# sqlmap AI 报告' } }] }) };
  };
  try {
    const res = await request(createApp(), 'POST', '/api/scan/ai-snap-1/report/ai');
    assert.equal(res.status, 200);
    assert.equal(res.body.code, 0);
    assert.equal(res.body.data.success, true);
    assert.ok(res.body.data.content.startsWith('# sqlmap AI 报告'));
    assert.equal(res.body.data.boundary.verdict, 'vulnerability_detected');
    assert.ok(prompts.length >= 1, '应调用 LLM');
    assert.ok(prompts.some((p) => p.includes('GTID_SUBSET') || p.includes('boolean-based blind')), 'sqlmap 命中/技术应进入 prompt');
  } finally {
    globalThis.fetch = origFetch;
  }
});

test('POST /api/scan/:id/report/ai（sqlmap 桥内存记录）：200 成功', async () => {
  bridge.scans.set('ai-mem-1', {
    logs: SNAP.logs, vulns: SNAP.vulns, state: 'completed', child: null, finishedAt: null,
    startedAt: Date.parse(SNAP.startedAt), target: SNAP.target,
  });
  const origFetch = globalThis.fetch;
  globalThis.fetch = async () => ({ ok: true, status: 200, json: async () => ({ choices: [{ message: { content: '# 内存报告' } }] }) });
  try {
    const res = await request(createApp(), 'POST', '/api/scan/ai-mem-1/report/ai');
    assert.equal(res.status, 200);
    assert.equal(res.body.code, 0);
    assert.equal(res.body.data.success, true);
  } finally {
    globalThis.fetch = origFetch;
    bridge.scans.delete('ai-mem-1');
  }
});

test('POST /api/scan/:id/report/ai：内存/台账/sqlmap 都没有 → 仍 404 扫描任务不存在', async () => {
  const res = await request(createApp(), 'POST', '/api/scan/no-such-anywhere/report/ai');
  assert.equal(res.status, 404);
  assert.ok(String(res.body.message).includes('扫描任务不存在'));
});