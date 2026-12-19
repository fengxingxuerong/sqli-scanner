// ============================================================================
// scanRoutes.list.test.js —— GET /api/scans 清单端点（台账 + 在途合并）
//
// 为什么补这条：该端点是 History/首页的"服务端事实源"（D408 起首页也改读它），
// 此前只有 e2e 间接覆盖、没有单测。本文件锁住四条契约：
//   ① 台账按时间新→旧返回，limit 生效（默认 50）；
//   ② 坏行 / 尾部半行跳过，不影响同文件里的有效登记；
//   ③ 内存中的在途扫描覆盖台账同名条目（source=live），且未落盘的 live-only 也进清单；
//   ④ 设了 reportToken 时未带 token → 401，带上才 200；
//   ⑤ [D413] offset 分页与全量 total：limit 不改变 total，翻页不重不漏，非法 offset 按 0。
// ============================================================================
import { test, beforeEach, after } from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createRoutes } from '../src/api/scanRoutes.js';
import { listenAppSafe } from './support/listenSafe.js';

const TMP = mkdtempSync(join(tmpdir(), 'sqli-list-test-'));
const LEDGER = join(TMP, 'ledger');
process.env.SQLI_LEDGER_DIR = LEDGER;
after(() => rmSync(TMP, { recursive: true, force: true }));

function ledgerRow(scanId, startedAt, extra = {}) {
  return {
    scanId,
    target: `http://t/${scanId}`,
    method: 'GET',
    startedAt,
    finishedAt: startedAt,
    points: 1,
    vulns: 0,
    payloadHits: 0,
    verdict: 'no_vulnerability_detected',
    highestRisk: null,
    dbms: null,
    files: ['report.json', 'meta.json'],
    recordedAt: startedAt,
    ...extra,
  };
}

function writeLedgerLines(lines) {
  mkdirSync(LEDGER, { recursive: true });
  const text = lines.map((l) => (typeof l === 'string' ? l : JSON.stringify(l))).join('\n');
  writeFileSync(join(LEDGER, 'index.jsonl'), text, 'utf8');
}

async function fetchScans(sm, query = '', opts = {}) {
  const app = express();
  app.use('/api', createRoutes({ scanManager: sm, reportToken: '', ...opts }));
  const server = await listenAppSafe(app);
  try {
    const headers = opts.headers || {};
    const res = await fetch(`http://127.0.0.1:${server.address().port}/api/scans${query}`, { headers });
    return { status: res.status, body: await res.json() };
  } finally {
    await new Promise((r) => server.close(r));
  }
}

beforeEach(() => {
  writeLedgerLines([]);
});

test('① 台账清单：新→旧排序，limit 生效，riskLevel 取 highestRisk', async () => {
  writeLedgerLines([
    ledgerRow('s1', '2026-12-18T01:00:00.000Z'),
    ledgerRow('s2', '2026-12-18T02:00:00.000Z', { highestRisk: 'High', vulns: 2 }),
    ledgerRow('s3', '2026-12-18T03:00:00.000Z', { highestRisk: 'Critical', vulns: 1 }),
  ]);
  const sm = { scans: new Map() };
  const all = await fetchScans(sm);
  assert.equal(all.status, 200);
  assert.equal(all.body.code, 0);
  assert.deepEqual(all.body.data.scans.map((r) => r.scanId), ['s3', 's2', 's1']);
  assert.equal(all.body.data.total, 3);
  assert.equal(all.body.data.scans[0].source, 'ledger');
  assert.equal(all.body.data.scans[0].riskLevel, 'Critical');
  assert.equal(all.body.data.scans[2].riskLevel, null);

  const one = await fetchScans(sm, '?limit=1');
  assert.deepEqual(one.body.data.scans.map((r) => r.scanId), ['s3']);
  // [D413] total 改为全量去重条数：limit=1 只收窄本页行数，不再把 total 截成 1
  assert.equal(one.body.data.total, 3);
  assert.equal(one.body.data.offset, 0);
  assert.equal(one.body.data.limit, 1);
});

test('② 坏行与尾部半行跳过，不影响有效登记', async () => {
  writeLedgerLines([
    ledgerRow('ok1', '2026-12-18T01:00:00.000Z'),
    '{bad json line',
    ledgerRow('ok2', '2026-12-18T02:00:00.000Z'),
    '{"scanId":"torn"', // 尾部半行（无换行收尾）——JSON.parse 失败应被跳过
  ]);
  const sm = { scans: new Map() };
  const { body } = await fetchScans(sm);
  assert.deepEqual(body.data.scans.map((r) => r.scanId), ['ok2', 'ok1']);
  assert.equal(body.data.total, 2);
});

test('③ 内存 live 扫描覆盖台账同名条目，且 live-only 也进清单', async () => {
  writeLedgerLines([
    ledgerRow('s1', '2026-12-18T01:00:00.000Z', { target: 'http://old/s1', highestRisk: 'Low' }),
    ledgerRow('s2', '2026-12-18T02:00:00.000Z'),
  ]);
  const liveReport = {
    target: { baseUrl: 'http://live/s1' },
    startedAt: '2026-12-18T01:00:00.000Z',
    points: [{}, {}],
    vulns: [{ riskLevel: 'High' }, { riskLevel: 'Medium' }],
    dbms: 'MySQL',
    summary: { verdict: 'vulnerability_detected' },
  };
  const sm = {
    scans: new Map([
      ['s1', { status: 'completed', report: liveReport }],
      ['live-only', { status: 'running', report: { target: { url: 'http://live/only' }, startedAt: '2026-12-18T04:00:00.000Z' } }],
    ]),
  };
  const { body } = await fetchScans(sm);
  const rows = body.data.scans;
  assert.deepEqual(rows.map((r) => r.scanId), ['live-only', 's2', 's1']);
  const s1 = rows.find((r) => r.scanId === 's1');
  assert.equal(s1.source, 'live');
  assert.equal(s1.target, 'http://live/s1');
  assert.equal(s1.riskLevel, 'High');
  assert.equal(s1.points, 2);
  assert.equal(s1.vulns, 2);
  assert.equal(s1.dbms, 'MySQL');
  assert.equal(rows.find((r) => r.scanId === 'live-only').status, 'running');
  assert.equal(body.data.total, 3);
});

test('④ 设了 reportToken：未带 token → 401，带 x-api-token → 200', async () => {
  writeLedgerLines([ledgerRow('s1', '2026-12-18T01:00:00.000Z')]);
  const sm = { scans: new Map() };
  const app = express();
  app.use('/api', createRoutes({ scanManager: sm, reportToken: 'sekret' }));
  const server = await listenAppSafe(app);
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    const bare = await fetch(`${base}/api/scans`);
    assert.equal(bare.status, 401);
    const ok = await fetch(`${base}/api/scans`, { headers: { 'x-api-token': 'sekret' } });
    assert.equal(ok.status, 200);
    assert.equal((await ok.json()).data.total, 1);
  } finally {
    await new Promise((r) => server.close(r));
  }
});

test('⑤ [D413] offset 分页：翻页不重不漏，total 恒为全量去重条数，非法 offset 按 0', async () => {
  const times = ['01', '02', '03', '04', '05'];
  writeLedgerLines(times.map((t) => ledgerRow(`p${t}`, `2026-12-18T${t}:00:00.000Z`)));
  const sm = { scans: new Map() };
  const ids = (r) => r.body.data.scans.map((x) => x.scanId);

  const p1 = await fetchScans(sm, '?limit=2');
  assert.deepEqual(ids(p1), ['p05', 'p04']);
  assert.equal(p1.body.data.total, 5);
  assert.equal(p1.body.data.offset, 0);

  const p2 = await fetchScans(sm, '?limit=2&offset=2');
  assert.deepEqual(ids(p2), ['p03', 'p02']);
  assert.equal(p2.body.data.total, 5);
  assert.equal(p2.body.data.offset, 2);
  assert.equal(p2.body.data.limit, 2);

  const p3 = await fetchScans(sm, '?limit=2&offset=4');
  assert.deepEqual(ids(p3), ['p01']);
  assert.equal(p3.body.data.total, 5);

  const beyond = await fetchScans(sm, '?limit=2&offset=99');
  assert.deepEqual(ids(beyond), []);
  assert.equal(beyond.body.data.total, 5);

  const neg = await fetchScans(sm, '?limit=2&offset=-3');
  assert.deepEqual(ids(neg), ['p05', 'p04']);
  assert.equal(neg.body.data.offset, 0);

  const nan = await fetchScans(sm, '?limit=2&offset=abc');
  assert.deepEqual(ids(nan), ['p05', 'p04']);
  assert.equal(nan.body.data.offset, 0);
});

test('⑥ [D413] 分页与 live 合并：在途扫描插到最前，翻页页界仍不重不漏，total 含 live-only', async () => {
  writeLedgerLines([
    ledgerRow('l1', '2026-12-18T01:00:00.000Z'),
    ledgerRow('l2', '2026-12-18T02:00:00.000Z'),
    ledgerRow('l3', '2026-12-18T03:00:00.000Z'),
  ]);
  const sm = {
    scans: new Map([
      ['live-new', { status: 'running', report: { target: { url: 'http://live/new' }, startedAt: '2026-12-18T09:00:00.000Z' } }],
    ]),
  };
  const ids = (r) => r.body.data.scans.map((x) => x.scanId);
  const a = await fetchScans(sm, '?limit=2');
  assert.deepEqual(ids(a), ['live-new', 'l3']);
  assert.equal(a.body.data.total, 4);
  const b = await fetchScans(sm, '?limit=2&offset=2');
  assert.deepEqual(ids(b), ['l2', 'l1']);
  assert.equal(b.body.data.total, 4);
});
