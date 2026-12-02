// [D352] MCP 契约回归：真实临时台账、真实 HTTP preflight 与真实扫描总超时。
// 不 mock listScans/HTTP 落点；这些正是交接文档点名的确定性缺陷。
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildToolDispatch, createToolContext } from '../src/mcp/tools.js';
import { recordScan } from '../src/services/scanLedger.js';
import { ScanManager } from '../src/engine/ScanManager.js';
// [D352] 直连两个新模块：mcpRequest / mcpResults 是本次新增真源，不能只经 tools.js 间接覆盖
import { buildMcpTarget, applyMcpTimeouts } from '../src/mcp/mcpRequest.js';
import { mcpError, findingsPage, reportPayload } from '../src/mcp/mcpResults.js';
import { ErrorCode } from '../src/core/errors.js';

const parse = (result) => JSON.parse(result.content[0].text);

function emptyManager() {
  return {
    scans: new Map(),
    status: () => null,
    getReport: () => null,
    exportReport: (_id, _format, report) => JSON.stringify(report, null, 2),
  };
}

function withTempLedger(fn) {
  const dir = mkdtempSync(join(tmpdir(), 'mcp-d352-ledger-'));
  const previous = process.env.SQLI_LEDGER_DIR;
  process.env.SQLI_LEDGER_DIR = dir;
  return Promise.resolve().then(() => fn(dir)).finally(() => {
    if (previous === undefined) delete process.env.SQLI_LEDGER_DIR;
    else process.env.SQLI_LEDGER_DIR = previous;
    rmSync(dir, { recursive: true, force: true });
  });
}

test('AGT-01：真实台账归档后 get_scan_status/list_scans 保留 scanId 与元数据', async () => {
  await withTempLedger(async () => {
    recordScan({
      scanId: 'archived-d352', target: { url: 'http://example.invalid/item?id=1', method: 'GET' },
      startedAt: '2026-12-01T00:00:00.000Z', finishedAt: '2026-12-01T00:00:01.000Z',
      points: [], vulns: [], dbms: 'MySQL', summary: { verdict: 'no_vulnerability_detected' },
    });
    const dispatch = buildToolDispatch(createToolContext({ scanManager: emptyManager() }));
    const status = parse(await dispatch.callTool('get_scan_status', { scanId: 'archived-d352' }));
    assert.equal(status.scanId, 'archived-d352');
    assert.equal(status.status, 'finished');
    assert.equal(status.source, 'ledger');
    assert.equal(status.verdict, 'no_vulnerability_detected');
    const list = parse(await dispatch.callTool('list_scans', { limit: 1 }));
    assert.equal(list.recent[0].scanId, 'archived-d352');
    assert.equal(list.recent[0].target, 'http://example.invalid/item?id=1');
    const missing = await dispatch.callTool('get_scan_status', { scanId: 'missing-d352' });
    assert.equal(missing.isError, true);
    assert.deepEqual(parse(missing).error, { code: 'SCAN_NOT_FOUND', message: '扫描不存在或已归档', retryable: false });
  });
});

test('AGT-05：preflight 对 POST 发送真实 body、headers 与 cookie，不降级为 GET', async () => {
  const seen = [];
  const server = createServer((req, res) => {
    let body = '';
    req.setEncoding('utf8');
    req.on('data', (chunk) => { body += chunk; });
    req.on('end', () => {
      seen.push({ method: req.method, url: req.url, body, headers: req.headers });
      if (req.method !== 'POST') { res.writeHead(405).end(); return; }
      res.writeHead(200, { 'Content-Type': 'text/plain' }).end('authorized baseline');
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const dispatch = buildToolDispatch(createToolContext({ scanManager: emptyManager() }));
    const result = parse(await dispatch.callTool('preflight', {
      url: `http://127.0.0.1:${server.address().port}/submit?id=1`, method: 'POST',
      body: '{"user":{"id":7}}', headers: 'Content-Type:application/json,X-Test-Baseline:d352', cookie: 'session=baseline',
    }));
    assert.equal(result.reachable, true);
    assert.equal(result.baseline.status, 200);
    assert.equal(seen.length, 1, '预检只应发送一次基线请求');
    assert.equal(seen[0].method, 'POST');
    assert.equal(seen[0].body, '{"user":{"id":7}}');
    assert.equal(seen[0].headers['x-test-baseline'], 'd352');
    assert.equal(seen[0].headers.cookie, 'session=baseline');
    assert.ok(result.points.some((p) => p.location === 'body' && p.param === 'user.id'));
  } finally {
    server.closeAllConnections?.();
    await new Promise((resolve) => server.close(resolve));
  }
});

test('AGT-03：报告和发现可稳定分页，报告不再无游标硬截断', async () => {
  const report = {
    scanId: 'page-d352', summary: { verdict: 'no_vulnerability_detected' },
    vulns: Array.from({ length: 5 }, (_, i) => ({ id: `v${i}`, technique: 'error', payloads: [] })),
  };
  const manager = { ...emptyManager(), getReport: () => report };
  const dispatch = buildToolDispatch(createToolContext({ scanManager: manager }));
  const findings = parse(await dispatch.callTool('get_findings', { scanId: 'page-d352', offset: 2, limit: 2 }));
  assert.deepEqual(findings.findings.map((v) => v.id), ['v2', 'v3']);
  assert.deepEqual(findings.page, { offset: 2, limit: 2, total: 5, nextOffset: 4 });
  const first = parse(await dispatch.callTool('get_report', { scanId: 'page-d352', section: 'summary' }));
  // 分节取的是报告里的 summary 节本体（findings 侧 D153 会补 triage，故只断言节内容前缀与长度一致）
  assert.ok(first.content.startsWith('{"verdict":"no_vulnerability_detected"'), `summary 节应只含 summary：${first.content}`);
  assert.equal(first.section, 'summary');
  assert.equal(first.truncated, false);
  const long = parse(await dispatch.callTool('get_report', { scanId: 'page-d352', section: 'summary', offset: 4, limit: 8 }));
  // 窗口语义：content 必须等于同一串的 [4,12) 切片，游标指向 12，且明确标记还有后续
  assert.equal(long.content, first.content.slice(4, 12));
  assert.equal(long.content.length, 8);
  assert.equal(long.offset, 4);
  assert.equal(long.totalChars, first.content.length);
  assert.equal(long.nextOffset, 12);
  assert.equal(long.truncated, true);
});

test('AGT-02：requestTimeoutMs 与 totalTimeoutMs 分流，总超时终止扫描并留下结构化错误', async () => {
  const sm = new ScanManager({ retireTtlMs: 60000 });
  sm.parser = { discover: async () => { await new Promise((resolve) => setTimeout(resolve, 500)); return []; } };
  const dispatch = buildToolDispatch(createToolContext({ scanManager: sm }));
  const run = parse(await dispatch.callTool('run_scan', {
    url: 'http://127.0.0.1:9/item?id=1', technique: 'error', requestTimeoutMs: 2345, totalTimeoutMs: 20,
  }));
  assert.ok(run.scanId);
  assert.equal(sm.scans.get(run.scanId).target.config.timeoutMs, 2345);
  assert.equal(sm.scans.get(run.scanId).target.config.totalTimeoutMs, 20);
  const deadline = Date.now() + 2000;
  let state;
  while (Date.now() < deadline) {
    state = sm.scans.get(run.scanId);
    if (state?.status === 'error') break;
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  assert.equal(state?.status, 'error');
  const report = sm.getReport(run.scanId);
  assert.equal(report.finishedAt, null);
  assert.equal(report.summary.executionError.code, 'SCAN_TIMEOUT');
  assert.equal(report.summary.executionError.retryable, true);
  assert.ok(sm.getSignal(run.scanId)?.aborted, '总超时必须中断扫描级在途请求');
  const status = parse(await dispatch.callTool('get_scan_status', { scanId: run.scanId }));
  assert.equal(status.error.code, 'SCAN_TIMEOUT');
  assert.equal(status.error.retryable, true);
});

test('AGT-02：旧 timeoutMs 保持总超时兼容语义，不再写入单请求超时', async () => {
  const sm = { scans: new Map(), started: null, async start(input) { this.started = input; return 'compat-d352'; } };
  const dispatch = buildToolDispatch(createToolContext({ scanManager: sm }));
  await dispatch.callTool('run_scan', { url: 'http://example.invalid/?id=1', timeoutMs: 12345 });
  assert.equal(sm.started.config.totalTimeoutMs, 12345);
  assert.equal(sm.started.config.timeoutMs, undefined);
  await dispatch.callTool('run_scan', { url: 'http://example.invalid/?id=1', requestTimeoutMs: 3456 });
  assert.equal(sm.started.config.timeoutMs, 3456);
  assert.equal(sm.started.config.totalTimeoutMs, undefined);
});

test('D352：buildMcpTarget 空 headers/cookie 不落 target，非法 body JSON 报 INVALID_PARAM', () => {
  const bare = buildMcpTarget({ url: 'http://example.invalid/?id=1', headers: '   ', cookie: '' });
  assert.equal(bare.headerParams, undefined);
  assert.equal(bare.cookieParams, undefined);
  const full = buildMcpTarget({
    url: 'http://example.invalid/?id=1', method: 'post',
    headers: 'X-Trace: abc', cookie: 'sid=1; role=user',
    body: '{"a":1}',
  });
  assert.equal(full.method, 'POST');
  assert.deepEqual(full.headerParams, { 'X-Trace': 'abc' });
  assert.deepEqual(full.cookieParams, { sid: '1', role: 'user' });
  assert.ok(full.jsonBody || full.bodyParams, 'JSON body 必须落进注入面，不能静默丢弃');
  assert.throws(
    () => buildMcpTarget({ url: 'http://example.invalid/?id=1', body: '{bad' }),
    (error) => error.code === ErrorCode.INVALID_PARAM,
  );
});

test('D352：mcpError 符号化错误码，findingsPage 与 reportPayload 游标自洽', () => {
  const err = mcpError({ code: ErrorCode.SCAN_TIMEOUT, message: '超时' });
  assert.deepEqual(err, { code: 'SCAN_TIMEOUT', message: '超时', retryable: true });
  assert.equal(mcpError({ code: ErrorCode.INVALID_PARAM, message: '参数错' }).retryable, false);
  assert.equal(mcpError(new Error('boom')).code, 'TOOL_CALL_FAILED');
  const page = findingsPage({ vulns: [1, 2, 3, 4, 5] }, { offset: 2, limit: 2 });
  assert.deepEqual(page, { offset: 2, limit: 2, total: 5, nextOffset: 4 });
  const minified = '{"verdict":"x"}';
  const out = reportPayload(minified, 'json', { scanId: 's1' }, { offset: 1 });
  assert.equal(out.raw, false);
  assert.equal(out.payload.scanId, 's1');
  assert.equal(out.payload.content, minified.slice(1));
  assert.equal(out.payload.truncated, false);
  assert.equal(out.payload.nextOffset, null);
  const windowed = reportPayload(minified, 'json', { scanId: 's1' }, { offset: 1, limit: 3 });
  assert.equal(windowed.payload.content, minified.slice(1, 4));
  assert.equal(windowed.payload.totalChars, minified.length);
  assert.equal(windowed.payload.nextOffset, 4);
  assert.equal(windowed.payload.truncated, true);
  assert.deepEqual(reportPayload('plain', 'text', { scanId: 's1' }, {}), { raw: true, text: 'plain' });
  const cfg = {};
  applyMcpTimeouts(cfg, { requestTimeoutMs: 111, totalTimeoutMs: 222 });
  assert.deepEqual(cfg, { timeoutMs: 111, totalTimeoutMs: 222 });
});
