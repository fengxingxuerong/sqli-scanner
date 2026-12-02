// ============================================================================
// mcp.requestFile.d357.test.js —— D357 第四批：原始 HTTP 请求导入
//
// 目标：agent 从 Burp/curl 复制一段请求即可跑，不再手工拆 URL/header/cookie/body；
// 同时保留原始 body 给 preflight 基线，不能把 multipart/表单重新编码成另一种形态。
// ============================================================================
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { buildToolDispatch, createToolContext } from '../src/mcp/tools.js';
import { applyRequestFile } from '../src/mcp/mcpRequest.js';

const parse = (result) => JSON.parse(result.content[0].text);

function manager(overrides = {}) {
  return {
    scans: new Map(),
    status: () => null,
    getReport: () => null,
    async start() { return 'raw-scan'; },
    ...overrides,
  };
}

const FORM_RAW = [
  'POST /login?next=%2Fhome HTTP/1.1',
  'Host: example.invalid',
  'Content-Type: application/x-www-form-urlencoded',
  'Cookie: session=abc; uid=7',
  'X-Test: raw',
  '',
  'user=alice&pass=secret',
].join('\r\n');

test('[D357] request：表单请求拆出 URL/method/header/cookie/bodyParams', async () => {
  let started;
  const sm = manager({ async start(input) { started = input; return 'raw-form'; } });
  const dispatch = buildToolDispatch(createToolContext({ scanManager: sm }));
  const res = await dispatch.callTool('run_scan', { request: FORM_RAW });
  assert.equal(res.isError, undefined);
  assert.equal(started.url, 'http://example.invalid/login?next=%2Fhome');
  assert.equal(started.method, 'POST');
  assert.equal(started.headerParams['X-Test'], 'raw');
  assert.equal(started.headerParams.Host, undefined, 'Host 由 URL 携带，不重复进 headerParams');
  assert.equal(started.headerParams.Cookie, undefined, 'Cookie 必须拆成 cookieParams');
  assert.equal(started.cookieParams.session, 'abc');
  assert.equal(started.cookieParams.uid, '7');
  assert.equal(started.bodyParams.user, 'alice');
  assert.equal(started.bodyParams.pass, 'secret');
});

test('[D357] request：JSON body 走 jsonBody 叶子，原始 body 保留给基线', async () => {
  const raw = [
    'POST /api/item HTTP/1.1',
    'Host: example.invalid',
    'Content-Type: application/json',
    '',
    '{"user":{"id":7},"q":"x"}',
  ].join('\n');
  const normalized = applyRequestFile({ request: raw });
  assert.equal(normalized._requestRawBody, '{"user":{"id":7},"q":"x"}');
  assert.equal(normalized._contentType, 'application/json');

  let started;
  const sm = manager({ async start(input) { started = input; return 'raw-json'; } });
  const dispatch = buildToolDispatch(createToolContext({ scanManager: sm }));
  await dispatch.callTool('run_scan', { request: raw });
  assert.equal(started.jsonBody.user.id, 7);
  assert.equal(started.jsonBody.q, 'x');
});

test('[D357] request：显式 url/method 优先于原始请求（只替换目标，不丢原始形态）', async () => {
  let started;
  const sm = manager({ async start(input) { started = input; return 'raw-override'; } });
  const dispatch = buildToolDispatch(createToolContext({ scanManager: sm }));
  await dispatch.callTool('run_scan', {
    request: FORM_RAW,
    url: 'http://example.invalid/override?id=2',
    method: 'PUT',
  });
  assert.equal(started.url, 'http://example.invalid/override?id=2');
  assert.equal(started.method, 'PUT');
  assert.equal(started.headerParams['X-Test'], 'raw', '原始 header 仍应保留');
  assert.equal(started.bodyParams.user, 'alice', '原始 body 仍应保留');
});

test('[D357] request：非法原始请求在启动前拒绝', async () => {
  let starts = 0;
  const sm = manager({ async start() { starts += 1; return 'should-not-start'; } });
  const dispatch = buildToolDispatch(createToolContext({ scanManager: sm }));
  const res = await dispatch.callTool('run_scan', { request: 'not-a-http-request' });
  assert.equal(res.isError, true);
  assert.equal(parse(res).error.code, 'INVALID_PARAM');
  assert.equal(starts, 0);
});

test('[D357] request 与 authProfile 同用：原始 Cookie + 显式认证合并', async () => {
  let started;
  const sm = manager({ async start(input) { started = input; return 'raw-auth'; } });
  const dispatch = buildToolDispatch(createToolContext({ scanManager: sm }));
  await dispatch.callTool('run_scan', {
    request: FORM_RAW,
    authProfile: { type: 'cookie', cookie: 'tenant=t1' },
  });
  assert.equal(started.cookieParams.session, 'abc');
  assert.equal(started.cookieParams.tenant, 't1');
});

test('[D357] preflight：原始表单 body 原样发送，不重新编码', async () => {
  const seen = [];
  const server = createServer((req, res) => {
    let body = '';
    req.setEncoding('utf8');
    req.on('data', (chunk) => { body += chunk; });
    req.on('end', () => {
      seen.push({ method: req.method, body, headers: req.headers });
      res.writeHead(200, { 'Content-Type': 'text/plain' }).end('ok');
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const port = server.address().port;
    const raw = [
      'POST /submit?id=1 HTTP/1.1',
      `Host: 127.0.0.1:${port}`,
      'Content-Type: application/x-www-form-urlencoded',
      'Cookie: session=raw',
      '',
      'user=alice&pass=secret',
    ].join('\r\n');
    const dispatch = buildToolDispatch(createToolContext({ scanManager: manager() }));
    const result = parse(await dispatch.callTool('preflight', { request: raw }));
    assert.equal(result.reachable, true);
    assert.equal(seen.length, 1, '预检只发一次基线');
    assert.equal(seen[0].method, 'POST');
    assert.equal(seen[0].body, 'user=alice&pass=secret');
    assert.equal(seen[0].headers['content-type'], 'application/x-www-form-urlencoded');
    assert.equal(seen[0].headers.cookie, 'session=raw');
    assert.ok(result.points.some((p) => p.location === 'body' && p.param === 'user'));
  } finally {
    server.closeAllConnections?.();
    await new Promise((resolve) => server.close(resolve));
  }
});
