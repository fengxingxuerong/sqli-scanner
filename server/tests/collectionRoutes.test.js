// ============================================================================
// tests/collectionRoutes.test.js —— [D403] 集合导入解析端点
//
// 测的不是「能解析出 url」（那在 requestCollectionParser.test.js 里已钉），而是**端点契约**：
//   · 每条目标都带原始报文 `raw`（前端按「单请求文件导入」同一套语义入队）；
//   · 原始 URL 的 scheme 不被报文重建降级（https 仍是 https）；
//   · 非 http(s) / 方法越界的目标被跳过并**点名**，不静默少目标；
//   · 集合导入放宽 body 上限（HAR 动辄数 MB），其余端点仍是 2mb。
// ============================================================================
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createApp } from '../index.js';
import { listenAppSafe } from './support/listenSafe.js';

async function withApp(fn) {
  const app = createApp();
  const server = await listenAppSafe(app);
  const port = server.address().port;
  try {
    await fn(`http://127.0.0.1:${port}`);
  } finally {
    await new Promise((r) => server.close(r));
  }
}

const postJson = (base, path, body) =>
  fetch(`${base}${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });

const harOf = (entries) => JSON.stringify({ log: { version: '1.2', entries } });

test('HAR：每条目标带 raw，且 https 目标不被降级成 http', async () => {
  await withApp(async (base) => {
    const har = harOf([
      {
        request: {
          method: 'GET',
          url: 'https://shop.test/vuln?id=1',
          headers: [{ name: 'Host', value: 'shop.test' }, { name: 'Cookie', value: 's=1' }],
        },
      },
    ]);
    const res = await postJson(base, '/api/collection/parse', { text: har });
    assert.equal(res.status, 200);
    const j = await res.json();
    assert.equal(j.code, 0);
    assert.equal(j.data.format, 'har');
    assert.equal(j.data.total, 1);
    assert.equal(j.data.truncated, false);
    const [item] = j.data.items;
    assert.equal(item.method, 'GET');
    assert.equal(item.url, 'https://shop.test/vuln?id=1', '裸域名的 https 不得被降级');
    assert.match(item.raw, /^GET \/vuln\?id=1 HTTP\/1\.1\r\n/);
    assert.match(item.raw, /Cookie: s=1/);
  });
});

test('Burp XML：base64 request 解码后作为 raw 返回（前端据此还原 body/cookie/header）', async () => {
  await withApp(async (base) => {
    const raw = 'POST /login HTTP/1.1\r\nHost: 127.0.0.1:8150\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nuser=admin&pass=1';
    const xml = `<?xml version="1.0"?><items><item><url><![CDATA[http://127.0.0.1:8150/login]]></url>`
      + `<request base64="true"><![CDATA[${Buffer.from(raw).toString('base64')}]]></request></item></items>`;
    const j = await (await postJson(base, '/api/collection/parse', { text: xml })).json();
    assert.equal(j.data.format, 'burp-xml');
    assert.equal(j.data.items.length, 1);
    assert.equal(j.data.items[0].method, 'POST');
    assert.equal(j.data.items[0].raw, raw);
  });
});

test('非 http(s) 与越界方法：跳过并点名（不静默少目标）', async () => {
  await withApp(async (base) => {
    const har = harOf([
      { request: { method: 'GET', url: 'ftp://bad/3', headers: [] } },
      { request: { method: 'OPTIONS', url: 'http://ok.test/a?id=1', headers: [] } },
      { request: { method: 'GET', url: 'http://ok.test/b?id=1', headers: [] } },
    ]);
    const j = await (await postJson(base, '/api/collection/parse', { text: har })).json();
    assert.equal(j.code, 0);
    assert.equal(j.data.items.length, 1, '只剩可用的那条');
    assert.equal(j.data.items[0].url, 'http://ok.test/b?id=1');
    assert.ok(j.data.warnings.some((w) => /非 http\(s\)/.test(w) && /ftp:\/\/bad\/3/.test(w)));
    assert.ok(j.data.warnings.some((w) => /OPTIONS/.test(w)));
  });
});

test('单个原始报文文本：按 raw 格式返回 1 条', async () => {
  await withApp(async (base) => {
    const text = 'GET /vuln?id=1 HTTP/1.1\r\nHost: 127.0.0.1:8150\r\n\r\n';
    const j = await (await postJson(base, '/api/collection/parse', { text })).json();
    assert.equal(j.data.format, 'raw');
    assert.equal(j.data.items.length, 1);
    assert.equal(j.data.items[0].raw, text);
  });
});

test('无法解析的内容：不抛异常，返回 warnings 且 items 为空', async () => {
  await withApp(async (base) => {
    const j = await (await postJson(base, '/api/collection/parse', { text: '这不是 http 请求' })).json();
    assert.equal(j.code, 0);
    assert.deepEqual(j.data.items, []);
    assert.ok(j.data.warnings.length > 0);
  });
});

test('缺 text / 空 text：400 + INVALID_PARAM(1003)', async () => {
  await withApp(async (base) => {
    for (const body of [{}, { text: '' }, { text: '   ' }, { text: 123 }]) {
      const res = await postJson(base, '/api/collection/parse', body);
      assert.equal(res.status, 400);
      const j = await res.json();
      assert.equal(j.code, 1003);
    }
  });
});

test('body 上限：集合导入放行 >2mb，其余端点仍 413（2mb）', async () => {
  await withApp(async (base) => {
    const big = 'x'.repeat(3 * 1024 * 1024);
    const ok = await postJson(base, '/api/collection/parse', { text: big });
    assert.equal(ok.status, 200, '3MB 的 HAR 文本必须能进集合导入端点');
    const okBody = await ok.json();
    assert.equal(okBody.code, 0);

    const rejected = await postJson(base, '/api/scan/start', { target: { url: 'http://127.0.0.1:1/?id=1' }, padding: big });
    assert.equal(rejected.status, 413);
    const rejectedBody = await rejected.json();
    assert.match(rejectedBody.message, /2mb/);
  });
});
