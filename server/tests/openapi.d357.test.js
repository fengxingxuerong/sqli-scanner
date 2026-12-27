// ============================================================================
// [D357] OpenAPI 清单：从真实 Express 路由表生成，防“文档写了一套、路由是另一套”。
// 断言只钉契约面：规范前缀、路径参数、公开/鉴权标记、SSE/导出响应类型、双入口可达。
// ============================================================================
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createApp } from '../index.js';
import { buildOpenApiDocument } from '../src/api/openApi.js';

const PUBLIC = new Set(['/api/mcp/tools', '/mcp/tools', '/openapi.json', '/api/openapi.json']);

test('[D357] OpenAPI 3.1：路径来自真实路由表，双前缀用 servers 表达', () => {
  const app = createApp();
  const doc = buildOpenApiDocument(app, { publicPaths: PUBLIC });
  assert.equal(doc.openapi, '3.1.0');
  assert.equal(doc.info.title, 'sqli-scanner REST API');
  assert.deepEqual(doc.servers.map((s) => s.url), ['/api', '/']);
  // 端点总数：新增/删除 REST 端点时**必须**同步这里（清单由真实路由表生成，条数即契约）。
  // [D419] 43 → 44：路由表实有 44 条（D418 后漏同步，本批按真实路由表校准）。
  // [D426] 44 → 45：新增 GET /sqlmap/{id}/artifacts/{name}（SQLite 产物下载）。
  // [D433] 45 → 47：新增整套报告 ZIP 端点（内置 /scan/{id}/report/bundle、sqlmap /sqlmap/{id}/report/bundle）。
  assert.equal(Object.keys(doc.paths).length, 47);
  for (const path of ['/health', '/mcp/tools', '/openapi.json', '/scan/start', '/scan/{id}/status', '/scan/{id}/report/export', '/settings/llm', '/collection/parse']) {
    assert.ok(doc.paths[path], `缺少路径 ${path}`);
  }
  assert.ok(doc.paths['/scan/start'].post);
  assert.ok(doc.paths['/settings/llm'].get);
  assert.ok(doc.paths['/settings/llm'].put);
  assert.equal(doc.paths['/collection/parse'].post.summary, '解析集合文件（Burp XML / HAR / Postman / OpenAPI）为批量目标清单');
  assert.equal(doc.paths['/scan/{id}/status'].get.operationId, 'get_scan_id_status');
  assert.equal(doc.paths['/scan/{id}'].get.parameters[0].name, 'id');
});

test('[D357] OpenAPI：公开只读端点 security=[]，数据端点同时给出 header/bearer 两种方案', () => {
  const app = createApp();
  const doc = buildOpenApiDocument(app, { publicPaths: PUBLIC });
  assert.deepEqual(doc.paths['/mcp/tools'].get.security, []);
  assert.deepEqual(doc.paths['/openapi.json'].get.security, []);
  assert.deepEqual(doc.paths['/scan/{id}'].get.security, [{ ApiToken: [] }, { BearerAuth: [] }]);
  assert.equal(doc.components.securitySchemes.ApiToken.name, 'x-api-token');
  assert.equal(doc.components.securitySchemes.BearerAuth.scheme, 'bearer');
});

test('[D357] OpenAPI：operationId 唯一，路径参数均为 {name}，不含 Express 冒号写法', () => {
  const app = createApp();
  const doc = buildOpenApiDocument(app, { publicPaths: PUBLIC });
  const ids = [];
  for (const [path, methods] of Object.entries(doc.paths)) {
    assert.ok(!path.includes(':'), `路径未规范化：${path}`);
    for (const [method, op] of Object.entries(methods)) {
      ids.push(op.operationId);
      assert.ok(!op.operationId.includes(':'), `${method} ${path} operationId 含冒号`);
    }
  }
  assert.equal(new Set(ids).size, ids.length);
});

test('[D357] OpenAPI：SSE / 导出返回类型按端点分流，不一律冒充 JSON', () => {
  const app = createApp();
  const doc = buildOpenApiDocument(app, { publicPaths: PUBLIC });
  assert.ok(doc.paths['/scan/{id}/events'].get.responses['200'].content['text/event-stream']);
  assert.ok(doc.paths['/scan/{id}/report/export'].get.responses['200'].content['application/octet-stream']);
  assert.ok(doc.paths['/health'].get.responses['200'].content['application/json']);
});

test('[D357] OpenAPI：/api/openapi.json 与 /openapi.json 均公开可达且是原始规范', async () => {
  const app = createApp();
  const server = app.listen(0, '127.0.0.1');
  await new Promise((resolve) => server.once('listening', resolve));
  try {
    const { port } = server.address();
    for (const url of ['/api/openapi.json', '/openapi.json']) {
      const res = await fetch(`http://127.0.0.1:${port}${url}`);
      assert.equal(res.status, 200, `${url} 应公开可读`);
      assert.match(res.headers.get('content-type') || '', /application\/json/);
      const body = await res.json();
      assert.equal(body.openapi, '3.1.0');
      assert.equal(Object.keys(body.paths).length, 47);
      assert.ok(body.paths['/sqlmap/{id}/artifacts/{name}'].get, 'SQLite 产物下载端点应进入 OpenAPI');
      assert.ok(body.paths['/scan/{id}/report/bundle'].get, '内置引擎整套报告 ZIP 端点应进入 OpenAPI');
      assert.ok(body.paths['/sqlmap/{id}/report/bundle'].get, 'sqlmap 整套报告 ZIP 端点应进入 OpenAPI');
      assert.ok(body.paths['/scan/start'].post);
      assert.ok(body.paths['/settings/llm'].put);
    }
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
