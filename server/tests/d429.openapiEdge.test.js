// ============================================================================
// d429.openapiEdge.test.js —— [D429] OpenAPI 边界加固与批量规模回归
//
// 覆盖 D428 首版没锁住的边界：
//   ① 循环 $ref 不得卡死/无限递归，跳过项要如实告警；
//   ② allOf 合并、oneOf/anyOf 取首分支造 body 样例；
//   ③ JSON Pointer 转义（~0 / ~1 / %20）；
//   ④ 500 operation 规模展开（不漏请求、不超时）；
//   ⑤ 远程规范 URL 指向云元数据/302 跳云元数据必须被 SSRF 拦截；
//   ⑥ batchPool 300 项故障隔离 + 并发上限（单目标失败不拖垮整批）。
// ============================================================================
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { performance } from 'node:perf_hooks';
import { parseArgs } from '../bin/cli/args.js';
import { loadBatchInput } from '../bin/cli/openapiInput.js';
import { runBatch } from '../bin/cli/batchPool.js';
import { parseRequestCollection } from '../src/core/requestCollectionParser.js';

const parseSpecWrap = (spec, opts) => parseRequestCollection(JSON.stringify(spec), opts);

function withSpecServer(handler) {
  return new Promise((resolve) => {
    const server = http.createServer(handler);
    server.listen(0, '127.0.0.1', () => resolve({
      server,
      url: `http://127.0.0.1:${server.address().port}`,
      close: () => new Promise((done) => server.close(done)),
    }));
  });
}

test('[D429] 循环 $ref（直接自引用 + 自引用 schema）终止、告警，且不影响其它 operation', () => {
  const spec = {
    openapi: '3.0.0',
    servers: [{ url: 'http://t.test' }],
    components: {
      schemas: {
        A: { $ref: '#/components/schemas/B' },
        B: { $ref: '#/components/schemas/A' },
        Node: {
          type: 'object',
          properties: {
            name: { type: 'string', example: 'n' },
            next: { $ref: '#/components/schemas/Node' },
          },
        },
      },
      parameters: { Loop: { $ref: '#/components/parameters/Loop' } },
    },
    paths: {
      '/loop': { get: { parameters: [{ $ref: '#/components/parameters/Loop' }, { name: 'q', in: 'query', example: 'ok' }] } },
      '/node': { post: { requestBody: { content: { 'application/json': { schema: { $ref: '#/components/schemas/Node' } } } } } },
      '/ok': { get: {} },
    },
  };
  const t0 = performance.now();
  const { requests, warnings } = parseSpecWrap(spec);
  const elapsed = performance.now() - t0;
  assert.ok(elapsed < 2000, `循环 $ref 导致解析过慢：${elapsed.toFixed(1)}ms`);
  const loop = requests.find((r) => /\/loop/.test(r.url));
  const ok = requests.find((r) => /\/ok/.test(r.url));
  const node = requests.find((r) => /\/node/.test(r.url));
  assert.ok(loop && /q=ok/.test(loop.url), '循环 parameter 应被跳过，其它参数仍保留');
  assert.ok(ok, '循环 $ref 不应中断后续 operation');
  assert.match(String(node?.body), /"name":"n"/, '自引用 schema 的普通字段仍应造出样例');
  assert.ok(warnings.some((w) => /未解析的 \$ref/.test(w)), `必须点名跳过的 $ref：${JSON.stringify(warnings)}`);
});

test('[D429] allOf 合并字段、oneOf/anyOf 取首分支造 body 样例', () => {
  const spec = {
    openapi: '3.0.0',
    servers: [{ url: 'http://t.test' }],
    components: {
      schemas: {
        Base: {
          type: 'object',
          required: ['id'],
          properties: {
            id: { type: 'integer', example: 7 },
            name: { type: 'string', example: 'alice' },
          },
        },
        Extra: { type: 'object', properties: { role: { type: 'string', example: 'admin' } } },
        Body: {
          allOf: [
            { $ref: '#/components/schemas/Base' },
            { type: 'object', properties: { age: { type: 'integer', example: 30 } } },
          ],
        },
        One: { oneOf: [{ $ref: '#/components/schemas/Extra' }, { type: 'object', properties: { nope: { example: 1 } } }] },
        Any: { anyOf: [{ $ref: '#/components/schemas/Extra' }, { type: 'string', example: 'fallback' }] },
      },
    },
    paths: {
      '/body': { post: { requestBody: { content: { 'application/json': { schema: { $ref: '#/components/schemas/Body' } } } } } },
      '/one': { post: { requestBody: { content: { 'application/json': { schema: { $ref: '#/components/schemas/One' } } } } } },
      '/any': { post: { requestBody: { content: { 'application/json': { schema: { $ref: '#/components/schemas/Any' } } } } } },
    },
  };
  const { requests } = parseSpecWrap(spec);
  const bodyOf = (path) => JSON.parse(requests.find((r) => r.url.endsWith(path)).body);
  const body = bodyOf('/body');
  assert.deepEqual(body, { id: 7, name: 'alice', age: 30 }, `allOf 应合并全部 properties：${JSON.stringify(body)}`);
  assert.deepEqual(bodyOf('/one'), { role: 'admin' }, 'oneOf 应取第一分支');
  assert.deepEqual(bodyOf('/any'), { role: 'admin' }, 'anyOf 应取第一分支');
});

test('[D429] JSON Pointer 转义：~1 → /、~0 → ~、%20 → 空格', () => {
  const spec = {
    openapi: '3.0.0',
    servers: [{ url: 'http://t.test' }],
    components: {
      schemas: {
        'a/b': { type: 'string', example: 'slash' },
        'c~d': { type: 'string', example: 'tilde' },
        'with space': { type: 'string', example: 'space' },
      },
    },
    paths: {
      '/p': {
        get: {
          parameters: [
            { name: 's1', in: 'query', schema: { $ref: '#/components/schemas/a~1b' } },
            { name: 's2', in: 'query', schema: { $ref: '#/components/schemas/c~0d' } },
            { name: 's3', in: 'query', schema: { $ref: '#/components/schemas/with%20space' } },
          ],
        },
      },
    },
  };
  const { requests } = parseSpecWrap(spec);
  assert.equal(requests[0].url, 'http://t.test/p?s1=slash&s2=tilde&s3=space');
});

test('[D429] 500 个 operation 规模展开：不漏请求、不超时', () => {
  const paths = {};
  for (let i = 0; i < 500; i++) {
    paths[`/p${i}`] = {
      get: {
        tags: [i % 2 ? 'odd' : 'even'],
        parameters: [{ name: 'id', in: 'query', example: i }],
      },
    };
  }
  const spec = { openapi: '3.0.0', servers: [{ url: 'http://t.test' }], paths };
  const t0 = performance.now();
  const { requests, warnings } = parseSpecWrap(spec, { tags: 'odd' });
  const elapsed = performance.now() - t0;
  assert.equal(requests.length, 250, 'tags=odd 应恰好展开 250 个 operation');
  assert.equal(requests[0].url, 'http://t.test/p1?id=1');
  assert.equal(requests.at(-1).url, 'http://t.test/p499?id=499');
  assert.ok(elapsed < 3000, `500 operation 展开过慢：${elapsed.toFixed(1)}ms`);
  assert.ok(warnings.some((w) => /共推导 250 个样例请求/.test(w)));
});

test('[D429] 远程规范 SSRF：直连云元数据与 302 跳转云元数据都必须拒启', async () => {
  const args = parseArgs(['--openapi', 'http://169.254.169.254/latest/meta-data/', '--http-timeout', '3000']);
  await assert.rejects(() => loadBatchInput(args), /SSRF|禁止|169\.254/);

  const lab = await withSpecServer((req, res) => {
    if (req.url === '/spec.json') {
      res.writeHead(302, { Location: 'http://169.254.169.254/latest/meta-data/' });
      res.end();
    } else {
      res.writeHead(404);
      res.end('no');
    }
  });
  try {
    const a = parseArgs(['--openapi', `${lab.url}/spec.json`, '--http-timeout', '3000']);
    await assert.rejects(() => loadBatchInput(a), /SSRF|禁止|169\.254/);
  } finally {
    await lab.close();
  }
});

test('[D429] batchPool 300 项规模：并发受限、单目标失败不拖垮整批、全失败可区分', async () => {
  const urls = Array.from({ length: 300 }, (_, i) => `http://t.test/${i}`);
  let active = 0;
  let maxActive = 0;
  const { results, failures, summary } = await runBatch({
    urls,
    concurrency: 16,
    log: () => {},
    scanOne: async (url) => {
      active++;
      maxActive = Math.max(maxActive, active);
      await new Promise((r) => setImmediate(r));
      active--;
      if (Number(url.split('/').pop()) % 7 === 0) throw new Error(`boom ${url}`);
      return {
        riskLevel: 'Low',
        vulns: [],
        finishedAt: new Date().toISOString(),
        summary: { verdict: 'no_vulnerability_detected' },
      };
    },
  });
  assert.equal(results.length, 257);
  assert.equal(failures.length, 43);
  assert.ok(maxActive <= 16 && maxActive >= 2, `并发应受限且生效，maxActive=${maxActive}`);
  assert.equal(summary.total, 300);
  assert.equal(summary.allFailed, false);

  const allBad = await runBatch({
    urls: urls.slice(0, 50),
    concurrency: 8,
    log: () => {},
    scanOne: async () => { throw new Error('dead'); },
  });
  assert.equal(allBad.results.length, 0);
  assert.equal(allBad.summary.failed, 50);
  assert.equal(allBad.summary.allFailed, true, '全失败必须与「扫了但无洞」可区分');
});