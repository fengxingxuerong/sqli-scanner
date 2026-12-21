// ============================================================================
// d428.openapiCli.test.js —— --openapi / --openapi-base / --openapi-tags 接线
//
// 判据不是「args 里多了三个字段」，而是：
//   ① parseArgs 认出三旗标且不落 unknownFlags；
//   ② loadBatchInput 能把本地规范/URL 规范展开成带 base 与 tags 过滤的目标；
//   ③ 传错来源（普通 URL 列表 / 非规范 -m）必须拒启，不静默扫空或扫错；
//   ④ 互斥旗标在入口被拒，不静默忽略。
// ============================================================================
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { parseArgs } from '../bin/cli/args.js';
import { loadBatchInput } from '../bin/cli/openapiInput.js';

const CLI = fileURLToPath(new URL('../bin/cli.js', import.meta.url));

function withTempDir(fn) {
  const dir = mkdtempSync(join(tmpdir(), 'sqli-d428-'));
  try { return fn(dir); } finally { rmSync(dir, { recursive: true, force: true }); }
}

test('[D428] 旗标解析：--openapi/--openapi-base/--openapi-tags 进 args 且不落 unknownFlags', () => {
  const a = parseArgs(['--openapi', 'spec.json', '--openapi-base', 'http://127.0.0.1:8150', '--openapi-tags', 'scan,admin']);
  assert.equal(a.openapi, 'spec.json');
  assert.equal(a.openapiBase, 'http://127.0.0.1:8150');
  assert.equal(a.openapiTags, 'scan,admin');
  assert.deepEqual(a.unknownFlags, [], '三个旗标都必须被正式解析');
});

test('[D428] 本地规范：--openapi-base 补 host-less，--openapi-tags 过滤 operation', async () => {
  await withTempDir(async (dir) => {
    const file = join(dir, 'openapi.json');
    writeFileSync(file, JSON.stringify({
      openapi: '3.0.0',
      paths: {
        '/keep': { get: { tags: ['scan'], parameters: [{ name: 'id', in: 'query', example: 1 }] } },
        '/drop': { get: { tags: ['other'] } },
      },
    }));
    const args = parseArgs(['--openapi', file, '--openapi-base', 'http://lab.test:8080', '--openapi-tags', 'scan']);
    const expanded = await loadBatchInput(args);
    assert.equal(expanded.kind, 'collection');
    assert.equal(expanded.format, 'openapi');
    assert.deepEqual(expanded.items.map((i) => i.url), ['http://lab.test:8080/keep?id=1']);
  });
});

test('[D428] URL 规范：拉取规格并用规格自身 origin 解析相对 servers', async () => {
  const http = await import('node:http');
  const spec = JSON.stringify({
    openapi: '3.0.0',
    servers: [{ url: '/api' }],
    paths: { '/ping': { get: { parameters: [{ name: 'q', in: 'query', example: 'v' }] } } },
  });
  const server = http.createServer((req, res) => {
    if (req.url === '/spec.json') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(spec);
    } else {
      res.writeHead(404); res.end('no');
    }
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const port = server.address().port;
    const args = parseArgs(['--openapi', `http://127.0.0.1:${port}/spec.json`, '--http-timeout', '5000']);
    const expanded = await loadBatchInput(args);
    assert.equal(expanded.format, 'openapi');
    assert.equal(expanded.items[0].url, `http://127.0.0.1:${port}/api/ping?q=v`);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test('[D428] 误用 --openapi 指向普通 URL 列表：拒启并说明，不静默当裸 URL 扫', async () => {
  await withTempDir(async (dir) => {
    const file = join(dir, 'urls.txt');
    writeFileSync(file, 'http://a.test/1\n');
    const args = parseArgs(['--openapi', file]);
    await assert.rejects(() => loadBatchInput(args), /无法解析为 OpenAPI\/Swagger/);
  });
});

test('[D428] -m 非 OpenAPI 文件配 --openapi-base：拒启，不静默忽略基址', async () => {
  await withTempDir(async (dir) => {
    const file = join(dir, 'urls.txt');
    writeFileSync(file, 'http://a.test/1\n');
    const args = parseArgs(['-m', file, '--openapi-base', 'http://base.test']);
    await assert.rejects(() => loadBatchInput(args), /仅适用于 OpenAPI\/Swagger/);
  });
});

test('[D428] 入口互斥：--openapi 与 -m 同给必须退出 1 并点名冲突', () => {
  const r = spawnSync(process.execPath, [CLI, '--openapi', 'a.json', '-m', 'b.txt'], { encoding: 'utf8' });
  assert.equal(r.status, 1);
  assert.match(r.stderr, /--openapi 与 -m\/--batch 只能给一个/);
});