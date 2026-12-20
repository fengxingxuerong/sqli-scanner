// ============================================================================
// graphqlRawBody.test.js —— [D422] GraphQL 裸查询 body（application/graphql）通道
// ============================================================================
// 背景：现代 GraphQL 服务常用 `Content-Type: application/graphql` 直接 POST 查询原文
// （`{ pastes(filter: "x") { id } }`），不经 JSON `{query:"…"}` 包裹。此前：
//   · CLI `-r` 抓到这种包：body 不合法 JSON/表单 ⇒ 整段被静默丢弃 ⇒ 0 注入点；
//   · CLI `--body '<query>'`：JSON.parse 直接抛错；
//   · REST/MCP：没有承载字段（jsonBody 是对象、xmlBody 要 XML）。
// 本文件钉住：发现（只取双引号字面量，骨架不动）→ 构造（只换该字面量 + CT 兜底）→
// 入口接线（CLI --graphql-body / -r / --body+CT、REST sanitizeStart、MCP buildMcpTarget）。
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { writeFileSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createTarget } from '../src/engine/models.js';
import { TargetParser } from '../src/engine/TargetParser.js';
import { buildInjectionRequest } from '../src/engine/injection.js';
import { sanitizeStart } from '../src/api/scanRoutes.js';
import { buildMcpTarget, prepareMcpArgs } from '../src/mcp/mcpRequest.js';
import { parseArgs, runSingleScan, applyRequestFile } from '../bin/cli.js';
import { pickGraphqlBody, parseCliBody } from '../bin/cli/graphqlBody.js';

const URL = 'http://127.0.0.1:9999/graphql';
const QUERY = '{ pastes(filter: "x") { id title } }';

function rawTarget(graphqlBody, extra = {}) {
  return createTarget({ url: URL, method: 'POST', graphqlBody, ...extra });
}

async function discover(target) {
  return new TargetParser({}).discover(target);
}

/** 跑真实 CLI 入口，捕获递给 ScanManager.start() 的 input（不让真扫描发生） */
async function inputFromArgs(args) {
  let captured = null;
  const SENTINEL = Symbol('stop-here');
  const stub = {
    async start(input) {
      captured = input;
      throw SENTINEL;
    },
  };
  await assert.rejects(
    () => runSingleScan(stub, args.url || URL, args),
    (e) => e === SENTINEL,
    'runSingleScan 应在 start() 抛出的哨兵处停下'
  );
  assert.ok(captured, 'runSingleScan 没有调用 ScanManager.start()，接线断在更早的地方');
  return captured;
}

// ── 发现 ────────────────────────────────────────────────────────────────────

test('D422-①: 裸查询 body 生成字面量注入点（carrier=graphqlRaw，不再整串当参数）', async () => {
  const target = rawTarget(QUERY);
  assert.equal(target.graphqlBody, QUERY);
  const points = await discover(target);
  assert.equal(points.length, 1);
  const p = points[0];
  assert.equal(p.location, 'body');
  assert.equal(p.param, 'filter');
  assert.equal(p.originalValue, 'x');
  assert.equal(p.carrier, 'graphqlRaw');
  assert.equal(p.graphqlArgName, 'filter');
  assert.equal(p.graphqlPath, undefined, '裸查询不经 JSON 路径，不应带 graphqlPath');
  assert.equal(typeof p.graphqlLiteralStart, 'number');
  assert.equal(target.graphqlBody, QUERY, '发现不得改动 target 原文');
});

test('D422-②: 多字面量/重名/无名各成点，命名与 JSON query 通道同规则', async () => {
  const q = 'query Q { a(filter: "x") { id } b(filter: "y") { id } c(text: "z") { id } }';
  const points = await discover(rawTarget(q));
  assert.deepEqual(points.map((p) => `${p.param}=${p.originalValue}`), [
    'filter=x',
    'filter[2]=y',
    'text=z',
  ]);
  // 无名参数（顶层数组字面量之类不会出现；用两个无名场景验证 literal 递增）
  const q2 = '{ a(x: "one", y: "two") { id } }';
  const pts2 = await discover(rawTarget(q2));
  assert.deepEqual(pts2.map((p) => p.param), ['x', 'y']);
});

test('D422-③: 不像 GraphQL / block string / 未闭合字符串不生成点（保守边界）', async () => {
  assert.equal((await discover(rawTarget('hello world'))).length, 0, '不像查询串不生点');
  assert.equal((await discover(rawTarget('{ a(x: """block""") { id } }'))).length, 0, 'block string 不生点');
  assert.equal((await discover(rawTarget('{ a(x: "unterminated) { id } }'))).length, 0, '未闭合字符串不生点');
  assert.equal((await discover(rawTarget('   '))).length, 0, '空白 body 视为无');
});

test('D422-④: jsonBody 与 graphqlBody 同时给时以 JSON 为准（与 xmlBody 同口径）', async () => {
  const target = createTarget({
    url: URL,
    method: 'POST',
    jsonBody: { query: '{ pastes(filter: "x") { id } }' },
    graphqlBody: QUERY,
  });
  const points = await discover(target);
  assert.ok(points.length > 0);
  assert.ok(points.every((p) => p.carrier === 'graphql'), '应走 JSON query 通道而不是 graphqlRaw');
  assert.equal(points[0].param, 'query.filter');
});

// ── 构造 ────────────────────────────────────────────────────────────────────

test('D422-⑤: 注入只换字面量，骨架逐字保留；未声明 CT 时兜底 application/graphql', async () => {
  const target = rawTarget(QUERY);
  const [p] = await discover(target);
  const payload = "x' OR 1=1-- -";
  const req = buildInjectionRequest(target, p, payload);
  assert.equal(req.method, 'POST');
  assert.equal(req.headers['Content-Type'], 'application/graphql');
  assert.equal(req.data, '{ pastes(filter: "x\' OR 1=1-- -") { id title } }');
  assert.equal(target.graphqlBody, QUERY, '构造请求不得改动 target 原文');
});

test('D422-⑥: 基线请求与抓包原文逐字一致；已声明的 CT（含 charset）原样保留', async () => {
  const target = rawTarget(QUERY, { headerParams: { 'content-type': 'application/graphql; charset=utf-8' } });
  const [p] = await discover(target);
  const base = buildInjectionRequest(target, p, p.originalValue);
  assert.equal(base.data, QUERY, '基线必须与用户抓包逐字一致');
  assert.equal(base.headers['content-type'], 'application/graphql; charset=utf-8');
  assert.ok(!('Content-Type' in base.headers) || base.headers['Content-Type'] === base.headers['content-type']);
});

test('D422-⑦: payload 含双引号/反斜杠时按 GraphQL 字符串转义，不破坏查询骨架', async () => {
  const target = rawTarget(QUERY);
  const [p] = await discover(target);
  const payload = `a"b\\c' OR 1=1-- -`;
  const req = buildInjectionRequest(target, p, payload);
  assert.ok(req.data.includes('a\\"b\\\\c'), `应转义引号/反斜杠，实得 ${req.data}`);
  assert.ok(req.data.startsWith('{ pastes(filter: "') && req.data.endsWith('") { id title } }'));
});

test('D422-⑧: 同一查询两个字面量互不串改', async () => {
  const target = rawTarget('{ a(x: "one", y: "two") { id } }');
  const points = await discover(target);
  assert.equal(buildInjectionRequest(target, points[0], 'P1').data, '{ a(x: "P1", y: "two") { id } }');
  assert.equal(buildInjectionRequest(target, points[1], 'P2').data, '{ a(x: "one", y: "P2") { id } }');
});

test('D422-⑨: 同值字面量不做同值去重（预筛选按点保留，避免第二个点被剪掉）', async () => {
  const target = rawTarget('{ a(filter: "x") { id } b(filter: "x") { id } }');
  const points = await discover(target);
  assert.equal(points.length, 2);
  let calls = 0;
  const deadClient = {
    async request() {
      calls += 1;
      throw new Error('connect ECONNREFUSED');
    },
  };
  const { skipStaticPoints } = await import('../src/engine/scan/prefilter.js');
  const kept = await skipStaticPoints(
    { mapPool: async (arr, fn) => { for (const item of arr) await fn(item); } },
    { httpClient: deadClient, config: {}, target },
    target,
    points
  );
  assert.equal(kept.length, 2, '两个点都必须保留');
  // 若被同值去重，只有 1 个点进哨兵探测（共享基线 + 1 哨兵 = 2 次请求）；两点都探测 ≥ 3 次
  assert.ok(calls >= 3, `两个 graphqlRaw 点都应进探测，实际请求 ${calls} 次`);
});

// ── 入口接线：CLI ───────────────────────────────────────────────────────────

test('D422-⑩: CLI --graphql-body 递到引擎 input.graphqlBody 并产出注入点', async () => {
  const args = parseArgs(['-u', URL, '--method', 'POST', '--graphql-body', QUERY]);
  const input = await inputFromArgs(args);
  assert.equal(input.graphqlBody, QUERY);
  assert.equal(input.jsonBody, null);
  const points = await discover(createTarget(input));
  assert.deepEqual(points.map((p) => `${p.param}:${p.carrier}`), ['filter:graphqlRaw']);
});

test('D422-⑪: CLI --body + Content-Type: application/graphql 不再 JSON.parse 崩、自动走裸查询通道', async () => {
  const args = parseArgs(['-u', URL, '--method', 'POST', '--body', QUERY, '--header', 'Content-Type: application/graphql']);
  assert.equal(parseCliBody(args) && Object.keys(parseCliBody(args)).length, 0, 'GraphQL 裸查询不应按 JSON 解析');
  const input = await inputFromArgs(args);
  assert.equal(input.graphqlBody, QUERY);
  assert.equal(input.jsonBody, null);
  const points = await discover(createTarget(input));
  assert.equal(points.length, 1);
  assert.equal(points[0].param, 'filter');
});

test('D422-⑫: CLI -r 抓包 Content-Type: application/graphql 自动识别（此前整段 body 被丢弃）', async () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'sqli-gql-'));
  const f = path.join(dir, 'graphql.req');
  writeFileSync(
    f,
    `POST /graphql HTTP/1.1\r\nHost: 127.0.0.1:9999\r\nContent-Type: application/graphql\r\n\r\n${QUERY}`,
    'utf8'
  );
  const args = applyRequestFile(parseArgs(['-r', f]));
  assert.equal(args.graphqlBody, QUERY, '-r 未把 application/graphql body 放进 graphqlBody');
  const input = await inputFromArgs(args);
  assert.equal(input.graphqlBody, QUERY);
  const points = await discover(createTarget(input));
  assert.deepEqual(points.map((p) => p.param), ['filter']);
});

test('D422-⑬: 未走 GraphQL 通道时零回归（--body JSON 照旧，input.graphqlBody 为 null）', async () => {
  const args = parseArgs(['-u', URL, '--method', 'POST', '--body', '{"q":"chair"}']);
  const input = await inputFromArgs(args);
  assert.equal(input.graphqlBody, null);
  // 未声明 application/json 的扁平 JSON 照旧走 urlencoded 表单通道（resolveBodyChannel 既有语义）
  assert.equal(input.jsonBody, null);
  assert.deepEqual(input.bodyParams, { q: 'chair' });
  assert.deepEqual(pickGraphqlBody(args), null);
});

// ── 入口接线：REST / MCP ────────────────────────────────────────────────────

test('D422-⑭: REST sanitizeStart 透传合法 graphqlBody，非法/超限/不像查询串一律置 null', () => {
  assert.equal(sanitizeStart({ url: URL, method: 'POST', graphqlBody: QUERY }).graphqlBody, QUERY);
  assert.equal(sanitizeStart({ url: URL, method: 'POST', graphqlBody: 'not graphql' }).graphqlBody, null);
  assert.equal(sanitizeStart({ url: URL, method: 'POST', graphqlBody: 123 }).graphqlBody, null);
  assert.equal(sanitizeStart({ url: URL, method: 'POST', graphqlBody: `{ a(x: "${'y'.repeat(10050)}") { id } }` }).graphqlBody, null);
  assert.equal(sanitizeStart({ url: URL }).graphqlBody, null);
});

test('D422-⑮: MCP 原始请求 / body+headers 两种形态都能进 graphqlBody 通道', () => {
  const raw = `POST /graphql HTTP/1.1\r\nHost: 127.0.0.1:9999\r\nContent-Type: application/graphql\r\n\r\n${QUERY}`;
  const t1 = buildMcpTarget(prepareMcpArgs({ request: raw }));
  assert.equal(t1.graphqlBody, QUERY);
  const t2 = buildMcpTarget({ url: URL, method: 'POST', body: QUERY, headers: 'Content-Type: application/graphql' });
  assert.equal(t2.graphqlBody, QUERY);
  const s = sanitizeStart({ target: t2, config: {} });
  assert.equal(s.graphqlBody, QUERY);
});