// ============================================================================
// mcp.sqlmap.test.js —— [D411] MCP sqlmap_scan 工具判据
//
// 与 CLI 的 --engine sqlmap 同源（同一个 SqlmapBridge），但 MCP 是智能体入口，红线更严：
//   ① 工具出现在 12 项清单里；② SSRF/scope 走同一守卫；③ risk=3 必须显式确认；
//   ④ 技术名未知显式报错；⑤ 超时如实报 timedOut 且停掉扫描，不把"没跑完"说成"没洞"。
// ============================================================================
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildToolDispatch, createToolContext } from '../src/mcp/tools.js';

const URL = 'http://127.0.0.1:8140/product?id=1';
const parse = (result) => JSON.parse(result.content[0].text);

function bridge(overrides = {}) {
  return {
    starts: [],
    stopped: [],
    start(input) { this.starts.push(input); return 'sq-1'; },
    getReport() {
      return {
        engine: 'sqlmap',
        status: 'completed',
        vulns: [{ param: 'id', technique: 'boolean-based blind', raw: 'id=1 AND 1=1' }],
        logs: [{ text: 'hit' }],
      };
    },
    stop(id) { this.stopped.push(id); },
    ...overrides,
  };
}

function dispatchWith(b = bridge()) {
  return { dispatch: buildToolDispatch(createToolContext({ sqlmapBridge: b })), bridge: b };
}

test('[D411] tools/list 含 sqlmap_scan，且 inputSchema 是 object', async () => {
  const { dispatch } = dispatchWith();
  const tools = await dispatch.listTools();
  const tool = tools.find((t) => t.name === 'sqlmap_scan');
  assert.ok(tool, `清单缺少 sqlmap_scan：${tools.map((t) => t.name).join(',')}`);
  assert.equal(tool.inputSchema.type, 'object');
});

test('[D411] sqlmap_scan：命中返回终态/注入点/日志尾部，参数进入桥', async () => {
  const b = bridge();
  const { dispatch } = dispatchWith(b);
  const out = parse(await dispatch.callTool('sqlmap_scan', {
    url: URL, method: 'get', data: 'a=1', cookie: 'uid=1', headers: 'X-A: 1',
    level: 2, risk: 1, technique: 'union,boolean',
  }));
  assert.equal(out.status, 'completed');
  assert.equal(out.timedOut, false);
  assert.equal(out.vulns.length, 1);
  assert.equal(out.vulns[0].param, 'id');
  assert.equal(out.logCount, 1);
  const input = b.starts[0];
  assert.equal(input.target.method, 'GET');
  assert.equal(input.config.sqlmap.level, 2);
  assert.deepEqual(input.config.sqlmap.techniques, ['U', 'B']);
});

test('[D411] risk=3 未显式确认 → isError，且桥根本没启动', async () => {
  const b = bridge();
  const { dispatch } = dispatchWith(b);
  const res = await dispatch.callTool('sqlmap_scan', { url: URL, risk: 3 });
  assert.equal(res.isError, true);
  assert.match(parse(res).error.message, /confirmDestructive/);
  assert.equal(b.starts.length, 0);
});

test('[D411] 未知技术名 → isError，不静默降级成默认技术集', async () => {
  const b = bridge();
  const { dispatch } = dispatchWith(b);
  const res = await dispatch.callTool('sqlmap_scan', { url: URL, technique: 'second_order' });
  assert.equal(res.isError, true);
  assert.equal(b.starts.length, 0);
});

test('[D411] scope 越界 → isError，桥不启动（与 REST 同源）', async () => {
  const b = bridge();
  const { dispatch } = dispatchWith(b);
  const res = await dispatch.callTool('sqlmap_scan', { url: URL, scope: 'only-authorized.example' });
  assert.equal(res.isError, true);
  assert.equal(b.starts.length, 0);
});

test('[D411] 超时如实报 timedOut 并 stop，不把未完成当无漏洞', async () => {
  const b = bridge({ getReport: () => ({ status: 'running', vulns: [], logs: [] }) });
  const { dispatch } = dispatchWith(b);
  const out = parse(await dispatch.callTool('sqlmap_scan', { url: URL, timeoutMs: 1000 }));
  assert.equal(out.timedOut, true);
  assert.equal(out.status, 'running');
  assert.deepEqual(b.stopped, ['sq-1']);
});

test('[D425] sqlmap_scan：安全的 sqlmapArgs 透传到桥（extraArgs）', async () => {
  const b = bridge();
  const { dispatch } = dispatchWith(b);
  const out = parse(await dispatch.callTool('sqlmap_scan', { url: URL, sqlmapArgs: '--dbs --tables' }));
  assert.equal(out.status, 'completed');
  assert.equal(b.starts[0].config.sqlmap.extraArgs, '--dbs --tables');
});

test('[D425] sqlmap_scan：sqlmapArgs 含利用/代码执行类参数须 confirmDestructive=true，否则 isError 且不启动桥', async () => {
  for (const raw of ['--os-shell', '--sql-query "SELECT 1"', '--eval "x=1"']) {
    const b = bridge();
    const { dispatch } = dispatchWith(b);
    const res = await dispatch.callTool('sqlmap_scan', { url: URL, sqlmapArgs: raw });
    assert.equal(res.isError, true, `未确认应拒绝：${raw}`);
    assert.match(parse(res).error.message, /confirmDestructive/);
    assert.equal(b.starts.length, 0);
  }
  const b2 = bridge();
  const { dispatch } = dispatchWith(b2);
  const out = parse(await dispatch.callTool('sqlmap_scan', {
    url: URL, sqlmapArgs: '--os-shell', confirmDestructive: true,
  }));
  assert.equal(out.status, 'completed');
  assert.equal(b2.starts[0].config.sqlmap.extraArgs, '--os-shell');
});

test('[D425] sqlmap_scan：sqlmapArgs 含恒拒/未知旗标 → isError，不启动桥', async () => {
  for (const raw of ['--url http://evil.local/', '--batch', '--definitely-unknown', '--help']) {
    const b = bridge();
    const { dispatch } = dispatchWith(b);
    const res = await dispatch.callTool('sqlmap_scan', { url: URL, sqlmapArgs: raw, confirmDestructive: true });
    assert.equal(res.isError, true, `应拒绝：${raw}`);
    assert.equal(b.starts.length, 0);
  }
});

test('[D426] sqlmap_scan：返回结构化 result 与 SQLite artifacts 清单', async () => {
  const result = {
    info: { dbms: 'SQLite', currentDb: null, currentUser: null, hostname: null, isDba: null },
    databases: [], tables: [{ database: '<current>', name: 'users' }], columns: [], dumps: [],
    counts: { databases: 0, tables: 1, columns: 0, dumpTables: 0, dumpRows: 0 },
  };
  const artifacts = [{ id: 'SQLite_masterdb.sqlite3', name: 'SQLite_masterdb.sqlite3', kind: 'sqlite', size: 8192, database: 'SQLite_masterdb', tables: ['users'] }];
  const b = bridge({
    getReport() {
      return { engine: 'sqlmap', status: 'completed', vulns: [], logs: [{ text: 'ok' }], result, artifacts };
    },
  });
  const { dispatch } = dispatchWith(b);
  const out = parse(await dispatch.callTool('sqlmap_scan', { url: URL, sqlmapArgs: '--dump -T users' }));
  assert.equal(out.result.tables[0].name, 'users');
  assert.equal(out.artifacts[0].id, 'SQLite_masterdb.sqlite3');
  assert.match(out.next, /\/api\/sqlmap\/:id\/artifacts\//);
});
