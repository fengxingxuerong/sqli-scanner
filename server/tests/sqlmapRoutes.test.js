// 测试 server/src/api/sqlmapRoutes.js 路由层
import { test } from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import { sqlmapRoutes } from '../src/api/sqlmapRoutes.js';

function buildApp() {
  const app = express();
  app.use(express.json());
  app.use('/sqlmap', sqlmapRoutes);
  return app;
}

async function req(app, method, path, body) {
  const server = await listenAppSafe(app);
  const { port } = server.address();
  try {
    const res = await fetch(`http://127.0.0.1:${port}${path}`, {
      method,
      headers: { 'content-type': 'application/json' },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    return { status: res.status, json: await res.json() };
  } finally {
    await new Promise((r) => server.close(r));
  }
}

test('GET /sqlmap/status 返回 {available, maxConcurrent}（不含 script/python）', async () => {
  const { json } = await req(buildApp(), 'GET', '/sqlmap/status');
  assert.equal(json.code, 0);
  const d = json.data;
  assert.equal(typeof d.available, 'boolean');
  assert.equal(typeof d.maxConcurrent, 'number');
  assert.ok(!('script' in d), '不应返回 script 路径');
  assert.ok(!('python' in d), '不应返回 python 路径');
});

test('POST /sqlmap/start 无 url 时返回错误', async () => {
  const { json } = await req(buildApp(), 'POST', '/sqlmap/start', {});
  assert.notEqual(json.code, 0, '无 url 应返回非零错误码');
  assert.equal(json.data, null);
});

test('GET /sqlmap/:id/report 不存在时返回 SCAN_NOT_FOUND', async () => {
  const { json } = await req(buildApp(), 'GET', '/sqlmap/no-such-id/report');
  assert.equal(json.code, 2001);
  assert.equal(json.data, null);
});

// 与内置引擎 /scan/:id/stop 同一口径（2026-09-28 接口靶场）：不存在的任务不得回 code:0。
// 前端 useScan 按 engine 选路径打同一个"停止"动作，两条链路必须给出同样的失败语义。
test('POST /sqlmap/:id/stop 不存在时返回 SCAN_NOT_FOUND（不得报成功）', async () => {
  const { json } = await req(buildApp(), 'POST', '/sqlmap/no-such-id/stop');
  assert.equal(json.code, 2001);
  assert.equal(json.data.stopped, false);
});

// ── [F2 2026-10-03] /sqlmap/:id/diff 与 /sqlmap/:id/report/export ──
import { bridge } from '../src/api/sqlmapRoutes.js';
import {
  diffSqlmapVulns, renderSqlmapMarkdown, renderSqlmapHtml,
  parseSqlmapSummaryBlock, createSqlmapVulnCollector, mapSqlmapLocation,
} from '../src/engine/sqlmapBridge.js';
import { listenAppSafe } from './support/listenSafe.js';

const seed = (id, vulns) => {
  bridge.scans.set(id, { logs: [], vulns, state: 'completed', startedAt: Date.now() });
};
const unseed = (...ids) => ids.forEach((id) => bridge.scans.delete(id));

test('diff：缺 base 参数显式报错（不静默返回空 diff）', async () => {
  const { json } = await req(buildApp(), 'GET', '/sqlmap/whatever/diff');
  assert.notEqual(json.code, 0);
  assert.match(json.message, /base/);
});

test('diff：任一侧扫描不存在 ⇒ 显式 SCAN_NOT_FOUND（两侧都查，不拿空当一致）', async () => {
  const a = await req(buildApp(), 'GET', '/sqlmap/no-such/diff?base=also-nope');
  assert.equal(a.json.code, 2001);
  seed('real-base', []);
  const b = await req(buildApp(), 'GET', '/sqlmap/no-such/diff?base=real-base');
  assert.equal(b.json.code, 2001);
  const c = await req(buildApp(), 'GET', '/sqlmap/real-base/diff?base=no-such');
  assert.equal(c.json.code, 2001);
  unseed('real-base');
});

test('★diff：两条真实形状报告的 added/removed/unchanged（键 = param::technique）', async () => {
  seed('f2-base', [
    { param: 'id', technique: 'boolean', raw: 'a' },
    { param: 'id', technique: 'union', raw: 'b' },
  ]);
  seed('f2-cur', [
    { param: 'id', technique: 'boolean', raw: 'a' },
    { param: 'name', technique: 'error', raw: 'c' },
  ]);
  try {
    const { json } = await req(buildApp(), 'GET', '/sqlmap/f2-cur/diff?base=f2-base');
    assert.equal(json.code, 0);
    assert.equal(json.data.added.length, 1);
    assert.equal(json.data.added[0].technique, 'error');
    assert.equal(json.data.removed.length, 1);
    assert.equal(json.data.removed[0].technique, 'union');
    assert.equal(json.data.unchanged.length, 1);
    assert.equal(json.data.unchanged[0].technique, 'boolean');
  } finally {
    unseed('f2-base', 'f2-cur');
  }
});

test('★diffSqlmapVulns 纯函数：畸形条目（缺 param/technique）不崩 diff', () => {
  // 缺字段条目都归一到 '-::unknown' —— 两条畸形条目会**按键相撞**（键相同视为同一条），
  // 这是可接受的行为：diff 的语义是「同一注入点的发现变化」，无法归因的条目本来就不该
  // 各算各的。测试把该行为钉住，防止有人把它改成按对象身份比较。
  const d = diffSqlmapVulns([{}], [{ param: 'id', technique: 'time' }, null]);
  assert.equal(d.added.length, 1, 'time 条目为新增');
  assert.equal(d.unchanged.length, 1, 'null 条目与基线的 {} 撞同一个 -::unknown 键 ⇒ unchanged');
  assert.equal(d.removed.length, 0);
});

test('export：format 白名单外（csv）显式 400 —— 不静默降级成 json', async () => {
  seed('f2-x', []);
  try {
    const r = await req(buildApp(), 'GET', '/sqlmap/f2-x/report/export?format=csv');
    assert.equal(r.status, 400);
    assert.match(r.json.message, /json\/markdown/);
  } finally { unseed('f2-x'); }
});

test('★[D409] export html：独立漏洞报告（attachment 头 + 规则/修复建议 + 不可信字段转义）', async () => {
  seed('f2-html', [
    { param: '<script>alert(1)</script>', technique: 'boolean-based blind', raw: '<img src=x onerror=alert(1)>' },
  ]);
  try {
    const server2 = await listenAppSafe(buildApp());
    const { port } = server2.address();
    try {
      const res = await fetch(`http://127.0.0.1:${port}/sqlmap/f2-html/report/export?format=html`);
      assert.equal(res.status, 200);
      assert.match(res.headers.get('content-type') || '', /text\/html/);
      assert.match(res.headers.get('content-disposition') || '', /attachment; filename="sqlmap-f2-html\.html"/);
      const html = await res.text();
      assert.match(html, /sqlmap 漏洞扫描报告/);
      assert.match(html, /确认注入点：1 个/);
      assert.match(html, /修复建议/);
      assert.ok(!html.includes('<script>alert(1)</script>'), 'param 必须 HTML 转义');
      assert.ok(!html.includes('<img src=x onerror=alert(1)>'), 'raw 必须 HTML 转义');
      assert.match(html, /&lt;script&gt;alert\(1\)&lt;\/script&gt;/);
    } finally {
      await new Promise((r) => server2.close(r));
    }
  } finally { unseed('f2-html'); }
});

test('export：未知 id ⇒ SCAN_NOT_FOUND', async () => {
  const r = await req(buildApp(), 'GET', '/sqlmap/no-such/report/export?format=json');
  assert.equal(r.json.code, 2001);
});

test('★[D433] bundle：sqlmap 整套报告 = JSON/HTML/Markdown + manifest，且不带 CSV/SARIF', async () => {
  seed('f2-bundle', [{ param: 'id', technique: 'boolean-based blind', raw: 'x' }]);
  try {
    const server2 = await listenAppSafe(buildApp());
    const { port } = server2.address();
    try {
      const res = await fetch(`http://127.0.0.1:${port}/sqlmap/f2-bundle/report/bundle`);
      assert.equal(res.status, 200);
      assert.equal(res.headers.get('content-type'), 'application/zip');
      assert.match(String(res.headers.get('content-disposition')), /filename="sqlmap-report-f2-bundle\.zip"/);
      const buf = Buffer.from(await res.arrayBuffer());
      assert.equal(buf.readUInt32LE(0), 0x04034b50, '必须是 ZIP 本地头');
      const text = buf.toString('utf8');
      assert.match(text, /sqlmap-report-f2-bundle\/report\.html/);
      assert.match(text, /sqlmap-report-f2-bundle\/manifest\.json/);
      assert.match(text, /"engine": "sqlmap"/);
      assert.ok(!text.includes('report.csv'), 'sqlmap 桥没有 CSV 渲染器，不得假造');
    } finally {
      await new Promise((r) => server2.close(r));
    }
  } finally { unseed('f2-bundle'); }
});

test('bundle：未知 id ⇒ 404（下载端点不得 200 返回错误信封）', async () => {
  const r = await req(buildApp(), 'GET', '/sqlmap/no-such/report/bundle');
  assert.equal(r.status, 404);
  assert.equal(r.json.code, 2001);
});

test('★export markdown：真实报告渲染（attachment 头 + 发现计数 + 单元格转义）', async () => {
  seed('f2-md', [
    { param: 'id', technique: 'boolean', raw: 'x' },
    { param: 'a|b', technique: 'union', raw: 'y' },
  ]);
  try {
    const server2 = await listenAppSafe(buildApp());
    const { port } = server2.address();
    try {
      const res = await fetch(`http://127.0.0.1:${port}/sqlmap/f2-md/report/export?format=md`);
      assert.equal(res.status, 200);
      assert.match(res.headers.get('content-type') || '', /markdown/);
      assert.match(res.headers.get('content-disposition') || '', /attachment; filename="sqlmap-f2-md\.md"/);
      const text = await res.text();
      assert.match(text, /发现：2 条/);
      assert.match(text, /a\\|b/, 'param 里的 | 必须转义（内容来自 sqlmap 输出解析，不可信）');
      // json 通道返回**文档本体**（不是 {code,data} 包装）—— 与内置 /report/export 的
      // 下载语义一致，别当漏包起重做
      const j = await req(buildApp(), 'GET', '/sqlmap/f2-md/report/export?format=json');
      assert.equal(j.json.engine, 'sqlmap');
      assert.ok(Array.isArray(j.json.vulns));
    } finally {
      await new Promise((r) => server2.close(r));
    }
  } finally { unseed('f2-md'); }
});

test('renderSqlmapMarkdown 纯函数：空报告渲染「无发现」行', () => {
  const md = renderSqlmapMarkdown({ status: 'completed', vulns: [] });
  assert.match(md, /无发现/);
  assert.match(md, /completed/);
});

test('★[D409] renderSqlmapHtml 纯函数：空报告渲染「未确认注入点」', () => {
  const html = renderSqlmapHtml({ status: 'completed', vulns: [], logs: [] });
  assert.match(html, /sqlmap 未确认注入点/);
  assert.match(html, /状态：completed/);
});

test('★[D409] sqlmap 漏洞摘要解析：多技术合并 + Payload 作 raw，交互提示行不污染', () => {
  const lines = [
    "GET parameter 'id' is vulnerable. Do you want to keep testing the others (if any)? [y/N] N",
    'Parameter: id (GET)',
    '    Type: boolean-based blind',
    '    Title: OR boolean-based blind - WHERE or HAVING clause',
    "    Payload: id=1' OR NOT 4140=4140#&Submit=Submit",
    '    Type: error-based',
    "    Payload: id=1' AND GTID_SUBSET(1,4477)-- FmsT&Submit=Submit",
    'back-end DBMS: MySQL >= 5.6',
  ];
  const got = [];
  const c = createSqlmapVulnCollector((v) => got.push(v));
  for (const l of lines) c.feed(l);
  c.finish();
  assert.equal(got.length, 1, '同一参数块的多种 Type 合并成一条发现（不虚增命中数）');
  assert.equal(got[0].param, 'id');
  assert.equal(got[0].technique, 'boolean-based blind / error-based');
  assert.match(got[0].raw, /GTID_SUBSET/);
  assert.ok(!got[0].raw.includes('[y/N]'), 'raw 不应再是交互提示行');
  assert.equal(parseSqlmapSummaryBlock(['Parameter: q (POST)', '    Type: time-based blind']).technique, 'time-based blind');
});

test('★[D409] 摘要块缺失时用 is vulnerable 行兜底（不丢命中）', () => {
  const got = [];
  const c = createSqlmapVulnCollector((v) => got.push(v));
  c.feed("GET parameter 'id' is vulnerable. Do you want to keep testing the others (if any)? [y/N] N");
  c.finish();
  assert.equal(got.length, 1);
  assert.equal(got[0].param, 'id');
  assert.equal(got[0].technique, 'unknown');
});

test('★[D421] 摘要块解析补全：位置词 location 与每条 Type 的 Title', () => {
  const v = parseSqlmapSummaryBlock([
    'Parameter: id (GET)',
    '    Type: boolean-based blind',
    '    Title: OR boolean-based blind - WHERE or HAVING clause',
    "    Payload: id=1' OR 1=1--",
    '    Type: time-based blind',
    '    Title: MySQL >= 5.0.12 AND time-based blind',
    "    Payload: id=1' AND SLEEP(5)--",
  ]);
  assert.equal(v.location, 'GET');
  assert.deepEqual(v.titles, [
    'OR boolean-based blind - WHERE or HAVING clause',
    'MySQL >= 5.0.12 AND time-based blind',
  ]);
  assert.equal(v.technique, 'boolean-based blind / time-based blind');
  // 无括号位置词（旧输出/自定义请求）→ location 为 null、titles 为空数组，不崩不猜
  const bare = parseSqlmapSummaryBlock(['Parameter: q', '    Type: time-based blind']);
  assert.equal(bare.location, null);
  assert.deepEqual(bare.titles, []);
  assert.equal(parseSqlmapSummaryBlock(['Parameter: sid (COOKIE)', '    Type: union']).location, 'COOKIE');
});

test('★[D421] mapSqlmapLocation：GET/POST/COOKIE/HEADER/未知 → 注入点位置', () => {
  assert.equal(mapSqlmapLocation('GET'), 'url');
  assert.equal(mapSqlmapLocation('POST'), 'body');
  assert.equal(mapSqlmapLocation('(custom) HEADER'), 'header');
  assert.equal(mapSqlmapLocation('COOKIE'), 'cookie');
  assert.equal(mapSqlmapLocation('URI'), 'url');
  assert.equal(mapSqlmapLocation('PUT'), 'body');
  assert.equal(mapSqlmapLocation(null), 'url');
  assert.equal(mapSqlmapLocation(undefined), 'url');
});

test('★[D421] export html/markdown：报告元信息 + 参数位置 + 细分类型 + 逐条 Payload（不可信字段转义）', async () => {
  bridge.scans.set('d421-exp', {
    logs: [{ level: 'info', text: 'back-end DBMS: MySQL >= 5.6', ts: 't' }],
    vulns: [{
      param: 'id', location: 'GET', technique: 'boolean-based blind', raw: "id=1' AND 1=1--",
      titles: ['OR boolean-based blind - <script>alert(2)</script>'],
    }],
    state: 'completed', startedAt: Date.now(), finishedAt: Date.now(),
    target: { url: 'http://t.example/item?id=1', method: 'GET' },
  });
  try {
    const server2 = await listenAppSafe(buildApp());
    const { port } = server2.address();
    try {
      const html = await (await fetch(`http://127.0.0.1:${port}/sqlmap/d421-exp/report/export?format=html`)).text();
      assert.match(html, /目标：http:\/\/t\.example\/item\?id=1/);
      assert.match(html, /方法：GET/);
      assert.match(html, /数据库：MySQL &gt;= 5\.6/);
      assert.match(html, /#1 参数 id（GET）/);
      assert.match(html, /细分类型：OR boolean-based blind - &lt;script&gt;/);
      assert.ok(!html.includes('<script>alert(2)</script>'), 'titles 必须 HTML 转义');
      const md = await (await fetch(`http://127.0.0.1:${port}/sqlmap/d421-exp/report/export?format=md`)).text();
      assert.match(md, /- 目标：http:\/\/t\.example\/item\?id=1/);
      assert.match(md, /- 数据库：MySQL >= 5\.6/);
      assert.match(md, /\| id \| GET \| boolean-based blind \|/);
      assert.match(md, /### 1\. 参数 id（GET）/);
      assert.match(md, /- 细分类型：OR boolean-based blind/);
      assert.match(md, /- Payload：/);
      assert.match(md, /- 修复建议：/);
    } finally {
      await new Promise((r) => server2.close(r));
    }
  } finally { unseed('d421-exp'); }
});

// ── [D404] GET /sqlmap/:id/status：批量队列轮询用的轻量运行态 ──
test('status：回 state 与计数，不带 logs / vulns 正文', async () => {
  bridge.scans.set('st-run', {
    logs: [{ level: 'info', text: 'x', ts: 't' }],
    vulns: [{ param: 'id', technique: 'U', raw: 'r' }],
    state: 'running',
    startedAt: Date.now(),
  });
  try {
    const { json } = await req(buildApp(), 'GET', '/sqlmap/st-run/status');
    assert.equal(json.code, 0);
    assert.equal(json.data.status, 'running');
    assert.equal(json.data.vulnCount, 1);
    assert.equal(json.data.logCount, 1);
    assert.ok(!('logs' in json.data) && !('vulns' in json.data), '轻量状态不应带 logs / vulns 正文');
  } finally { unseed('st-run'); }
});

test('status：未知 id ⇒ SCAN_NOT_FOUND（与 report / stop 同口径）', async () => {
  const { json } = await req(buildApp(), 'GET', '/sqlmap/no-such/status');
  assert.equal(json.code, 2001);
  assert.equal(json.data, null);
});
