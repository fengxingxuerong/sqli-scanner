// ============================================================================
// tests/unionGateBigPage.test.js —— Union 门控不得被大页面公共模板稀释
//
// 缺陷（2026-12-13 本地真靶场实测）：3MiB 页面中真/假响应只差一行结果
// （差异率约 0.003%），_similar 按全文比例判相似 → 门控误判反射 → union
// 漏检；单独 --technique union 时报告 0 漏洞 exit 0（假安心）。
// 修复：similar 时用布尔通道同源的 stableDiffJudge 做组间稳定差异救援，
// 反射片段与随机 nonce 仍必须被拒。
// ============================================================================
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { UnionDetector } from '../src/engine/detectors/UnionDetector.js';

const OK = (data) => ({ data, status: 200 });
const CTX = { dbms: 'SQLite', config: {} };
const POINT = { id: 'p1', originalValue: '1' };
const PAD = 'x'.repeat(3 * 1024 * 1024);
const page = (mid) => `<html><p>${mid}</p><!--${PAD}--></html>`;

function scriptedClient(script) {
  const state = { i: 0 };
  return {
    request: async () => script[Math.min(state.i++, script.length - 1)],
    calls: () => state.i,
  };
}

test('大页面真注入：差异被模板稀释时门控必须放行', async () => {
  const d = new UnionDetector();
  const t = OK(page('1 | alice | alice@lab.local | admin'));
  const f = OK(page('no row'));
  // AND 真/假 + 稳定差异救援重发真/假
  const c = scriptedClient([t, f, t, f]);
  assert.equal(await d._gateInjection(CTX, c, {}, POINT, ''), true);
});

test('大页面参数反射：差异只是回显 payload 时仍必须拒绝', async () => {
  const d = new UnionDetector();
  // 反射页把注入值原样渲染：真/假唯一差异是回显串末尾 1/2
  const mk = (v) => OK(page(`you entered: ${v}`));
  const c = scriptedClient([
    mk('1 AND 1=1-- -'), mk('1 AND 1=2-- -'), // AND 阶段
    mk('1 OR 1=1-- -'), mk('1 OR 1=2-- -'),   // OR 复判
  ]);
  assert.equal(await d._gateInjection(CTX, c, {}, POINT, ''), false);
});

test('大页面随机 nonce：组内不稳定差异不得放行', async () => {
  const d = new UnionDetector();
  let n = 0;
  const c = { request: async () => OK(page(`nonce-${++n}-abcdefgh`)), calls: () => n };
  assert.equal(await d._gateInjection(CTX, c, {}, POINT, ''), false);
});
