// ============================================================================
// dvgaVerdict.test.mjs —— [D350] DVGA 外部裁判判据的自证
//
// 缺陷本体：外部裁判未就绪时 runner 按设计 exit 0 + 打印 [SKIP]。读退出码当判据
// 会把「没测」认成「通过」（本仓栽过的「永远绿」形状）；删掉一个安全端点后分母
// 变小，1/1 仍能打印「外部裁判通过」。本测试对判定真源做缺陷注入验证：
// SKIP / 端点缺失 / 漏检 / 误报 / 抹掉通过文案 —— 五种反例都必须判不通过。
// ============================================================================

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { judgeDvga } from './dvgaVerdict.mjs';

const RUN = [
  '✅ [真值漏洞] vulns=3 请求=124 POST /graphql query="{ pastes(public: true, filter: \\"x\\") { id title } }" :: GraphQL pastes(filter) —— 官方 views.py:320 字符串拼接',
  '     命中技术：union, error, boolean',
  '✅ [安全端点] vulns=0 请求=0 POST /graphql query="{ pastes(public: true) { id title } }" :: 同 resolver 不带 filter（无字符串字面量 ⇒ 预期 0 点/0 请求，结构对照不计证据）',
  '✅ [安全端点] vulns=0 请求=41 POST /graphql query="{ search(keyword: \\"x\\") { __typename } }" :: search(keyword) —— ORM like 参数化',
  '=== 外部裁判汇总（DVGA / GraphQL）===',
  '真值漏洞端点：检出 1/1（漏检 0）',
  '安全端点误报：0',
  '安全端点证据不足（请求<各自下限；常规 30）：0（须为 0）',
  '✅ DVGA 外部裁判通过：GraphQL 注入可检出 且 安全端点零误报',
].join('\n');

test('正常通过：真值端点 + 两个安全端点都真跑，零误报零证据不足', () => {
  const v = judgeDvga(RUN);
  assert.equal(v.pass, true);
  assert.equal(v.skipped, undefined);
  assert.equal(v.facts.形态覆盖, 'GraphQL内联值位+无filter结构对照+参数化对照');
  // [D351] runner 打印「请求<各自下限；常规 30」时也必须采到证据不足计数（修复前恒「取不到」）
  assert.equal(v.facts.证据不足, '0');
});

test('反例 1 · 靶场未就绪 SKIP：pass=false 且 skipped=true，绝不读成通过', () => {
  const out = '[SKIP] DVGA 靶场不可达（http://127.0.0.1:5013）—— 需先构建并启动，跳过（不计通过亦不计失败）';
  const v = judgeDvga(out);
  assert.equal(v.pass, false);
  assert.equal(v.skipped, true);
  assert.ok(v.skipReason, 'SKIP 必须带可诊断的 skipReason');
});

test('反例 2 · 端点防缩水：删掉 search 对照后，即使自报「通过」也必须红', () => {
  const shrunk = RUN.split('\n').filter((line) => !line.includes('search(keyword)')).join('\n');
  const v = judgeDvga(shrunk);
  assert.equal(v.pass, false, '删端点后分母变小仍判通过 —— 防缩水判据在空转');
  assert.equal(v.facts.形态覆盖, '缺失');
  assert.match(v.reason, /端点未全部实际执行/);
});

test('反例 3 · 删真值端点：只剩两个安全端点也不得通过', () => {
  const shrunk = RUN.split('\n').filter((line) => !line.includes('pastes(public: true, filter')).join('\n');
  assert.equal(judgeDvga(shrunk).pass, false);
});

test('反例 4 · 漏检：runner 仍自报通过但漏检数 > 0 时，事实数字必须可核（不篡改分母）', () => {
  const missed = RUN.replace('真值漏洞端点：检出 1/1（漏检 0）', '真值漏洞端点：检出 0/1（漏检 1）')
    .replace('✅ DVGA 外部裁判通过：GraphQL 注入可检出 且 安全端点零误报', '❌ 外部裁判未通过（漏检）');
  const v = judgeDvga(missed);
  assert.equal(v.pass, false);
  assert.equal(v.facts.真值漏洞, '0/1（漏检 1）');
});

test('反例 5 · 误报 / 证据不足：安全端点数字必须如实进 facts', () => {
  const fp = RUN.replace('安全端点误报：0', '安全端点误报：1')
    .replace('✅ DVGA 外部裁判通过：GraphQL 注入可检出 且 安全端点零误报', '❌ 外部裁判未通过（误报）');
  const v = judgeDvga(fp);
  assert.equal(v.pass, false);
  assert.equal(v.facts.安全端点误报, '1');
  const weak = RUN.replace('安全端点证据不足（请求<各自下限；常规 30）：0（须为 0）', '安全端点证据不足（请求<各自下限；常规 30）：1（须为 0）')
    .replace('✅ DVGA 外部裁判通过：GraphQL 注入可检出 且 安全端点零误报', '❌ 外部裁判未通过（证据不足）');
  const v2 = judgeDvga(weak);
  assert.equal(v2.pass, false);
  assert.equal(v2.facts.证据不足, '1');
});

test('空输出不得通过（防把 undefined stdout 读成通过）', () => {
  const v = judgeDvga('');
  assert.equal(v.pass, false);
  assert.equal(v.facts.形态覆盖, '缺失');
});
