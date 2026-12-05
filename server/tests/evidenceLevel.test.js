// [D367] 发现级证据充分性分级判据（Burp AT「证据优先」对标）
// 核心：不许把「两次响应一致」直接说成「漏洞已证明」——必须真引擎方言 + 服务端数据。
import test from 'node:test';
import assert from 'node:assert/strict';
import { evidenceLevelOf, EVIDENCE_LEVEL_TEXT } from '../src/services/evidenceLevel.js';

const poc = { method: 'GET', url: 'http://t/a?id=1', payload: 'x', curl: "curl 'http://t/a?id=1'" };
const baseReport = {
  summary: { dbmsEvidence: { level: 'verified' }, validity: { reliable: true } },
  data: { rows: [['1']] },
};

test('四项齐全（PoC + 重放一致 + 真引擎 + 服务端数据）才标 proven', () => {
  const v = { poc, repro: { status: 'reproduced' } };
  const r = evidenceLevelOf(v, baseReport);
  assert.equal(r.level, 'proven');
  assert.equal(r.reasons.length, 4);
});

test('重放一致但方言仅模板适配 ⇒ 只到 confirmed，且原因写明', () => {
  const v = { poc, repro: { status: 'reproduced' } };
  const r = evidenceLevelOf(v, { ...baseReport, summary: { ...baseReport.summary, dbmsEvidence: { level: 'template-only' } } });
  assert.equal(r.level, 'confirmed');
  assert.ok(r.reasons.some((s) => s.includes('非真引擎')));
});

test('重放一致 + 真引擎但没有服务端数据 ⇒ confirmed（不冒充已证明）', () => {
  const r = evidenceLevelOf({ poc, repro: { status: 'reproduced' } }, { ...baseReport, data: null });
  assert.equal(r.level, 'confirmed');
  assert.ok(r.reasons.some((s) => s.includes('无服务端侧数据证据')));
});

test('repro=single_hit / unreplayable ⇒ suspected，即使有 PoC', () => {
  for (const status of ['single_hit', 'unreplayable']) {
    const r = evidenceLevelOf({ poc, repro: { status } }, baseReport);
    assert.equal(r.level, 'suspected', status);
    assert.ok(r.reasons.some((s) => s.includes(status)));
  }
});

test('无 PoC ⇒ suspected；结论不可信 ⇒ suspected（两条独立降级路径）', () => {
  assert.equal(evidenceLevelOf({ repro: { status: 'reproduced' } }, baseReport).level, 'suspected');
  assert.equal(
    evidenceLevelOf({ poc, repro: { status: 'reproduced' } }, { ...baseReport, summary: { ...baseReport.summary, validity: { reliable: false } } }).level,
    'suspected',
  );
});

test('无 repro 判定但有 PoC ⇒ confirmed（默认检出级别，不升级为 proven）', () => {
  const r = evidenceLevelOf({ poc }, baseReport);
  assert.equal(r.level, 'confirmed');
});

test('空输入永不抛异常，退到 suspected', () => {
  assert.equal(evidenceLevelOf(null, null).level, 'suspected');
  assert.equal(evidenceLevelOf({}, {}).level, 'suspected');
});

test('文案中英双份齐全（报告/MCP/SARIF 共用单一真源）', () => {
  assert.deepEqual(Object.keys(EVIDENCE_LEVEL_TEXT).sort(), ['confirmed', 'proven', 'suspected']);
  for (const v of Object.values(EVIDENCE_LEVEL_TEXT)) {
    assert.ok(v.zh && v.en);
  }
});

// ── 接线守卫：三处消费必须真取到新字段 ──────────────────────────────────────────
test('taxonomy：OWASP 2021/2025 双编号 + API Sec 2019（不伪造 2023）', async () => {
  const { vulnTypeOf, VULN_TAXONOMY, VULN_TYPE_FALLBACK } = await import('../src/services/vulnTaxonomy.js');
  for (const t of [...Object.values(VULN_TAXONOMY), VULN_TYPE_FALLBACK]) {
    assert.equal(t.owasp, 'A03:2021-Injection', `${t.key} 旧编号必须保留（向后兼容）`);
    assert.equal(t.owasp2025, 'A05:2025-Injection', `${t.key} 2025 编号错（官方注入类已移到 A05）`);
    assert.equal(t.apiSec2019, 'API8:2019-Injection', `${t.key} API Sec 版本标错`);
  }
  assert.ok(!('apiSec2023' in vulnTypeOf('union')), '2023 版无 Injection 类别，不许伪造 apiSec2023 字段');
});

test('MCP get_findings 接线：compactVuln 带 evidenceLevel 与双编号', async () => {
  const { readFileSync } = await import('node:fs');
  const src = readFileSync(new URL('../src/mcp/tools.js', import.meta.url), 'utf8');
  const m = src.match(/function compactVuln\(v, report\)[\s\S]*?\n\}/);
  assert.ok(m, '找不到 compactVuln');
  assert.match(m[0], /evidenceLevelOf\(v,\s*report\)/, 'MCP 没有调用证据分级');
  assert.match(m[0], /evidenceLevel:/, 'MCP findings 没有 evidenceLevel');
  // owasp2025 在抽出的 compactVulnType 子函数里（复杂度基线要求），验全文件即可
  assert.match(src, /owasp2025: t\.owasp2025 \|\| null/, 'MCP findings 没有 OWASP 2025 编号');
  assert.match(src, /compactVuln\(v, report\)/, 'map 没把 report 传进去（传 index 会算错证据）');
});

test('SARIF 接线：properties 带 evidenceLevel 与双编号', async () => {
  const { readFileSync } = await import('node:fs');
  const src = readFileSync(new URL('../src/services/ReportGenerator.js', import.meta.url), 'utf8');
  const m = src.match(/function sarifPropertiesOf[\s\S]*?\n\}/);
  assert.ok(m, '找不到 sarifPropertiesOf');
  assert.match(m[0], /evidenceLevelOf\(v, r\)/, 'SARIF 没有调用证据分级');
  assert.match(m[0], /evidenceLevel: ev\.level/, 'SARIF properties 没有 evidenceLevel');
  assert.match(m[0], /owasp2025:/, 'SARIF 没有 OWASP 2025 编号');
});
