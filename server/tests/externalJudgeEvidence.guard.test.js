// D368 守卫：六个外部裁判必须每天有一次全量机会，且证据可下载、可复跑、可复核。
import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HERE, '..', '..');
const read = (rel) => readFileSync(path.join(REPO, rel), 'utf8').replace(/\r\n/g, '\n');
const ci = read('.github/workflows/ci.yml');

function jobBlock(text, name) {
  const start = text.indexOf(`\n  ${name}:`);
  if (start < 0) return null;
  const rest = text.slice(start + 1);
  const next = rest.search(/\n {2}\w[\w-]*:\n/);
  return next < 0 ? rest : rest.slice(0, next);
}

function auditCi(text) {
  const bad = [];
  const block = jobBlock(text, 'acceptance');
  if (!block) return ['找不到 jobs.acceptance'];
  const ifLine = block.match(/^\s{4}if:\s*(.+)$/m);
  if (!ifLine) bad.push('acceptance 缺 job 级 if');
  else if (/event_name\s*!=\s*['"]schedule['"]/.test(ifLine[1])) bad.push('acceptance 在 schedule 被跳过 —— nightly 没有外部裁判');
  if (!/--require-labs=juice,vampi-vuln,vampi-safe,dvwa,vulnlab,benchmark-db,benchmark-app,dvga/.test(block)) {
    bad.push('--require-labs 未覆盖六个外部裁判');
  }
  if (!/node scripts\/external-judge-manifest\.mjs/.test(block)) bad.push('没有生成外部裁判证据清单的步骤');
  if (!/e2e\/results\/external-judges-manifest\.json/.test(block)) bad.push('证据清单未进 artifact');
  if (!/e2e\/\*-lab\/results\/external-judge-\*\.md/.test(block)) bad.push('外部裁判落盘证据未进 artifact');
  return bad;
}

test('① acceptance 在 nightly 运行且发布六个裁判的可复核产物', () => {
  assert.deepEqual(auditCi(ci), [], `ci.yml 外部裁判证据面退化：\n${auditCi(ci).join('\n')}`);
});

test('② 不空转：job 切片与判据确实命中当前配置', () => {
  const block = jobBlock(ci, 'acceptance');
  assert.ok(block && block.includes('npm run acceptance'), 'jobBlock 没切到 acceptance 的验收步骤');
  assert.ok(ci.includes("cron: '0 3 * * *'"), '顶层每日 cron 不在 —— nightly 无法触发');
  assert.ok(existsSync(path.join(REPO, 'scripts/external-judge-manifest.mjs')), '清单生成器不存在');
});

test('③ 清单生成器绑定版本/样本数/复现命令/边界与文件哈希', () => {
  const src = read('scripts/external-judge-manifest.mjs');
  for (const token of ['reproCommand', 'evidence', 'caveat', 'sha256', 'environment', 'head']) {
    assert.ok(src.includes(token), `清单生成器缺字段 ${token}`);
  }
});

test('④ 质量台账至少四个外部裁判有 verified + 三要素', () => {
  const ledger = JSON.parse(read('docs/_claims-ledger.json'));
  const keys = ['juice-shop', 'vampi', 'dvwa', 'benchmark', 'dvga', 'vulnlab'];
  const verified = keys.map((key) => ledger.claims.find((c) =>
    c.status === 'verified' && String(c.id).includes(key) && /外部裁判/i.test(String(c.claim))));
  assert.ok(verified.filter(Boolean).length >= 4, `verified 外部裁判只有 ${verified.filter(Boolean).length} 家`);
  for (const c of verified.filter(Boolean)) {
    assert.ok(c.evidence && c.refute_cmd && c.caveat, `${c.id} 缺 evidence/refute_cmd/caveat 之一`);
  }
});

test('⑤ AI 边界设计文档存在且写死三条硬约束', () => {
  const doc = read('docs/ReportAI-人在回路边界-D368.md');
  for (const phrase of ['只解释与复核', '不改写检测结论', '不决定测试行为', 'external-judges-manifest.json']) {
    assert.ok(doc.includes(phrase), `设计文档缺 ${phrase}`);
  }
});

test('⑥ 反例自证：acceptance 改回跳过 schedule 必须判红', () => {
  const block = jobBlock(ci, 'acceptance');
  const broken = ci.replace(block, block.replace(/^\s{4}if:.*$/m, "    if: always() && github.event_name != 'schedule'"));
  assert.notEqual(broken, ci, '构造反例失败：if 行没匹配到');
  assert.ok(auditCi(broken).some((x) => /nightly/.test(x)), '跳过 schedule 的形态没被判据抓住');
});
