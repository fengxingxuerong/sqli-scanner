// ============================================================================
// oneClickSqlmap.test.js —— [D429] one-click-scan --engine sqlmap 的入口判据
//
// 钉住三件事：
//   ① 引擎分派只认 local/sqlmap（拼错不能静默退回内置引擎）；
//   ② 无法兑现的参数组合必须早拒（sarif/csv、--diff-base、--fix-prompt、
//      --repro-check、--tamper、-d），不能「要了却静默不产出」；
//   ③ 默认组合（html/json/markdown + 单目标）不误伤。
// 真跑 sqlmap 的端到端对账在 e2e 里做（需要靶场与 sqlmap 运行时），不在单测里起进程。
// ============================================================================
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { assertSqlmapOneClickSupported, isSqlmapEngine } from '../../scripts/lib/oneClickSqlmap.mjs';

const base = () => ({ args: { url: 'http://127.0.0.1:8140/product?id=1' }, opts: { formats: ['html', 'json', 'markdown'] } });

test('[D429] 引擎识别：只认 sqlmap（大小写不敏感），其它值不误判', () => {
  assert.equal(isSqlmapEngine({ engine: 'sqlmap' }), true);
  assert.equal(isSqlmapEngine({ engine: 'SQLMap' }), true);
  assert.equal(isSqlmapEngine({ engine: 'local' }), false);
  assert.equal(isSqlmapEngine({}), false);
});

test('[D429] 默认组合放行：单目标 + html/json/markdown', () => {
  assert.doesNotThrow(() => assertSqlmapOneClickSupported(base()));
});

test('[D429] 不支持的格式早拒：sarif/csv 不静默降级', () => {
  const p = base();
  p.opts.formats = ['html', 'sarif'];
  assert.throws(() => assertSqlmapOneClickSupported(p), /sarif/);
  const q = base();
  q.opts.formats = ['csv'];
  assert.throws(() => assertSqlmapOneClickSupported(q), /csv/);
});

test('[D429] 依赖内置引擎报告结构的开关早拒', () => {
  const diff = base();
  diff.opts.diffBase = 'auto';
  assert.throws(() => assertSqlmapOneClickSupported(diff), /diff-base/);
  const fix = base();
  fix.args.fixPrompt = true;
  assert.throws(() => assertSqlmapOneClickSupported(fix), /fix-prompt/);
  const repro = base();
  repro.args.reproCheck = true;
  assert.throws(() => assertSqlmapOneClickSupported(repro), /repro-check/);
});

test('[D429] tamper 与 -d 直连早拒：前者提示走 --sqlmap-args 透传', () => {
  const tamper = base();
  tamper.args.tamper = 'space2comment';
  assert.throws(() => assertSqlmapOneClickSupported(tamper), /--sqlmap-args/);
  const direct = base();
  direct.args.direct = 'mysql://root@127.0.0.1/db';
  assert.throws(() => assertSqlmapOneClickSupported(direct), /-d 直连/);
});