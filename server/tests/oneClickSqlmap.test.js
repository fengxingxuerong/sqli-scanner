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
import { assertSqlmapOneClickSupported, isSqlmapEngine, sqlmapReportToLedger } from '../../scripts/lib/oneClickSqlmap.mjs';
import { diffReports } from '../src/engine/scanDiff.js';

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
  assert.doesNotThrow(() => assertSqlmapOneClickSupported(diff), 'sqlmap 结果进台账后，--diff-base 必须可用');
  const fix = base();
  fix.args.fixPrompt = true;
  assert.doesNotThrow(() => assertSqlmapOneClickSupported(fix), 'sqlmap 报告适配后，--fix-prompt 必须可用');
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

function sqlmapReport(extra = {}) {
  return {
    status: 'completed',
    startedAt: '2026-12-28T01:00:00.000Z',
    finishedAt: '2026-12-28T01:00:10.000Z',
    target: { url: 'http://127.0.0.1:8140/product?id=1', method: 'GET' },
    vulns: [
      { param: 'id', location: 'GET', technique: 'boolean-based blind / error-based', titles: ['AND boolean-based blind - WHERE or HAWING clause'] },
    ],
    ...extra,
  };
}

test('[D431] sqlmap 报告 → 台账形态：一条命中的多技术拆成多条，风险统一 High，完成即可信', () => {
  const ledger = sqlmapReportToLedger({ report: sqlmapReport(), scanId: 'sqlmap-abc', durationMs: 1234 });
  assert.equal(ledger.scanId, 'sqlmap-abc');
  assert.equal(ledger.target.baseUrl, 'http://127.0.0.1:8140/product?id=1');
  assert.equal(ledger.points.length, 1);
  assert.equal(ledger.points[0].id, 'sqlmap-1');
  assert.equal(ledger.vulns.length, 2, 'boolean / error 两条技术必须拆成两条漏洞');
  assert.deepEqual(ledger.vulns.map((v) => v.technique), ['boolean-based blind', 'error-based']);
  assert.equal(ledger.vulns[0].pointId, 'sqlmap-1');
  assert.equal(ledger.vulns[0].riskLevel, 'High');
  assert.equal(ledger.vulns[0].vulnType.cwe, 'CWE-89');
  assert.equal(ledger.summary.validity.reliable, true);
  assert.equal(ledger.summary.verdict, 'vulnerability_detected');
});

test('[D431] 无命中：台账形态为 Safe / no_vulnerability_detected', () => {
  const ledger = sqlmapReportToLedger({ report: sqlmapReport({ vulns: [] }), scanId: 'sqlmap-empty' });
  assert.equal(ledger.riskLevel, 'Safe');
  assert.equal(ledger.summary.verdict, 'no_vulnerability_detected');
  assert.deepEqual(ledger.points, []);
});

test('[D431] diff 门禁可用：同一注入点不算新增，技术扩张只算新增技术、不把旧技术算修复', () => {
  const baseRep = sqlmapReportToLedger({ report: sqlmapReport(), scanId: 's1' });
  const sameRep = sqlmapReportToLedger({ report: sqlmapReport(), scanId: 's2' });
  const same = diffReports(baseRep, sameRep);
  assert.equal(same.new.length, 0);
  assert.equal(same.remaining.length, 2);

  const narrower = sqlmapReport({
    vulns: [{ param: 'id', location: 'GET', technique: 'boolean-based blind', titles: ['AND boolean-based blind'] }],
  });
  const narrowed = diffReports(sqlmapReportToLedger({ report: narrower, scanId: 's3' }), baseRep);
  assert.equal(narrowed.new.length, 1, 'error-based 是新增技术');
  assert.equal(narrowed.fixed.length, 0, 'boolean-based blind 仍在，不能算修复');
  assert.equal(narrowed.remaining.length, 1);

  const more = sqlmapReport({
    vulns: [
      ...sqlmapReport().vulns,
      { param: 'cat', location: 'GET', technique: 'UNION query', titles: ['Generic UNION query'] },
    ],
  });
  const added = diffReports(baseRep, sqlmapReportToLedger({ report: more, scanId: 's4' }));
  assert.equal(added.new.length, 1);
  assert.equal(added.new[0].param, 'cat');
});