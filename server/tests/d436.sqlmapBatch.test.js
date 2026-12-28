// ============================================================================
// d436.sqlmapBatch.test.js —— [D436] sqlmap 一键扫描多目标批量（--openapi / -m）
//
// 钉住四件事：
//   ① 批量目标源识别 + 批量不支持的开关（--diff-base / --fix-prompt）早拒；
//   ② 批量退出码口径：任一目标未完成/失败 → 1；全部完成且有命中 → 2；全部完成且 0 命中 → 0；
//   ③ 批量目录命名（序号 + 主机，同主机多端点不互覆盖）；
//   ④ 结构头 headerObj → sqlmap --headers 单行串（字面量 \n，无真实 CR/LF）。
// 真跑 sqlmap 的批量对账在真机靶场做，不在单测里起进程。
// ============================================================================
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  isSqlmapBatch, assertSqlmapOneClickSupported, sqlmapBatchExitCode, summarizeSqlmapBatch,
  sqlmapBatchTargetDir, runOneClickSqlmap,
} from '../../scripts/lib/oneClickSqlmap.mjs';
import { buildSqlmapInput, sqlmapHeadersFromObj, runSqlmapMode } from '../bin/cli/sqlmapMode.js';

const batchArgs = () => ({ args: { openapi: 'spec.yaml' }, opts: { formats: ['html', 'json', 'markdown'] } });

test('[D436] 批量目标源识别：--openapi / -m 才算批量，单目标不是', () => {
  assert.equal(isSqlmapBatch({ openapi: 'spec.yaml' }), true);
  assert.equal(isSqlmapBatch({ batch: 'urls.txt' }), true);
  assert.equal(isSqlmapBatch({ url: 'http://127.0.0.1:8140/product?id=1' }), false);
  assert.equal(isSqlmapBatch({}), false);
});

test('[D436] 批量默认组合放行；--diff-base / --fix-prompt 在批量下显式拒绝', () => {
  assert.doesNotThrow(() => assertSqlmapOneClickSupported(batchArgs()));
  const d = batchArgs();
  d.opts.diffBase = 'auto';
  assert.throws(() => assertSqlmapOneClickSupported(d), /diff-base/);
  const f = batchArgs();
  f.args.fixPrompt = true;
  assert.throws(() => assertSqlmapOneClickSupported(f), /fix-prompt/);
  const sarif = batchArgs();
  sarif.opts = { formats: ['html', 'sarif'] };
  assert.throws(() => assertSqlmapOneClickSupported(sarif), /sarif/);
});

test('[D436] 批量退出码：失败优先于命中；全完成有命中 → 2；全完成 0 命中 → 0；空批次 → 1', () => {
  assert.equal(sqlmapBatchExitCode({ total: 0, failed: 0, withVulns: 0 }), 1, '空批次不得认证为通过');
  assert.equal(sqlmapBatchExitCode({ total: 3, failed: 0, withVulns: 0 }), 0);
  assert.equal(sqlmapBatchExitCode({ total: 3, failed: 0, withVulns: 1 }), 2);
  assert.equal(sqlmapBatchExitCode({ total: 3, failed: 1, withVulns: 2 }), 1, '有目标未完成时整批不认证为通过');
});

test('[D436] 汇总：只统计 completed 目标的命中；未完成一律记 failed', () => {
  const s = summarizeSqlmapBatch([
    { status: 'completed', vulns: 2 },
    { status: 'completed', vulns: 0 },
    { status: 'failed', vulns: 0 },
  ]);
  assert.equal(s.total, 3);
  assert.equal(s.completed, 2);
  assert.equal(s.withVulns, 1);
  assert.equal(s.vulns, 2);
  assert.equal(s.failed, 1);
  assert.equal(s.exitCode, 1);

  const clean = summarizeSqlmapBatch([{ status: 'completed', vulns: 0 }]);
  assert.equal(clean.exitCode, 0);
  assert.equal(clean.withVulns, 0);
});

test('[D436] 批量目录名：序号补零 + 主机；畸形 URL 回落 sqlmap', () => {
  assert.equal(sqlmapBatchTargetDir(1, 'http://127.0.0.1:8140/product?id=1'), '01-127.0.0.1');
  assert.equal(sqlmapBatchTargetDir(12, 'https://example.com/a'), '12-example.com');
  assert.equal(sqlmapBatchTargetDir(3, 'not-a-url'), '03-sqlmap');
});

test('[D436] headerObj → sqlmap --headers 单行串（字面量 \\n，无真实 CR/LF）', () => {
  assert.equal(sqlmapHeadersFromObj(null), undefined);
  assert.equal(sqlmapHeadersFromObj({}), undefined);
  const h = sqlmapHeadersFromObj({ 'X-A': '1', 'X-B': '2\r\nInjected: x' });
  assert.equal(h, 'X-A: 1\\nX-B: 2 Injected: x');
  assert.ok(!/[\r\n]/.test(h), '不得含真实 CR/LF（桥的 CRLF 闸会拒绝）');

  const input = buildSqlmapInput({ url: 'http://127.0.0.1:8140/api', headerObj: { 'X-Token': 't1' } });
  assert.equal(input.target.headers, 'X-Token: t1');
  const both = buildSqlmapInput({ url: 'http://x', headers: 'X-Explicit: 1', headerObj: { 'X-Obj': '2' } });
  assert.equal(both.target.headers, 'X-Explicit: 1', '显式 --header 优先于结构头');
});

test('[D436] --engine sqlmap 的批量入口早拒：bin/cli --openapi 与 one-click 批量不支持的开关都回 1', async () => {
  assert.equal(await runSqlmapMode({ engine: 'sqlmap', openapi: 'spec.yaml', url: 'http://x' }), 1);
  const baseDir = process.cwd();
  // 批量 + --diff-base / --fix-prompt：在启动桥之前早拒（不会真的去连 sqlmap）
  assert.equal(await runOneClickSqlmap({
    args: { openapi: 'spec.yaml', fixPrompt: true }, opts: { formats: ['html'], diffBase: 'auto' }, baseDir,
  }), 1);
  assert.equal(await runOneClickSqlmap({
    args: { openapi: 'spec.yaml' }, opts: { formats: ['html'], diffBase: 'auto' }, baseDir,
  }), 1);
  // 不存在的规范文件：读文件失败回 1，不产出假 summary
  assert.equal(await runOneClickSqlmap({
    args: { openapi: 'no-such-spec-d436.yaml' }, opts: { formats: ['html'], ledger: false }, baseDir,
  }), 1);
});