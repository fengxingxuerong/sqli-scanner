// ============================================================================
// diffGateRun.mjs —— `--diff-base` 门禁执行（一键扫描的内置引擎与 sqlmap 共用）
//
// 从 scripts/one-click-scan.mjs 原样提取：找基线 → 读基线 → diff → 裁决 → 落盘。
// 提取原因：[D431] sqlmap 模式也要能进同一道 diff 门禁，但两份实现必然漂移；
// 失败路径直接 exit 1（拒绝认证，不假绿）；成功返回 diffInfo 供 manifest 与退出码消费。
// ============================================================================
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { diffReports } from '../../server/src/engine/scanDiff.js';
import { findBaselineScanId, resolveBaselineReport, decideDiffExit } from '../../server/src/services/diffGate.js';
import * as scanLedger from '../../server/src/services/scanLedger.js';

export function runDiffGate({ opts, report, target, outDir, files }) {
  const rows = scanLedger.listScans(500);
  const curTarget = report.target?.url || report.target?.baseUrl || target;
  const baseScanId = findBaselineScanId({
    diffBase: opts.diffBase,
    currentScanId: report.scanId,
    currentTarget: curTarget,
    rows,
  });
  if (!baseScanId) {
    console.error(
      `[diff-gate] 找不到基线扫描（--diff-base ${opts.diffBase}` +
      `${opts.diffBase === 'auto' ? '：台账中无同目标历史扫描' : ''}）。` +
      '\n  门禁拒绝在无基线时认证「无新增」——先跑一次建立基线（同一目标 URL），或显式给出基线 scanId。'
    );
    process.exit(1);
  }
  const baseReport = resolveBaselineReport({ baseScanId, scanManager: null });
  if (!baseReport) {
    console.error(`[diff-gate] 基线扫描 ${baseScanId} 的报告不可读（台账缺失/损坏）——门禁拒绝认证`);
    process.exit(1);
  }
  const diff = diffReports(baseReport, report);
  // [D152] 显式判红口径透传：不传时 decideDiffExit 维持 [D45] 原语义（新增即红）
  const decision = decideDiffExit({ diff, newReport: report, failSeverities: opts.failSeverities });
  const diffInfo = { baseScanId, diff, decision };
  writeFileSync(join(outDir, 'diff.json'), JSON.stringify(diff, null, 2), 'utf-8');
  files.push('diff.json');
  return diffInfo;
}