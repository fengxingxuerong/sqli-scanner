import { scanExitCode, scanExecutionError, scanIncompleteReason, scanInconclusiveReason } from '../../src/services/scanExit.js';

function reportForTimedOutScan(sm, scanId, timeoutMs) {
  sm.stop(scanId);
  const report = sm.getReport(scanId, { mutable: true });
  if (!report) return null;
  report.finishedAt = null;
  report.summary = {
    ...(report.summary || {}),
    executionError: { code: 'SCAN_TIMEOUT', message: `扫描总超时（${timeoutMs}ms）未完成，已停止后续请求；不输出结果报告` },
  };
  delete report.summary.verdict;
  return report;
}

export async function waitForScanReport(sm, scanId, timeoutMs) {
  const deadline = timeoutMs > 0 ? Date.now() + timeoutMs : 0;
  while (true) {
    const s = sm.scans.get(scanId);
    if (s && ['completed', 'stopped', 'error'].includes(s.status)) {
      return sm.getReport(scanId, { mutable: true });
    }
    if (deadline > 0 && Date.now() >= deadline) return reportForTimedOutScan(sm, scanId, timeoutMs);
    await new Promise((resolve) => setTimeout(resolve, 200));
  }
}

export function exitForSingleScan(report, args) {
  const why = scanExecutionError(report);
  if (why) console.error(`[cli] 扫描执行失败（非「未检出」）：${why}`);
  const allowInconclusive = !!args?.allowInconclusive;
  const incomplete = scanIncompleteReason(report);
  if (incomplete) console.error(`[cli] 报告未完成（非「未检出」）：${incomplete} → exit 1`);
  const untrusted = allowInconclusive || incomplete ? null : scanInconclusiveReason(report);
  const code = scanExitCode(report, { allowInconclusive });
  if (untrusted) {
    if (code === 2) {
      // [D419] 阳性优先：已命中 Critical/High 时判码是 2，不得再打「未检出 ≠ 无漏洞 → exit 1」
      // （旧文案与真实退出码矛盾，使用者会以为 CI 会红而实际是 2，或反之）。
      console.error(`[cli] 已命中高危（判码仍为 2），但目标健康度告警：${untrusted}`);
    } else {
      console.error(`[cli] 结论不可信（未检出 ≠ 无漏洞）：${untrusted} → exit 1`);
      console.error('      确认目标可达/认证有效后重扫；确要按风险等级判码可加 --allow-inconclusive');
    }
  }
  process.exit(code);
}

export function exitBatchScan(summary, args) {
  if (summary.allFailed) process.exit(1);
  if (summary.hasHigh) process.exit(2);
  if (!args?.allowInconclusive && summary.inconclusive > 0) {
    console.error(`[cli] ${summary.inconclusive} 个目标结论不可信（未检出 ≠ 无漏洞）→ exit 1`);
    console.error('      失败/不可信目标已在摘要点名；确要按风险等级判码可加 --allow-inconclusive');
    process.exit(1);
  }
  process.exit(0);
}
