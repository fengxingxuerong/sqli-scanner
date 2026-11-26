// ============================================================================
// scanExit.js —— 单目标扫描退出码的**唯一真源**（[D253] 2026-11-05）
//
// 起因（外部裁判靶场实测，证据 docs/cli-compat-external-labs-2026-11-05.txt）：
//   `--param-filter=path` 把注入点删光时，引擎日志打 `[错误]`，报告却是 0 洞，
//   cli.js 与 one-click-scan.mjs **都 exit 0** —— CI 把「参数配置错误」判成「没漏洞」。
//   AGENTS.md §1.1 早已写明「筛选把点位删光时报错退出」，实现没跟上。
//
// 契约：执行失败 = 1（不是「未检出」）；Critical/High = 2；其余 = 0。
// 两条 CLI 入口必须都走这里，避免「修了一条、另一条继续假绿」。
//
// [D329 2026-11-26] 外部评价 P-1 实证补洞：上面这条契约只覆盖了「流水线抛异常」，
//   而**目标不可达 / 全被拦截 / 会话失效**属于「正常跑完但结论不可信」（verdict=inconclusive、
//   validity.reliable=false），以及**被总超时截断**（report.finishedAt 为空、verdict 缺失）——
//   这两种情形旧实现全判 0：CI 判绿、GitHub Action 放行，与 README/AGENTS/action.yml
//   写的「1 = 执行失败」直接矛盾（diff 模式早已判 1，普通模式没跟上）。
//   本文件把「结论不可信 / 未完成」并入 1：**未检出 ≠ 无漏洞**在机器契约层也要成立。
//   逃生阀 --allow-inconclusive 只放行结论不可信；执行失败与报告未完成始终为 1，不影响 2。
// ============================================================================

/**
 * 取本次扫描的执行失败原因（供入口打印可读提示）。
 * @param {object} report 扫描报告
 * @returns {string|null} 失败原因；无失败时 null
 */
export function scanExecutionError(report) {
  const e = report?.summary?.executionError;
  if (!e) return null;
  return typeof e === 'string' ? e : String(e.message || e.code || '扫描执行失败');
}

/**
 * 取报告未完成的原因；这类硬失败不允许 --allow-inconclusive 放行。
 * @param {any} report 扫描报告
 * @returns {string|null} 未完成原因；报告已收尾时 null
 */
export function scanIncompleteReason(report) {
  if (!report || typeof report !== 'object') return '没有报告可判（未产出或不可读）';
  if (!report.finishedAt) {
    return '报告未完成收尾（无 finishedAt：被 --timeout 截断或中途异常退出）';
  }
  const verdict = report.summary?.verdict;
  if (verdict !== 'no_vulnerability_detected' && verdict !== 'vulnerability_detected' && verdict !== 'inconclusive') {
    return '报告缺少 verdict 结论字段（未走到收尾阶段）';
  }
  return null;
}

/** 取结论不可信原因；包含未完成，供展示与批量汇总同源判断。 */
export function scanInconclusiveReason(report) {
  if (!report || typeof report !== 'object') return '没有报告可判（未产出或不可读）';
  const incomplete = scanIncompleteReason(report);
  if (incomplete) return incomplete;
  const summary = report.summary || {};
  const validity = summary.validity || report.validity || null;
  const status = validity && validity.status ? `（${validity.status}）` : '';
  const detail = validity && validity.reason ? `：${validity.reason}` : '';
  // ① 显式不可判定（引擎在 applyValidity 里写入的裁定）
  if (summary.verdict === 'inconclusive') return `verdict=inconclusive${status}${detail}`;
  // 可信度守卫熔断（verdict 可能仍是 no_vulnerability_detected 之外的形态）
  if (validity && validity.reliable === false) return `validity.reliable=false${status}${detail}`;
  return null;
}

/**
 * 单目标扫描的退出码。执行失败优先于风险等级——错误报告里 riskLevel 通常是 Low，
 * 若先按风险判码就会退回 0，这正是本次要堵的假绿。
 *
 * 判码顺序（[D329]）：
 *   1. 执行失败或报告未完成 → 1（不允许逃生阀放行）
 *   2. Critical/High 命中 → 2 —— **阳性结论优先**：已确证的命中不因别的注入面没测完而降级
 *   3. 结论不可信 → 1（除非显式 allowInconclusive）
 *   4. 其余 → 0
 *
 * @param {any} report 扫描报告
 * @param {{allowInconclusive?: boolean, failSeverities?: string[]}} [opts] 结论不可信逃生阀与显式判红口径
 * @returns {0|1|2} 0 未发现高危 / 1 执行失败或结论不可信 / 2 发现 Critical 或 High
 */
export function scanExitCode(report, opts = {}) {
  if (scanExecutionError(report)) return 1;
  if (!report || typeof report !== 'object') return 1; // 无报告 = 执行失败，不是「未检出」
  if (scanIncompleteReason(report)) return 1;
  const risk = report.riskLevel;
  if (risk === 'Critical' || risk === 'High') return opts.failSeverities ? (severityHit(report, opts.failSeverities) ? 2 : 0) : 2;
  if (!opts.allowInconclusive && scanInconclusiveReason(report)) return 1;
  return severityHit(report, opts.failSeverities) ? 2 : 0;
}

function severityHit(report, failSeverities) {
  if (!failSeverities) return false;
  const gauge = new Set(failSeverities);
  return gauge.has(String(report.riskLevel || '').toLowerCase()) ||
    (report.vulns || []).some((v) => gauge.has(String(v.riskLevel || '').toLowerCase()));
}
