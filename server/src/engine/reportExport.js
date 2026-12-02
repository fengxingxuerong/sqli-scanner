// ============================================================================
// reportExport.js —— 报告导出的唯一渲染入口（[D356-2] 从 ScanManager 抽出）
//
// 为什么要抽：进程隔离后，扫描在 Worker 里、导出在 API 进程里。两边若各写一份
// 「redactPasswords / noTruncate 浅拷贝 + 六种格式分发」，就会出现本仓反复踩过的
// 「同一份报告、两条导出路径、格式悄悄漂移」。这里做纯函数，两个进程都调它。
// ============================================================================

/**
 * 渲染报告导出内容。
 * @param {object} report 报告对象
 * @param {string} format json / html / csv / markdown / md / db-json / sarif
 * @param {{toHTML:Function,toCSV:Function,toMarkdown:Function,toSARIF:Function,toDBJSON:Function,toJSON:Function}} reportGen 渲染器
 * @param {boolean} [redactPasswords] 扫描启动时的脱敏开关
 * @param {{redactPasswords?: boolean, noTruncate?: boolean}} [opts] 导出期覆盖项
 * @returns {string|null} 渲染结果；报告为空返回 null
 */
export function renderReportExport(report, format, reportGen, redactPasswords = false, opts = {}) {
  if (!report) return null;
  // [D-REDACT 2026-10-12] 不往 report 上原地写 opts（终态快照是共享只读视图），走浅拷贝。
  const exportReport =
    (redactPasswords || opts.redactPasswords) && !report._redactOpts
      ? { ...report, _redactOpts: { redactPasswords: true, redactAuth: true, redactTarget: true } }
      : report;
  // [D243 对标 sqlmap --no-truncate] 取证场景：长 payload / 长响应不截断。
  const finalReport = opts.noTruncate ? { ...exportReport, _noTruncate: true } : exportReport;
  if (format === 'html') return reportGen.toHTML(finalReport);
  if (format === 'csv') return reportGen.toCSV(finalReport);
  if (format === 'markdown' || format === 'md') return reportGen.toMarkdown(finalReport);
  if (format === 'sarif') return reportGen.toSARIF(finalReport); // [批次 9 2026-09-15] SARIF 2.1.0
  if (format === 'db-json') return reportGen.toDBJSON(finalReport); // 仅拖库数据
  return reportGen.toJSON(finalReport);
}

