// ============================================================================
// reportBundleRoutes.js —— 内置引擎的「整套报告」下载（GUI 报告页 ZIP 按钮）
//
// 与 /scan/:id/report/export 的关系：导出端点一次只给一种格式，本端点把同一次扫描的
// 全部可读格式一次打齐。两条路径都走 scanManager.exportReport（同一渲染器），
// 不另写一套 toHTML/toMarkdown，避免「单格式导出和 ZIP 里的内容不一致」。
// ============================================================================

import { ErrorCode } from '../core/errors.js';
import { logger } from '../core/logger.js';
import { REPORT_MIME, buildReportBundle, sendBundle } from '../services/reportBundle.js';

// 内置引擎的完整交付面；db-json 是拖库快照，体积不受控且不是「报告」，不默认塞进包。
const BUNDLE_FORMATS = [
  ['html', 'report.html'],
  ['json', 'report.json'],
  ['markdown', 'report.md'],
  ['csv', 'report.csv'],
  ['sarif', 'report.sarif'],
];

/**
 * 读取报告并渲染全部格式。
 * @param {object} sm ScanManager
 * @param {string} scanId 扫描 id
 * @param {object} report 已合并裁决的报告
 * @returns {Promise<{name:string,content:string,mime:string}[]>}
 */
async function renderAll(sm, scanId, report) {
  const files = [];
  for (const [format, name] of BUNDLE_FORMATS) {
    const content = await sm.exportReport(scanId, format, report, {});
    if (content != null) files.push({ name, content, mime: REPORT_MIME[format] });
  }
  return files;
}

/**
 * 生成内置引擎报告包下载处理器（路由注册留在 scanRoutes，README 端点核对才能看到字面路径）。
 * @param {{reportWithFallback: Function, sm: object}} deps 报告读取 / 扫描管理器
 * @returns {(req: import('express').Request, res: import('express').Response) => Promise<void>} Express 处理器
 */
export function scanBundleHandler({ reportWithFallback, sm }) {
  /**
   * GET /scan/:id/report/bundle —— 整套报告 ZIP（HTML/JSON/Markdown/CSV/SARIF + manifest）。
   * @param {import('express').Request} req
   * @param {import('express').Response} res
   * @returns {Promise<void>}
   */
  async function handle(req, res) {
    const found = await reportWithFallback(req.params.id);
    if (!found) {
      return res.status(404).json({ code: ErrorCode.SCAN_NOT_FOUND, data: null, message: '扫描不存在或已结束' });
    }
    try {
      const files = await renderAll(sm, req.params.id, found.report);
      return sendBundle(res, buildReportBundle({ scanId: req.params.id, engine: 'builtin', files }));
    } catch (e) {
      logger.warn(`报告打包失败（${req.params.id}）：${e?.message || e}`);
      return res.status(500).json({ code: ErrorCode.UNKNOWN, data: null, message: '报告打包失败' });
    }
  }
  return handle;
}