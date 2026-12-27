// ============================================================================
// reportBundle.js —— 报告打包（GUI「整套报告」下载的唯一组装点）
//
// 交付物不是某一种格式，而是「这次扫描的所有可读产物 + 一份清单」：
//   sqli-report-<id>/report.html / report.json / report.md / report.csv / report.sarif
//   sqli-report-<id>/manifest.json
// sqlmap 引擎同理（只有 json/html/markdown，不假装支持 csv/sarif）。
//
// 为什么清单必须存在：用户拿到 zip 后第一件事是确认「这份包是谁、什么时候、哪个目标」。
// manifest 记录 scanId / engine / generatedAt / 每个文件的字节数与 MIME，避免包离开
// 页面上下文后变成一堆无法追溯的 report.json。
// ============================================================================

import { AppError, ErrorCode } from '../core/errors.js';
import { createZip } from './zipStore.js';

export const REPORT_MIME = {
  html: 'text/html; charset=utf-8',
  json: 'application/json; charset=utf-8',
  markdown: 'text/markdown; charset=utf-8',
  csv: 'text/csv; charset=utf-8',
  sarif: 'application/sarif+json; charset=utf-8',
};

/**
 * 文件名里的扫描 id 只留安全字符：它会进 Content-Disposition 和 ZIP 内路径。
 * @param {string} scanId 扫描 id
 * @returns {string} 清洗后的短 id
 */
function safeScanId(scanId) {
  return String(scanId || '').replace(/[^A-Za-z0-9_-]/g, '').slice(0, 40) || 'report';
}

/**
 * 组装报告 ZIP。
 * @param {{scanId: string, engine?: 'builtin'|'sqlmap', files: {name:string,content:string|Buffer,mime?:string}[], generatedAt?: string}} input
 * @returns {{buffer: Buffer, filename: string, folder: string, manifest: object}}
 */
export function buildReportBundle({ scanId, engine = 'builtin', files, generatedAt = new Date().toISOString() }) {
  const id = safeScanId(scanId);
  const prefix = engine === 'sqlmap' ? 'sqlmap-report' : 'sqli-report';
  const folder = `${prefix}-${id}`;
  const actual = (files || []).filter((f) => f && f.content != null);
  if (actual.length === 0) throw new AppError(ErrorCode.INVALID_PARAM, '没有可打包的报告内容');

  const manifestFiles = actual.map((f) => {
    const bytes = Buffer.isBuffer(f.content) ? f.content.length : Buffer.byteLength(String(f.content), 'utf8');
    return { name: f.name, bytes, mime: f.mime || 'application/octet-stream' };
  });
  const manifest = {
    schemaVersion: 1,
    tool: 'sqli-scanner',
    scanId,
    engine,
    generatedAt,
    files: manifestFiles,
  };

  const entries = actual.map((f) => ({ name: `${folder}/${f.name}`, data: f.content }));
  entries.push({ name: `${folder}/manifest.json`, data: `${JSON.stringify(manifest, null, 2)}\n` });

  return {
    buffer: createZip(entries, { mtime: new Date(generatedAt) }),
    filename: `${folder}.zip`,
    folder,
    manifest,
  };
}

/**
 * 把 ZIP 作为附件写出（设置 Content-Length，浏览器/桌面端都能显示进度）。
 * @param {import('express').Response} res
 * @param {{buffer: Buffer, filename: string}} bundle
 * @returns {void}
 */
export function sendBundle(res, bundle) {
  res.setHeader('Content-Type', 'application/zip');
  res.setHeader('Content-Disposition', `attachment; filename="${bundle.filename}"`);
  res.setHeader('Content-Length', String(bundle.buffer.length));
  res.end(bundle.buffer);
}