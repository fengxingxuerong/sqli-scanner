// ============================================================================
// patch/sqlmapRoutes.js —— 安全加固版 sqlmap 路由
// 基于 server/src/api/sqlmapRoutes.js 修改，修复项：
//   [P0-1] /start 目标 URL 过 SSRF 校验（与内置引擎同一策略）
//   [P2-6] /status 不再返回脚本/解释器绝对路径（bridge.status() 已修复）
// 其余逻辑与原文件一致。
// ============================================================================

import { Router } from 'express';
import crypto from 'crypto';
import fs from 'node:fs';
import { SqlmapBridge, diffSqlmapVulns, renderSqlmapMarkdown, renderSqlmapHtml } from '../engine/sqlmapBridge.js';
import { resolveSqlmapArtifactPath } from '../services/sqlmapReportStore.js';
import { REPORT_MIME, buildReportBundle, sendBundle } from '../services/reportBundle.js';
import * as eventBus from '../core/eventBus.js';
import { ErrorCode, AppError } from '../core/errors.js';
import { logger } from '../core/logger.js';
import { assertSafeHttpTarget } from '../core/httpClient.js';
import { parseScope, assertInScope } from '../core/scopeGuard.js';

const bridge = new SqlmapBridge();
// [F2 2026-10-03] 命名导出：diff/export 的路由级测试需要往**同一个**单例里播种两条
// 真实形状的报告（扫描 Map 是桥的公开面 —— stop 路由本来就在读 bridge.scans）。
export { bridge };

export const sqlmapRoutes = Router();

// [审查修复] 报告护栏：与 scanRoutes 的 createReportGuard 对齐——全局 token
// （SCAN_API_TOKEN）开启时，stop/report/events 三端点要求有效 token（恒时比较），
// 不再依赖外层全局中间件一层防御；未配置 token 时直接放行（本地开发语义不变）。
/**
 * 报告护栏：配置了 SCAN_API_TOKEN 时校验 stop/report/events 的 token（恒时比较）。
 * @param {import('express').Request} req
 * @param {import('express').Response} res
 * @param {import('express').NextFunction} next
 * @returns {void}
 */
function requireReport(req, res, next) {
  const token = process.env.SCAN_API_TOKEN || '';
  if (!token) return next();
  /** @param {any} a @param {any} b @returns {boolean} 恒时比较（先 SHA-256 归一长度） */
  const safeEqual = (a, b) => {
    const ha = crypto.createHash('sha256').update(String(a ?? '')).digest();
    const hb = crypto.createHash('sha256').update(String(b ?? '')).digest();
    return crypto.timingSafeEqual(ha, hb);
  };
  const provided =
    String(req.headers['x-scan-token'] || '') ||
    String(req.headers['x-api-token'] || '') ||
    String(req.headers['authorization'] || '').replace(/^Bearer\s+/i, '') ||
    String((req.query && req.query.token) || '').trim();
  if (provided && safeEqual(provided, token)) return next();
  return res.status(401).json({ code: 401, data: null, message: '需要有效的 API Token' });
}

// GET /status —— sqlmap 是否可用（不返回脚本/解释器路径，防信息泄露）
sqlmapRoutes.get(
  '/status',
  /** @param {import('express').Request} req @param {import('express').Response} res @returns {void} */
  (req, res) => {
    res.json({ code: 0, data: bridge.status(), message: 'ok' });
  }
);

// GET /:id/status —— [D404] 轻量运行态（批量队列轮询用；对齐内置引擎 /scan/:id/status）
// 只回状态与计数，不带 logs / vulns：批量队列每 2s 轮询一次，不该每次都序列化整份日志。
// 未知 id 与 /report、/stop 同一口径回 SCAN_NOT_FOUND（前端按错误码收口，不无限等待）。
sqlmapRoutes.get(
  '/:id/status',
  requireReport,
  /** @param {import('express').Request} req @param {import('express').Response} res @returns {void} */
  (req, res) => {
    // [D412] 走 bridge.getReport：内存记录 60s 回收后回退快照，批量队列/历史页轮询不再误判「已结束」
    const rep = bridge.getReport(req.params.id);
    if (!rep) {
      return res.json({ code: ErrorCode.SCAN_NOT_FOUND, data: null, message: 'sqlmap 任务不存在或已结束' });
    }
    res.json({
      code: 0,
      data: {
        scanId: req.params.id,
        status: rep.status,
        vulnCount: (rep.vulns || []).length,
        logCount: (rep.logs || []).length,
      },
      message: 'ok',
    });
  }
);

// POST /start —— 启动一次 sqlmap 扫描（[P0-1] 目标 URL 过 SSRF 校验）
sqlmapRoutes.post(
  '/start',
  /** @param {import('express').Request} req @param {import('express').Response} res @returns {Promise<void>} */
  async (req, res) => {
    try {
      const t = (req.body && req.body.target) || {};
      const rawUrl = typeof t.url === 'string' ? t.url.trim() : '';
      if (rawUrl) {
        await assertSafeHttpTarget(rawUrl);
        // [P0-SEC 2026-09-28 接口靶场] 授权范围红线必须与内置引擎同源：
        //   /scan/start 早就按 config.scope 硬拦越界目标，而 sqlmap 入口此前**只看 SSRF**。
        //   两条判据的分工本仓写得很清楚（scopeGuard.js：SSRF 管"别打自己人"，
        //   scope 管"别打没授权的人"）——漏了后一条，等于"配了授权范围仍可借 sqlmap
        //   模式打任意主机"，而这是用户显式配置过范围的情形，出事时最难自证清白。
        const scopeRules = parseScope(req.body?.config?.scope ?? req.body?.scope);
        if (scopeRules.enabled) assertInScope(rawUrl, scopeRules);
      }
      const scanId = bridge.start(req.body);
      res.json({ code: 0, data: { scanId }, message: 'ok' });
    } catch (e) {
      const err = e instanceof AppError ? e : new AppError(ErrorCode.UNKNOWN, e.message);
      logger.warn(`启动 sqlmap 扫描失败：${err.message}`);
      res.json({ code: err.code, data: null, message: err.message });
    }
  }
);

// GET /:id/events —— SSE 实时流（[审查修复] 挂报告护栏）
sqlmapRoutes.get(
  '/:id/events',
  requireReport,
  /** @param {import('express').Request} req @param {import('express').Response} res @returns {void} */
  (req, res) => {
    eventBus.toSSE(req.params.id, req, res);
  }
);

// POST /:id/stop —— 停止扫描（[审查修复] 挂报告护栏）
sqlmapRoutes.post(
  '/:id/stop',
  requireReport,
  /** @param {import('express').Request} req @param {import('express').Response} res @returns {void} */
  (req, res) => {
    // 与内置引擎 /scan/:id/stop 同一口径：未知 id 不能回 code:0。
    // 两个引擎共用一套前端控制面（useScan 按 engine 选路径），一边报成功一边报未找到
    // 会让"点了停止但还在跑"这类问题只在其中一条链路上暴露。
    const known = bridge.scans.has(req.params.id);
    const ok = bridge.stop(req.params.id);
    if (!ok && !known) {
      return res.json({ code: ErrorCode.SCAN_NOT_FOUND, data: { stopped: false }, message: 'sqlmap 任务不存在或已结束' });
    }
    res.json({ code: 0, data: { stopped: ok }, message: ok ? 'ok' : '任务已处于终态，无需停止' });
  }
);

// GET /:id/report —— 最终报告（[审查修复] 挂报告护栏）
sqlmapRoutes.get(
  '/:id/report',
  requireReport,
  /** @param {import('express').Request} req @param {import('express').Response} res @returns {void} */
  (req, res) => {
    const report = bridge.getReport(req.params.id);
    if (!report) {
      return res.json({ code: ErrorCode.SCAN_NOT_FOUND, data: null, message: '扫描不存在或已结束' });
    }
    res.json({ code: 0, data: report, message: 'ok' });
  }
);

// [D426] GET /:id/artifacts/:name —— 下载本轮拖库生成的 SQLite 产物。
// 只按报告里登记的 artifact id 查找（不接受任意路径），缺产物/过期统一 404 JSON，
// 前端靠 content-disposition 判断拿到的是文件而不是错误信封。
sqlmapRoutes.get(
  '/:id/artifacts/:name',
  requireReport,
  /** @param {import('express').Request} req @param {import('express').Response} res @returns {void} */
  (req, res) => {
    const report = bridge.getReport(req.params.id);
    if (!report) {
      return res.status(404).json({ code: ErrorCode.SCAN_NOT_FOUND, data: null, message: '扫描不存在或已结束' });
    }
    const artifacts = Array.isArray(report.artifacts) ? report.artifacts : [];
    const artifact = artifacts.find((a) => a && (a.id === req.params.name || a.name === req.params.name));
    const file = artifact ? resolveSqlmapArtifactPath(req.params.id, artifact.id) : null;
    if (!artifact || !file) {
      return res.status(404).json({ code: ErrorCode.SCAN_NOT_FOUND, data: null, message: 'SQLite 产物不存在（可能已随快照过期清理）' });
    }
    const safeName = String(artifact.name || artifact.id).replace(/[^A-Za-z0-9._-]/g, '_') || 'dump.sqlite3';
    res.setHeader('content-type', 'application/vnd.sqlite3');
    res.setHeader('content-disposition', `attachment; filename="${safeName}"`);
    const stream = fs.createReadStream(file);
    stream.on('error', (e) => {
      logger.warn(`读取 sqlmap SQLite 产物失败：${e?.message ?? e}`);
      if (!res.headersSent) res.status(404).json({ code: ErrorCode.SCAN_NOT_FOUND, data: null, message: 'SQLite 产物读取失败' });
      else res.destroy();
    });
    stream.pipe(res);
  }
);

// [F2 2026-10-03 TODO 09-28 #3] GET /sqlmap/:id/diff?base=<sqlmapScanId>
//   对齐内置 /scan/:id/diff 的契约（缺 base / 任一侧不存在 ⇒ 显式错误，不静默空 diff）。
//   sqlmap 桥的 vuln 形状是 { param, technique, raw }，与内置报告的 points/vulns 不同构，
//   故 diff 键 = param::technique（同键视为同一条发现），输出 added/removed/unchanged
//   —— "修好一个点后再扫一遍"的取证语义与内置一致。
sqlmapRoutes.get(
  '/:id/diff',
  requireReport,
  /** @param {import('express').Request} req @param {import('express').Response} res @returns {void} */
  (req, res) => {
    const baseId = String(req.query.base || '').trim();
    if (!baseId) {
      return res.json({ code: ErrorCode.INVALID_ARGUMENT ?? 1, data: null, message: '缺少 base 参数（基线扫描 id）：/api/sqlmap/<id>/diff?base=<scanId>' });
    }
    const cur = bridge.getReport(req.params.id);
    const base = bridge.getReport(baseId);
    if (!cur) return res.json({ code: ErrorCode.SCAN_NOT_FOUND, data: null, message: '当前扫描不存在' });
    if (!base) return res.json({ code: ErrorCode.SCAN_NOT_FOUND, data: null, message: '基线扫描不存在' });
    res.json({ code: 0, data: diffSqlmapVulns(base.vulns, cur.vulns), message: 'ok' });
  }
);

// [F2 2026-10-03 TODO 09-28 #3] GET /sqlmap/:id/report/export?format=json|markdown|md|html
//   对齐内置 /scan/:id/report/export 的契约形态（format 白名单 + attachment 头）。
//   桥的报告是 { engine, status, logs, vulns }，html 见 renderSqlmapHtml（D409 小白交付面），
//   csv/sarif 是内置渲染器的交付面，桥侧不假装支持 —— 白名单外显式 400（不静默降级成 json）。
sqlmapRoutes.get(
  '/:id/report/export',
  requireReport,
  /** @param {import('express').Request} req @param {import('express').Response} res @returns {void} */
  (req, res) => {
    // [D409] html 通道：面向小白的可交付漏洞报告（独立 HTML，浏览器直接打开/打印）。
    const FORMAT_EXT = { json: 'json', markdown: 'markdown', md: 'markdown', html: 'html' };
    const rawFormat = (req.query.format || 'json').toString().toLowerCase();
    if (!Object.prototype.hasOwnProperty.call(FORMAT_EXT, rawFormat)) {
      return res.status(400).json({
        code: ErrorCode.INVALID_PARAM,
        data: null,
        message: 'format 非法，sqlmap 桥支持 json/markdown/md/html（csv/sarif 是内置引擎报告渲染器的交付面）',
      });
    }
    const report = bridge.getReport(req.params.id);
    if (!report) {
      return res.json({ code: ErrorCode.SCAN_NOT_FOUND, data: null, message: '扫描不存在或已结束' });
    }
    // id 进 Content-Disposition 文件名：与内置 export 同款白名单清洗（防头字段闭合）
    const safeId = String(req.params.id).replace(/[^A-Za-z0-9_-]/g, '').slice(0, 40) || 'report';
    if (FORMAT_EXT[rawFormat] === 'json') {
      res.setHeader('content-type', 'application/json; charset=utf-8');
      res.setHeader('content-disposition', `attachment; filename="sqlmap-${safeId}.json"`);
      // [D343] minify：对齐 D235 MCP 面（get_report）的先例——消费方是工具/代理，
      // pretty 序列化的空白让同一份报告多耗传输体积，无解析收益
      // （jq / 各语言 JSON 解析器对空白不敏感）。
      return res.send(JSON.stringify(report));
    }
    if (FORMAT_EXT[rawFormat] === 'html') {
      res.setHeader('content-type', 'text/html; charset=utf-8');
      res.setHeader('content-disposition', `attachment; filename="sqlmap-${safeId}.html"`);
      return res.send(renderSqlmapHtml(report));
    }
    res.setHeader('content-type', 'text/markdown; charset=utf-8');
    res.setHeader('content-disposition', `attachment; filename="sqlmap-${safeId}.md"`);
    res.send(renderSqlmapMarkdown(report));
  }
);

// [D435] 拖库产物进包：报告里登记的 SQLite 文件按 artifacts/<name> 收进「整套报告」。
//   只认报告 artifacts[] 里登记且 resolveSqlmapArtifactPath 校验通过的 id（与下载端点同一条
//   路径防护）；文件已过期/读取失败只跳过该文件并 warn，不让一个坏产物拖垮整个打包。
/**
 * 收集本次扫描的 SQLite 拖库产物（ZIP 条目）。
 * @param {string} scanId 扫描 id
 * @param {object} report sqlmap 报告
 * @returns {{name:string, content:Buffer, mime:string}[]}
 */
function bundleArtifactFiles(scanId, report) {
  const list = Array.isArray(report?.artifacts) ? report.artifacts : [];
  const used = new Set();
  const files = [];
  for (const a of list) {
    if (!a) continue;
    const artifactId = a.id || a.name;
    const file = resolveSqlmapArtifactPath(scanId, artifactId);
    if (!file) {
      logger.warn(`sqlmap 拖库产物不存在，打包时跳过：${scanId} / ${artifactId || '(空)'}`);
      continue;
    }
    let content;
    try { content = fs.readFileSync(file); } catch (e) {
      logger.warn(`sqlmap 拖库产物读取失败，打包时跳过：${scanId} / ${artifactId}（${e?.message ?? e}）`);
      continue;
    }
    if (!content || content.length === 0) continue;
    const base = String(a.name || a.id).replace(/[^A-Za-z0-9._-]/g, '_').replace(/^\.+/, '') || 'dump.sqlite3';
    let name = base;
    for (let i = 2; used.has(name); i += 1) name = base.replace(/\.sqlite3$/i, `-${i}.sqlite3`);
    used.add(name);
    files.push({ name: `artifacts/${name}`, content, mime: 'application/vnd.sqlite3' });
  }
  return files;
}

// [D433] GET /sqlmap/:id/report/bundle —— 整套报告 ZIP（JSON/HTML/Markdown + manifest）
//   与内置引擎 /scan/:id/report/bundle 同构；sqlmap 桥没有 csv/sarif 渲染器，不假装支持。
//   [D435] 本轮若有拖库产物（--dbs/--dump 等），SQLite 文件一并进 artifacts/ 并记入 manifest。
sqlmapRoutes.get(
  '/:id/report/bundle',
  requireReport,
  /** @param {import('express').Request} req @param {import('express').Response} res @returns {void} */
  (req, res) => {
    const report = bridge.getReport(req.params.id);
    if (!report) {
      return res.status(404).json({ code: ErrorCode.SCAN_NOT_FOUND, data: null, message: '扫描不存在或已结束' });
    }
    try {
      const files = [
        { name: 'report.json', content: JSON.stringify(report), mime: REPORT_MIME.json },
        { name: 'report.html', content: renderSqlmapHtml(report), mime: REPORT_MIME.html },
        { name: 'report.md', content: renderSqlmapMarkdown(report), mime: REPORT_MIME.markdown },
        ...bundleArtifactFiles(req.params.id, report),
      ];
      return sendBundle(res, buildReportBundle({
        scanId: req.params.id,
        engine: 'sqlmap',
        files,
      }));
    } catch (e) {
      logger.warn(`sqlmap 报告打包失败（${req.params.id}）：${e?.message || e}`);
      return res.status(500).json({ code: ErrorCode.UNKNOWN, data: null, message: '报告打包失败' });
    }
  }
);
