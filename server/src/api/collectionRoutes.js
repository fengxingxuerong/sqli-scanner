// ============================================================================
// collectionRoutes.js —— 集合导入解析 API（[D403] 桌面端批量扫描）
// POST /api/collection/parse — 把 Burp XML / HAR / Postman / OpenAPI / 单个原始报文
//   解析成「目标清单」，每条附带原始报文，供前端按「单请求文件导入」同一套语义入队。
//
// 为什么由服务端解析：集合格式的归一化逻辑（base64 解码、multipart 重建、Postman 嵌套
// folder、OpenAPI 样例推导）已在 core/requestCollectionParser.js 里被 CLI `-r` 用了很多轮，
// 前端再抄一份必然漂移。这里只做「解析 + 过滤 + 限条」，不发任何网络请求。
//
// 诚实口径：解析失败不抛异常，返回 warnings；本端点**不启动扫描**，只产出目标清单。
// ============================================================================
import { Router } from 'express';
import { AppError, ErrorCode } from '../core/errors.js';
import { parseRequestCollection } from '../core/requestCollectionParser.js';

const router = Router();

/** 单次返回的条数上限：HAR 动辄上千条 entry，全量回传既慢又没意义（桌面端单批上限更低）。 */
const MAX_ITEMS = 500;
const SUPPORTED_METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE']);

/**
 * 把解析结果映射成接口返回的条目；非 http(s) / 方法越界的条目跳过并留 warning。
 * @param {Array<object>} requests parseRequestCollection 的 requests
 * @returns {{items: Array<{method: string, url: string, label: string, raw: string}>, warnings: string[]}}
 */
function toItems(requests) {
  const items = [];
  const warnings = [];
  for (const r of requests) {
    const label = String(r.label || '');
    // label 形如 `METHOD URL`，其中 URL 是**原始**地址（含 scheme）—— 报文重建只留请求行 + Host，
    // parseRequestFile 默认补 http，裸域名的 https 会被降级成 http（HAR/Burp/Postman 已在各自
    // 分支按原始 URL 校正）。非 http(s) 必须按原始 URL 判，与 bin/cli/batchTargets.js 同口径。
    const original = label.match(/\s(\S+)$/)?.[1] || String(r.url || '');
    if (!/^https?:\/\//i.test(original)) {
      warnings.push(`非 http(s) 目标已跳过：${label || original}`);
      continue;
    }
    const method = String(r.method || 'GET').toUpperCase();
    if (!SUPPORTED_METHODS.has(method)) {
      warnings.push(`方法 ${method} 不在支持范围（GET/POST/PUT/PATCH/DELETE），已跳过：${label}`);
      continue;
    }
    items.push({ method, url: original, label, raw: String(r.raw || '') });
  }
  return { items, warnings };
}

/** POST /parse —— 解析集合文件内容为批量目标清单。@param {import('express').Request} req @param {import('express').Response} res @param {import('express').NextFunction} next @returns {void} */
router.post('/parse', (req, res, next) => {
  try {
    const text = req.body?.text;
    if (typeof text !== 'string' || !text.trim()) {
      throw new AppError(ErrorCode.INVALID_PARAM, '缺少 text（集合文件内容）');
    }
    const parsed = parseRequestCollection(text, { includeRaw: true });
    const mapped = toItems(parsed.requests);
    const truncated = mapped.items.length > MAX_ITEMS;
    const warnings = [...parsed.warnings, ...mapped.warnings];
    if (truncated) warnings.push(`共解析出 ${mapped.items.length} 个目标，仅返回前 ${MAX_ITEMS} 个`);
    res.json({
      code: 0,
      data: {
        format: parsed.format,
        total: mapped.items.length,
        truncated,
        items: truncated ? mapped.items.slice(0, MAX_ITEMS) : mapped.items,
        warnings,
      },
      message: 'ok',
    });
  } catch (e) {
    if (e instanceof AppError) {
      const status = e.code === ErrorCode.INVALID_PARAM ? 400 : 500;
      return res.status(status).json({ code: e.code, data: null, message: e.message });
    }
    return next(e);
  }
});

export { router as collectionRoutes };
export default router;
