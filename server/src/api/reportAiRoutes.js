// ============================================================================
// reportAiRoutes.js —— LLM 自动漏洞报告生成 API 路由
// POST /api/scan/:id/report/ai  — 用 LLM 生成自然语言安全分析报告
// GET  /api/scan/:id/report/ai/configs — 列出可用 AI 模型组合
// 安全：限速（防 API 被滥用烧配额）+ 环境变量读取 key + 数据脱敏
// ============================================================================

import { Router } from 'express';
import { defaultScanManager } from './scanRoutes.js';
import { generateAiReport, listAiConfigs, isAiReportEnabled, resolveRequestTimeoutMs, aiReportLimits } from '../services/ReportAI.js';
import { AppError, ErrorCode } from '../core/errors.js';
import { readReport } from '../services/scanLedger.js';
import { attachTriage } from '../services/findingTriage.js';
// [D412] sqlmap 报告也能走 AI 分析：桥单例读内存记录 / 终态快照，再映射成 ReportAI 能消费的形状
import { bridge as sqlmapBridge } from './sqlmapRoutes.js';
import { sqlmapReportToAiReport } from '../services/sqlmapAiReport.js';

const router = Router();

// AI 报告限速：每 IP 每分钟最多 3 次（防滥用烧 LLM 配额 + 防打崩服务端）
const aiRateMap = new Map(); // ip -> { count, resetAt }
const AI_RATE_LIMIT = 3;
const AI_RATE_WINDOW = 60000;

function checkAiRate(req) {
  const ip = req.ip || req.socket?.remoteAddress || 'unknown';
  const now = Date.now();
  let entry = aiRateMap.get(ip);
  if (!entry || now > entry.resetAt) {
    entry = { count: 0, resetAt: now + AI_RATE_WINDOW };
    aiRateMap.set(ip, entry);
  }
  // P1: 清理过期条目防 Map 无界增长（阈值触发式清理）
  if (aiRateMap.size > 1024) {
    for (const [k, v] of aiRateMap) {
      if (now > v.resetAt) aiRateMap.delete(k);
    }
  }
  if (entry.count >= AI_RATE_LIMIT) {
    throw new AppError(ErrorCode.RATE_LIMITED, `AI 报告生成过于频繁，请每分钟最多 ${AI_RATE_LIMIT} 次`);
  }
  entry.count++;
}

// [D397] AI 报告同样要「内存优先、台账兜底」：桌面端走 Worker 模式时扫描结束后
// 镜像会按 TTL 回收（scans 里已无该 id），旧实现只查 sm.scans ⇒ 永远 404「扫描任务不存在」。
// [D412] sqlmap 报告不在 ScanManager / 台账里（桥内存记录 60s 回收，之后看终态快照）——
// 两处都查不到时回退 sqlmap 桥，并映射成 generateAiReport 认识的内置报告形状。
async function resolveReportForAi(sm, scanId) {
  const live = await sm.getReport(scanId);
  if (live) return attachTriage(live);
  const persisted = readReport(scanId);
  if (persisted) return attachTriage(persisted);
  const sqlmapReport = sqlmapBridge.getReport(scanId);
  if (sqlmapReport) return sqlmapReportToAiReport(scanId, sqlmapReport);
  throw new AppError(ErrorCode.SCAN_NOT_FOUND, sm.scans.get(scanId) ? '扫描报告尚未生成' : '扫描任务不存在');
}

// AppError → HTTP 状态码
function aiErrorStatus(e) {
  const msg = e.message;
  if (e.code === ErrorCode.RATE_LIMITED) return 429;
  if (e.code === ErrorCode.SCAN_NOT_FOUND) return 404;
  if (e.code === ErrorCode.AI_REPORT_DISABLED) return 409;
  if (msg.includes('AI 报告功能未配置')) return 503;
  return (msg.includes('LLM API') || msg.includes('LLM 请求超时')) ? 502 : 500;
}

// 错误到 HTTP 状态映射（从路由处理器拆出，降低路由箭头圈复杂度）
function respondAiError(res, e, next) {
  if (e instanceof AppError) {
    res.status(aiErrorStatus(e)).json({ code: e.code, message: e.message });
    return;
  }
  const msg = String(e?.message || '');
  if (msg.includes('LLM API 错误') || msg.includes('LLM 请求超时') || msg.includes('AI 报告功能未配置')) {
    const status = msg.includes('AI 报告功能未配置') ? 503 : 502;
    res.status(status).json({ code: status === 503 ? 5031 : 5002, message: e.message });
    return;
  }
  next(e);
}

// POST /api/scan/:id/report/ai — 生成 AI 报告
router.post('/:id/report/ai', async (req, res, next) => {
  try {
    // 限速防护：防 API 被滥用烧配额 + 防打崩服务端
    checkAiRate(req);

    // [P2-FIX] 数据外发 opt-in 预检：未显式设置 AI_REPORT_API_BASE 时拒绝生成，
    // 防止用户误以为已在生成而报告实际被静默发送至第三方（或静默失败）。
    // 用 409 Conflict 明确区分“未启用”与“下游不可用(502/503)”。
    if (!isAiReportEnabled()) {
      throw new AppError(ErrorCode.AI_REPORT_DISABLED, 'AI 报告功能未启用：需同时设置 AI_REPORT_API_BASE（信任的 AI 服务端点）与 AI_REPORT_KEY_1 才能外发生成报告');
    }

    const scanId = req.params.id;
    const report = await resolveReportForAi(defaultScanManager, scanId);

    // 安全：key/model 组合仅由服务端环境变量控制，不允许请求方覆盖
    // （防他人通过 API 请求选择不同 key 烧配额）
    // [D275] 不再硬编码 120s：与 CLI 共用 AI_REPORT_TIMEOUT_MS（默认 600s），
    // 否则真实网关单次 412s 的调用会被 REST 提前掐断。
    const result = await generateAiReport(report, resolveRequestTimeoutMs());

    res.json({
      code: 0,
      data: result,
      message: 'ok',
    });
  } catch (e) {
    respondAiError(res, e, next);
  }
});

// GET /api/scan/:id/report/ai/configs — 列出 3 个角色的固定配置（role→model 服务端写死）
router.get('/:id/report/ai/configs', (req, res) => {
  res.json({
    code: 0,
    data: listAiConfigs(),
    message: 'ok',
  });
});

// GET /api/scan/:id/report/ai/limits — 生效的超时矩阵（[D275] REST/CLI/UI 契约核对）
router.get('/:id/report/ai/limits', (req, res) => {
  res.json({
    code: 0,
    data: aiReportLimits(),
    message: 'ok',
  });
});

export { router as reportAiRoutes };
export default router;