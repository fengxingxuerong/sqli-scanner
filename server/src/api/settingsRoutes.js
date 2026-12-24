// ============================================================================
// settingsRoutes.js —— 应用设置 API（[D395] 扫描页「高级设置」里的 LLM API 配置）
// GET  /api/settings/llm — 读取 LLM 网关设置（Key 只返回掩码）
// PUT  /api/settings/llm — 保存并立即生效（写入 <ledger>/llm-settings.json + process.env + reloadAiConfig）
// ============================================================================
import { Router } from 'express';
import { AppError, ErrorCode } from '../core/errors.js';
import {
  getPublicLlmSettings,
  saveLlmSettings,
  applyLlmSettingsToEnv,
  verifyModelsAvailable,
  readStoredLlmSettings,
  restoreLlmSettings,
} from '../services/llmSettings.js';
import { reloadAiConfig } from '../services/ReportAI.js';

const router = Router();

router.get('/llm', (req, res) => {
  res.json({ code: 0, data: getPublicLlmSettings(), message: 'ok' });
});

router.put('/llm', async (req, res, next) => {
  const prev = readStoredLlmSettings();
  try {
    const saved = saveLlmSettings(req.body || {});
    // [2026-12-25] 保存前软校验模型名：网关支持 GET /models 且能确凿判定「不存在」时直接拦下，
    // 避免用户保存成功后直到生成报告才收到 404（还会误以为 key 坏了）。拿不准一律放行。
    const verdict = await verifyModelsAvailable(saved);
    if (verdict.missing.length) {
      restoreLlmSettings(prev);
      const shown = verdict.available.slice(0, 12).join('、');
      throw new AppError(
        ErrorCode.INVALID_PARAM,
        `模型名在网关侧不存在：${verdict.missing.join('、')}。可用模型：${shown}${verdict.available.length > 12 ? ' 等' : ''}`,
      );
    }
    applyLlmSettingsToEnv(saved, { force: true });
    reloadAiConfig();
    res.json({ code: 0, data: getPublicLlmSettings(), message: 'ok' });
  } catch (e) {
    if (e instanceof AppError) {
      res.status(e.code === ErrorCode.INVALID_PARAM ? 400 : 500)
        .json({ code: e.code, message: e.message });
    } else {
      next(e);
    }
  }
});

export { router as settingsRoutes };
export default router;