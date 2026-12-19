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
} from '../services/llmSettings.js';
import { reloadAiConfig } from '../services/ReportAI.js';

const router = Router();

router.get('/llm', (req, res) => {
  res.json({ code: 0, data: getPublicLlmSettings(), message: 'ok' });
});

router.put('/llm', (req, res, next) => {
  try {
    const saved = saveLlmSettings(req.body || {});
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