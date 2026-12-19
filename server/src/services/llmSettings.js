// ============================================================================
// llmSettings.js —— AI 报告 LLM 网关设置的落盘与生效（[D395] 桌面端高级设置入口）
//
// 背景：AI 报告此前只能通过 AI_REPORT_* 环境变量启用，桌面端用户没有可填入口。
// 现在扫描页「高级设置」里可填 接口地址 / API Key / 三个角色模型；保存在
// <ledger>/llm-settings.json（与台账同目录；桌面端落在本机数据目录的 ledger 下）。
//
// 约定：
//   · 环境变量仍是一等公民：启动时只「补齐未设置的环境变量」，不覆盖进程 env；
//     用户在界面保存时强制写回 process.env，并由路由调用 reloadAiConfig() 立即生效。
//   · API Key 永不回传明文：对外只给 hasKey + 末 4 位掩码。
//   · 与 ReportAI 解耦（本模块不 import ReportAI）：loadEnv 在业务模块求值前调用本模块，
//     避免反向依赖导致 ReportAI 在设置回填之前就读了环境变量。
// ============================================================================
import { existsSync, readFileSync, writeFileSync, mkdirSync, renameSync } from 'node:fs';
import { dirname, join, resolve as pathResolve } from 'node:path';
import { AppError, ErrorCode } from '../core/errors.js';
import { defaultLedgerDir } from './scanLedger.js';

/** 三个角色的默认模型（与 ReportAI 历史默认值保持一致） */
export const DEFAULT_LLM_MODELS = {
  analyst: 'deepseek-v4-flash',
  writer: 'glm-5.2',
  reviewer: 'sensenova-6.8-flash-lite',
};

/** 设置文件路径：SQLI_LLM_SETTINGS_FILE（测试隔离）> <ledger>/llm-settings.json */
export function llmSettingsPath() {
  if (process.env.SQLI_LLM_SETTINGS_FILE) return pathResolve(process.env.SQLI_LLM_SETTINGS_FILE);
  const base = process.env.SQLI_LEDGER_DIR ? pathResolve(process.env.SQLI_LEDGER_DIR) : defaultLedgerDir();
  return join(base, 'llm-settings.json');
}

function trimModel(v, fallback) {
  const s = typeof v === 'string' ? v.trim() : '';
  return s || fallback;
}

function normalizeModels(models) {
  return {
    analyst: trimModel(models?.analyst, DEFAULT_LLM_MODELS.analyst),
    writer: trimModel(models?.writer, DEFAULT_LLM_MODELS.writer),
    reviewer: trimModel(models?.reviewer, DEFAULT_LLM_MODELS.reviewer),
  };
}

/** 读取已保存的设置；文件不存在或损坏返回 null（不抛错，避免拖垮引擎启动） */
export function readLlmSettings() {
  try {
    const p = llmSettingsPath();
    if (!existsSync(p)) return null;
    const raw = JSON.parse(readFileSync(p, 'utf8'));
    if (!raw || typeof raw !== 'object') return null;
    return {
      apiBase: typeof raw.apiBase === 'string' ? raw.apiBase.trim() : '',
      apiKey: typeof raw.apiKey === 'string' ? raw.apiKey.trim() : '',
      models: normalizeModels(raw.models),
    };
  } catch {
    return null;
  }
}

export function maskApiKey(key) {
  if (!key) return '';
  return key.length <= 4 ? '****' : `****${key.slice(-4)}`;
}

/** 对外可见的设置（Key 只给掩码） */
export function getPublicLlmSettings() {
  const stored = readLlmSettings();
  const apiBase = stored ? stored.apiBase : (process.env.AI_REPORT_API_BASE || '');
  const key = stored ? stored.apiKey : (process.env.AI_REPORT_KEY_1 || '');
  const models = stored
    ? stored.models
    : normalizeModels({
        analyst: process.env.AI_REPORT_MODEL_1,
        writer: process.env.AI_REPORT_MODEL_2,
        reviewer: process.env.AI_REPORT_MODEL_3,
      });
  return {
    apiBase,
    hasKey: Boolean(key),
    keyMasked: maskApiKey(key),
    models,
    enabled: Boolean(apiBase && key),
  };
}

/** @param {string} apiBase */
function validateApiBase(apiBase) {
  if (!apiBase) return;
  let parsed;
  try {
    parsed = new URL(apiBase);
  } catch {
    throw new AppError(ErrorCode.INVALID_PARAM, 'API 地址不是合法 URL（需为完整的 http(s) 地址）');
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new AppError(ErrorCode.INVALID_PARAM, 'API 地址必须以 http:// 或 https:// 开头');
  }
}

/** @param {string} key */
function validateApiKey(key) {
  if (/\s/.test(key)) throw new AppError(ErrorCode.INVALID_PARAM, 'API Key 不能包含空白字符');
  if (key.length > 512) throw new AppError(ErrorCode.INVALID_PARAM, 'API Key 过长');
}

/**
 * @param {{apiKey?:string, clearKey?:boolean}} input
 * @param {{apiKey:string}|null} prev
 * @returns {string}
 */
function resolveApiKey(input, prev) {
  if (input.clearKey === true) return '';
  const incoming = typeof input.apiKey === 'string' ? input.apiKey.trim() : '';
  if (!incoming) return prev?.apiKey ?? '';
  validateApiKey(incoming);
  return incoming;
}

/**
 * @param {{models?:{analyst?:string,writer?:string,reviewer?:string}}} input
 * @param {{models:{analyst:string,writer:string,reviewer:string}}|null} prev
 */
function resolveModels(input, prev) {
  const m = input.models;
  const pm = prev?.models || normalizeModels({});
  const models = {
    analyst: trimModel(m?.analyst ?? pm.analyst, DEFAULT_LLM_MODELS.analyst),
    writer: trimModel(m?.writer ?? pm.writer, DEFAULT_LLM_MODELS.writer),
    reviewer: trimModel(m?.reviewer ?? pm.reviewer, DEFAULT_LLM_MODELS.reviewer),
  };
  for (const [role, name] of Object.entries(models)) {
    if (name.length > 128 || /\s/.test(name)) {
      throw new AppError(ErrorCode.INVALID_PARAM, `模型名（${role}）不能包含空白且不超过 128 字符`);
    }
  }
  return models;
}

/**
 * 校验并保存设置。
 * @param {{apiBase?:string, apiKey?:string, clearKey?:boolean, models?:{analyst?:string,writer?:string,reviewer?:string}}} input
 * @returns {{apiBase:string, apiKey:string, models:{analyst:string,writer:string,reviewer:string}}}
 */
export function saveLlmSettings(input = {}) {
  const prev = readLlmSettings();
  const apiBase = input.apiBase !== undefined
    ? String(input.apiBase ?? '').trim()
    : (prev?.apiBase ?? '');
  validateApiBase(apiBase);
  const apiKey = resolveApiKey(input, prev);
  const settings = { apiBase, apiKey, models: resolveModels(input, prev) };

  const p = llmSettingsPath();
  mkdirSync(dirname(p), { recursive: true });
  const tmp = `${p}.tmp-${process.pid}`;
  writeFileSync(tmp, JSON.stringify(settings, null, 2), 'utf8');
  renameSync(tmp, p);
  return settings;
}

const ENV_MAP = {
  apiBase: 'AI_REPORT_API_BASE',
  apiKey: 'AI_REPORT_KEY_1',
  analyst: 'AI_REPORT_MODEL_1',
  writer: 'AI_REPORT_MODEL_2',
  reviewer: 'AI_REPORT_MODEL_3',
};

/**
 * 把设置写入 process.env。
 * @param {object} settings
 * @param {{force?: boolean}} [opts] force=true（界面保存）：覆盖并清空空值；
 *   force=false（启动回填）：只补未设置的变量，不覆盖进程已有 env。
 */
export function applyLlmSettingsToEnv(settings, { force = false } = {}) {
  if (!settings) return;
  const setVar = (key, value) => {
    const v = value || '';
    if (force) {
      if (v) process.env[key] = v;
      else delete process.env[key];
    } else if (!process.env[key] && v) {
      process.env[key] = v;
    }
  };
  setVar(ENV_MAP.apiBase, settings.apiBase);
  setVar(ENV_MAP.apiKey, settings.apiKey);
  setVar(ENV_MAP.analyst, settings.models?.analyst);
  setVar(ENV_MAP.writer, settings.models?.writer);
  setVar(ENV_MAP.reviewer, settings.models?.reviewer);
}

/** 启动时调用：把已保存的设置回填到尚未设置的环境变量 */
export function loadStoredLlmSettingsIntoEnv() {
  const stored = readLlmSettings();
  if (stored) applyLlmSettingsToEnv(stored, { force: false });
}

export default { getPublicLlmSettings, saveLlmSettings, applyLlmSettingsToEnv, loadStoredLlmSettingsIntoEnv };