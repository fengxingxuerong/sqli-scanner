// [D403] 扫描会话启动：把原 useScan.startScan 里「按引擎组装请求体并发起会话」的逻辑提到
// 模块级，供界面（useScan）与批量执行器（batchRunner）共用同一份启动链路 —— 批量不该是
// 第二套启动实现，否则「单条能扫、批量不能扫」这类漂移迟早出现。
//
// 拆分原因（复杂度门禁）：原实现是 useScan.ts 里一个 60 行 / 24 圈复杂度的匿名函数（登记在
// docs/_complexity-baseline.json）。整段搬走会被门禁当成「新函数超软上限」，故按职责拆成
// 「sqlmap 组装 / 内置引擎组装 / 错误收口」三段，每段都在软上限内。
import { apiClient } from '../shared/apiClient';
import { DEFAULT_SQLMAP_CONFIG } from '../shared/constants';
import { buildStartConfig } from '../shared/scanConfig';
import type { EngineType, MethodType, ScanConfig, SqlmapConfig } from '../shared/types';
import { useScanStore } from './scanStore';

export interface ScanStartPayload {
  engine: EngineType;
  url: string;
  method: MethodType;
  bodyParams?: Record<string, string>;
  cookieParams?: Record<string, string>;
  headerParams?: Record<string, string>;
  config: ScanConfig;
  sqlmapConfig?: SqlmapConfig;
}

type Store = ReturnType<typeof useScanStore.getState>;

/** 在已有 header 文本后**追加**一行（没有则直接用新行）。 */
function appendHeaderLine(existing: unknown, line: string): string {
  return existing ? `${String(existing)}\n${line}` : line;
}

/**
 * 把认证信息折进 sqlmap 的 target：Cookie、Basic Auth、自定义头。
 * [P1-FIX] 自定义头是**追加**而非覆盖：覆盖会丢掉 Basic Auth 的 Authorization 头。
 */
function appendSqlmapAuthHeaders(target: Record<string, unknown>, config: ScanConfig): void {
  const cookie = config.auth?.cookie;
  if (cookie) target.cookie = cookie;
  // Basic Auth 透传：sqlmap --auth-type=basic + --auth-cred=user:pass（或走 header 注入）
  const basic = config.auth?.basic;
  if (basic?.username) {
    // sqlmap 识别 Authorization header 形态，直接拼入 target.headers
    const cred = `${basic.username}:${basic.password ?? ''}`;
    target.headers = appendHeaderLine(target.headers, `Authorization: Basic ${btoa(cred)}`);
  }
  const headers = config.auth?.headers;
  if (headers && Object.keys(headers).length) {
    const headerText = Object.entries(headers).map(([k, v]) => `${k}: ${v}`).join('\n');
    target.headers = appendHeaderLine(target.headers, headerText);
  }
}

/** 高级模式：后端 sqlmap。 */
async function startSqlmapSession(payload: ScanStartPayload, st: Store): Promise<string> {
  const target: Record<string, unknown> = { url: payload.url, method: payload.method };
  if (payload.method === 'POST' && payload.bodyParams && Object.keys(payload.bodyParams).length) {
    target.data = new URLSearchParams(payload.bodyParams).toString();
  }
  appendSqlmapAuthHeaders(target, payload.config);
  // P0-U2：透传 sqlmap 配置（含 proxy/timeoutMs/retry/randomUA）。
  // 代理留空时复用内置面板「扫描配置」里的代理，避免 sqlmap 模式下该配置失效。
  const sqlmap: SqlmapConfig = {
    ...(payload.sqlmapConfig ?? DEFAULT_SQLMAP_CONFIG),
    proxy: payload.sqlmapConfig?.proxy ?? payload.config.proxy ?? null,
  };
  // S11：ScanConfig 的 prefix/suffix（对标 sqlmap --prefix/--suffix）一并透传，
  // 由后端 buildArgs 消费；空串省略。
  const config: Record<string, unknown> = { sqlmap };
  if (payload.config.prefix) config.prefix = payload.config.prefix;
  if (payload.config.suffix) config.suffix = payload.config.suffix;
  const data = await apiClient.post<{ scanId: string }>('/sqlmap/start', { target, config });
  // P0-1：scanId 与启动时引擎快照原子写入（含 status=running）
  st.startSession(data.scanId, 'sqlmap');
  return data.scanId;
}

/** 默认模式：自带引擎。 */
async function startBuiltinSession(payload: ScanStartPayload, st: Store): Promise<string> {
  // [P0-FIX 2026-09-09] config 不再原样丢给后端，而是过 buildStartConfig：
  //   ① 面板键逐键规范化落位（类型与后端 sanitizeStart 对齐、空串/undefined 省略）；
  //   ② 前端未建模的键（历史回显里的 delay/reqRate/blindRobust 等）原样透传，不手抄字段表。
  //   后端只认 KNOWN_CFG_KEYS，白名单外的键被静默丢弃，所以下游新增开关必须同步
  //   src/shared/constants.ts 的 SCAN_CONFIG_KEYS（契约测试会抱）。
  const { config: scanCfg, ...restPayload } = payload;
  const data = await apiClient.post<{ scanId: string }>('/scan/start', {
    ...restPayload,
    config: buildStartConfig(scanCfg),
  });
  st.startSession(data.scanId, 'builtin');
  return data.scanId;
}

/**
 * 发起一次扫描会话并写入 store（scanId + 启动时引擎快照 + running）。
 * 不做「已有扫描在跑」这类界面守卫 —— 那是 useScan.startScan 的职责；批量执行器自己保证串行。
 */
export async function startScanSession(payload: ScanStartPayload): Promise<string> {
  const st = useScanStore.getState();
  try {
    if (payload.engine === 'sqlmap') return await startSqlmapSession(payload, st);
    return await startBuiltinSession(payload, st);
  } catch (e: unknown) {
    // API 失败时设置错误状态，让 UI 能感知并展示
    st.setStatus('error');
    throw e;
  }
}
