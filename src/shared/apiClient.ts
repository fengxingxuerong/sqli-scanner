import axios from 'axios';
import type { ApiResponse, ExploitRequest, ExploitResult, ExploitCapabilities, TamperInfo } from './types';

/**
 * 携带后端错误码的异常类。
 * 替代直接抛 `new Error(message)`，确保 ApiResponse.code 在拦截器中不丢失，
 * 前端 catch 块可通过 `e.code` 判断错误类型以决定行为（重试 vs 提示 vs 跳转）。
 */
export class ApiError extends Error {
  code: number;
  constructor(code: number, message: string) {
    super(message);
    this.name = 'ApiError';
    this.code = code;
  }
}

// 前端 API base：Web 版为 /api（同源代理），Tauri 版为 http://127.0.0.1:4567。
// [A3 2026-09-17] 运行期可覆盖：桌面版由 Rust sidecar 告知实际端口（4567 被占时随机端口），
// 前端启动时经 tauriBridge.getEngineInfo() 调 setApiBase()，不再依赖编译期常量。
// ⚠ 任何**自己拼 URL** 的出口（EventSource / 裸 fetch / 下载链接）一律用 getApiBase()，
//   不要 import 这个常量：A3 那次就是只搬了 axios 拦截器，SSE 与报告导出还在拼它，
//   于是随机端口下「扫描能起、进度永远不动、导出永远 404」。判据见
//   src/tests/desktopRuntimeBase.test.tsx（该用例刻意不 mock 本模块）。
const API_BASE: string =
  (import.meta.env.VITE_API_BASE as string | undefined) ?? '/api';
let runtimeBase: string | null = null;
export function setApiBase(base: string): void {
  runtimeBase = base;
}
export function getApiBase(): string {
  return runtimeBase || API_BASE;
}

// Token 来源优先级：运行期注入（Tauri sidecar 一次性 token）→ 编译期 env → localStorage。
// 后端设置 SCAN_API_TOKEN 后，前端需携带此 token 否则全 401。
let runtimeToken: string | null = null;
export function setApiToken(token: string): void {
  const v = String(token || '').trim();
  runtimeToken = v || null;
  try {
    if (v) localStorage.setItem('scanApiToken', v);
    else localStorage.removeItem('scanApiToken');
  } catch { /* localStorage 不可用（隐私模式）时仅内存生效 */ }
}
export function getApiToken(): string {
  const envToken = import.meta.env.VITE_SCAN_API_TOKEN as string | undefined;
  if (envToken) return envToken;
  if (runtimeToken) return runtimeToken;
  try {
    return localStorage.getItem('scanApiToken') || '';
  } catch {
    return '';
  }
}

// axios 实例：统一超时与响应解包
const http = axios.create({
  baseURL: API_BASE,
  timeout: 30000,
  headers: { 'Content-Type': 'application/json' },
});

// 请求拦截：注入 API Token（对标后端 SCAN_API_TOKEN 中间件）+ 运行期 baseURL
http.interceptors.request.use((config) => {
  config.baseURL = getApiBase();
  const token = getApiToken();
  if (token) {
    config.headers = config.headers || {};
    config.headers['x-api-token'] = token;
  }
  return config;
});

// 响应拦截：统一解包 {code,data,message}，非 0 抛 ApiError（保留 code 供前端决策）
http.interceptors.response.use(
  (response) => {
    const body = response.data as ApiResponse<unknown>;
    if (body && typeof body.code === 'number' && body.code !== 0) {
      return Promise.reject(new ApiError(body.code, body.message || '请求失败'));
    }
    return response;
  },
  (error) => {
    // [A2 2026-09-17] 401 引导：引擎启用鉴权（非回环部署会强制启用）而前端还没 token 时，
    // 弹一次输入并原样重放该请求——否则用户看到的是一串无上下文的 401。
    // 仅在真实浏览器、且当前确实没有 token、且未提示过该请求时触发（防无限循环）。
    const status = error?.response?.status;
    const cfg = error?.config;
    const canPrompt =
      typeof window !== 'undefined' &&
      typeof (window as any).prompt === 'function' &&
      import.meta.env.MODE !== 'test';
    if (status === 401 && cfg && !cfg.__tokenPrompted && !getApiToken() && canPrompt) {
      cfg.__tokenPrompted = true;
      const input = (window as any).prompt(
        '引擎已启用 API 鉴权，请输入 SCAN_API_TOKEN（将保存在本机 localStorage）'
      );
      if (input && String(input).trim()) {
        setApiToken(String(input).trim());
        cfg.baseURL = getApiBase();
        cfg.headers = cfg.headers || {};
        cfg.headers['x-api-token'] = getApiToken();
        return http.request(cfg);
      }
    }
    // 优先从响应体提取 code + message（后端统一 { code, data, message } 包装）
    const body = error?.response?.data;
    if (body && typeof body.code === 'number') {
      return Promise.reject(new ApiError(body.code, body.message || '请求失败'));
    }
    // 网络层错误（无响应体）—— code=-1 表示非业务错误码
    const msg = body?.message || error?.message || '网络错误';
    return Promise.reject(new ApiError(-1, msg));
  }
);

/** 服务端扫描清单行（GET /api/scans：台账 + 在途合并）。
 *  ⚠️ riskLevel 可能为 null：台账 meta 里 2026-09-29 起才固化 highestRisk，
 *  更早写下的台账没有这个字段。UI 必须能吃 null，不许兜底成 'Low' ——
 *  没有就是没有，编一个出来会把历史结论降级/升级成假的。 */
export interface ServerScanRow {
  scanId: string;
  target: string;
  method: string;
  startedAt: string | null;
  finishedAt: string | null;
  points: number;
  vulns: number;
  payloadHits?: number;
  riskLevel: string | null;
  dbms: string | null;
  verdict: string | null;
  status?: string;
  source: 'ledger' | 'live';
}

export interface ServerScanList {
  /** [D413] 全量去重条数（台账 + 仅内存）；旧服务端语义是「本页返回行数」 */
  total: number;
  scans: ServerScanRow[];
  ledgerRoot: string;
  /** [D413] 本页分页起点（旧服务端可能不回） */
  offset?: number;
  /** [D413] 本页页长（旧服务端可能不回） */
  limit?: number;
}

/** [D395] LLM API 设置（后端 GET /api/settings/llm；Key 只回掩码） */
export interface LlmSettingsPublic {
  apiBase: string;
  hasKey: boolean;
  keyMasked: string;
  models: { analyst: string; writer: string; reviewer: string };
  enabled: boolean;
}
export interface LlmSettingsSave {
  apiBase: string;
  apiKey?: string;
  clearKey?: boolean;
  models: { analyst: string; writer: string; reviewer: string };
}

// 业务封装：自动解包 data
export const apiClient = {
  // 服务端历史清单（History 页的事实源：换机器/清缓存都能看到同一份）
  // [D413] offset 分页：total 为全量去重条数，「加载更多」按 offset 续拉；offset=0 时 URL 不带该参数
  scans: (limit = 50, offset = 0) =>
    apiClient.get<ServerScanList>(`/scans?limit=${limit}${offset > 0 ? `&offset=${offset}` : ''}`),
  async get<T>(url: string, config?: object): Promise<T> {
    const res = await http.get<ApiResponse<T>>(url, config);
    return res.data.data as T;
  },
  async post<T>(url: string, data?: object, config?: object): Promise<T> {
    const res = await http.post<ApiResponse<T>>(url, data, config);
    return res.data.data as T;
  },
  async patch<T>(url: string, data?: object, config?: object): Promise<T> {
    const res = await http.patch<ApiResponse<T>>(url, data, config);
    return res.data.data as T;
  },
  async put<T>(url: string, data?: object, config?: object): Promise<T> {
    const res = await http.put<ApiResponse<T>>(url, data, config);
    return res.data.data as T;
  },
  // [D395] 应用设置：LLM API 网关（GET/PUT /api/settings/llm）
  llmSettings: {
    get: () => apiClient.get<LlmSettingsPublic>('/settings/llm'),
    save: (payload: LlmSettingsSave) =>
      apiClient.put<LlmSettingsPublic>('/settings/llm', payload),
  },
  // tamper 清单（GET /api/tampers，单一事实源，与 TamperRegistry.list() 一致）
  tampers: () => apiClient.get<TamperInfo[]>('/tampers'),
  // AI 报告生成
  report: {
    /** 生成 AI 漏洞分析报告（POST /api/scan/:id/report/ai）。
     *  不接受 key/model 参数：组合仅由服务端环境变量控制（reportAiRoutes.js）。
     *  [D275] timeout:0 = 客户端不设超时：服务端已有整场总闸（默认 600s），
     *  旧 axios 全局 30s 会在服务端仍工作时提前 abort（真实网关实测 412s）。 */
    ai: (scanId: string) =>
      apiClient.post<{
        success: boolean;
        model: string;
        content: string;
        reviewNote?: string;
        pipeline?: string;
        usage?: { prompt_tokens?: number; completion_tokens?: number; total_tokens?: number } | null;
        shortPromptRetries?: string[];
        stepwise?: { enabled?: boolean; partial?: boolean; reviewedSections?: number; writerSteps?: number; failedSteps?: string[]; fallback?: string | null; concurrency?: number };
        cached?: boolean;
      }>(`/scan/${scanId}/report/ai`, {}, { timeout: 0 }),
    /** 列出 3 个角色的固定配置（GET /api/scan/:id/report/ai/configs） */
    aiConfigs: (scanId: string) =>
      apiClient.get<{ role: string; model: string; desc: string; label: string }[]>(
        `/scan/${scanId}/report/ai/configs`),
    /** 生效的超时/并发矩阵（GET /api/scan/:id/report/ai/limits） */
    aiLimits: (scanId: string) =>
      apiClient.get<{ requestTimeoutMs: number; totalTimeoutMs: number; stepwiseTimeoutMs: number; stepwiseConcurrency: number }>(
        `/scan/${scanId}/report/ai/limits`),
  },
};

// 利用端点客户端（sql-shell / file-read / file-write / os-shell / capabilities）
export const exploitClient = {
  capabilities: () => apiClient.get<ExploitCapabilities>('/exploit/capabilities'),
  sqlShell: (req: ExploitRequest & { sql: string }) =>
    apiClient.post<ExploitResult>('/exploit/sql', req),
  fileRead: (req: ExploitRequest & { path: string }) =>
    apiClient.post<ExploitResult>('/exploit/file-read', req),
  fileWrite: (req: ExploitRequest & { content: string; remotePath: string }) =>
    apiClient.post<ExploitResult>('/exploit/file-write', req),
  osShell: (req: ExploitRequest & { cmd: string }) =>
    apiClient.post<ExploitResult>('/exploit/os-shell', req),
};

// sqlmap 高级模式客户端（P1-U1：status 预检）
export interface SqlmapStatus {
  available: boolean;
  maxConcurrent: number;
}
export const sqlmapClient = {
  status: () => apiClient.get<SqlmapStatus>('/sqlmap/status'),
};

export default apiClient;
