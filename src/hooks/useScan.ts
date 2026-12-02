// 变更点：
//  P0-1：startScan 成功后改调 store.startSession 原子写入「scanId + 启动时引擎快照 + running」；
//        stopScan / getReport 按启动时引擎快照（scanEngine，历史记录按记录内 engine）选端点，
//        不再依赖可能已被用户切换的 UI engine。
//  P1-1：getReport 增加请求竞态守卫（模块级 latestReportRequestId）——并发请求只允许
//        「最新一次请求」写 store，过期响应丢弃，防止快速切换 /report/A → /report/B 时
//        旧响应覆盖新报告。
//  P1-4：本 Hook 不再通过 useScanStore() 订阅整个 store（原实现会让调用方组件随每个
//        SSE 事件重渲染），动作一律经 useScanStore.getState() 取用（zustand action 引用稳定）。

import { useCallback } from 'react';
import { apiClient } from '../shared/apiClient';
import { ApiError } from '../shared/apiClient';
import { useScanStore } from '../store/scanStore';
import { getApiBase, getApiToken } from '../shared/apiClient';
import { tauriBridge } from '../shared/tauriBridge';
import { DEFAULT_CONFIG, DEFAULT_SQLMAP_CONFIG } from '../shared/constants';
import { buildStartConfig } from '../shared/scanConfig';
import i18n from '../i18n';
import type {
  ReportModel,
  ScanConfig,
  EngineType,
  SqlmapConfig,
  SqlmapReportData,
  SqlmapVulnEntry,
  MethodType,
  RiskLevel,
  Target,
} from '../shared/types';
import { ErrorCode } from '../shared/types';

// P1-1：模块级「最新报告请求」标记。getReport 并发时（快速切换报告页），
// 响应返回后若 latestReportRequestId 已不是本次 scanId，说明已被更新的请求取代，
// 丢弃该响应，避免旧报告覆盖 store 中较新的报告。
let latestReportRequestId = '';

// 包装 sqlmap 桥原始报告 {logs,vulns} 为前端可渲染的 ReportModel（与内置引擎报告同构）
export function wrapSqlmapReport(
  scanId: string,
  raw: Partial<SqlmapReportData>,
  meta?: { targetUrl?: string; method?: MethodType; riskLevel?: RiskLevel }
): ReportModel {
  const logs = Array.isArray(raw.logs) ? raw.logs : [];
  const vulns: SqlmapVulnEntry[] = Array.isArray(raw.vulns) ? raw.vulns : [];
  // 无明确风险标注时：命中注入点视为高危，否则低危
  const riskLevel: RiskLevel = meta?.riskLevel ?? (vulns.length ? 'High' : 'Low');
  const target: Target = {
    id: scanId,
    baseUrl: meta?.targetUrl ?? '',
    method: meta?.method ?? 'GET',
    bodyParams: {},
    cookieParams: {},
    headerParams: {},
    config: { ...DEFAULT_CONFIG },
  };
  return {
    scanId,
    engine: 'sqlmap',
    target,
    startedAt: logs[0]?.ts ?? new Date().toISOString(),
    finishedAt: new Date().toISOString(),
    dbms: null,
    points: [],
    vulns: [],
    data: null,
    riskLevel,
    summary: {},
    sqlmap: { status: raw.status ?? 'completed', logs, vulns },
  } as ReportModel;
}

// ── 引擎 → 端点前缀：单一真源 ───────────────────────────────────────────────
// [DRY-2026-10-06] 此前 `engine === 'sqlmap' ? '/sqlmap' : '/scan'` 在本文件里
// **逐字出现 4 次**（stopScan / pauseScan / resumeScan / getReport），而
// `st.scanId === scanId && st.scanEngine ? st.scanEngine : st.engine` 这段
// 引擎判定出现 3 次。同一判据多份实现 ⇒ 改路由策略必然漏改一处，
// 而漏改的后果是「UI 显示成功、后端根本没收到那条请求」。
//
// ⚠️ 注意 getReport 的 engine 判定是**三级优先级**（比其余三处多一步 history 回溯），
//   本轮**刻意不合并**那部分：把它塞进下面的 pickEngine 会悄悄丢掉
//   「历史快照按记录内 engine 回溯」这条能力（sqlmap 历史记录回溯不再误发 /scan）。
//   差异登记在 src/tests/useScanEngineRouting.test.ts。

/** 引擎对应的 REST 端点前缀（stop / pause / resume / report 共用） */
export function engineBase(engine: EngineType): '/sqlmap' | '/scan' {
  return engine === 'sqlmap' ? '/sqlmap' : '/scan';
}

/**
 * 当前会话的引擎：会话 id 匹配且有启动时快照时用快照，否则回退 UI 当前选择。
 *
 * 语义（stopScan / pauseScan / resumeScan 三处共用）：
 *   · 停/暂停/恢复的都是「当前会话那次扫描」⇒ 必须用**启动时**的引擎快照，
 *     否则用户在扫描期间切了 UI 引擎，请求就会发到另一套后端路由上。
 *   · 不是当前会话（历史记录里的 id）⇒ 没有快照可依，回退 UI 选择。
 */
export function pickEngine(
  st: { scanId?: string | null; scanEngine?: EngineType | null; engine: EngineType },
  scanId: string,
): EngineType {
  return st.scanId === scanId && st.scanEngine ? st.scanEngine : st.engine;
}

function reportEngine(st: ReturnType<typeof useScanStore.getState>, scanId: string): EngineType {
  if (st.scanId === scanId && st.scanEngine) return st.scanEngine;
  const rec = st.history.find((h) => h.scanId === scanId);
  if (rec?.report?.engine) return rec.report.engine;
  return rec?.engine ?? st.engine;
}

async function cachedReport(scanId: string, force?: boolean): Promise<ReportModel | null> {
  if (force) return null;
  const st = useScanStore.getState();
  if (st.report?.scanId === scanId) return st.report;
  await st.initializeHistory();
  return st.loadHistoryReport(scanId);
}

export function useScan() {
  // 启动扫描（按 engine 选择后端与请求体）
  // [P0-FIX] 所有函数用 useCallback([]) 包裹：它们内部全部通过 useScanStore.getState()
  // 取值，不依赖闭包变量，空依赖数组安全。否则每次渲染产生新引用，导致 ScanWizard
  // 的 React.memo 失效，SSE 高频期间整棵表单子树无效重渲染。
  const startScan = useCallback(async (payload: {
    engine: EngineType;
    url: string;
    method: MethodType;
    bodyParams?: Record<string, string>;
    cookieParams?: Record<string, string>;
    headerParams?: Record<string, string>;
    config: ScanConfig;
    sqlmapConfig?: SqlmapConfig;
  }): Promise<string> => {
    const st = useScanStore.getState();
    // 重复扫描守卫：正在运行时不允许再次启动（防止并发槽耗尽 + UI 混乱）
    if (st.status === 'running' && st.scanId) {
      throw new Error(i18n.t('common.scanRunning'));
    }
    // 同步 UI 上的引擎选择（此时扫描尚未开始，scanEngine 仍为 null）
    st.setEngine(payload.engine);

    try {
      // ── 高级模式：后端 sqlmap ──
      if (payload.engine === 'sqlmap') {
        const target: Record<string, unknown> = {
          url: payload.url,
          method: payload.method,
        };
        if (
          payload.method === 'POST' &&
          payload.bodyParams &&
          Object.keys(payload.bodyParams).length
        ) {
          target.data = new URLSearchParams(payload.bodyParams).toString();
        }
        const cookie = payload.config.auth?.cookie;
        if (cookie) target.cookie = cookie;
        // Basic Auth 透传：sqlmap --auth-type=basic + --auth-cred=user:pass（或走 header 注入）
        const basic = payload.config.auth?.basic;
        if (basic && basic.username) {
          const cred = `${basic.username}:${basic.password ?? ''}`;
          // sqlmap 识别 Authorization header 形态，直接拼入 target.headers
          const existingHeaders = target.headers ? target.headers + '\n' : '';
          target.headers = existingHeaders + `Authorization: Basic ${btoa(cred)}`;
        }
        const headers = payload.config.auth?.headers;
        if (headers && Object.keys(headers).length) {
          // [P1-FIX] 追加而非覆盖：原实现直接赋值会丢掉 Basic Auth 的 Authorization 头
          const headerText = Object.entries(headers)
            .map(([k, v]) => `${k}: ${v}`)
            .join('\n');
          target.headers = target.headers ? `${target.headers}\n${headerText}` : headerText;
        }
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
        const data = await apiClient.post<{ scanId: string }>('/sqlmap/start', {
          target,
          config,
        });
        // P0-1：scanId 与启动时引擎快照原子写入（含 status=running）
        st.startSession(data.scanId, 'sqlmap');
        return data.scanId;
      }

      // ── 默认模式：自带引擎 ──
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
    } catch (e: unknown) {
      // API 失败时设置错误状态，让 UI 能感知并展示
      st.setStatus('error');
      throw e;
    }
  }, []);

  // 停止扫描（P0-1：按启动时引擎快照选端点，而非当前 UI 选择）
  const stopScan = useCallback(async (scanId: string): Promise<void> => {
    const st = useScanStore.getState();
    const base = engineBase(pickEngine(st, scanId));
    try {
      await apiClient.post(`${base}/${scanId}/stop`);
    } catch {
      // API 失败仍设 stopped（best-effort），避免 UI 卡在 running
    }
    st.setStatus('stopped');
  }, []);

  // [P0-FIX] 暂停扫描（仅内置引擎支持；sqlmap 模式暂停透传后端 sqlmapRoutes 若实现）
  const pauseScan = useCallback(async (scanId: string): Promise<void> => {
    const st = useScanStore.getState();
    const base = engineBase(pickEngine(st, scanId));
    try {
      await apiClient.post(`${base}/${scanId}/pause`);
      st.setStatus('paused');
    } catch {
      // 失败保持当前状态（best-effort）
    }
  }, []);

  // 恢复暂停的扫描
  const resumeScan = useCallback(async (scanId: string): Promise<void> => {
    const st = useScanStore.getState();
    const base = engineBase(pickEngine(st, scanId));
    try {
      await apiClient.post(`${base}/${scanId}/resume`);
      st.setStatus('running');
    } catch {
      // 失败保持当前状态（best-effort）
    }
  }, []);

  // 获取完整报告（按引擎路由：内置引擎 /scan/:id/report，sqlmap /sqlmap/:id/report）
  // [P0-FIX] opts.force=true 时跳过 store 缓存直接请求后端：
  // 原实现「st.report?.scanId === scanId 直接复用」使报告页刷新按钮永远走缓存（静默 no-op），
  // 扫描结束后的增量数据（如仍在写入的提取结果）无法刷新获取。
  const getReport = useCallback(async function getReport(
    scanId: string,
    opts?: { force?: boolean }
  ): Promise<ReportModel | null> {
    // P1-1：登记为「最新请求」，响应返回时若已被取代则丢弃
    latestReportRequestId = scanId;
    const st = useScanStore.getState();
    // 当前会话已有同 id 报告（扫描完成自动写入 / 历史回溯快照）直接复用，
    // 避免 sqlmap 历史记录回溯时向后端误发 /scan 路由（后端会话已回收）
    const localReport = await cachedReport(scanId, opts?.force);
    if (latestReportRequestId !== scanId) return null;
    if (localReport) { st.setReport(localReport); return localReport; }

    // P0-1：引擎判定优先级 ——
    //   ① 当前会话扫描（store.scanId === scanId）→ 用启动时快照 scanEngine；
    //   ② 历史快照（本地持久化记录）→ 用记录内 report.engine（sqlmap 记录回溯不再误发 /scan）；
    //   ③ 均不匹配 → 回退当前 UI 选择 engine。
    const engine = reportEngine(useScanStore.getState(), scanId);
    const base = engineBase(engine);
    try {
      let r: ReportModel;
      if (engine === 'sqlmap') {
        const raw = await apiClient.get<Partial<SqlmapReportData>>(`${base}/${scanId}/report`);
        r = wrapSqlmapReport(scanId, raw);
      } else {
        r = await apiClient.get<ReportModel>(`${base}/${scanId}/report`);
      }
      // P1-1：过期响应（期间又发起了更新的报告请求）直接丢弃，不写 store
      if (latestReportRequestId !== scanId) return null;
      st.setReport(r);
      return r;
    } catch (e) {
      // SCAN_NOT_FOUND：扫描不存在/已结束，返回 null 让 UI 显示「未找到」；
      // 其他错误（网络异常等）向上抛出，让调用方展示真实错误信息而非误报「未找到」。
      if (e instanceof ApiError && e.code === ErrorCode.SCAN_NOT_FOUND) return null;
      throw e;
    }
  }, []);

  // 导出报告（json/html/csv/markdown/db-json/sarif）：统一走 tauriBridge.saveFile —— Web 版 blob 下载，Tauri 版 dialog 落盘。
  // 直接 fetch 原始内容（导出端点返回裸内容，非 {code,data,message} 包装，故不走 apiClient 解包）。
  // db-json：仅拖库数据部分（report.data），对标 sqlmap --dump 产物。
  const exportReport = useCallback(async (
    scanId: string,
    format: 'json' | 'html' | 'csv' | 'markdown' | 'db-json' | 'sarif'
  ): Promise<void> => {
    // [桌面版断链修复] 同 SSE：这里是绕开 apiClient 的那一处 fetch，base 也必须取运行期值，
    // 否则随机端口下导出永远 404（而界面其它部分看起来一切正常）。
    const url = `${getApiBase()}/scan/${scanId}/report/export?format=${format}`;
    // 这是 src/ 里**唯一一处绕开 apiClient 的 fetch**（因为它要拿原始响应体做另存盘，
    // 而 apiClient 的拦截器按 JSON 解包）。代价是它历史上从不带鉴权头：一旦服务端设了
    // SCAN_API_TOKEN，所有导出直接 401（实测：裸 fetch 401 / 带 x-api-token 200）。
    // 所以这里显式补同一个 token —— 抽公共出口的前提是 apiClient 支持二进制/文本直传，
    // 那是另一件事。
    const token = getApiToken();
    const res = await fetch(url, { headers: token ? { 'x-api-token': token } : {} });
    if (!res.ok) throw new Error(i18n.t('common.exportFailed', { status: res.status }));
    // 产物一定带 Content-Disposition（后端成功分支会设文件名）；没带就说明拿到的不是文件
    // 而是错误信封 —— 后端已改成 404，这里再钉一道，避免任何"200 但内容不是产物"的形态
    // 被静默存成 report 文件（用户看到的是"报告打不开"，真因是扫描早被回收）。
    if (!res.headers.get('content-disposition')) {
      const errText = await res.text();
      let reason = errText.slice(0, 200);
      try {
        const parsed = JSON.parse(errText) as { message?: string };
        if (parsed?.message) reason = parsed.message;
      } catch {
        /* 不是 JSON 就留原文，别把线索弄丢 */
      }
      throw new Error(`${i18n.t('common.exportFailed', { status: res.status })}: ${reason}`);
    }
    const content = await res.text();
    const mimeMap = {
      html: 'text/html; charset=utf-8',
      csv: 'text/csv; charset=utf-8',
      markdown: 'text/markdown; charset=utf-8',
      json: 'application/json; charset=utf-8',
      'db-json': 'application/json; charset=utf-8',
      // SARIF 2.1.0：与后端 scanRoutes.js 的 content-type 保持一致（application/sarif+json），
      // 否则「另存为」在部分环境会把 .sarif 当匿名二进制，下游平台导入时认不出。
      sarif: 'application/sarif+json; charset=utf-8',
    } as const;
    const mime = mimeMap[format];
    const fileExt = format === 'db-json' ? 'db.json' : format;
    await tauriBridge.saveFile(`report_${scanId}.${fileExt}`, content, mime);
  }, []);

  return { startScan, stopScan, pauseScan, resumeScan, getReport, exportReport };
}
