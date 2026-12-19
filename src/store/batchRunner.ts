// [D403] 批量扫描执行器：按清单**串行**发起扫描（一次一个，不并发），每个目标
// 等服务端终态后落历史、再起下一个。放模块级而非组件内：用户切到别的页面队列也要继续跑
// （store 是单一数据源，界面只是它的投影）。
//
// [D404] 引擎放开：自带引擎与 sqlmap 高级模式都走同一条 startScanSession 启动链路，
// 只是轮询 / 报告 / 停止的端点前缀换成 /sqlmap（服务端为此补了轻量状态端点
// GET /sqlmap/:id/status）。拖库等破坏性开关也能批量，但界面开始前会做整批二次确认
// （判据见 shared/scanDestructive.ts）。
//
// 边界：停止当前扫描 = 结束整批（剩余目标标记为已跳过），不做「只跳过这一条」。
import { ApiError, apiClient } from '../shared/apiClient';
import { tauriBridge } from '../shared/tauriBridge';
import { BATCH_RUN_MAX, type BatchItem } from '../shared/scanBatch';
import { parseScanFormInputs } from '../shared/scanFormParse';
import { planBareTargetDiscovery } from '../shared/scanAutoDiscovery';
import { resolveStartError } from '../shared/scanStartError';
import { wrapSqlmapReport } from '../shared/sqlmapReport';
import { DEFAULT_CONFIG } from '../shared/constants';
import { ErrorCode } from '../shared/types';
import type { EngineType, ReportModel, ScanConfig, SqlmapConfig, SqlmapReportData } from '../shared/types';
import type { ScanPresetId } from '../shared/scanPresets';
import i18n from '../i18n';
import { useScanStore } from './scanStore';
import { startScanSession } from './scanSession';

/** 发起批量扫描时从界面带过来的配置快照（整批共用）。 */
export interface BatchStartContext {
  // [D404] 整批用哪个引擎（自带 / sqlmap）。开始前由界面选定，整批不再切。
  engine: EngineType;
  config: ScanConfig;
  // sqlmap 引擎的专属配置（拖库 / OS Shell / 读文件 / 代理 / 超时…）；自带引擎忽略。
  sqlmapConfig?: SqlmapConfig;
  activePreset?: ScanPresetId | null;
  autoDiscover?: boolean;
}

/** 轮询服务端轻量状态的间隔（毫秒） */
export const BATCH_POLL_INTERVAL_MS = 2000;

/** 两个引擎的轻量状态 / 报告 / 停止端点前缀（与 hooks/useScan 的 engineBase 同口径）。 */
const ENDPOINT_BASE: Record<EngineType, '/scan' | '/sqlmap'> = { builtin: '/scan', sqlmap: '/sqlmap' };

const TERMINAL_STATUSES = new Set(['completed', 'stopped', 'killed', 'error', 'finished']);
/** 连续多少次轮询失败后放弃等待（网络断了不能无限等下去） */
const MAX_POLL_FAILURES = 15;

let runnerActive = false;

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

function errorText(e: unknown): string {
  return resolveStartError(e, i18n.t);
}

type SettledStatus = 'completed' | 'stopped' | 'failed';

function mapStatus(serverStatus: string): SettledStatus {
  if (serverStatus === 'completed' || serverStatus === 'finished') return 'completed';
  // sqlmap 用户停止后桥里的 state 是 'killed'（内置引擎是 'stopped'），同一语义归一。
  if (serverStatus === 'stopped' || serverStatus === 'killed') return 'stopped';
  return 'failed';
}

/** 轮询轻量状态端点直到终态，返回服务端终态字符串。 */
async function waitForScanEnd(scanId: string, engine: EngineType): Promise<string> {
  let failures = 0;
  for (;;) {
    await sleep(BATCH_POLL_INTERVAL_MS);
    try {
      const data = await apiClient.get<{ status?: string }>(`${ENDPOINT_BASE[engine]}/${scanId}/status`);
      failures = 0;
      const status = String(data?.status || '');
      if (TERMINAL_STATUSES.has(status)) return status;
    } catch (e) {
      // 扫描已被回收且台账里也没有 → 没法再等，按失败收口；其它网络错误允许重试有限次。
      if (e instanceof ApiError && e.code === ErrorCode.SCAN_NOT_FOUND) return 'error';
      failures += 1;
      if (failures >= MAX_POLL_FAILURES) return 'error';
    }
  }
}

/** 拉一次报告：sqlmap 的原始 {logs, vulns} 要包装成 ReportModel 才与内置引擎同构。 */
async function fetchBatchReport(scanId: string, engine: EngineType, item?: BatchItem): Promise<ReportModel | null> {
  try {
    if (engine === 'sqlmap') {
      const raw = await apiClient.get<Partial<SqlmapReportData>>(`/sqlmap/${scanId}/report`);
      return wrapSqlmapReport(scanId, raw, { targetUrl: item?.url, method: item?.method });
    }
    return await apiClient.get<ReportModel>(`/scan/${scanId}/report`);
  } catch {
    return null; // 报告拉不到不影响队列推进（条目仍按服务端终态结算）
  }
}

/** 漏洞数以报告为准：sqlmap 的发现放在 report.sqlmap.vulns（report.vulns 恒为空数组）。 */
function countVulns(report: ReportModel | null): number {
  if (!report) return 0;
  if (report.engine === 'sqlmap') return report.sqlmap?.vulns?.length ?? 0;
  return report.vulns?.length ?? 0;
}

/** 终态收口：拉报告、落历史、让界面会话与服务端结论一致，再回写队列条目。 */
async function settleItem(id: string, scanId: string, serverStatus: string, engine: EngineType): Promise<void> {
  const status = mapStatus(serverStatus);
  const st = useScanStore.getState();
  const report = await fetchBatchReport(scanId, engine, st.batchItems.find((i) => i.id === id));
  if (report) {
    st.saveScanToHistory(report);
    if (st.scanId === scanId) st.setReport(report);
  }
  // 扫描页没挂载时没有 SSE，store 会一直停在 running —— 这里按服务端终态补上。
  if (st.scanId === scanId && st.status === 'running') {
    st.setStatus(status === 'failed' ? 'error' : status);
  }
  st.patchBatchItem(id, {
    status,
    riskLevel: report?.riskLevel,
    vulnCount: countVulns(report),
    error: status === 'failed' ? i18n.t('batch.errors.scanFailed') : undefined,
  });
}

async function runItem(id: string, ctx: BatchStartContext): Promise<void> {
  const item: BatchItem | undefined = useScanStore.getState().batchItems.find((i) => i.id === id);
  if (!item) return;
  useScanStore.getState().patchBatchItem(id, { status: 'running', error: undefined, scanId: undefined });
  try {
    const parsed = parseScanFormInputs({
      url: item.url,
      bodyText: item.bodyText,
      cookieText: item.cookieText,
      headerText: item.headerText,
    });
    if ('errorKey' in parsed) throw new Error(i18n.t(parsed.errorKey));
    // 无参数目标：与单条启动链路共用同一纯函数，避免两处判据漂移（sqlmap 引擎会原样返回配置）。
    const discovery = planBareTargetDiscovery({
      url: item.url,
      method: item.method,
      engine: ctx.engine,
      bodyParams: parsed.bodyParams,
      cookieParams: parsed.cookieParams,
      headerParams: parsed.headerParams,
      config: ctx.config,
      activePreset: ctx.activePreset,
      enabled: ctx.autoDiscover,
    });
    // 不能只 invoke start_engine：它会 kill 旧引擎再拉新的（端口/token 都变），
    // 必须用重启后重取的实连信息，否则后续请求全带旧 token（401 → Network Error）。
    await tauriBridge.ensureEngineReady(i18n.t('common.engineUnavailable'));
    const scanId = await startScanSession({
      engine: ctx.engine,
      url: item.url.trim(),
      method: item.method,
      bodyParams: parsed.bodyParams,
      cookieParams: parsed.cookieParams,
      headerParams: parsed.headerParams,
      config: {
        ...discovery.config,
        techniques: discovery.config.techniques ?? DEFAULT_CONFIG.techniques,
      },
      sqlmapConfig: ctx.sqlmapConfig,
    });
    useScanStore.getState().patchBatchItem(id, { scanId });
    await settleItem(id, scanId, await waitForScanEnd(scanId, ctx.engine), ctx.engine);
  } catch (e) {
    useScanStore.getState().patchBatchItem(id, { status: 'failed', error: errorText(e) });
  }
}

/**
 * 按当前勾选顺序串行跑完整批。返回的 Promise 在整批结束后才 resolve（调用方不必 await，
 * 界面只读 store 里的队列状态）。
 */
export async function startBatchScan(ctx: BatchStartContext): Promise<void> {
  const st = useScanStore.getState();
  if (runnerActive || st.batchRunning) throw new Error(i18n.t('batch.errors.busy'));
  const queue = st.batchItems.filter((item) => item.selected).map((item) => item.id);
  if (!queue.length) throw new Error(i18n.t('batch.errors.empty'));
  if (queue.length > BATCH_RUN_MAX) throw new Error(i18n.t('batch.errors.tooMany', { max: BATCH_RUN_MAX }));

  runnerActive = true;
  st.setBatchStopRequested(false);
  st.setBatchRunning(true);
  try {
    for (const id of queue) {
      if (useScanStore.getState().batchStopRequested) break;
      await runItem(id, ctx);
      // 扫描被停止（用户在向导或本面板点了停止）= 结束整批，不再自动起下一条。
      const done = useScanStore.getState().batchItems.find((item) => item.id === id);
      if (done?.status === 'stopped') break;
    }
  } finally {
    const end = useScanStore.getState();
    for (const item of end.batchItems) {
      if (item.selected && item.status === 'pending') end.patchBatchItem(item.id, { status: 'skipped' });
    }
    end.setBatchRunning(false);
    runnerActive = false;
  }
}

/** 请求停止整批：置停止位 + 停掉当前这条（服务端终态由轮询读取）。 */
export async function stopBatchScan(): Promise<void> {
  const st = useScanStore.getState();
  st.setBatchStopRequested(true);
  const active = st.batchItems.find((item) => item.status === 'running' && item.scanId);
  if (!active?.scanId) return;
  // 当前会话的引擎快照决定停止端点：sqlmap 会话必须打 /sqlmap/:id/stop（打 /scan 只会 404）。
  const base = st.scanId === active.scanId && st.scanEngine ? ENDPOINT_BASE[st.scanEngine] : '/scan';
  try {
    await apiClient.post(`${base}/${active.scanId}/stop`);
  } catch {
    /* 轮询会以服务端真实终态为准 */
  }
}