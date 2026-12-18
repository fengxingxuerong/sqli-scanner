// [D403] 批量扫描执行器：按清单**串行**发起内置引擎扫描（一次一个，不并发），每个目标
// 等服务端终态后落历史、再起下一个。放模块级而非组件内：用户切到别的页面队列也要继续跑
// （store 是单一数据源，界面只是它的投影）。
//
// 边界（第一版，刻意不做）：
//   · 只走内置引擎 —— sqlmap 桥的并发与停止语义不同，批量接进来要先解决会话互相覆盖；
//   · 不带「拖库」等破坏性开关 —— 单条启动时它们有二次确认，批量没有逐条确认；
//   · 停止当前扫描 = 结束整批（剩余目标标记为已跳过），不做「只跳过这一条」。
import { ApiError, apiClient } from '../shared/apiClient';
import { tauriBridge } from '../shared/tauriBridge';
import { BATCH_RUN_MAX, type BatchItem, type BatchItemStatus } from '../shared/scanBatch';
import { parseScanFormInputs } from '../shared/scanFormParse';
import { planBareTargetDiscovery } from '../shared/scanAutoDiscovery';
import { resolveStartError } from '../shared/scanStartError';
import { DEFAULT_CONFIG } from '../shared/constants';
import { ErrorCode } from '../shared/types';
import type { ReportModel, ScanConfig, ScanStatus } from '../shared/types';
import type { ScanPresetId } from '../shared/scanPresets';
import i18n from '../i18n';
import { useScanStore } from './scanStore';
import { startScanSession } from './scanSession';

/** 发起批量扫描时从界面带过来的配置快照（整批共用）。 */
export interface BatchStartContext {
  config: ScanConfig;
  activePreset?: ScanPresetId | null;
  autoDiscover?: boolean;
}

/** 轮询服务端轻量状态的间隔（毫秒） */
export const BATCH_POLL_INTERVAL_MS = 2000;

const TERMINAL_STATUSES = new Set(['completed', 'stopped', 'error', 'finished']);
/** 连续多少次轮询失败后放弃等待（网络断了不能无限等下去） */
const MAX_POLL_FAILURES = 15;

let runnerActive = false;

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

function errorText(e: unknown): string {
  return resolveStartError(e, i18n.t);
}

function mapStatus(serverStatus: string): BatchItemStatus {
  if (serverStatus === 'completed' || serverStatus === 'finished') return 'completed';
  if (serverStatus === 'stopped') return 'stopped';
  return 'failed';
}

/** 轮询 /scan/:id/status 直到终态，返回服务端终态字符串。 */
async function waitForScanEnd(scanId: string): Promise<string> {
  let failures = 0;
  for (;;) {
    await sleep(BATCH_POLL_INTERVAL_MS);
    try {
      const data = await apiClient.get<{ status?: string }>(`/scan/${scanId}/status`);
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

/** 终态收口：拉报告、落历史、让界面会话与服务端结论一致，再回写队列条目。 */
async function settleItem(id: string, scanId: string, serverStatus: string): Promise<void> {
  const status = mapStatus(serverStatus);
  let report: ReportModel | null = null;
  try {
    report = await apiClient.get<ReportModel>(`/scan/${scanId}/report`);
  } catch {
    /* 报告拉不到不影响队列推进（条目仍按服务端终态结算） */
  }
  const st = useScanStore.getState();
  if (report) {
    st.saveScanToHistory(report);
    if (st.scanId === scanId) st.setReport(report);
  }
  // 扫描页没挂载时没有 SSE，store 会一直停在 running —— 这里按服务端终态补上。
  if (st.scanId === scanId && st.status === 'running') st.setStatus(status as ScanStatus);
  st.patchBatchItem(id, {
    status,
    riskLevel: report?.riskLevel,
    vulnCount: report?.vulns?.length ?? 0,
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
    // 无参数目标：与单条启动链路共用同一纯函数，避免两处判据漂移。
    const discovery = planBareTargetDiscovery({
      url: item.url,
      method: item.method,
      engine: 'builtin',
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
      engine: 'builtin',
      url: item.url.trim(),
      method: item.method,
      bodyParams: parsed.bodyParams,
      cookieParams: parsed.cookieParams,
      headerParams: parsed.headerParams,
      config: {
        ...discovery.config,
        techniques: discovery.config.techniques ?? DEFAULT_CONFIG.techniques,
      },
    });
    useScanStore.getState().patchBatchItem(id, { scanId });
    await settleItem(id, scanId, await waitForScanEnd(scanId));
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
  try {
    await apiClient.post(`/scan/${active.scanId}/stop`);
  } catch {
    /* 轮询会以服务端真实终态为准 */
  }
}
