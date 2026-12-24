import { create } from 'zustand';
import type { ReportModel, ScanEvent, ScanStatus, HistoryRecord, EngineType, WafDetectedPayload } from '../shared/types';
import { createBatchSlice, type BatchActions, type BatchState } from './scanBatchSlice';
import { initialHistory, HISTORY_LIMIT, sanitizeHistoryReport } from './historyRecords';
import { createHistoryPersistence } from './historyPersistence';

// 扫描会话状态（zustand 单一数据源）
// [D403] 批量扫描的清单与队列运行态（BatchState / BatchActions）由 scanBatchSlice 提供：
// 放在 store 里，界面只是它的投影 —— 用户切到别的页面队列照跑，回来还能看到进度与每条的报告入口。
interface ScanState extends BatchState, BatchActions {
  scanId: string | null;
  // P0-1 新增：本次扫描「启动时」的引擎快照（与 scanId 同生命周期）。
  // 与 UI 选择字段 engine 分离：engine 反映用户在面板上的选择（可在未运行时切换），
  // scanEngine 在 startSession 时原子写入，SSE 订阅/停止/报告拉取都按它选端点，
  // 扫描中途切换 UI 引擎不再影响正在进行的会话。
  scanEngine: EngineType | null;
  status: ScanStatus;
  engine: EngineType;
  report: ReportModel | null;
  events: ScanEvent[];
  // H2：进度聚合（增量维护，独立于 events 滑窗）
  // progressTotal：最近一次 point_discovered 报告的注入点总数；
  // processedPointIds：已测试/跳过/命中的 pointId 集合（对象做不可变集合用）；
  // processedCount：[P1-FIX] 已处理点数的增量数字（避免页面订阅 processedPointIds 对象
  //   —— 每事件新引用触发整页重渲染，且每次 Object.keys().length 为 O(n) 扫描）。
  progressTotal: number;
  processedPointIds: Record<string, true>;
  processedCount: number;
  history: HistoryRecord[];
  historyStorageStatus: 'idle' | 'saving' | 'error';
  historyStorageError: string;
  initializeHistory: () => Promise<void>;
  flushHistory: () => Promise<void>;
  loadHistoryReport: (scanId: string) => Promise<ReportModel | null>;
  // WAF 识别建议（waf_detected 事件载荷；仅推荐，不自动套用）
  wafSuggestion: WafDetectedPayload | null;
  // [D402] 目标地址表单值跨路由保留：原先是扫描页本地 state，离开页面再回来就随卸载丢失，
  // 输入框清空、右栏摘要显示「尚未填写目标地址」，却仍挂着上一次的结果卡/进度（真机实测）。
  formUrl: string;
  setFormUrl: (url: string) => void;
  setScanId: (id: string) => void;
  setEngine: (e: EngineType) => void;
  setStatus: (s: ScanStatus) => void;
  setReport: (r: ReportModel) => void;
  // P0-1 新增：原子写入「scanId + 启动时引擎快照 + running」。
  // 取代 useScan.startScan 成功后原「setScanId + setStatus」两次写入，
  // 避免中间态（scanId 已变而 scanEngine 未变导致订阅/停止选错端点）。
  startSession: (scanId: string, engine: EngineType) => void;
  addEvent: (e: ScanEvent) => void;
  clearEvents: () => void;
  // WAF 建议：写入 / 清空（新扫描开始时清空，避免残留上一次建议）
  setWafSuggestion: (s: WafDetectedPayload | null) => void;
  clearWafSuggestion: () => void;
  // 保存报告与摘要（去重、置顶、保留 100；正文在事务成功后从列表内存释放）。
  saveScanToHistory: (report: ReportModel) => void;
  // 删除本机记录及其 IndexedDB 正文；失败可通过全局提示重试。
  removeHistory: (scanId: string) => void;
  // [D418] 只结束当前扫描会话并回到向导，保留 formUrl/engine（「修改配置」不用重填目标）
  resetSession: () => void;
  reset: () => void;
}

export const useScanStore = create<ScanState>((set, get) => {
  const persistence = createHistoryPersistence({ get, update: set });
  return {
  scanId: null,
  scanEngine: null,
  status: 'pending',
  engine: 'builtin',
  report: null,
  events: [],
  progressTotal: 0,
  processedPointIds: {},
  processedCount: 0,
  history: initialHistory(),
  historyStorageStatus: 'idle',
  historyStorageError: '',
  initializeHistory: persistence.initialize,
  flushHistory: persistence.flush,
  loadHistoryReport: persistence.loadReport,
  wafSuggestion: null,
  formUrl: '',
  setFormUrl: (formUrl) => set({ formUrl }),
  ...createBatchSlice(set),
  setScanId: (id) => set({ scanId: id }),
  setEngine: (e) => set({ engine: e }),
  setStatus: (s) => set({ status: s }),
  setReport: (r) => set({ report: r }),
  startSession: (scanId, engine) => set({ scanId, scanEngine: engine, status: 'running' }),
  // H2：事件追加 + 进度聚合增量更新。聚合值独立于 events 滑窗存活，
  // 长扫描中早期 point_discovered 被截断后进度条不再归零。
  addEvent: (e) =>
    set((st) => {
      let { progressTotal } = st;
      let processedPointIds = st.processedPointIds;
      let processedCount = st.processedCount;
      if (e.type === 'point_discovered') {
        const pts = (e.payload as { points?: unknown[] } | undefined)?.points;
        if (Array.isArray(pts)) progressTotal = pts.length;
      } else if (
        e.type === 'point_testing' || e.type === 'point_skipped' || e.type === 'detection_found'
      ) {
        const pid = (e.payload as { pointId?: string } | undefined)?.pointId;
        if (pid && !(pid in processedPointIds)) {
          processedPointIds = { ...processedPointIds, [pid]: true };
          processedCount += 1; // 增量计数：页面订阅数字而非对象，避免高频 SSE 整页重渲染
        }
      }
      return { events: [...st.events, e].slice(-300), progressTotal, processedPointIds, processedCount };
    }),
  clearEvents: () => set({ events: [], progressTotal: 0, processedPointIds: {}, processedCount: 0 }),
  setWafSuggestion: (s) => set({ wafSuggestion: s }),
  clearWafSuggestion: () => set({ wafSuggestion: null }),
  saveScanToHistory: (report) =>
    set((st) => {
      // Keep the existing credential redaction before handing the report to storage.
      const safeReport = sanitizeHistoryReport(report);
      const record: HistoryRecord = {
        schemaVersion: 2,
        scanId: safeReport.scanId,
        target: safeReport.target.baseUrl,
        riskLevel: safeReport.riskLevel,
        finishedAt: safeReport.finishedAt,
        report: safeReport,
      };
      // 按 scanId 去重并置顶，截断至 100 条
      const next = [record, ...st.history.filter((h) => h.scanId !== safeReport.scanId)].slice(
        0,
        HISTORY_LIMIT
      );
      persistence.schedule();
      return { history: next };
    }),
  removeHistory: (scanId) =>
    set((st) => {
      const next = st.history.filter((h) => h.scanId !== scanId);
      persistence.schedule(scanId);
      return { history: next };
    }),
  // [D418] 保留 formUrl/engine/config（组件本地 state），只清会话结果与进度聚合
  resetSession: () =>
    set({
      scanId: null, scanEngine: null, status: 'pending', report: null, formUrl: '',
      events: [], wafSuggestion: null, progressTotal: 0, processedPointIds: {}, processedCount: 0,
    }),
  // P0-1：reset 同时清空 scanEngine 快照与进度聚合
  reset: () =>
    set({
      scanId: null, scanEngine: null, status: 'pending', report: null, formUrl: '',
      events: [], wafSuggestion: null, progressTotal: 0, processedPointIds: {}, processedCount: 0,
    }),
  };
});
