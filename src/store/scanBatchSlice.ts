// [D403] 批量扫描的 store 切片：清单 + 串行队列运行态。
// 从 scanStore 抽出来是因为 store 的创建函数已在复杂度基线上限边缘（100 行软上限），
// 再往里塞一个切片就会越线 —— 切片自己持有初始值与动作，scanStore 只做展开。
import type { BatchItem } from '../shared/scanBatch';

export interface BatchState {
  batchItems: BatchItem[];
  batchRunning: boolean;
  batchStopRequested: boolean;
  batchSource: string;
  batchWarnings: string[];
}

export interface BatchActions {
  setBatchImport: (items: BatchItem[], meta: { source: string; warnings: string[] }) => void;
  toggleBatchItem: (id: string) => void;
  clearBatch: () => void;
  resetBatchRun: () => void;
  patchBatchItem: (id: string, patch: Partial<BatchItem>) => void;
  setBatchRunning: (running: boolean) => void;
  setBatchStopRequested: (requested: boolean) => void;
}

/** zustand 的 set：既接受补丁对象，也接受 (state) => 补丁。 */
type BatchSet = (
  partial: Partial<BatchState> | ((state: Pick<BatchState, 'batchItems'>) => Partial<BatchState>),
) => void;

export function createBatchSlice(set: BatchSet): BatchState & BatchActions {
  return {
    batchItems: [],
    batchRunning: false,
    batchStopRequested: false,
    batchSource: '',
    batchWarnings: [],
    setBatchImport: (batchItems, meta) =>
      set({ batchItems, batchSource: meta.source, batchWarnings: meta.warnings, batchStopRequested: false }),
    toggleBatchItem: (id) =>
      set((st) => ({ batchItems: st.batchItems.map((i) => (i.id === id ? { ...i, selected: !i.selected } : i)) })),
    clearBatch: () => set({ batchItems: [], batchSource: '', batchWarnings: [], batchStopRequested: false }),
    // 跑完一轮后把队列状态清回「待扫描」，方便只重跑失败的那几条
    resetBatchRun: () =>
      set((st) => ({
        batchItems: st.batchItems.map((i) => ({
          ...i,
          status: 'pending',
          scanId: undefined,
          error: undefined,
          riskLevel: undefined,
          vulnCount: undefined,
        })),
        batchStopRequested: false,
      })),
    patchBatchItem: (id, patch) =>
      set((st) => ({ batchItems: st.batchItems.map((i) => (i.id === id ? { ...i, ...patch } : i)) })),
    setBatchRunning: (batchRunning) => set({ batchRunning }),
    setBatchStopRequested: (batchStopRequested) => set({ batchStopRequested }),
  };
}
