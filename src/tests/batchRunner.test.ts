// [D403] 批量执行器：串行推进、失败继续、停止整批、轮询收口；[D404] sqlmap 引擎同链路。
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { ApiError } from '../shared/apiClient';
import { DEFAULT_CONFIG, DEFAULT_SQLMAP_CONFIG } from '../shared/constants';
import { buildBatchItemsFromUrlList } from '../shared/scanBatch';
import { BATCH_POLL_INTERVAL_MS, startBatchScan, stopBatchScan } from '../store/batchRunner';
import { useScanStore } from '../store/scanStore';
import i18n from '../i18n';

const { postMock, getMock, ensureEngineReady } = vi.hoisted(() => ({
  postMock: vi.fn(),
  getMock: vi.fn(),
  ensureEngineReady: vi.fn(),
}));

vi.mock('../shared/apiClient', () => ({
  API_BASE: 'http://test/api',
  getApiBase: () => 'http://test/api',
  getApiToken: () => '',
  ApiError: class ApiError extends Error {
    code: number;
    constructor(code: number, message: string) {
      super(message);
      this.code = code;
    }
  },
  apiClient: { get: getMock, post: postMock },
}));

vi.mock('../shared/tauriBridge', () => ({ tauriBridge: { ensureEngineReady } }));

const CTX = { engine: 'builtin' as const, config: { ...DEFAULT_CONFIG }, activePreset: null, autoDiscover: true };

function seed(urls: string[]) {
  useScanStore
    .getState()
    .setBatchImport(buildBatchItemsFromUrlList(urls.join('\n')).items, { source: 'paste', warnings: [] });
}

function report(scanId: string, vulns: number) {
  return {
    scanId,
    engine: 'builtin',
    riskLevel: 'High',
    target: { baseUrl: 'http://t.local/' },
    vulns: Array.from({ length: vulns }, (_, i) => ({ id: i })),
    points: [],
    summary: {},
  };
}

/** 推进假定时器直到队列跑完（每推进一次 = 一次轮询）。 */
async function drain(promise: Promise<void>) {
  for (let i = 0; i < 60 && useScanStore.getState().batchRunning; i++) {
    await vi.advanceTimersByTimeAsync(BATCH_POLL_INTERVAL_MS);
  }
  await promise;
}

beforeEach(() => {
  vi.clearAllMocks();
  vi.useFakeTimers();
  ensureEngineReady.mockResolvedValue(undefined);
  useScanStore.setState({
    scanId: null,
    scanEngine: null,
    status: 'pending',
    report: null,
    history: [],
    batchItems: [],
    batchRunning: false,
    batchStopRequested: false,
  });
});

afterEach(() => {
  vi.useRealTimers();
});

describe('startBatchScan · 串行与失败继续', () => {
  it('串行跑完整批：每条各自发起、落历史、回填漏洞数', async () => {
    seed(['http://t.local/a?id=1', 'http://t.local/b?id=2']);
    let n = 0;
    postMock.mockImplementation(async (path: string) => {
      if (path !== '/scan/start') return {};
      n += 1;
      return { scanId: `s${n}` };
    });
    getMock.mockImplementation(async (path: string) => {
      if (path.endsWith('/status')) return { status: 'completed' };
      const scanId = path.split('/')[2];
      return report(scanId, scanId === 's1' ? 2 : 0);
    });

    await drain(startBatchScan(CTX));

    const items = useScanStore.getState().batchItems;
    expect(items.map((i) => i.status)).toEqual(['completed', 'completed']);
    expect(items.map((i) => i.scanId)).toEqual(['s1', 's2']);
    expect(items.map((i) => i.vulnCount)).toEqual([2, 0]);
    expect(useScanStore.getState().batchRunning).toBe(false);
    expect(useScanStore.getState().history.map((h) => h.scanId)).toEqual(['s2', 's1']);
    expect(postMock.mock.calls.filter(([p]) => p === '/scan/start')).toHaveLength(2);
    expect(ensureEngineReady).toHaveBeenCalledTimes(2);
    const first = postMock.mock.calls.find(([p]) => p === '/scan/start')?.[1];
    expect(first).toMatchObject({ engine: 'builtin', url: 'http://t.local/a?id=1', method: 'GET' });
  });

  it('某条启动失败只标记该条失败，后续继续', async () => {
    seed(['http://t.local/a?id=1', 'http://t.local/b?id=2']);
    let n = 0;
    postMock.mockImplementation(async (path: string) => {
      if (path !== '/scan/start') return {};
      n += 1;
      if (n === 1) throw new ApiError(2002, '引擎忙');
      return { scanId: 's2' };
    });
    getMock.mockImplementation(async (path: string) => {
      if (path.endsWith('/status')) return { status: 'completed' };
      return report('s2', 1);
    });

    await drain(startBatchScan(CTX));

    const items = useScanStore.getState().batchItems;
    expect(items.map((i) => i.status)).toEqual(['failed', 'completed']);
    expect(items[0].error).toBe(i18n.t('scan.errors.engineBusy'));
    expect(items[1].vulnCount).toBe(1);
    expect(useScanStore.getState().batchRunning).toBe(false);
  });

});

describe('startBatchScan · 停止与轮询收口', () => {
  it('用户停止：当前条标记已停止，其余标记已跳过，不再发起下一条', async () => {
    seed(['http://t.local/a?id=1', 'http://t.local/b?id=2']);
    let stopped = false;
    postMock.mockImplementation(async (path: string) => {
      if (path.endsWith('/stop')) {
        stopped = true;
        return {};
      }
      if (path === '/scan/start') return { scanId: 's1' };
      return {};
    });
    getMock.mockImplementation(async (path: string) => {
      if (path.endsWith('/status')) return { status: stopped ? 'stopped' : 'running' };
      return report('s1', 0);
    });

    const promise = startBatchScan(CTX);
    await vi.advanceTimersByTimeAsync(BATCH_POLL_INTERVAL_MS); // 第一次轮询：仍在跑
    await stopBatchScan();
    await vi.advanceTimersByTimeAsync(BATCH_POLL_INTERVAL_MS); // 第二次轮询：已停止
    await promise;

    const items = useScanStore.getState().batchItems;
    expect(items.map((i) => i.status)).toEqual(['stopped', 'skipped']);
    expect(postMock.mock.calls.filter(([p]) => p === '/scan/start')).toHaveLength(1);
    expect(postMock.mock.calls.some(([p]) => p === '/scan/s1/stop')).toBe(true);
    expect(useScanStore.getState().status).toBe('stopped');
  });

  it('扫描已不存在（SCAN_NOT_FOUND）按失败收口，不无限等待', async () => {
    seed(['http://t.local/a?id=1']);
    postMock.mockResolvedValue({ scanId: 's1' });
    getMock.mockImplementation(async (path: string) => {
      if (path.endsWith('/status')) throw new ApiError(2001, '扫描不存在');
      return report('s1', 0);
    });

    await drain(startBatchScan(CTX));

    expect(useScanStore.getState().batchItems[0].status).toBe('failed');
    expect(useScanStore.getState().batchItems[0].error).toBe(i18n.t('batch.errors.scanFailed'));
  });

  it('网络连续失败达到上限后放弃等待', async () => {
    seed(['http://t.local/a?id=1']);
    postMock.mockResolvedValue({ scanId: 's1' });
    getMock.mockRejectedValue(new Error('Network Error'));

    await drain(startBatchScan(CTX));

    expect(useScanStore.getState().batchItems[0].status).toBe('failed');
    expect(getMock.mock.calls.length).toBeLessThan(40);
  });

});

describe('startBatchScan · sqlmap 引擎', () => {
  const sqlmapReport = (vulns: number) => ({
    status: 'completed',
    logs: [{ level: 'success', text: 'ok', ts: '2026-12-18T00:00:00Z' }],
    vulns: Array.from({ length: vulns }, (_, i) => ({ param: 'id', technique: `t${i}`, raw: `Type: t${i}` })),
  });

  it('走 /sqlmap 端点：报告包装后落历史（engine=sqlmap），漏洞数取 sqlmap.vulns', async () => {
    seed(['http://t.local/a?id=1']);
    let polls = 0;
    postMock.mockImplementation(async (path: string) => (path === '/sqlmap/start' ? { scanId: 'sm1' } : {}));
    getMock.mockImplementation(async (path: string) => {
      if (path === '/sqlmap/sm1/status') {
        polls += 1;
        return { status: polls < 2 ? 'running' : 'completed' };
      }
      if (path === '/sqlmap/sm1/report') return sqlmapReport(2);
      return {};
    });

    const ctx = { ...CTX, engine: 'sqlmap' as const, sqlmapConfig: { ...DEFAULT_SQLMAP_CONFIG, level: 3 } };
    await drain(startBatchScan(ctx));

    const st = useScanStore.getState();
    expect(st.batchItems[0].status).toBe('completed');
    expect(st.batchItems[0].vulnCount).toBe(2);
    expect(st.batchRunning).toBe(false);
    expect(postMock).toHaveBeenCalledWith('/sqlmap/start', expect.objectContaining({
      target: expect.objectContaining({ url: 'http://t.local/a?id=1' }),
      config: expect.objectContaining({ sqlmap: expect.objectContaining({ level: 3 }) }),
    }));
    expect(getMock.mock.calls.some(([p]) => p === '/scan/sm1/status')).toBe(false);
    const saved = st.history[0];
    expect(saved.report?.engine).toBe('sqlmap');
    expect(saved.report?.sqlmap?.vulns).toHaveLength(2);
    expect(saved.target).toBe('http://t.local/a?id=1');
  });

  it('用户停止：桥里的 killed 归一为已停止，停止端点打 /sqlmap/:id/stop，后续跳过', async () => {
    seed(['http://t.local/a?id=1', 'http://t.local/b?id=2']);
    let stopped = false;
    postMock.mockImplementation(async (path: string) => {
      if (path.endsWith('/stop')) {
        stopped = true;
        return {};
      }
      return path === '/sqlmap/start' ? { scanId: 'sm1' } : {};
    });
    getMock.mockImplementation(async (path: string) => {
      if (path === '/sqlmap/sm1/status') return { status: stopped ? 'killed' : 'running' };
      if (path === '/sqlmap/sm1/report') return { ...sqlmapReport(0), status: stopped ? 'killed' : 'running' };
      return {};
    });

    const promise = startBatchScan({ ...CTX, engine: 'sqlmap' });
    await vi.advanceTimersByTimeAsync(BATCH_POLL_INTERVAL_MS);
    await stopBatchScan();
    await vi.advanceTimersByTimeAsync(BATCH_POLL_INTERVAL_MS);
    await promise;

    const items = useScanStore.getState().batchItems;
    expect(items.map((i) => i.status)).toEqual(['stopped', 'skipped']);
    expect(postMock.mock.calls.some(([p]) => p === '/sqlmap/sm1/stop')).toBe(true);
    expect(postMock.mock.calls.filter(([p]) => p === '/sqlmap/start')).toHaveLength(1);
    expect(useScanStore.getState().status).toBe('stopped');
  });

  it('桥报 error：条目按失败收口并给出可读原因', async () => {
    seed(['http://t.local/a?id=1']);
    postMock.mockResolvedValue({ scanId: 'sm1' });
    getMock.mockImplementation(async (path: string) => {
      if (path === '/sqlmap/sm1/status') return { status: 'error' };
      return { status: 'error', logs: [], vulns: [] };
    });

    await drain(startBatchScan({ ...CTX, engine: 'sqlmap' }));

    expect(useScanStore.getState().batchItems[0].status).toBe('failed');
    expect(useScanStore.getState().batchItems[0].error).toBe(i18n.t('batch.errors.scanFailed'));
  });
});

describe('startBatchScan · 启动守卫', () => {
  it('没有勾选目标 / 超过单批上限 / 队列在跑时拒绝启动', async () => {
    await expect(startBatchScan(CTX)).rejects.toThrow(i18n.t('batch.errors.empty'));

    seed(Array.from({ length: 51 }, (_, i) => `http://t.local/p${i}?id=${i}`));
    useScanStore.getState().toggleBatchItem('b50'); // 默认只勾前 50 个
    await expect(startBatchScan(CTX)).rejects.toThrow(i18n.t('batch.errors.tooMany', { max: 50 }));

    seed(['http://t.local/a?id=1']);
    postMock.mockResolvedValue({ scanId: 's1' });
    getMock.mockResolvedValue({ status: 'running' });
    const promise = startBatchScan(CTX);
    await vi.advanceTimersByTimeAsync(BATCH_POLL_INTERVAL_MS);
    await expect(startBatchScan(CTX)).rejects.toThrow(i18n.t('batch.errors.busy'));
    getMock.mockImplementation(async (path: string) => {
      if (path.endsWith('/status')) return { status: 'completed' };
      return report('s1', 0);
    });
    await drain(promise);
    expect(useScanStore.getState().batchItems[0].status).toBe('completed');
  });
});
