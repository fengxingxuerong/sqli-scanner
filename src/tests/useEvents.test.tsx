// useEvents SSE 订阅 Hook 补测（原覆盖 49%，实时进度核心链路）：
//   ① scanId=null 不订阅；订阅 URL 按引擎快照选命名空间 + token 透传
//   ② 事件流：addEvent 写入 / 坏载荷跳过 / seq 游标推进
//   ③ waf_detected → wafSuggestion；scan_completed(builtin) → 报告落库 + completed
//   ④ scan_error(SCAN_NOT_FOUND) → 报告对账后置 completed（不误标 error）
//   ⑤ 断线指数退避重连（lastEventId 续传游标）+ 超限置 error
//   ⑥ 卸载清理：关连接、清退避定时器
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { renderHook, act, waitFor } from '@testing-library/react';
import { useEvents } from '../hooks/useEvents';
import { useScanStore } from '../store/scanStore';
import { apiClient } from '../shared/apiClient';

vi.mock('../shared/apiClient', () => ({
  API_BASE: 'http://test/api',
  getApiBase: () => 'http://test/api',
  getApiToken: () => { try { return localStorage.getItem('scanApiToken') || ''; } catch { return ''; } },
  apiClient: { get: vi.fn(), post: vi.fn() },
}));

const mockedGet = vi.mocked(apiClient.get);

// 最小 ReportModel 形状（scan_completed 载荷 / 对账报告）
const REPORT = {
  scanId: 's1',
  engine: 'builtin',
  target: { baseUrl: 'http://t/', method: 'GET' },
  finishedAt: '2026-08-31T00:00:00Z',
  riskLevel: 'High',
} as any;

class MockEventSource {
  static instances: MockEventSource[] = [];
  url: string;
  onopen: (() => void) | null = null;
  onmessage: ((ev: { data: string }) => void) | null = null;
  onerror: ((ev: unknown) => void) | null = null;
  close = vi.fn();
  constructor(url: string) {
    this.url = url;
    MockEventSource.instances.push(this);
  }
  static get latest() {
    return this.instances[this.instances.length - 1];
  }
}

function resetStore() {
  useScanStore.setState({
    scanId: null,
    scanEngine: null,
    status: 'pending',
    engine: 'builtin',
    report: null,
    events: [],
    history: [],
    wafSuggestion: null,
    progressTotal: 0,
    processedPointIds: {},
  });
}

beforeEach(() => {
  resetStore();
  localStorage.removeItem('sqli_scan_history_v1');
  localStorage.removeItem('scanApiToken');
  vi.clearAllMocks();
  MockEventSource.instances = [];
  vi.stubGlobal('EventSource', MockEventSource);
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

function startSessionBuiltin(id = 's1') {
  act(() => useScanStore.getState().startSession(id, 'builtin'));
}

describe('useEvents · 订阅建立', () => {
  it('scanId 为 null 时不建立连接', () => {
    renderHook(() => useEvents(null));
    expect(MockEventSource.instances).toHaveLength(0);
  });

  it('按引擎快照选命名空间（builtin → /scan）并透传 token；首次订阅带 lastEventId=0 回放', () => {
    localStorage.setItem('scanApiToken', 'tok 123');
    startSessionBuiltin();
    renderHook(() => useEvents('s1'));
    const es = MockEventSource.latest;
    // [D383] 必须带 lastEventId=0：否则秒级完成扫描的 scan_completed 会在订阅前丢失，
    // UI 永久停在 running → 下一目标无法开始（真机复现的二次扫描锁死）。
    expect(es.url).toBe('http://test/api/scan/s1/events?token=tok%20123&lastEventId=0');
  });

  it('订阅时清空上一次事件流与 WAF 建议', () => {
    act(() => {
      useScanStore.setState({ events: [{ type: 'scan_started', scanId: 'old' } as any] });
      useScanStore.getState().setWafSuggestion({ vendor: 'cloudflare' } as any);
      useScanStore.getState().startSession('s1', 'builtin');
    });
    renderHook(() => useEvents('s1'));
    const st = useScanStore.getState();
    expect(st.events).toEqual([]);
    expect(st.wafSuggestion).toBeNull();
  });
});

describe('useEvents · 事件流处理', () => {
  it('消息写入事件流；坏载荷跳过不中断；seq 推进游标', () => {
    startSessionBuiltin();
    renderHook(() => useEvents('s1'));
    const es = MockEventSource.latest;
    act(() => {
      es.onmessage!({ data: 'not-json' }); // 坏载荷
      es.onmessage!({ data: JSON.stringify({ type: 'point_testing', scanId: 's1', payload: { pointId: 'p1' }, seq: 7 }) });
    });
    const st = useScanStore.getState();
    expect(st.events).toHaveLength(1);
    expect(st.processedPointIds).toEqual({ p1: true });
  });

  it('waf_detected 写入 WAF 建议（仅推荐）', () => {
    startSessionBuiltin();
    renderHook(() => useEvents('s1'));
    act(() => MockEventSource.latest.onmessage!({ data: JSON.stringify({ type: 'waf_detected', payload: { vendor: 'cloudflare', plugins: ['space2comment'] } }) }));
    expect(useScanStore.getState().wafSuggestion).toEqual({ vendor: 'cloudflare', plugins: ['space2comment'] });
  });

  it('scan_completed（builtin）：事件瘦身 → 拉取报告落库 + 状态 completed', async () => {
    startSessionBuiltin();
    mockedGet.mockResolvedValueOnce(REPORT); // [D318] 终态事件不再携带报告，前端拉取
    renderHook(() => useEvents('s1'));
    act(() => MockEventSource.latest.onmessage!({
      data: JSON.stringify({
        type: 'scan_completed',
        payload: { scanId: 's1', engine: 'builtin', status: 'completed', finishedAt: '2026-01-01T00:00:30Z', riskLevel: 'Low', vulnCount: 0 },
      }),
    }));
    await waitFor(() => expect(useScanStore.getState().status).toBe('completed'));
    expect(mockedGet).toHaveBeenCalledWith('/scan/s1/report');
    await waitFor(() => expect(useScanStore.getState().report!.scanId).toBe('s1'));
    await waitFor(() => expect(useScanStore.getState().history).toHaveLength(1));
  });

  it('scan_error(SCAN_NOT_FOUND)：报告对账后置 completed，不误标 error', async () => {
    startSessionBuiltin();
    renderHook(() => useEvents('s1'));
    mockedGet.mockResolvedValueOnce(REPORT); // 对账：报告已终态
    act(() => MockEventSource.latest.onmessage!({
      data: JSON.stringify({ type: 'scan_error', payload: { code: 2001, message: '扫描不存在或已结束' } }),
    }));
    await waitFor(() => expect(useScanStore.getState().status).toBe('completed'));
    expect(mockedGet).toHaveBeenCalledWith('/scan/s1/report');
  });

  it('其他 scan_error 直接置 error', () => {
    startSessionBuiltin();
    renderHook(() => useEvents('s1'));
    act(() => MockEventSource.latest.onmessage!({
      data: JSON.stringify({ type: 'scan_error', payload: { code: 5000, message: 'engine crashed' } }),
    }));
    expect(useScanStore.getState().status).toBe('error');
  });
});

describe('useEvents · 断线重连', () => {
  it('onerror 指数退避重连，重连 URL 携带 lastEventId 游标续传', () => {
    vi.useFakeTimers();
    startSessionBuiltin();
    renderHook(() => useEvents('s1'));
    // 先收一条 seq=7 的事件推进游标
    act(() => MockEventSource.latest.onmessage!({ data: JSON.stringify({ type: 'log', seq: 7 }) }));
    act(() => MockEventSource.latest.onerror!(new Event('error')));
    act(() => vi.advanceTimersByTime(1000)); // 第 1 次退避 1s
    expect(MockEventSource.instances).toHaveLength(2);
    expect(MockEventSource.latest.url).toContain('lastEventId=7');
  });

  it('连续失败超过 5 次：置 error 并追加提示事件，不再重连', () => {
    vi.useFakeTimers();
    startSessionBuiltin();
    renderHook(() => useEvents('s1'));
    for (let i = 1; i <= 5; i++) {
      act(() => MockEventSource.latest.onerror!(new Event('error')));
      act(() => vi.advanceTimersByTime(8000));
    }
    // 第 6 次失败 → 超限
    act(() => MockEventSource.latest.onerror!(new Event('error')));
    const st = useScanStore.getState();
    expect(st.status).toBe('error');
    expect(st.events.some((e) => e.type === 'scan_error' && String((e.payload as any)?.message).includes('5'))).toBe(true);
    const count = MockEventSource.instances.length;
    act(() => vi.advanceTimersByTime(30000));
    expect(MockEventSource.instances).toHaveLength(count); // 不再新建连接
  });

  it('卸载：关闭连接并清退避定时器（不再新建连接）', () => {
    vi.useFakeTimers();
    startSessionBuiltin();
    const { unmount } = renderHook(() => useEvents('s1'));
    const es = MockEventSource.latest;
    act(() => es.onerror!(new Event('error'))); // 安排 1s 后重连
    unmount();
    expect(es.close).toHaveBeenCalled();
    act(() => vi.advanceTimersByTime(10000));
    expect(MockEventSource.instances).toHaveLength(1); // 定时器已清，无新连接
  });
});

// [D318] 完成态处理独立成块：终态报告拉取/落库与断线重连是两类职责，
// 拆开后断线重连块回到软上限内，完成态边界自成一组（非为降指标机械搬移）。
describe('useEvents · 完成态报告处理', () => {
  it('scan_completed（sqlmap）：拉取最终报告包装落库（P0-U1 闭环）', async () => {
    act(() => useScanStore.getState().startSession('s1', 'sqlmap'));
    renderHook(() => useEvents('s1'));
    mockedGet.mockResolvedValueOnce({
      status: 'completed',
      logs: [{ ts: 't1', level: 'info', message: 'done' }],
      vulns: [{ raw: 'Parameter: id', param: 'id', technique: 'B' }],
    } as any);
    act(() => MockEventSource.latest.onmessage!({ data: JSON.stringify({ type: 'scan_completed' }) }));
    await waitFor(() => {
      const st = useScanStore.getState();
      expect(st.report?.engine).toBe('sqlmap');
    });
    expect(mockedGet).toHaveBeenCalledWith('/sqlmap/s1/report');
    const st = useScanStore.getState();
    expect(st.status).toBe('completed');
    expect(st.report!.sqlmap!.vulns).toHaveLength(1);
    expect(st.history).toHaveLength(1);
  });

  it('sqlmap 完成态拉报告失败：静默收尾，仍保有实时日志视图', async () => {
    act(() => useScanStore.getState().startSession('s1', 'sqlmap'));
    renderHook(() => useEvents('s1'));
    mockedGet.mockRejectedValueOnce(new Error('gone'));
    act(() => MockEventSource.latest.onmessage!({ data: JSON.stringify({ type: 'scan_completed' }) }));
    await waitFor(() => expect(mockedGet).toHaveBeenCalled());
    // 不崩溃、状态仍为 completed（由 scan_completed 事件本身置位）
    await waitFor(() => expect(useScanStore.getState().status).toBe('completed'));
    expect(useScanStore.getState().report).toBeNull();
  });

  it('builtin 完成态拉报告失败：不阻塞收尾、连接关闭、不写空报告与历史', async () => {
    startSessionBuiltin();
    renderHook(() => useEvents('s1'));
    const es = MockEventSource.latest;
    mockedGet.mockRejectedValueOnce(new Error('gone'));
    act(() => es.onmessage!({
      data: JSON.stringify({
        type: 'scan_completed',
        payload: { scanId: 's1', engine: 'builtin', status: 'completed', finishedAt: '2026-01-01T00:00:30Z', riskLevel: 'Low', vulnCount: 0 },
      }),
    }));
    // 状态由事件同步置位（不依赖报告请求成败）
    expect(useScanStore.getState().status).toBe('completed');
    expect(es.close).toHaveBeenCalled();
    await waitFor(() => expect(mockedGet).toHaveBeenCalledWith('/scan/s1/report'));
    // 微任务排空后：失败静默，不写空报告、不写历史
    await act(async () => { await Promise.resolve(); });
    expect(useScanStore.getState().report).toBeNull();
    expect(useScanStore.getState().history).toHaveLength(0);
  });

  it('builtin 报告返回前会话已切换：丢弃迟到写入，不污染新会话与历史', async () => {
    startSessionBuiltin();
    renderHook(() => useEvents('s1'));
    // deferred Promise：让 /scan/s1/report 挂起，先切走会话再放行旧请求
    let resolveReport!: (r: any) => void;
    mockedGet.mockReturnValueOnce(new Promise((resolve) => { resolveReport = resolve; }) as any);
    act(() => MockEventSource.latest.onmessage!({
      data: JSON.stringify({
        type: 'scan_completed',
        payload: { scanId: 's1', engine: 'builtin', status: 'completed', finishedAt: '2026-01-01T00:00:30Z', riskLevel: 'Low', vulnCount: 0 },
      }),
    }));
    // 报告未返回时启动新扫描会话 s2
    act(() => useScanStore.getState().startSession('s2', 'builtin'));
    // 放行 s1 的迟到报告
    await act(async () => { resolveReport(REPORT); await Promise.resolve(); });
    // 会话闸门丢弃旧报告：report 不覆盖、history 不写入
    expect(useScanStore.getState().scanId).toBe('s2');
    expect(useScanStore.getState().report).toBeNull();
    expect(useScanStore.getState().history).toHaveLength(0);
  });
});

// [D402] 真机实测：扫描完成后回到扫描页，会对已结束会话重开 SSE，服务端回推
// scan_error(2001「扫描不存在或已结束」)被当成真实错误追加进事件流 ——
// 已完成扫描冒出「错误 2 个」，总耗时从 11.2s 被拉到 5m57s（耗时按首末事件时间戳算）。
describe('useEvents · D402 终态会话不再订阅', () => {
  it('已结束的会话重新挂载：不再建立 SSE 连接，事件流与 WAF 建议保持原样', () => {
    startSessionBuiltin('s1');
    act(() => {
      useScanStore.setState({
        status: 'completed',
        events: [{
          type: 'scan_completed',
          scanId: 's1',
          ts: '2026-01-01T00:00:30Z',
          payload: {
            scanId: 's1', engine: 'builtin', status: 'completed',
            finishedAt: '2026-01-01T00:00:30Z', riskLevel: 'Low', vulnCount: 0,
          },
        }],
        wafSuggestion: {
          vendors: [{ vendor: 'cloudflare', confidence: 0.9, evidence: 'header: cf-ray' }],
          suggestions: [{ vendor: 'cloudflare', plugins: [] }],
        },
      });
    });
    renderHook(() => useEvents('s1'));
    expect(MockEventSource.instances).toHaveLength(0);
    const st = useScanStore.getState();
    expect(st.events).toHaveLength(1);
    expect(st.wafSuggestion?.vendors[0]?.vendor).toBe('cloudflare');
  });

  it('终态会话收到 SCAN_NOT_FOUND：作为订阅噪音丢弃，不入事件流（不污染错误计数与耗时）', async () => {
    startSessionBuiltin();
    renderHook(() => useEvents('s1'));
    const es = MockEventSource.latest;
    mockedGet.mockResolvedValueOnce(REPORT);
    act(() => es.onmessage!({
      data: JSON.stringify({
        type: 'scan_completed',
        payload: { scanId: 's1', engine: 'builtin', status: 'completed', finishedAt: '2026-01-01T00:00:30Z', riskLevel: 'Low', vulnCount: 0 },
      }),
    }));
    await waitFor(() => expect(useScanStore.getState().status).toBe('completed'));
    await act(async () => { await Promise.resolve(); });
    const before = useScanStore.getState().events.length;
    act(() => es.onmessage!({ data: JSON.stringify({ type: 'scan_error', payload: { code: 2001, message: '扫描不存在或已结束' } }) }));
    const st = useScanStore.getState();
    expect(st.events).toHaveLength(before);
    expect(st.events.some((e) => e.type === 'scan_error')).toBe(false);
  });

  it('进行中的会话仍照常订阅（回归：不得把在跑的扫描也拦掉）', () => {
    startSessionBuiltin('s1');
    act(() => useScanStore.setState({
      events: [{
        type: 'point_testing',
        scanId: 's1',
        ts: '2026-01-01T00:00:10Z',
        payload: { pointId: 'p1', technique: 'boolean' },
      }],
    }));
    renderHook(() => useEvents('s1'));
    expect(MockEventSource.instances).toHaveLength(1);
  });
});

// [D383] 秒级/无注入点扫描的终态事件可能在 EventSource 握手前就已 emit；
// 首次订阅带 lastEventId=0 让服务端回放，避免 UI 永久卡 running 锁死下一次扫描。
describe('useEvents · D383 初始回放（快速扫描不丢终态）', () => {
  it('首次订阅回放 scan_completed：状态置 completed，可立即开始下一个目标', async () => {
    startSessionBuiltin('s1');
    mockedGet.mockResolvedValueOnce(REPORT);
    renderHook(() => useEvents('s1'));
    expect(MockEventSource.latest.url).toContain('lastEventId=0');
    act(() => MockEventSource.latest.onmessage!({
      data: JSON.stringify({
        type: 'scan_completed', seq: 3, scanId: 's1',
        payload: { scanId: 's1', engine: 'builtin', status: 'completed', finishedAt: '2026-01-01T00:00:30Z', riskLevel: 'Low', vulnCount: 0 },
      }),
    }));
    await waitFor(() => expect(useScanStore.getState().status).toBe('completed'));
    // 下一目标会话：startSession 覆盖 scanId/status，不再被上一轮 running 锁死
    act(() => useScanStore.getState().startSession('s2', 'builtin'));
    expect(useScanStore.getState().scanId).toBe('s2');
    expect(useScanStore.getState().status).toBe('running');
  });
});
