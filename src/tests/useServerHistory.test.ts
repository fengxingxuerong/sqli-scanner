// useServerHistory Hook 直接用例（D60-8.1）：
//   ① 成功：apiClient.scans resolve → rows 填充、loading=false、error=''
//   ② 失败：apiClient.scans reject(Error) → rows=[]、loading=false、error=message
//   ③ 失败（非 Error）：reject(string) → error=该字符串
//   ④ 卸载后不 setState：resolve 前卸载 → state 保持 loading=true
//   ⑤ [D413] total/hasMore + loadMore：按 offset 续拉下一页，按 scanId 去重追加
//   ⑥ [D413] loadMore 失败：保留已有 rows、写 loadMoreError，重试成功后可恢复
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { act, renderHook, waitFor } from '@testing-library/react';
import { useServerHistory } from '../hooks/useServerHistory';
import { apiClient } from '../shared/apiClient';

vi.mock('../shared/apiClient', () => ({
  apiClient: { scans: vi.fn() },
}));

const mockedScans = vi.mocked(apiClient.scans);

/** 造一条最小 ServerScanRow（只关心 scanId，其余字段给合法默认值） */
function row(scanId: string) {
  return {
    scanId,
    target: `http://${scanId}`,
    method: 'GET',
    startedAt: null,
    finishedAt: null,
    points: 0,
    vulns: 0,
    riskLevel: null,
    dbms: null,
    verdict: null,
    source: 'ledger' as const,
  };
}

describe('useServerHistory', () => {
  beforeEach(() => { vi.resetAllMocks(); });
  afterEach(() => { vi.restoreAllMocks(); });

  it('① 成功：scans resolve → rows 填充、loading=false、error=""', async () => {
    mockedScans.mockResolvedValue({
      total: 2,
      ledgerRoot: '/tmp/ledger',
      scans: [
        {
          scanId: 's1', target: 'http://t/', method: 'GET',
          startedAt: '2026-01-01', finishedAt: '2026-01-01',
          points: 3, vulns: 0, riskLevel: null, dbms: null, verdict: null,
          status: 'completed', source: 'ledger',
        },
        {
          scanId: 's2', target: 'http://t2/', method: 'GET',
          startedAt: '2026-01-02', finishedAt: null,
          points: 5, vulns: 1, riskLevel: 'High', dbms: 'MySQL', verdict: 'vulnerable',
          status: 'running', source: 'live',
        },
      ],
    });

    const { result } = renderHook(() => useServerHistory(50));

    await waitFor(() => expect(result.current.loading).toBe(false));
    expect(result.current.rows).toHaveLength(2);
    expect(result.current.rows[0].scanId).toBe('s1');
    expect(result.current.error).toBe('');
  });

  it('② 失败：scans reject(Error) → rows=[]、loading=false、error=message', async () => {
    mockedScans.mockRejectedValue(new Error('网络断了'));

    const { result } = renderHook(() => useServerHistory());

    await waitFor(() => expect(result.current.loading).toBe(false));
    expect(result.current.rows).toHaveLength(0);
    expect(result.current.error).toBe('网络断了');
  });

  it('③ 失败（非 Error）：reject(string) → error=该字符串', async () => {
    mockedScans.mockRejectedValue('服务端 503');

    const { result } = renderHook(() => useServerHistory());

    await waitFor(() => expect(result.current.loading).toBe(false));
    expect(result.current.rows).toHaveLength(0);
    expect(result.current.error).toBe('服务端 503');
  });

  it('④ 卸载后不 setState：resolve 前卸载 → state 保持 loading=true', async () => {
    let resolveFn: (v: any) => void = () => {};
    mockedScans.mockReturnValue(new Promise((r) => { resolveFn = r; }));

    const { result, unmount } = renderHook(() => useServerHistory());

    unmount();
    resolveFn({ scans: [{ scanId: 'late', status: 'completed', target: '', createdAt: '' }] });

    expect(result.current.loading).toBe(true);
    expect(result.current.rows).toHaveLength(0);
  });

  it('⑤ [D413] total/hasMore + loadMore：按 offset 续拉下一页，按 scanId 去重追加', async () => {
    mockedScans
      .mockResolvedValueOnce({ total: 3, scans: [row('s1'), row('s2')], ledgerRoot: '/tmp' })
      .mockResolvedValueOnce({ total: 3, scans: [row('s2'), row('s3')], ledgerRoot: '/tmp', offset: 2 });

    const { result } = renderHook(() => useServerHistory(2));

    await waitFor(() => expect(result.current.loading).toBe(false));
    expect(result.current.total).toBe(3);
    expect(result.current.hasMore).toBe(true);
    expect(mockedScans).toHaveBeenLastCalledWith(2, 0);

    act(() => { result.current.loadMore(); });
    await waitFor(() => expect(result.current.hasMore).toBe(false));
    expect(mockedScans).toHaveBeenLastCalledWith(2, 2);
    expect(result.current.rows.map((r) => r.scanId)).toEqual(['s1', 's2', 's3']);
    expect(result.current.loadingMore).toBe(false);
    expect(result.current.loadMoreError).toBe('');
  });

  it('⑥ [D413] loadMore 失败：保留已有 rows、写 loadMoreError，重试成功后清掉', async () => {
    mockedScans
      .mockResolvedValueOnce({ total: 2, scans: [row('s1')], ledgerRoot: '/tmp' })
      .mockRejectedValueOnce(new Error('请求超时'))
      .mockResolvedValueOnce({ total: 2, scans: [row('s2')], ledgerRoot: '/tmp', offset: 1 });

    const { result } = renderHook(() => useServerHistory(1));
    await waitFor(() => expect(result.current.loading).toBe(false));
    expect(result.current.hasMore).toBe(true);

    act(() => { result.current.loadMore(); });
    await waitFor(() => expect(result.current.loadMoreError).toBe('请求超时'));
    expect(result.current.rows.map((r) => r.scanId)).toEqual(['s1']);
    expect(result.current.loadingMore).toBe(false);
    expect(result.current.hasMore).toBe(true);

    act(() => { result.current.loadMore(); });
    await waitFor(() => expect(result.current.hasMore).toBe(false));
    expect(result.current.rows.map((r) => r.scanId)).toEqual(['s1', 's2']);
    expect(result.current.loadMoreError).toBe('');
  });
});
