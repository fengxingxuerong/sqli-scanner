// ============================================================================
// useServerHistory.ts —— 服务端扫描清单（GET /api/scans）的读取钩子
// ============================================================================
// 纪律：**失败不得让页面变空白**。服务端拿不到（未鉴权 / 引擎没起 / 网络断了）时
// 返回空 rows + error 文案，页面按 mergeHistory 退回本地历史并如实提示用户。
// 这是"服务端是事实源"与"本地是兜底"之间的边界：主链路变了，但断层时不能比原来更差。
//
// [D413] 分页：首屏拉 limit 条并拿到 total（服务端全量去重条数）；loadMore() 以
// offset = 已拉到的服务端行数续拉下一页，按 scanId 去重追加。台账超过 50 条时，
// 历史页不再永远只到 50 条、副标题也能说出真实总数。
// ============================================================================
import { useCallback, useEffect, useRef, useState } from 'react';
import { apiClient, type ServerScanRow } from '../shared/apiClient';

export interface ServerHistoryState {
  rows: ServerScanRow[];
  /** 首次加载中（用于给一个 loading 态，避免闪一下"没有记录"再跳成有记录） */
  loading: boolean;
  /** 空串 = 正常拿到了清单（哪怕清单是空的） */
  error: string;
  /** 服务端全量去重条数（台账 + 仅内存）；拿不到 / 未返回时为 0 */
  total: number;
  /** 服务端还有下一页没拉（已拉到的行数 < total） */
  hasMore: boolean;
  /** 正在拉下一页（按钮置灰防连点） */
  loadingMore: boolean;
  /** 上一页拉取失败的原因（空串 = 正常）；失败不清空已有 rows */
  loadMoreError: string;
  /** 拉下一页（offset = 已拉到的服务端行数）；没有更多 / 正在拉时是 no-op */
  loadMore: () => void;
}

/** 统一错误文案：Error 取 message，其余 String()，空串兜底默认文案 */
function errorText(e: unknown): string {
  return (e instanceof Error ? e.message : String(e ?? '')) || '服务端清单读取失败';
}

export function useServerHistory(limit = 50): ServerHistoryState {
  const [rows, setRows] = useState<ServerScanRow[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [loadingMore, setLoadingMore] = useState(false);
  const [loadMoreError, setLoadMoreError] = useState('');
  const busyRef = useRef(false); // loadMore 在飞防重（按钮 disabled 前的同 tick 连点）
  const snapRef = useRef({ rows, total, loading });
  useEffect(() => {
    snapRef.current = { rows, total, loading };
  }, [rows, total, loading]);

  useEffect(() => {
    let alive = true; // 卸载后不再 setState（React 严格模式下 effect 会跑两次）
    busyRef.current = false;
    apiClient
      .scans(limit, 0)
      .then((data) => {
        if (!alive) return;
        const list = data?.scans || [];
        setRows(list);
        setTotal(Number(data?.total) || list.length);
        setLoading(false);
        setError('');
        setLoadMoreError('');
      })
      .catch((e: unknown) => {
        if (!alive) return;
        setRows([]);
        setTotal(0);
        setLoading(false);
        setError(errorText(e));
      });
    return () => {
      alive = false;
    };
  }, [limit]);

  const loadMore = useCallback(() => {
    const cur = snapRef.current;
    if (busyRef.current || cur.loading) return;
    if (cur.total > 0 && cur.rows.length >= cur.total) return;
    busyRef.current = true;
    setLoadingMore(true);
    setLoadMoreError('');
    apiClient
      .scans(limit, cur.rows.length)
      .then((data) => {
        const more = data?.scans || [];
        setRows((prev) => {
          const seen = new Set(prev.map((r) => r.scanId));
          return [...prev, ...more.filter((r) => !seen.has(r.scanId))];
        });
        setTotal((prev) => Number(data?.total) || prev);
      })
      .catch((e: unknown) => {
        setLoadMoreError(errorText(e));
      })
      .finally(() => {
        busyRef.current = false;
        setLoadingMore(false);
      });
  }, [limit]);

  const hasMore = total > 0 && rows.length < total;
  return { rows, loading, error, total, hasMore, loadingMore, loadMoreError, loadMore };
}