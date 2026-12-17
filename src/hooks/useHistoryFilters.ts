// [D387] 历史页筛选状态：把筛选条件、结果缓存与重置动作收在一处。
import { useCallback, useMemo, useState } from 'react';
import type { MergedHistoryRow } from '../shared/historyMerge';
import {
  DEFAULT_HISTORY_FILTER, filterHistoryRows, historyFilterKey, isHistoryFilterActive, type HistoryFilter,
} from '../shared/historyQuery';

export function useHistoryFilters(rows: readonly MergedHistoryRow[]) {
  const [filter, setFilter] = useState<HistoryFilter>(DEFAULT_HISTORY_FILTER);
  const patch = useCallback((next: Partial<HistoryFilter>) => {
    setFilter((prev) => ({ ...prev, ...next }));
  }, []);
  const reset = useCallback(() => setFilter(DEFAULT_HISTORY_FILTER), []);
  const filtered = useMemo(() => filterHistoryRows(rows, filter), [rows, filter]);
  const active = isHistoryFilterActive(filter);
  const filterKey = historyFilterKey(filter);
  return { filter, patch, reset, filtered, active, filterKey };
}
