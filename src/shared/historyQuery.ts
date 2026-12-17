// [D387] 历史页搜索 / 筛选 / 分页纯逻辑：与组件解耦，便于单测锁定判据。
import type { RiskLevel } from './types';
import type { MergedHistoryRow } from './historyMerge';

export type RiskFilter = 'all' | 'unknown' | RiskLevel;
export type ResultFilter = 'all' | 'vulns' | 'clean' | 'inconclusive';
export type SourceFilter = 'all' | 'server' | 'local';

export interface HistoryFilter {
  query: string;
  risk: RiskFilter;
  result: ResultFilter;
  source: SourceFilter;
}

export const DEFAULT_HISTORY_FILTER: HistoryFilter = {
  query: '',
  risk: 'all',
  result: 'all',
  source: 'all',
};

/** 展示口径的有效风险等级：inconclusive 且 0 命中时不展示兜底风险（与 HistoryRowCard 同口径）。 */
function effectiveRisk(row: MergedHistoryRow): RiskLevel | null {
  return row.verdict === 'inconclusive' && row.vulns === 0 ? null : row.riskLevel;
}

function matchesQuery(row: MergedHistoryRow, query: string): boolean {
  if (!query) return true;
  return row.target.toLowerCase().includes(query) || row.scanId.toLowerCase().includes(query);
}

function matchesRisk(row: MergedHistoryRow, risk: RiskFilter): boolean {
  if (risk === 'all') return true;
  const value = effectiveRisk(row);
  if (risk === 'unknown') return value === null;
  return value === risk;
}

function matchesResult(row: MergedHistoryRow, result: ResultFilter): boolean {
  if (result === 'all') return true;
  if (result === 'vulns') return row.vulns > 0;
  if (result === 'inconclusive') return row.verdict === 'inconclusive';
  return row.vulns === 0 && row.verdict !== 'inconclusive';
}

function matchesSource(row: MergedHistoryRow, source: SourceFilter): boolean {
  if (source === 'all') return true;
  return source === 'local' ? row.source === 'local' : row.source !== 'local';
}

/** 按搜索词（目标 URL / scanId）与风险、结果、来源筛选历史行；保持输入顺序。 */
export function filterHistoryRows(rows: readonly MergedHistoryRow[], filter: HistoryFilter): MergedHistoryRow[] {
  const query = filter.query.trim().toLowerCase();
  return rows.filter((row) =>
    matchesQuery(row, query)
    && matchesRisk(row, filter.risk)
    && matchesResult(row, filter.result)
    && matchesSource(row, filter.source)
  );
}

export function isHistoryFilterActive(filter: HistoryFilter): boolean {
  return filter.query.trim().length > 0
    || filter.risk !== 'all'
    || filter.result !== 'all'
    || filter.source !== 'all';
}

/** 分页：页码越界时收敛到合法范围（筛选后页数变少不会停在空页）。 */
export function paginateRows<T>(rows: readonly T[], page: number, pageSize: number): {
  rows: T[];
  page: number;
  pages: number;
  total: number;
} {
  const size = Math.max(1, Math.floor(pageSize) || 1);
  const total = rows.length;
  const pages = Math.max(1, Math.ceil(total / size));
  const requested = Math.floor(Number(page)) || 1;
  const current = Math.min(Math.max(1, requested), pages);
  return {
    rows: rows.slice((current - 1) * size, current * size),
    page: current,
    pages,
    total,
  };
}

/** 筛选条件签名：作为「条件变化 → 页码归 1」的稳定依赖，避免 rows 新数组引用误触发。 */
export function historyFilterKey(filter: HistoryFilter): string {
  return `${filter.query.trim().toLowerCase()}\u0000${filter.risk}\u0000${filter.result}\u0000${filter.source}`;
}
