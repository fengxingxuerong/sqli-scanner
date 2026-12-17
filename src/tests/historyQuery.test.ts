import { describe, expect, it } from 'vitest';
import {
  DEFAULT_HISTORY_FILTER, filterHistoryRows, historyFilterKey, isHistoryFilterActive, paginateRows,
} from '../shared/historyQuery';
import type { MergedHistoryRow } from '../shared/historyMerge';

function row(over: Partial<MergedHistoryRow> = {}): MergedHistoryRow {
  return {
    scanId: 'scan-1',
    target: 'http://example.test/items?id=1',
    finishedAt: '2026-12-17T00:00:00.000Z',
    riskLevel: 'High',
    vulns: 2,
    verdict: 'vulnerability_detected',
    source: 'ledger',
    ...over,
  };
}

const rows: MergedHistoryRow[] = [
  row({ scanId: 'alpha-1', target: 'http://shop.test/a', riskLevel: 'Critical', vulns: 3 }),
  row({ scanId: 'beta-2', target: 'http://blog.test/b', riskLevel: 'Low', vulns: 0, verdict: 'no_vulnerability_detected', source: 'local' }),
  row({ scanId: 'gamma-3', target: 'http://news.test/c', riskLevel: 'Low', vulns: 0, verdict: 'inconclusive', source: 'live' }),
  row({ scanId: 'delta-4', target: 'http://misc.test/d', riskLevel: null, vulns: 0, verdict: null }),
];

describe('historyQuery 搜索/筛选/分页', () => {
  it('默认筛选返回全部，判定为未激活', () => {
    expect(filterHistoryRows(rows, DEFAULT_HISTORY_FILTER)).toHaveLength(4);
    expect(isHistoryFilterActive(DEFAULT_HISTORY_FILTER)).toBe(false);
  });

  it('搜索匹配目标 URL 与 scanId，大小写不敏感并忽略首尾空白', () => {
    const byTarget = filterHistoryRows(rows, { ...DEFAULT_HISTORY_FILTER, query: '  SHOP.test ' });
    expect(byTarget.map((r) => r.scanId)).toEqual(['alpha-1']);
    const byId = filterHistoryRows(rows, { ...DEFAULT_HISTORY_FILTER, query: 'GAMMA' });
    expect(byId.map((r) => r.scanId)).toEqual(['gamma-3']);
    expect(isHistoryFilterActive({ ...DEFAULT_HISTORY_FILTER, query: ' x ' })).toBe(true);
  });

  it('风险等级筛选：inconclusive+0 命中按「未知」处理（与展示同口径）', () => {
    expect(filterHistoryRows(rows, { ...DEFAULT_HISTORY_FILTER, risk: 'Critical' }).map((r) => r.scanId)).toEqual(['alpha-1']);
    expect(filterHistoryRows(rows, { ...DEFAULT_HISTORY_FILTER, risk: 'Low' }).map((r) => r.scanId)).toEqual(['beta-2']);
    expect(filterHistoryRows(rows, { ...DEFAULT_HISTORY_FILTER, risk: 'unknown' }).map((r) => r.scanId)).toEqual(['gamma-3', 'delta-4']);
  });

  it('结果筛选：有漏洞 / 未发现 / 结论不可信', () => {
    expect(filterHistoryRows(rows, { ...DEFAULT_HISTORY_FILTER, result: 'vulns' }).map((r) => r.scanId)).toEqual(['alpha-1']);
    expect(filterHistoryRows(rows, { ...DEFAULT_HISTORY_FILTER, result: 'clean' }).map((r) => r.scanId)).toEqual(['beta-2', 'delta-4']);
    expect(filterHistoryRows(rows, { ...DEFAULT_HISTORY_FILTER, result: 'inconclusive' }).map((r) => r.scanId)).toEqual(['gamma-3']);
  });

  it('来源筛选：仅本机 vs 服务端（含在途）', () => {
    expect(filterHistoryRows(rows, { ...DEFAULT_HISTORY_FILTER, source: 'local' }).map((r) => r.scanId)).toEqual(['beta-2']);
    expect(filterHistoryRows(rows, { ...DEFAULT_HISTORY_FILTER, source: 'server' }).map((r) => r.scanId)).toEqual(['alpha-1', 'gamma-3', 'delta-4']);
  });

  it('多条件叠加（AND 语义）', () => {
    const result = filterHistoryRows(rows, { query: 'test', risk: 'unknown', result: 'inconclusive', source: 'server' });
    expect(result.map((r) => r.scanId)).toEqual(['gamma-3']);
    expect(filterHistoryRows(rows, { query: 'test', risk: 'Low', result: 'inconclusive', source: 'server' })).toEqual([]);
  });

  it('分页：页码越界自动收敛到合法范围，空列表仍有 1 页', () => {
    const list = Array.from({ length: 25 }, (_, i) => i);
    expect(paginateRows(list, 1, 20)).toMatchObject({ page: 1, pages: 2, total: 25 });
    expect(paginateRows(list, 1, 20).rows).toHaveLength(20);
    expect(paginateRows(list, 99, 20)).toMatchObject({ page: 2 });
    expect(paginateRows(list, 99, 20).rows).toEqual([20, 21, 22, 23, 24]);
    expect(paginateRows(list, 0, 20)).toMatchObject({ page: 1 });
    expect(paginateRows([], 5, 20)).toMatchObject({ page: 1, pages: 1, total: 0, rows: [] });
  });

  it('筛选签名随条件变化（作为页码归 1 的依赖）', () => {
    expect(historyFilterKey(DEFAULT_HISTORY_FILTER)).toBe(historyFilterKey({ ...DEFAULT_HISTORY_FILTER, query: '  ' }));
    expect(historyFilterKey({ ...DEFAULT_HISTORY_FILTER, risk: 'High' })).not.toBe(historyFilterKey(DEFAULT_HISTORY_FILTER));
  });
});
