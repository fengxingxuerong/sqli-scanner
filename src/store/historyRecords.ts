import type { HistoryRecord, ReportModel } from '../shared/types';
import { storageGet } from '../shared/safeStorage';

export const LEGACY_HISTORY_KEY = 'sqli_scan_history_v1';
export const HISTORY_LIMIT = 100;

export function historyEngine(record: HistoryRecord) {
  return record.report?.engine ?? record.engine ?? 'builtin';
}

export function canResumeHistory(record?: HistoryRecord): boolean {
  if (!record) return false;
  const config = record.report?.target?.config;
  return !!record.resumable || (historyEngine(record) !== 'sqlmap' && !!(config?.sessionFile || config?.sessionDefault));
}

export function sanitizeHistoryReport(report: ReportModel): ReportModel {
  if (!report.target?.config) return report;
  return { ...report, target: { ...report.target, config: { ...report.target.config, auth: null, proxy: null } } };
}

export function historyIndex(record: HistoryRecord): HistoryRecord {
  const { report, ...index } = record;
  const cfg = report?.target?.config;
  // sqlmap 的命中在 report.sqlmap.vulns（report.vulns 恒为空数组），索引计数必须同口径，
  // 否则持久化后的历史摘要会把命中记录写成「未发现漏洞」；无 sqlmap 字段的老快照回退 report.vulns。
  const vulnCount = report
    ? (report.engine === 'sqlmap'
        ? (report.sqlmap ? report.sqlmap.vulns?.length ?? 0 : report.vulns?.length ?? 0)
        : report.vulns?.length ?? 0)
    : index.vulnCount ?? 0;
  return {
    ...index, schemaVersion: 2,
    engine: report?.engine ?? index.engine,
    vulnCount,
    hasReport: !!report || !!index.hasReport,
    resumable: report ? report.engine !== 'sqlmap' && !!(cfg?.sessionFile || cfg?.sessionDefault) : !!index.resumable,
  };
}

export function legacyHistory(): HistoryRecord[] {
  const raw = storageGet(LEGACY_HISTORY_KEY);
  if (!raw) return [];
  const value: unknown = JSON.parse(raw);
  if (!Array.isArray(value)) throw new Error('Invalid history index');
  return value.filter((row): row is HistoryRecord => !!row && typeof row.scanId === 'string').slice(0, HISTORY_LIMIT);
}

export function initialHistory(): HistoryRecord[] {
  try { return legacyHistory(); } catch { return []; }
}
