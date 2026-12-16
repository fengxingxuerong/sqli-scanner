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
  return {
    ...index, schemaVersion: 2,
    engine: report?.engine ?? index.engine,
    vulnCount: report?.vulns?.length ?? index.vulnCount ?? 0,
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
