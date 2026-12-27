// [D387] 报告导出动作 hook：整份报告导出 / 拖库数据导出共用单飞守卫与错误状态。
import { useCallback, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { tauriBridge } from '../shared/tauriBridge';
import { hasDumpData, dumpToCsv, dumpToJson } from '../shared/dumpExport';
import type { ReportModel } from '../shared/types';
import type { ExportFormat } from '../shared/reportExportFormat';

type ExportFn = (scanId: string, format: ExportFormat | 'bundle') => Promise<void>;

export function useReportExportActions(scanId: string | null, report: ReportModel | null, exportReport: ExportFn) {
  const { t } = useTranslation();
  const [exportError, setExportError] = useState('');
  const [busy, setBusy] = useState<string | null>(null);
  const busyRef = useRef<string | null>(null);
  const dumpData = report?.data ?? null;
  const canExportDump = hasDumpData(dumpData);

  const handleExport = useCallback(async (format: ExportFormat | 'bundle') => {
    if (!scanId || busyRef.current) return;
    busyRef.current = format;
    setBusy(format);
    setExportError('');
    try {
      await exportReport(scanId, format);
    } catch (err) {
      const detail = err instanceof Error ? err.message : t('common.unknownError');
      console.error(t('reportExport.exportReportFailed', { detail }), err);
      setExportError(t('reportExport.exportReportFailed', { detail }));
    } finally {
      busyRef.current = null;
      setBusy(null);
    }
  }, [scanId, exportReport, t]);

  const handleDumpExport = useCallback(async (format: 'csv' | 'json') => {
    if (!dumpData || !canExportDump || busyRef.current) return;
    const key = `dump-${format}`;
    busyRef.current = key;
    setBusy(key);
    setExportError('');
    const content = format === 'csv' ? dumpToCsv(dumpData) : dumpToJson(dumpData);
    const mime = format === 'csv' ? 'text/csv; charset=utf-8' : 'application/json; charset=utf-8';
    const ext = format === 'csv' ? 'dump.csv' : 'dump.json';
    try {
      await tauriBridge.saveFile(`dump_${report!.scanId}.${ext}`, content, mime);
    } catch (err) {
      const detail = err instanceof Error ? err.message : t('common.unknownError');
      console.error(t('reportExport.exportDumpFailed', { detail }), err);
      setExportError(t('reportExport.exportDumpFailed', { detail }));
    } finally {
      busyRef.current = null;
      setBusy(null);
    }
  }, [dumpData, canExportDump, report, t]);

  return { exportError, busy, canExportDump, handleExport, handleDumpExport };
}

export default useReportExportActions;
