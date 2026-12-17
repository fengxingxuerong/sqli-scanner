// [D387] 历史页动作 hook：续跑（防重复点击）、删除二次确认、统一反馈。
import { useCallback, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { useScan } from './useScan';
import { useScanStore } from '../store/scanStore';
import { buildResumeConfig } from '../shared/scanConfig';
import { tauriBridge } from '../shared/tauriBridge';
import type { MergedHistoryRow } from '../shared/historyMerge';
import type { FeedbackSeverity } from './useOperationFeedback';

type Notify = (message: string, severity?: FeedbackSeverity) => void;

export function useHistoryActions(rows: MergedHistoryRow[], notify: Notify) {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const { startScan } = useScan();
  const loadHistoryReport = useScanStore((s) => s.loadHistoryReport);
  const removeHistory = useScanStore((s) => s.removeHistory);
  const [resumingId, setResumingId] = useState<string | null>(null);
  const resumingRef = useRef(false);
  const [pendingDelete, setPendingDelete] = useState<MergedHistoryRow | null>(null);

  const handleResume = useCallback(async (row: MergedHistoryRow) => {
    if (resumingRef.current) return;
    resumingRef.current = true;
    setResumingId(row.scanId);
    try {
      const report = row.local?.report ?? await loadHistoryReport(row.scanId);
      if (!report?.target) return;
      const cfg = report.target.config;
      await tauriBridge.ensureEngineReady(t('common.engineUnavailable'));
      await startScan({
        engine: report.engine || 'builtin',
        url: report.target.baseUrl,
        method: report.target.method,
        bodyParams: report.target.bodyParams,
        cookieParams: report.target.cookieParams,
        headerParams: report.target.headerParams,
        // [P0-FIX 2026-09-09] 续跑配置走 buildResumeConfig：结构化透传 + 类型归一。
        // 以前这里手拄字段表（`sessionFile`/`sessionDefault` 逐键列），而 scope / delay / reqRate
        // 这类「前端未建模但已保存」的键全靠人记——历史上正是这么把「授权范围」丢在续跑路上的。
        config: buildResumeConfig(cfg),
      });
      navigate('/scan');
    } catch (e: unknown) {
      notify(e instanceof Error ? e.message : t('history.resumeFailed'), 'error');
    } finally {
      resumingRef.current = false;
      setResumingId(null);
    }
  }, [loadHistoryReport, startScan, navigate, notify, t]);

  const handleDelete = useCallback((e: React.MouseEvent, scanId: string) => {
    e.stopPropagation();
    const row = rows.find((item) => item.scanId === scanId) ?? null;
    if (row) setPendingDelete(row);
  }, [rows]);

  const confirmDelete = useCallback(() => {
    if (!pendingDelete) return;
    try {
      removeHistory(pendingDelete.scanId);
      notify(t('history.deleted'), 'success');
    } catch (e: unknown) {
      notify(e instanceof Error ? e.message : t('history.deleteFailed'), 'error');
    } finally {
      setPendingDelete(null);
    }
  }, [pendingDelete, removeHistory, notify, t]);

  const cancelDelete = useCallback(() => setPendingDelete(null), []);

  return { resumingId, pendingDelete, handleResume, handleDelete, confirmDelete, cancelDelete };
}

export default useHistoryActions;
