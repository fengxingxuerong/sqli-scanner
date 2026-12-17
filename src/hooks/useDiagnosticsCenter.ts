// [D386] 系统诊断中心的状态与动作 hook：页面只负责呈现，采集/复制/导出逻辑在这里，
// 便于把组件复杂度压在门禁内，也方便单测。
import { useCallback, useEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useOperationFeedback } from './useOperationFeedback';
import apiClient from '../shared/apiClient';
import { tauriBridge } from '../shared/tauriBridge';
import { storageGet } from '../shared/safeStorage';
import { readHistoryIndex } from '../store/historyDatabase';
import { LEGACY_HISTORY_KEY } from '../store/historyRecords';
import { APP_SOURCE_REV, APP_VERSION } from '../shared/appMeta';
import { buildDiagnosticReportText, buildLogExportText } from '../shared/diagnostics';
import {
  buildDiagnosticRows, type CheckRow, type DiagnosticsSnapshot, type HealthPayload, type McpToolsPayload, type Translate,
} from '../shared/diagnosticRows';
import { redactDiagnosticLine } from '../shared/diagnosticRedaction';

/** 采集一次诊断快照（所有外部调用都带失败分支，单项失败不拖垮整页）。 */
async function gatherSnapshot(): Promise<DiagnosticsSnapshot> {
  const [desktop, logs, health, mcp, history] = await Promise.all([
    tauriBridge.getDesktopDiagnostics(),
    tauriBridge.readDiagnosticLogs(),
    apiClient.get<HealthPayload>('/health', { timeout: 4000 })
      .then((data) => ({ ok: true as const, data }))
      .catch((e: unknown) => ({ ok: false as const, error: e instanceof Error ? e.message : String(e ?? 'unknown') })),
    apiClient.get<McpToolsPayload>('/mcp/tools', { timeout: 4000 })
      .then((data) => ({ ok: true as const, data }))
      .catch(() => ({ ok: false as const })),
    readHistoryIndex()
      .then((records) => ({ ok: true as const, records }))
      .catch(() => ({ ok: false as const })),
  ]);
  let storageAccessible = true;
  try {
    if (typeof window === 'undefined' || !window.localStorage) storageAccessible = false;
    else {
      const probeKey = '__sqli_diag_probe__';
      window.localStorage.setItem(probeKey, '1');
      window.localStorage.removeItem(probeKey);
    }
  } catch {
    storageAccessible = false;
  }
  return {
    isTauri: tauriBridge.isTauri,
    userAgent: typeof navigator !== 'undefined' ? navigator.userAgent : '',
    desktop,
    logs,
    health,
    mcp,
    history,
    legacyHistoryRaw: storageGet(LEGACY_HISTORY_KEY),
    configValues: {
      theme: storageGet('sqli_theme'),
      lang: storageGet('sqli_lang'),
      disclaimer: storageGet('sqli_disclaimer'),
    },
    storageAccessible,
  };
}

/** 复制诊断文本：Tauri 走 Win32 剪贴板，Web 回退 navigator.clipboard。返回是否成功。 */
async function copyText(text: string): Promise<boolean> {
  let ok = await tauriBridge.copyText(text);
  if (!ok && typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      ok = true;
    } catch {
      ok = false;
    }
  }
  return ok;
}

type Notify = (message: string, severity: 'success' | 'error') => void;

/** 复制/导出动作：单飞守卫 + 统一反馈，独立成 hook 以控制单函数复杂度。 */
function useDiagnosticsActions(rows: CheckRow[], notify: Notify, t: Translate) {
  const copyBusyRef = useRef(false);
  const exportBusyRef = useRef(false);

  const copyReport = useCallback(async () => {
    if (copyBusyRef.current) return;
    if (rows.length === 0) { notify(t('diagnostics.noRows'), 'error'); return; }
    copyBusyRef.current = true;
    try {
      const text = buildDiagnosticReportText(
        rows.map((row) => ({ label: row.label, value: row.value, advice: row.advice })),
        new Date().toISOString()
      );
      const ok = await copyText(text);
      notify(ok ? t('diagnostics.copied') : t('diagnostics.copyFailed'), ok ? 'success' : 'error');
    } finally {
      copyBusyRef.current = false;
    }
  }, [rows, notify, t]);

  const exportLogs = useCallback(async () => {
    if (exportBusyRef.current) return;
    exportBusyRef.current = true;
    try {
      const logs = await tauriBridge.readDiagnosticLogs();
      const files = logs?.files ?? [];
      const content = buildLogExportText(
        { appVersion: APP_VERSION, sourceRev: APP_SOURCE_REV, generatedAt: new Date().toISOString() },
        files,
        files.length === 0 ? [t('diagnostics.logsNone')] : []
      );
      const stamp = new Date().toISOString().replace(/[:.]/g, '-');
      await tauriBridge.saveFile(`sqli-diagnostics-${stamp}.log`, content, 'text/plain');
      notify(files.length > 0 ? t('diagnostics.logsExported') : t('diagnostics.logsEmptyExport'), 'success');
    } catch (e) {
      notify(`${t('diagnostics.exportFailed')}: ${redactDiagnosticLine(e instanceof Error ? e.message : String(e))}`, 'error');
    } finally {
      exportBusyRef.current = false;
    }
  }, [notify, t]);

  return { copyReport, exportLogs };
}

export function useDiagnosticsCenter() {
  const { t } = useTranslation();
  const translate = useCallback<Translate>((key, options) => String(t(key, options)), [t]);
  const [rows, setRows] = useState<CheckRow[]>([]);
  const [running, setRunning] = useState(false);
  const { feedback, notify, clear: clearFeedback } = useOperationFeedback();
  const runningRef = useRef(false);
  const seqRef = useRef(0);
  const { copyReport, exportLogs } = useDiagnosticsActions(rows, notify as Notify, translate);

  const runChecks = useCallback(async () => {
    if (runningRef.current) return;
    runningRef.current = true;
    const seq = ++seqRef.current;
    setRunning(true);
    try {
      const snapshot = await gatherSnapshot();
      if (seq === seqRef.current) setRows(buildDiagnosticRows(translate, snapshot));
    } catch (e) {
      if (seq === seqRef.current) notify(redactDiagnosticLine(e instanceof Error ? e.message : String(e)), 'error');
    } finally {
      runningRef.current = false;
      if (seq === seqRef.current) setRunning(false);
    }
  }, [translate, notify]);

  useEffect(() => { void runChecks(); }, [runChecks]);

  return {
    rows, running, feedback, clearFeedback,
    runChecks, copyReport, exportLogs,
  };
}
