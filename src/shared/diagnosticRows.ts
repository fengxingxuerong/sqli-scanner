// [D386] 系统诊断中心的行构建逻辑（与页面解耦，便于单测直接锁定每种状态的判读）。
import { APP_BUILD_TIME, APP_SOURCE_REV, APP_VERSION, formatBuildTime, formatTimestamp } from './appMeta';
import {
  checkHistoryShape, checkLocalConfig, checkVersions, diskLevel, formatBytes, parseWebView2Version,
  type DesktopDiagnostics, type DiagnosticLogs, type DiagnosticStatus,
} from './diagnostics';
import { redactDiagnosticLine } from './diagnosticRedaction';

export interface CheckRow {
  key: string;
  label: string;
  status: DiagnosticStatus;
  value: string;
  advice?: string;
}

export type Translate = (key: string, options?: Record<string, string | number>) => string;

export interface HealthPayload {
  status?: string;
  version?: string;
  versionSource?: string;
  ledger?: {
    entries?: number | null;
    queue?: { failed?: number; dropped?: number };
    integrity?: { badLines?: number; tornTail?: boolean; duplicateLines?: number; backupPresent?: boolean };
  };
}

export interface McpToolsPayload {
  schemaVersion?: string;
  tools?: unknown[];
}

export interface DiagnosticsSnapshot {
  isTauri: boolean;
  userAgent: string;
  desktop: DesktopDiagnostics | null;
  logs: DiagnosticLogs | null;
  health: { ok: true; data: HealthPayload } | { ok: false; error: string };
  mcp: { ok: true; data: McpToolsPayload } | { ok: false };
  history: { ok: true; records: unknown } | { ok: false };
  legacyHistoryRaw: string | null;
  configValues: { theme?: string | null; lang?: string | null; disclaimer?: string | null };
  storageAccessible: boolean;
}

function versionRow(t: Translate, snap: DiagnosticsSnapshot): CheckRow {
  const shell = snap.desktop?.appVersion ?? null;
  const engine = snap.health.ok ? (snap.health.data.version ?? null) : null;
  const versions = checkVersions(APP_VERSION, shell, engine);
  const shellRev = snap.desktop?.sourceRev ?? '';
  const revMismatch = Boolean(shellRev && APP_SOURCE_REV !== 'unknown' && shellRev !== 'unknown' && shellRev !== APP_SOURCE_REV);
  const buildParts = [
    APP_BUILD_TIME !== 'unknown' ? `${t('diagnostics.buildTime')} ${formatBuildTime(APP_BUILD_TIME)}` : '',
    `${t('diagnostics.sourceRev')} ${APP_SOURCE_REV}`,
  ].filter(Boolean);
  const ok = versions.ok && !revMismatch;
  return {
    key: 'version',
    label: t('diagnostics.rows.version'),
    status: ok ? 'ok' : 'error',
    value: `${versions.detail} · ${buildParts.join(' · ')}`,
    advice: ok ? undefined : t('diagnostics.versionMismatchAdvice'),
  };
}

function windowRow(t: Translate, snap: DiagnosticsSnapshot): CheckRow {
  const base = { key: 'window', label: t('diagnostics.rows.window') };
  if (!snap.isTauri) return { ...base, status: 'na', value: t('diagnostics.windowWeb') };
  if (!snap.desktop) {
    return { ...base, status: 'warn', value: t('diagnostics.shellDiagUnavailable'), advice: t('diagnostics.shellDiagUnavailableAdvice') };
  }
  const build = snap.desktop.exeBuildMs ? ` · ${t('diagnostics.shellBuildTime', { time: formatTimestamp(snap.desktop.exeBuildMs) })}` : '';
  return { ...base, status: 'ok', value: `${t('diagnostics.windowDesktop')}${build}` };
}

function engineRow(t: Translate, snap: DiagnosticsSnapshot): CheckRow {
  const base = { key: 'engine', label: t('diagnostics.rows.engine') };
  if (snap.health.ok) {
    const version = snap.health.data.version ?? '?';
    // [D402] 不再把 versionSource（如 env:ENGINE_VERSION）原样透给用户：这是构建内部标记，
    // 诊断页面向普通用户，「v1.4.2 (env:ENGINE_VERSION)」只会让人困惑（真机实测）。
    const shellError = snap.desktop?.engine?.error ? redactDiagnosticLine(snap.desktop.engine.error) : '';
    return {
      ...base,
      status: 'ok',
      value: `${t('diagnostics.engineUp')} · v${version}`,
      advice: shellError ? `${t('diagnostics.shellEngineError')}: ${shellError}` : undefined,
    };
  }
  return {
    ...base,
    status: 'error',
    value: `${t('diagnostics.engineDown')} · ${redactDiagnosticLine(snap.health.error)}`,
    // [D408] 浏览器模式没有桌面端的「重启引擎」顶部提示：不能叫用户去点一个不存在的按钮
    advice: snap.isTauri ? t('diagnostics.engineDownAdvice') : t('diagnostics.engineDownAdviceWeb'),
  };
}

function webviewRow(t: Translate, snap: DiagnosticsSnapshot): CheckRow {
  const base = { key: 'webview', label: t('diagnostics.rows.webview') };
  if (!snap.isTauri) return { ...base, status: 'na', value: t('diagnostics.webviewUnavailable') };
  const version = parseWebView2Version(snap.userAgent);
  if (version) return { ...base, status: 'ok', value: `WebView2 ${version}` };
  return { ...base, status: 'warn', value: t('diagnostics.webviewUnknown'), advice: t('diagnostics.webviewUnknownAdvice') };
}

function envRows(t: Translate, snap: DiagnosticsSnapshot): CheckRow[] {
  const rows: CheckRow[] = [];
  const dataBase = { key: 'dataDir', label: t('diagnostics.rows.dataDir') };
  const diskBase = { key: 'disk', label: t('diagnostics.rows.disk') };
  if (!snap.desktop) {
    rows.push({ ...dataBase, status: 'na', value: t('diagnostics.notDesktop') });
    rows.push({ ...diskBase, status: 'na', value: t('diagnostics.notDesktop') });
  } else {
    const scopeKey = snap.desktop.dataDir.scope === 'custom' ? 'diagnostics.scopeCustom'
      : snap.desktop.dataDir.scope === 'installDir' ? 'diagnostics.scopeInstallDir' : 'diagnostics.scopeUserData';
    const scope = t(scopeKey);
    rows.push(snap.desktop.dataDir.writable
      ? { ...dataBase, status: 'ok', value: `${t('diagnostics.dataDirWritable')} · ${scope}` }
      : { ...dataBase, status: 'error', value: t('diagnostics.dataDirReadonly'), advice: t('diagnostics.dataDirReadonlyAdvice') });
    const free = snap.desktop.dataDir.freeBytes;
    const level = diskLevel(free);
    if (level === 'na') {
      rows.push({ ...diskBase, status: 'na', value: t('diagnostics.diskUnknown') });
    } else {
      const total = snap.desktop.dataDir.totalBytes;
      const detail = t('diagnostics.diskFree', { free: formatBytes(free), total: total ? formatBytes(total) : '—' });
      if (level === 'ok') rows.push({ ...diskBase, status: 'ok', value: detail });
      else if (level === 'warn') rows.push({ ...diskBase, status: 'warn', value: `${detail} · ${t('diagnostics.diskLow')}` });
      else rows.push({ ...diskBase, status: 'error', value: `${detail} · ${t('diagnostics.diskCritical')}`, advice: t('diagnostics.diskCriticalAdvice') });
    }
  }
  const configBase = { key: 'config', label: t('diagnostics.rows.config') };
  if (!snap.storageAccessible) {
    rows.push({ ...configBase, status: 'error', value: t('diagnostics.configUnavailable'), advice: t('diagnostics.configUnavailableAdvice') });
  } else {
    const bad = checkLocalConfig(snap.configValues);
    rows.push(bad.length === 0
      ? { ...configBase, status: 'ok', value: t('diagnostics.configOk') }
      : { ...configBase, status: 'warn', value: t('diagnostics.configBad', { count: bad.length }), advice: t('diagnostics.configBadAdvice') });
  }
  return rows;
}

function historyRow(t: Translate, snap: DiagnosticsSnapshot): CheckRow {
  const base = { key: 'history', label: t('diagnostics.rows.history') };
  if (!snap.history.ok) {
    return { ...base, status: 'warn', value: t('diagnostics.historyUnavailable'), advice: t('diagnostics.historyUnavailableAdvice') };
  }
  const result = checkHistoryShape(snap.history.records, snap.legacyHistoryRaw);
  if (result.ok) return { ...base, status: 'ok', value: t('diagnostics.historyOk', { count: result.count }) };
  const bad = Math.max(result.bad, result.legacyBad ? 1 : 0);
  return { ...base, status: 'warn', value: t('diagnostics.historyBad', { count: result.count, bad }), advice: t('diagnostics.historyBadAdvice') };
}

function ledgerRow(t: Translate, snap: DiagnosticsSnapshot): CheckRow {
  const base = { key: 'ledger', label: t('diagnostics.rows.ledger') };
  if (!snap.health.ok) return { ...base, status: 'na', value: t('diagnostics.ledgerUnknown') };
  const ledger = snap.health.data.ledger;
  const integrity = ledger?.integrity;
  if (!ledger || (ledger.entries == null && !integrity)) {
    return { ...base, status: 'ok', value: t('diagnostics.ledgerEmpty') };
  }
  const bad = integrity?.badLines ?? 0;
  const torn = integrity?.tornTail === true;
  const dup = integrity?.duplicateLines ?? 0;
  const queueBad = (ledger.queue?.failed ?? 0) + (ledger.queue?.dropped ?? 0);
  const parts = [
    t('diagnostics.ledgerEntries', { count: ledger.entries ?? 0 }),
    `${t('diagnostics.ledgerBadLines')} ${bad}`,
  ];
  if (dup > 0) parts.push(`${t('diagnostics.ledgerDuplicate')} ${dup}`);
  if (torn) parts.push(t('diagnostics.ledgerTornTail'));
  if (integrity?.backupPresent) parts.push(t('diagnostics.ledgerBackup'));
  if (queueBad > 0) parts.push(`${t('diagnostics.ledgerQueueFailed')} ${queueBad}`);
  let status: DiagnosticStatus = 'ok';
  let advice: string | undefined;
  if (bad > 0 || torn || queueBad > 0) {
    status = 'error';
    advice = t('diagnostics.ledgerDamagedAdvice');
  } else if (dup > 0) {
    // [D408] 只有重复行（同一扫描被重复登记）不算损坏：列表按 scanId 自动去重，
    //   之前一律挂「警告」+「损坏行会被跳过、留备份恢复」，把正常去重说成了数据损坏。
    advice = t('diagnostics.ledgerDuplicateAdvice');
  }
  return { ...base, status, value: parts.join(' · '), advice };
}

function serviceRows(t: Translate, snap: DiagnosticsSnapshot): CheckRow[] {
  const mcpBase = { key: 'mcp', label: t('diagnostics.rows.mcp') };
  const mcp: CheckRow = snap.mcp.ok
    ? { ...mcpBase, status: 'ok', value: t('diagnostics.mcpConnected', { count: snap.mcp.data.tools?.length ?? 0 }) }
    : { ...mcpBase, status: 'warn', value: t('diagnostics.mcpUnavailable'), advice: t('diagnostics.mcpAdvice') };
  const logsBase = { key: 'logs', label: t('diagnostics.rows.logs') };
  let logs: CheckRow;
  if (!snap.isTauri) logs = { ...logsBase, status: 'na', value: t('diagnostics.notDesktop') };
  else if (!snap.logs || snap.logs.files.length === 0) {
    logs = { ...logsBase, status: 'warn', value: t('diagnostics.logsNone'), advice: t('diagnostics.logsNoneAdvice') };
  } else {
    logs = { ...logsBase, status: 'ok', value: t('diagnostics.logsFound', { count: snap.logs.files.length }) };
  }
  return [mcp, logs];
}

/** 把一次诊断快照转成可渲染的行列表（顺序与产品设计稿一致）。 */
export function buildDiagnosticRows(t: Translate, snap: DiagnosticsSnapshot): CheckRow[] {
  return [
    versionRow(t, snap),
    windowRow(t, snap),
    engineRow(t, snap),
    webviewRow(t, snap),
    ...envRows(t, snap),
    historyRow(t, snap),
    ledgerRow(t, snap),
    ...serviceRows(t, snap),
  ];
}
