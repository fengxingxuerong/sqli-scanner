// progressUtils -- ProgressView extracted constants, types and helper functions

import { tauriBridge } from '../../shared/tauriBridge';
import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import CheckCircleIcon from '@mui/icons-material/CheckCircle';
import ErrorIcon from '@mui/icons-material/Error';
import InfoIcon from '@mui/icons-material/Info';
import WarningIcon from '@mui/icons-material/Warning';
import BugReportIcon from '@mui/icons-material/BugReport';
import SecurityIcon from '@mui/icons-material/Security';
import GppBadIcon from '@mui/icons-material/GppBad';
import HourglassBottomIcon from '@mui/icons-material/HourglassBottom';
import type { ScanStatus, ScanEvent, ScanValidity } from '../../shared/types';

export const STATUS_COLOR: Record<ScanStatus, 'default' | 'info' | 'success' | 'warning' | 'error'> = {
  pending: 'default', running: 'info', paused: 'warning', completed: 'success', stopped: 'warning', error: 'error',
};

// 事件类型 -> 图标 + 颜色
// [P1-FIX] 修正事件样式表：删除不存在于 EventType 的幽灵 key（detection_not_found），
// 补齐 extraction_progress / scan_stopped / scan_paused / scan_resumed（此前静默走灰色默认，
// 暂停/停止在时间线上无视觉区分）。
// [D393] 事件/日志配色统一走 CSS 变量（--cy-*，见 cyber.css）：旧实现写死 Material 旧色板
// （#1565c0 / #2e7d32 / #374151 ...），在暗色终端底 #0b0d13 上对比度只有 2~3:1，时间线文字发黑看不清；
// 变量在暗/浅两套主题下都按 AA 选取，且随 data-theme 自动切换。
const EVENT_STYLE: Record<string, { icon: ReactNode; color: string }> = {
  scan_started: { icon: <InfoIcon fontSize="small" />, color: 'var(--cy-cyan)' },
  scan_phase: { icon: <InfoIcon fontSize="small" />, color: 'var(--cy-cyan)' },
  http_request: { icon: <InfoIcon fontSize="small" />, color: 'var(--cy-text-dim)' },
  point_discovered: { icon: <BugReportIcon fontSize="small" />, color: 'var(--cy-violet)' },
  point_stage: { icon: <HourglassBottomIcon fontSize="small" />, color: 'var(--cy-cyan)' },
  point_testing: { icon: <SecurityIcon fontSize="small" />, color: 'var(--cy-amber)' },
  detection_found: { icon: <CheckCircleIcon fontSize="small" />, color: 'var(--cy-lime)' },
  first_finding: { icon: <CheckCircleIcon fontSize="small" />, color: 'var(--cy-lime)' }, // [2026-12-24] 首个命中即时提示（计数仍只认 detection_found）
  extraction_progress: { icon: <BugReportIcon fontSize="small" />, color: 'var(--cy-violet)' },
  point_skipped: { icon: <WarningIcon fontSize="small" />, color: 'var(--cy-amber)' },
  scan_completed: { icon: <CheckCircleIcon fontSize="small" />, color: 'var(--cy-lime)' },
  scan_stopped: { icon: <WarningIcon fontSize="small" />, color: 'var(--cy-amber)' },
  scan_paused: { icon: <WarningIcon fontSize="small" />, color: 'var(--cy-amber)' },
  scan_resumed: { icon: <InfoIcon fontSize="small" />, color: 'var(--cy-cyan)' },
  scan_error: { icon: <ErrorIcon fontSize="small" />, color: 'var(--cy-magenta)' },
  waf_detected: { icon: <WarningIcon fontSize="small" />, color: 'var(--cy-magenta)' },
  // [P0-FIX 2026-09-09] 结论可信度守卫事件：扫描中实时看到「已被封/目标挂了/会话失效」
  scan_validity: { icon: <WarningIcon fontSize="small" />, color: 'var(--cy-amber)' },
  scan_validity_abort: { icon: <GppBadIcon fontSize="small" />, color: 'var(--cy-magenta)' },
  waf_block_policy: { icon: <HourglassBottomIcon fontSize="small" />, color: 'var(--cy-amber)' },
  sqlmap_log: { icon: <InfoIcon fontSize="small" />, color: 'var(--cy-text-dim)' },
  sqlmap_vuln: { icon: <CheckCircleIcon fontSize="small" />, color: 'var(--cy-lime)' },
};

export function getEventStyle(type: string) {
  return EVENT_STYLE[type] || { icon: <InfoIcon fontSize="small" />, color: 'var(--cy-text-dim)' };
}

// sqlmap 日志颜色（同走 CSS 变量，随主题自适应）
const LOG_COLOR: Record<string, string> = {
  success: 'var(--cy-lime)', error: 'var(--cy-magenta)', info: 'var(--cy-cyan)',
  warn: 'var(--cy-amber)', debug: 'var(--cy-text-dim)', output: 'var(--cy-text)',
};

type TFunc = ReturnType<typeof useTranslation>['t'];

// [D381] 注入点阶段/检测事件的渲染在 pointActivityUtils.tsx（避免本函数越过守卫基线）

// 可信度状态 → 中文短标签（与 ValidityBanner 同一组 i18n 键，防漂移）
// ⚠ 键类型钉成 ScanValidity['status'] 而不是 string：本表下方对未知状态 **回退显示「可信度正常」**，
//   后端新增状态若忘了在这里登记，界面上就会出现一条"被目标判非法的扫描显示成正常"——
//   钉成完整联合类型后，漏登记在 `npm run typecheck` 就红，而不是等到人盯界面。
type ValidityStatus = ScanValidity['status'];
const VALIDITY_STATUS_KEY: Record<ValidityStatus, string> = {
  ok: 'report.validity.status.ok',
  blocked: 'report.validity.status.blocked',
  unreachable: 'report.validity.status.unreachable',
  session_expired: 'report.validity.status.session_expired',
  target_error: 'report.validity.status.target_error',
  // [D32] 与 ValidityBanner 同一组键；漏一条就会在时间线里显示成 "ok"（fallback 到 ok 是
  // 本表 `|| 'report.validity.status.ok'` 的既有行为）—— 把「签名被拒」显示成「正常」，
  // 正是这条判据要防的那件事。漏登记的形态已由 TS2741 实测抓到（本行删掉后 typecheck 即红）。
  transform_rejected: 'report.validity.status.transform_rejected',
  // [D380] --abort-code 命中中止（与 ValidityBanner 同表）
  aborted: 'report.validity.status.aborted',
};

// scan_validity / scan_validity_abort 共用渲染：状态标签 + 实测原因（+ 中止时的未完成点数）
function renderValidity(p: ScanValidity & { scanId?: string }, t: TFunc, aborted: boolean) {
  const label = t(VALIDITY_STATUS_KEY[p.status] || 'report.validity.status.ok');
  return (
    <span>
      <b>{aborted ? t('progress.scanValidityAbort') : t('progress.scanValidity')}</b>
      {' · '}{label}
      {p.reason ? `：${p.reason}` : ''}
      {aborted && p.inconclusivePoints?.length
        ? ` · ${t('progress.validityInconclusivePoints', { count: p.inconclusivePoints.length })}`
        : ''}
    </span>
  );
}

/** scan_started / scan_completed / sqlmap_log / sqlmap_vuln 的专用渲染（拆出以控主函数复杂度） */
function renderSqlmapEvent(e: ScanEvent, t: TFunc): ReactNode | null {
  if (e.type === 'scan_started') {
    const p = e.payload as { engine?: string; target?: { url?: string } };
    const engine = p.engine === 'sqlmap' ? 'sqlmap' : t('scan.engineBuiltin');
    return <span>{t('progress.scanStartedLine', { engine, target: p.target?.url || '-' })}</span>;
  }
  if (e.type === 'scan_completed') {
    const p = e.payload as { vulnCount?: number };
    return <span>{t('progress.scanCompletedLine', { count: p.vulnCount ?? 0 })}</span>;
  }
  if (e.type === 'sqlmap_log') {
    const p = e.payload as { level?: string; text?: string };
    const color = LOG_COLOR[p.level ?? 'output'] || 'var(--cy-text)';
    return (
      <span style={{ color, fontFamily: 'monospace', fontSize: 12, whiteSpace: 'pre-wrap' }}>
        {p.text}
      </span>
    );
  }
  if (e.type === 'sqlmap_vuln') {
    const v = e.payload as { param?: string; location?: string | null; technique?: string };
    // [D421] 位置词（GET/POST/COOKIE…）放在参数名后；单独 span 不污染参数名自身的文本节点
    const loc = v.location ? <span>（{v.location}）</span> : null;
    return <span>{t('progress.vulnFoundPrefix')}<b>{v.param}</b>{loc}{t('progress.vulnFoundSep')}<b>{v.technique}</b></span>;
  }
  return null;
}

export function renderSecondary(e: ScanEvent, t: TFunc) {
  const sqlmapRendered = renderSqlmapEvent(e, t);
  if (sqlmapRendered !== null) return sqlmapRendered;
  if (e.type === 'http_request') {
    const p = e.payload as { method?: string; url?: string; status?: number; ms?: number };
    return (
      <span style={{ color: 'var(--cy-text-dim)', fontFamily: '"JetBrains Mono", monospace', fontSize: 12 }}>
        {p.method} {p.url} → {p.status}{p.ms != null ? ` (${p.ms}ms)` : ''}
      </span>
    );
  }
  if (e.type === 'waf_detected') {
    const p = e.payload as { vendors?: { vendor: string }[] };
    const vendors = p.vendors?.map((v) => v.vendor).join(t('progress.vendorSep')) || t('progress.unknown');
    return <span>{t('progress.wafDetected', { vendors })}</span>;
  }
  if (e.type === 'point_discovered') {
    const p = e.payload as { points?: unknown[] };
    return <span>{t('progress.pointsDiscovered', { count: p.points?.length || 0 })}</span>;
  }
  // [P0-FIX 2026-09-09] 可信度守卫：扫描中实时提示「已被封/目标挂了/会话失效」
  if (e.type === 'scan_validity') {
    return renderValidity(e.payload as ScanValidity, t, false);
  }
  if (e.type === 'scan_validity_abort') {
    return renderValidity(e.payload as ScanValidity & { scanId?: string }, t, true);
  }
  // WAF 拦截策略变更（action/退避/推荐 tamper 链，仅提示不自动套用）
  if (e.type === 'waf_block_policy') {
    const p = e.payload as { action?: string; backoffMs?: number | null; tamperHint?: string[]; reason?: string };
    return (
      <span>
        {t('progress.wafBlockPolicy', { action: p.action ?? '-' })}
        {p.backoffMs != null ? ` · ${t('progress.wafBlockBackoff', { ms: p.backoffMs })}` : ''}
        {p.tamperHint?.length ? ` · ${p.tamperHint.join(' → ')}` : ''}
        {p.reason ? `：${p.reason}` : ''}
      </span>
    );
  }
  // 注入点跳过：既有事件新增可选 note（预筛/输入校验/静态），展示原因供审计
  if (e.type === 'point_skipped') {
    const p = e.payload as { pointId?: string; reason?: string; note?: string };
    return (
      <span>
        {t('progress.pointSkipped', { pointId: p.pointId ?? '-', reason: p.reason ?? '-' })}
        {p.note ? `：${p.note}` : ''}
      </span>
    );
  }
  return typeof e.payload === 'object' ? JSON.stringify(e.payload) : String(e.payload);
}

export function formatEvents(events: ScanEvent[]): string {
  return events
    .map((e) => {
      const payload = typeof e.payload === 'object' && e.payload !== null
        ? JSON.stringify(e.payload) : String(e.payload ?? '');
      return `[${e.type}] ${e.ts} ${payload}`;
    })
    .join('\n');
}

// 阶段耗时分析
export interface StageTiming {
  label: string;
  seconds: number;
  color: string;
}

export function secondsBetween(a: string, b: string): number {
  const ta = new Date(a).getTime();
  const tb = new Date(b).getTime();
  if (Number.isNaN(ta) || Number.isNaN(tb)) return 0;
  return Math.max(0, (tb - ta) / 1000);
}

// [2026-12-24] 首个命中耗时（完成卡与阶段条共用；非法/缺失返回空串）
export function formatFirstHitSeconds(events: ScanEvent[]): string {
  const e = events.find((x) => x.type === 'first_finding');
  const ms = Number((e?.payload as { elapsedMs?: number } | undefined)?.elapsedMs);
  if (!Number.isFinite(ms) || ms < 0) return '';
  if (ms < 1000) return '< 1s';
  if (ms < 60000) return `${(ms / 1000).toFixed(1)}s`;
  const min = Math.floor(ms / 60000);
  return `${min}m ${Math.round((ms % 60000) / 1000)}s`;
}

export function computeStageTimings(events: ScanEvent[]): StageTiming[] {
  if (events.length < 2) return [];
  const stages: StageTiming[] = [];
  const firstPt = events.find((e) => e.type === 'point_testing');
  const lastDf = [...events].reverse().find((e) => e.type === 'detection_found');
  if (firstPt && lastDf) {
    const d = secondsBetween(firstPt.ts, lastDf.ts);
    if (d > 0) stages.push({ label: 'progress.stageDetect', seconds: d, color: '#ed6c02' });
  }
  const firstEp = events.find((e) => e.type === 'extraction_progress');
  const lastEp = [...events].reverse().find((e) => e.type === 'extraction_progress');
  if (firstEp && lastEp) {
    const d = secondsBetween(firstEp.ts, lastEp.ts);
    if (d > 0) stages.push({ label: 'progress.stageExtract', seconds: d, color: '#7c3aed' });
  }
  const total = secondsBetween(events[0].ts, events[events.length - 1].ts);
  if (total > 0) stages.push({ label: 'progress.stageTotal', seconds: total, color: '#1565c0' });
  return stages;
}

// 事件类型计数徽章
export interface BadgeItem {
  label: string;
  count: number;
  color: string;
}

export function computeBadges(events: ScanEvent[]): BadgeItem[] {
  const countOf = (type: string) => events.filter((e) => e.type === type).length;
  const badges: BadgeItem[] = [
    { label: 'progress.badgeDiscovered', count: countOf('point_discovered'), color: EVENT_STYLE.point_discovered.color },
    { label: 'progress.badgeTested', count: countOf('point_testing'), color: EVENT_STYLE.point_testing.color },
    { label: 'progress.badgeHits', count: countOf('detection_found') + countOf('sqlmap_vuln'), color: EVENT_STYLE.detection_found.color },
    { label: 'progress.badgeErrors', count: countOf('scan_error'), color: EVENT_STYLE.scan_error.color },
  ];
  return badges.filter((b) => b.count > 0);
}

export async function copyText(text: string): Promise<void> {
  // [D386-FIX] WebView2 下 Clipboard API 存在但可能被拒（无权限/非安全上下文）⇒ 旧实现
  // 直接 await 抛错，ProgressView 静默吞掉：用户点「复制日志」完全没反应。
  // 桌面端优先走 Rust/Win32 命令（实测可靠），再依次尝试 Clipboard API 与 execCommand。
  if (typeof tauriBridge.copyText === 'function' && (await tauriBridge.copyText(text))) return;
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return;
    }
  } catch {
    /* 权限/上下文拒绝：走下面的回退通道 */
  }
  const ta = document.createElement('textarea');
  ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0';
  document.body.appendChild(ta); ta.select();
  const ok = document.execCommand('copy');
  document.body.removeChild(ta);
  if (!ok) throw new Error('copy failed');
}
