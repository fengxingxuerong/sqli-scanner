// [D386] 系统诊断中心的纯逻辑（不碰 DOM / Tauri / 网络，便于单测锁定判据）。
import { redactDiagnosticText } from './diagnosticRedaction';

export type DiagnosticStatus = 'ok' | 'warn' | 'error' | 'na';

export interface DesktopDiagnostics {
  appVersion: string;
  sourceRev: string;
  exeBuildMs: number | null;
  dataDir: {
    scope: string;
    writable: boolean;
    freeBytes: number | null;
    totalBytes: number | null;
  };
  engine: {
    port: number | null;
    tokenReady: boolean;
    error: string | null;
  };
}

export interface DiagnosticLogs {
  generatedMs: number;
  files: Array<{
    name: string;
    modifiedMs: number | null;
    sizeBytes: number;
    tail: string;
  }>;
}

/** 从 WebView2 的 User-Agent 解析 Edge/WebView2 版本号（Edg/120.0.2210.91）。 */
export function parseWebView2Version(userAgent: string): string | null {
  const match = /(?:Edg|EdgA|Edge)\/([\d.]+)/i.exec(String(userAgent ?? ''));
  return match ? match[1] : null;
}

export function formatBytes(bytes: number | null | undefined): string {
  if (typeof bytes !== 'number' || !Number.isFinite(bytes) || bytes < 0) return '';
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let value = bytes / 1024;
  let i = 0;
  while (value >= 1024 && i < units.length - 1) {
    value /= 1024;
    i += 1;
  }
  return `${value >= 100 ? value.toFixed(0) : value.toFixed(1)} ${units[i]}`;
}

/** 磁盘剩余空间判级：≥1GB 充足；≥200MB 偏低；其余不足；未知不适用。 */
export function diskLevel(freeBytes: number | null | undefined): 'ok' | 'warn' | 'error' | 'na' {
  if (typeof freeBytes !== 'number' || !Number.isFinite(freeBytes) || freeBytes < 0) return 'na';
  if (freeBytes >= 1024 ** 3) return 'ok';
  if (freeBytes >= 200 * 1024 ** 2) return 'warn';
  return 'error';
}

/** 版本一致性：界面/壳/引擎三方版本必须一致（缺省的一方不参与比较）。 */
export function checkVersions(ui: string, shell: string | null, engine: string | null): {
  ok: boolean;
  detail: string;
} {
  const parts = [`界面 v${ui || 'unknown'}`];
  if (shell) parts.push(`壳 v${shell}`);
  else parts.push('壳 v—');
  if (engine) parts.push(`引擎 v${engine}`);
  else parts.push('引擎 v—');
  const known = [ui, shell, engine].filter((v): v is string => typeof v === 'string' && v.trim().length > 0);
  const ok = known.length > 0 && known.every((v) => v === known[0]);
  return { ok, detail: parts.join(' · ') };
}

/** 本地历史数据格式检查：IndexedDB 记录数组 + 旧版 localStorage 镜像。 */
export function checkHistoryShape(records: unknown, legacyRaw: string | null): {
  ok: boolean;
  count: number;
  bad: number;
  legacyBad: boolean;
} {
  const list = Array.isArray(records) ? records : [];
  let bad = 0;
  for (const row of list) {
    if (!row || typeof row !== 'object') { bad += 1; continue; }
    const scanId = (row as { scanId?: unknown }).scanId;
    if (typeof scanId !== 'string' || !scanId.trim()) bad += 1;
  }
  let legacyBad = false;
  if (typeof legacyRaw === 'string' && legacyRaw.trim()) {
    try {
      const parsed = JSON.parse(legacyRaw);
      if (!Array.isArray(parsed)) legacyBad = true;
    } catch {
      legacyBad = true;
    }
  }
  return { ok: bad === 0 && !legacyBad, count: list.length, bad, legacyBad };
}

/** 本地配置检查：主题/语言/声明值须在合法集合内；返回异常键名列表。 */
export function checkLocalConfig(values: {
  theme?: string | null;
  lang?: string | null;
  disclaimer?: string | null;
}): string[] {
  const bad: string[] = [];
  if (values.theme != null && !['light', 'system', 'dark'].includes(values.theme)) bad.push('theme');
  if (values.lang != null && !['zh', 'en'].includes(values.lang)) bad.push('lang');
  if (values.disclaimer != null && values.disclaimer !== '1') bad.push('disclaimer');
  return bad;
}

/** 生成可复制的诊断文本（已脱敏；任何调用方误传敏感串也会在出口被洗掉）。 */
export function buildDiagnosticReportText(
  entries: Array<{ label: string; value: string; advice?: string }>,
  generatedAt: string
): string {
  const lines = entries.map((e) => {
    const tail = e.advice ? ` | ${e.advice}` : '';
    return `${e.label}: ${e.value}${tail}`;
  });
  lines.push(`generatedAt: ${generatedAt}`);
  return redactDiagnosticText(lines.join('\n'));
}

/** 生成导出的日志文件内容（附诊断摘要头 + 日志尾部，整体脱敏）。 */
export function buildLogExportText(
  meta: { appVersion: string; sourceRev: string; generatedAt: string },
  files: Array<{ name: string; sizeBytes: number; tail: string }>,
  notes: string[] = []
): string {
  const head = [
    `SQL 注入检测工具 诊断日志`,
    `app: v${meta.appVersion} (${meta.sourceRev})`,
    `generatedAt: ${meta.generatedAt}`,
    ...notes,
  ];
  const sections = files.map((f) => `\n===== ${f.name} (${f.sizeBytes} bytes) =====\n${f.tail}`);
  return redactDiagnosticText(`${head.join('\n')}\n${sections.join('\n')}\n`);
}
