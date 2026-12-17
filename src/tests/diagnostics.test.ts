import { describe, expect, it } from 'vitest';
import {
  buildDiagnosticReportText, buildLogExportText, checkHistoryShape, checkLocalConfig, checkVersions,
  diskLevel, formatBytes, parseWebView2Version,
} from '../shared/diagnostics';

describe('diagnostics 纯逻辑', () => {
  it('parseWebView2Version 识别 WebView2/Edge UA', () => {
    expect(parseWebView2Version('Mozilla/5.0 Chrome/120 Safari/537.36 Edg/131.0.2903.86')).toBe('131.0.2903.86');
    expect(parseWebView2Version('Mozilla/5.0 Edg/131.0.2903.86 EdgA/1.0')).toBe('131.0.2903.86');
    expect(parseWebView2Version('Mozilla/5.0 Chrome/120')).toBeNull();
    expect(parseWebView2Version('')).toBeNull();
  });

  it('diskLevel 阈值：≥1GB 充足，≥200MB 偏低，其余不足，未知不适用', () => {
    expect(diskLevel(2 * 1024 ** 3)).toBe('ok');
    expect(diskLevel(1024 ** 3)).toBe('ok');
    expect(diskLevel(500 * 1024 ** 2)).toBe('warn');
    expect(diskLevel(200 * 1024 ** 2)).toBe('warn');
    expect(diskLevel(100 * 1024 ** 2)).toBe('error');
    expect(diskLevel(null)).toBe('na');
    expect(diskLevel(undefined)).toBe('na');
    expect(diskLevel(Number.NaN)).toBe('na');
  });

  it('formatBytes 可读单位', () => {
    expect(formatBytes(512)).toBe('512 B');
    expect(formatBytes(2048)).toBe('2.0 KB');
    expect(formatBytes(5 * 1024 ** 2)).toBe('5.0 MB');
    expect(formatBytes(2 * 1024 ** 3)).toBe('2.0 GB');
    expect(formatBytes(null)).toBe('');
  });

  it('checkVersions 三方一致才 ok，缺省方不参与比较', () => {
    expect(checkVersions('1.4.2', '1.4.2', '1.4.2')).toEqual({ ok: true, detail: '界面 v1.4.2 · 壳 v1.4.2 · 引擎 v1.4.2' });
    expect(checkVersions('1.4.2', null, '1.4.2').ok).toBe(true);
    expect(checkVersions('1.4.2', '1.4.1', '1.4.2').ok).toBe(false);
    expect(checkVersions('1.4.2', '1.4.2', '1.3.0').ok).toBe(false);
  });

  it('checkHistoryShape 校验记录与旧版 localStorage 镜像', () => {
    expect(checkHistoryShape([{ scanId: 'a' }, { scanId: 'b' }], null)).toEqual({ ok: true, count: 2, bad: 0, legacyBad: false });
    const bad = checkHistoryShape([{ scanId: 'a' }, { scanId: '' }, null], 'not-json');
    expect(bad.ok).toBe(false);
    expect(bad.bad).toBe(2);
    expect(bad.legacyBad).toBe(true);
    expect(checkHistoryShape([], '{"not":"array"}').legacyBad).toBe(true);
    expect(checkHistoryShape('not-array', '[]').ok).toBe(true);
  });

  it('checkLocalConfig 发现非法主题/语言/声明值', () => {
    expect(checkLocalConfig({ theme: 'dark', lang: 'zh', disclaimer: '1' })).toEqual([]);
    expect(checkLocalConfig({ theme: null, lang: null, disclaimer: null })).toEqual([]);
    expect(checkLocalConfig({ theme: 'blue', lang: 'fr', disclaimer: '0' })).toEqual(['theme', 'lang', 'disclaimer']);
  });

  it('buildDiagnosticReportText 出口再次脱敏', () => {
    const text = buildDiagnosticReportText(
      [{ label: 'engine', value: 'Authorization: Bearer leakme', advice: 'token=abc' }],
      '2026-12-17T00:00:00.000Z'
    );
    expect(text).toContain('generatedAt: 2026-12-17T00:00:00.000Z');
    expect(text).not.toContain('leakme');
    expect(text).not.toContain('abc');
  });

  it('buildLogExportText 对日志尾部与附注整体脱敏', () => {
    const text = buildLogExportText(
      { appVersion: '1.4.2', sourceRev: 'e00eae1f', generatedAt: '2026-12-17T00:00:00.000Z' },
      [{ name: 'launcher.log', sizeBytes: 120, tail: 'ERROR password=hunter2 at C:\\Users\\bob\\x' }],
      ['note']
    );
    expect(text).toContain('app: v1.4.2 (e00eae1f)');
    expect(text).toContain('launcher.log');
    expect(text).not.toContain('hunter2');
    expect(text).not.toContain('bob');
  });
});
