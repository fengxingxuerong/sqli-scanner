import { describe, expect, it } from 'vitest';
import { buildDiagnosticRows, type DiagnosticsSnapshot, type Translate } from '../shared/diagnosticRows';
import { APP_VERSION } from '../shared/appMeta';

const t: Translate = (key) => key;

function baseSnapshot(overrides: Partial<DiagnosticsSnapshot> = {}): DiagnosticsSnapshot {
  return {
    isTauri: true,
    userAgent: 'Mozilla/5.0 Chrome/131 Edg/131.0.2903.86',
    desktop: {
      appVersion: APP_VERSION,
      sourceRev: 'unknown',
      exeBuildMs: Date.parse('2026-12-17T01:00:00.000Z'),
      dataDir: { scope: 'userData', writable: true, freeBytes: 5 * 1024 ** 3, totalBytes: 50 * 1024 ** 3 },
      engine: { port: 4567, tokenReady: true, error: null },
    },
    logs: { generatedMs: 1, files: [{ name: 'launcher.log', modifiedMs: 1, sizeBytes: 10, tail: '' }] },
    health: {
      ok: true,
      data: {
        status: 'up', version: APP_VERSION, versionSource: 'sea:package.json',
        ledger: { entries: 3, queue: { failed: 0, dropped: 0 }, integrity: { badLines: 0, tornTail: false, duplicateLines: 0, backupPresent: false } },
      },
    },
    mcp: { ok: true, data: { schemaVersion: '2026-12-02', tools: [{}, {}] } },
    history: { ok: true, records: [{ scanId: 'a' }, { scanId: 'b' }] },
    legacyHistoryRaw: null,
    configValues: { theme: 'dark', lang: 'zh', disclaimer: '1' },
    storageAccessible: true,
    ...overrides,
  };
}

function rowMap(snap: DiagnosticsSnapshot) {
  return Object.fromEntries(buildDiagnosticRows(t, snap).map((row) => [row.key, row]));
}

describe('diagnosticRows 行判读', () => {
  it('桌面正常快照：所有检查项为 ok，顺序固定', () => {
    const rows = buildDiagnosticRows(t, baseSnapshot());
    expect(rows.map((r) => r.key)).toEqual([
      'version', 'window', 'engine', 'webview', 'dataDir', 'disk', 'config', 'history', 'ledger', 'mcp', 'logs',
    ]);
    expect(rows.every((r) => r.status === 'ok')).toBe(true);
    expect(rows.find((r) => r.key === 'window')?.value).toContain('diagnostics.windowDesktop');
  });

  it('版本不一致 / 空闲磁盘偏低 / 台账损坏 / MCP 不可用会给出对应状态与建议', () => {
    const rows = rowMap(baseSnapshot({
      desktop: {
        appVersion: '1.4.1', sourceRev: 'unknown', exeBuildMs: null,
        dataDir: { scope: 'custom', writable: true, freeBytes: 500 * 1024 ** 2, totalBytes: 50 * 1024 ** 3 },
        engine: { port: 4567, tokenReady: true, error: null },
      },
      health: {
        ok: true,
        data: {
          status: 'up', version: APP_VERSION,
          ledger: { entries: 3, queue: { failed: 1, dropped: 0 }, integrity: { badLines: 2, tornTail: true, duplicateLines: 0, backupPresent: true } },
        },
      },
      mcp: { ok: false },
      logs: { generatedMs: 1, files: [] },
    }));
    expect(rows.version.status).toBe('error');
    expect(rows.version.advice).toBeTruthy();
    expect(rows.disk.status).toBe('warn');
    expect(rows.ledger.status).toBe('error');
    expect(rows.ledger.value).toContain('diagnostics.ledgerBackup');
    expect(rows.mcp.status).toBe('warn');
    expect(rows.logs.status).toBe('warn');
  });

  it('引擎不可用：后台进程 error、台账不适用，WebView2 仍按 UA 判断', () => {
    const rows = rowMap(baseSnapshot({
      health: { ok: false, error: 'connect ECONNREFUSED 127.0.0.1:4567' },
      mcp: { ok: false },
    }));
    expect(rows.engine.status).toBe('error');
    expect(rows.engine.value).toContain('ECONNREFUSED');
    expect(rows.ledger.status).toBe('na');
    expect(rows.webview.status).toBe('ok');
  });

  it('数据目录不可写 / 配置存储不可用 / 历史库不可用给出明确建议', () => {
    const rows = rowMap(baseSnapshot({
      desktop: {
        appVersion: APP_VERSION, sourceRev: 'unknown', exeBuildMs: null,
        dataDir: { scope: 'userData', writable: false, freeBytes: 100 * 1024 ** 2, totalBytes: 50 * 1024 ** 3 },
        engine: { port: null, tokenReady: false, error: null },
      },
      storageAccessible: false,
      history: { ok: false },
    }));
    expect(rows.dataDir.status).toBe('error');
    expect(rows.dataDir.advice).toBeTruthy();
    expect(rows.disk.status).toBe('error');
    expect(rows.config.status).toBe('error');
    expect(rows.history.status).toBe('warn');
  });

  it('浏览器模式：桌面专属项为不适用，不误报异常', () => {
    const rows = rowMap(baseSnapshot({ isTauri: false, desktop: null, logs: null }));
    expect(rows.window.status).toBe('na');
    expect(rows.webview.status).toBe('na');
    expect(rows.dataDir.status).toBe('na');
    expect(rows.logs.status).toBe('na');
    expect(rows.engine.status).toBe('ok');
  });

  it('[D408] 引擎不可用的建议区分模式：桌面端指向顶部「重启引擎」，浏览器模式不能叫用户点不存在的按钮', () => {
    const down = { health: { ok: false as const, error: 'Request failed with status code 502' }, mcp: { ok: false as const } };
    const desktop = rowMap(baseSnapshot(down)).engine;
    expect(desktop.advice).toBe('diagnostics.engineDownAdvice');
    const web = rowMap(baseSnapshot({ ...down, isTauri: false, desktop: null, logs: null })).engine;
    expect(web.status).toBe('error');
    expect(web.advice).toBe('diagnostics.engineDownAdviceWeb');
  });

  it('[D408] 台账只有重复行（同一扫描重复登记）不算损坏：状态正常并说明已自动去重', () => {
    const rows = rowMap(baseSnapshot({
      health: {
        ok: true,
        data: {
          status: 'up', version: APP_VERSION,
          ledger: { entries: 3, queue: { failed: 0, dropped: 0 }, integrity: { badLines: 0, tornTail: false, duplicateLines: 1, backupPresent: false } },
        },
      },
    }));
    expect(rows.ledger.status).toBe('ok');
    expect(rows.ledger.value).toContain('diagnostics.ledgerDuplicate');
    expect(rows.ledger.advice).toBe('diagnostics.ledgerDuplicateAdvice');
  });
});
