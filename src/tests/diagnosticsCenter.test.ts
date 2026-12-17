import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, renderHook, waitFor } from '@testing-library/react';
import { useDiagnosticsCenter } from '../hooks/useDiagnosticsCenter';
import apiClient from '../shared/apiClient';
import { tauriBridge } from '../shared/tauriBridge';
import { readHistoryIndex } from '../store/historyDatabase';

vi.mock('../shared/apiClient', () => ({ default: { get: vi.fn() } }));
vi.mock('../shared/tauriBridge', () => ({
  tauriBridge: {
    isTauri: true,
    getDesktopDiagnostics: vi.fn(),
    readDiagnosticLogs: vi.fn(),
    copyText: vi.fn(),
    saveFile: vi.fn(),
  },
}));
vi.mock('../store/historyDatabase', () => ({ readHistoryIndex: vi.fn() }));

const desktop = {
  appVersion: '1.4.2',
  sourceRev: 'abc123',
  exeBuildMs: 1000,
  dataDir: { scope: 'default', writable: true, freeBytes: 50 * 1024 ** 3, totalBytes: 100 * 1024 ** 3 },
  engine: { port: 4567, tokenReady: true, error: null },
};
const logs = {
  generatedMs: 1000,
  files: [{ name: 'launcher.log', modifiedMs: 1000, sizeBytes: 120, tail: 'line token=secret-value' }],
};
const health = {
  status: 'up',
  version: '1.4.2',
  versionSource: 'abc123',
  ledger: {
    entries: 3,
    queue: { failed: 0, dropped: 0 },
    integrity: { badLines: 0, tornTail: false, duplicateLines: 0, backupPresent: false },
  },
};
const mcp = { schemaVersion: '2026-12-02', tools: [{ name: 'desktop_status' }] };

function setDefaultMocks() {
  vi.mocked(tauriBridge.getDesktopDiagnostics).mockResolvedValue(desktop);
  vi.mocked(tauriBridge.readDiagnosticLogs).mockResolvedValue(logs);
  vi.mocked(tauriBridge.copyText).mockResolvedValue(true);
  vi.mocked(tauriBridge.saveFile).mockResolvedValue(undefined);
  vi.mocked(readHistoryIndex).mockResolvedValue([]);
  vi.mocked(apiClient.get).mockImplementation(async (url: string) => (url === '/health' ? health : mcp));
}

beforeEach(() => {
  vi.clearAllMocks();
  setDefaultMocks();
});

afterEach(() => {
  vi.restoreAllMocks();
  Reflect.deleteProperty(navigator, 'clipboard');
});

describe('useDiagnosticsCenter 采集/复制/导出', () => {
  it('挂载后自动采集 11 项诊断，复制报告成功并走剪贴板回退', async () => {
    const { result } = renderHook(() => useDiagnosticsCenter());
    await waitFor(() => expect(result.current.running).toBe(false));
    expect(result.current.rows).toHaveLength(11);
    expect(tauriBridge.getDesktopDiagnostics).toHaveBeenCalledTimes(1);
    expect(apiClient.get).toHaveBeenCalledWith('/health', { timeout: 4000 });
    expect(apiClient.get).toHaveBeenCalledWith('/mcp/tools', { timeout: 4000 });

    await act(async () => { await result.current.copyReport(); });
    expect(tauriBridge.copyText).toHaveBeenCalledTimes(1);
    expect(result.current.feedback?.severity).toBe('success');
    expect(result.current.feedback?.message).toContain('已复制');

    // Tauri 剪贴板失败时回退 navigator.clipboard
    vi.mocked(tauriBridge.copyText).mockResolvedValue(false);
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true });
    await act(async () => { await result.current.copyReport(); });
    expect(writeText).toHaveBeenCalledTimes(1);
    expect(result.current.feedback?.severity).toBe('success');

    // 回退也失败 → 明确失败反馈
    writeText.mockRejectedValue(new Error('denied'));
    await act(async () => { await result.current.copyReport(); });
    expect(result.current.feedback?.severity).toBe('error');
    expect(result.current.feedback?.message).toContain('复制失败');
  });

  it('复制/导出单飞守卫：进行中重复调用只执行一次', async () => {
    let releaseCopy: (value: boolean) => void = () => undefined;
    vi.mocked(tauriBridge.copyText).mockImplementation(() => new Promise<boolean>((resolve) => { releaseCopy = resolve; }));
    const { result } = renderHook(() => useDiagnosticsCenter());
    await waitFor(() => expect(result.current.rows).toHaveLength(11));

    const first = result.current.copyReport();
    const second = result.current.copyReport();
    expect(tauriBridge.copyText).toHaveBeenCalledTimes(1);
    await act(async () => { releaseCopy(true); await Promise.all([first, second]); });

    let releaseSave: () => void = () => undefined;
    vi.mocked(tauriBridge.saveFile).mockImplementation(() => new Promise<void>((resolve) => { releaseSave = resolve; }));
    const e1 = result.current.exportLogs();
    const e2 = result.current.exportLogs();
    await waitFor(() => expect(tauriBridge.saveFile).toHaveBeenCalledTimes(1));
    await act(async () => { releaseSave(); await Promise.all([e1, e2]); });
    expect(result.current.feedback?.severity).toBe('success');
    expect(tauriBridge.saveFile).toHaveBeenCalledTimes(1);
  });

  it('导出日志：有文件、无文件、失败（脱敏）三种分支', async () => {
    const { result } = renderHook(() => useDiagnosticsCenter());
    await waitFor(() => expect(result.current.rows).toHaveLength(11));

    await act(async () => { await result.current.exportLogs(); });
    expect(tauriBridge.saveFile).toHaveBeenCalledWith(
      expect.stringMatching(/^sqli-diagnostics-.*\.log$/),
      expect.stringContaining('launcher.log'),
      'text/plain',
    );
    expect(result.current.feedback?.severity).toBe('success');

    vi.mocked(tauriBridge.readDiagnosticLogs).mockResolvedValue({ generatedMs: 0, files: [] });
    await act(async () => { await result.current.exportLogs(); });
    expect(result.current.feedback?.severity).toBe('success');

    vi.mocked(tauriBridge.saveFile).mockRejectedValue(new Error('token=SECRET-123'));
    await act(async () => { await result.current.exportLogs(); });
    expect(result.current.feedback?.severity).toBe('error');
    expect(result.current.feedback?.message).not.toContain('SECRET-123');

    vi.mocked(tauriBridge.saveFile).mockRejectedValue('plain-failure');
    await act(async () => { await result.current.exportLogs(); });
    expect(result.current.feedback?.severity).toBe('error');
  });
});

describe('useDiagnosticsCenter 异常降级与单飞', () => {
  it('采集异常或部分接口失败时仍有明确反馈且不崩溃', async () => {
    // 全部快照采集抛错（含敏感值）→ 错误反馈脱敏
    vi.mocked(tauriBridge.getDesktopDiagnostics).mockRejectedValue(new Error('token=TOPSECRET'));
    const first = renderHook(() => useDiagnosticsCenter());
    await waitFor(() => expect(first.result.current.feedback?.severity).toBe('error'));
    expect(first.result.current.feedback?.message).not.toContain('TOPSECRET');
    expect(first.result.current.rows).toHaveLength(0);
    expect(first.result.current.running).toBe(false);
    first.unmount();

    // 空行时复制给出「请先检测」错误反馈，不调用剪贴板
    vi.mocked(tauriBridge.getDesktopDiagnostics).mockRejectedValue(new Error('again'));
    const empty = renderHook(() => useDiagnosticsCenter());
    await waitFor(() => expect(empty.result.current.feedback?.severity).toBe('error'));
    vi.mocked(tauriBridge.copyText).mockClear();
    await act(async () => { await empty.result.current.copyReport(); });
    expect(tauriBridge.copyText).not.toHaveBeenCalled();
    expect(empty.result.current.feedback?.severity).toBe('error');
    empty.unmount();

    // 健康接口/MCP/历史读取失败 + localStorage 不可写 → 单项降级，仍生成 11 行
    setDefaultMocks();
    vi.mocked(apiClient.get).mockRejectedValue(new Error('offline'));
    vi.mocked(readHistoryIndex).mockRejectedValue(new Error('idb broken'));
    vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => { throw new Error('blocked'); });
    const partial = renderHook(() => useDiagnosticsCenter());
    await waitFor(() => expect(partial.result.current.running).toBe(false));
    expect(partial.result.current.rows).toHaveLength(11);
    const joined = partial.result.current.rows.map((row) => `${row.status}:${row.value}`).join('|');
    expect(joined).toContain('本地配置存储不可用');
    expect(joined).toContain('本地历史库暂不可用');
    expect(joined).toContain('MCP 工具接口不可用');
    partial.unmount();
  });

  it('运行中重复触发 runChecks 被单飞守卫忽略', async () => {
    let release: (value: typeof desktop) => void = () => undefined;
    vi.mocked(tauriBridge.getDesktopDiagnostics).mockImplementation(
      () => new Promise<typeof desktop>((resolve) => { release = resolve; }),
    );
    const { result } = renderHook(() => useDiagnosticsCenter());
    expect(result.current.running).toBe(true);
    await act(async () => { await result.current.runChecks(); });
    expect(tauriBridge.getDesktopDiagnostics).toHaveBeenCalledTimes(1);
    await act(async () => { release(desktop); });
    await waitFor(() => expect(result.current.running).toBe(false));
    expect(result.current.rows).toHaveLength(11);
  });
});
