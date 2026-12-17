import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import ReportExport from '../components/ReportExport';
import { useScanStore } from '../store/scanStore';

const { exportReportMock } = vi.hoisted(() => ({ exportReportMock: vi.fn() }));

vi.mock('../hooks/useScan', () => ({
  useScan: () => ({ exportReport: exportReportMock }),
}));
vi.mock('../shared/tauriBridge', () => ({
  tauriBridge: { saveFile: vi.fn() },
}));
vi.mock('../shared/apiClient', () => ({
  API_BASE: 'http://test/api',
  getApiBase: () => 'http://test/api',
  apiClient: { get: vi.fn(), post: vi.fn(), report: { ai: vi.fn() } },
}));

beforeEach(() => {
  vi.clearAllMocks();
  useScanStore.setState({ scanId: 's-guard', report: null, events: [] });
  vi.spyOn(console, 'error').mockImplementation(() => undefined);
});

describe('ReportExport 防重复点击', () => {
  it('导出进行中禁用其它导出按钮，快速连点只触发一次 exportReport', async () => {
    let resolveExport: () => void = () => undefined;
    exportReportMock.mockImplementation(() => new Promise<void>((resolve) => { resolveExport = resolve; }));
    render(<ReportExport />);

    const jsonBtn = screen.getByRole('button', { name: 'JSON' });
    const htmlBtn = screen.getByRole('button', { name: 'HTML' });
    fireEvent.click(jsonBtn);
    expect(exportReportMock).toHaveBeenCalledTimes(1);
    expect(exportReportMock).toHaveBeenCalledWith('s-guard', 'json');
    expect((htmlBtn as HTMLButtonElement).disabled).toBe(true);
    fireEvent.click(htmlBtn);
    fireEvent.click(jsonBtn);
    expect(exportReportMock).toHaveBeenCalledTimes(1);

    resolveExport();
    await waitFor(() => expect((screen.getByRole('button', { name: 'HTML' }) as HTMLButtonElement).disabled).toBe(false));
    fireEvent.click(screen.getByRole('button', { name: 'HTML' }));
    expect(exportReportMock).toHaveBeenCalledTimes(2);
    expect(exportReportMock).toHaveBeenLastCalledWith('s-guard', 'html');
  });
});
