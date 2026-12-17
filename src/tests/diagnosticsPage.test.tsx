import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import DiagnosticsPage from '../pages/DiagnosticsPage';
import type { CheckRow } from '../shared/diagnosticRows';

const state = {
  rows: [
    { key: 'version', label: '应用版本', status: 'ok', value: '界面 v1.4.2 · 壳 v1.4.2 · 引擎 v1.4.2' },
    { key: 'engine', label: '后台进程', status: 'error', value: '未响应', advice: '请重启引擎' },
  ] as CheckRow[],
  running: false,
  feedback: null as { message: string; severity: 'success' | 'error' | 'warning' | 'info' } | null,
  clearFeedback: vi.fn(),
  runChecks: vi.fn(),
  copyReport: vi.fn(),
  exportLogs: vi.fn(),
};

vi.mock('../hooks/useDiagnosticsCenter', () => ({
  useDiagnosticsCenter: () => state,
}));

describe('DiagnosticsPage', () => {
  it('渲染诊断项与三个操作按钮，并透传点击动作', () => {
    render(<DiagnosticsPage />);
    expect(screen.getByText('系统诊断中心')).toBeInTheDocument();
    expect(screen.getByTestId('diag-version')).toHaveTextContent('v1.4.2');
    expect(screen.getByTestId('diag-engine')).toHaveTextContent('请重启引擎');
    fireEvent.click(screen.getByRole('button', { name: /重新检测/ }));
    fireEvent.click(screen.getByRole('button', { name: /复制诊断信息/ }));
    fireEvent.click(screen.getByRole('button', { name: /导出日志/ }));
    expect(state.runChecks).toHaveBeenCalledTimes(1);
    expect(state.copyReport).toHaveBeenCalledTimes(1);
    expect(state.exportLogs).toHaveBeenCalledTimes(1);
  });

  it('检测中禁用重新检测与复制按钮', () => {
    state.running = true;
    render(<DiagnosticsPage />);
    expect(screen.getByRole('button', { name: /重新检测/ })).toBeDisabled();
    expect(screen.getByRole('button', { name: /复制诊断信息/ })).toBeDisabled();
    expect(screen.getByRole('button', { name: /导出日志/ })).toBeEnabled();
    state.running = false;
  });
});
