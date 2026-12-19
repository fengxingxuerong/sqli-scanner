// AiReportSection 行内说明回归（D401）：
//   AI 那一行原本右半边全空，用户也不知道点「AI 分析」会得到什么；
//   这里钉住右侧流水线说明存在，且按钮可访问名仍是「AI 分析」（导出测试按该名字取按钮）。
import { describe, it, expect, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import AiReportSection from '../components/AiReportSection';

vi.mock('../shared/apiClient', () => ({
  API_BASE: 'http://test/api',
  getApiBase: () => 'http://test/api',
  apiClient: { report: { ai: vi.fn() } },
}));

describe('AiReportSection', () => {
  it('标题行右侧给出固定三审流水线说明', () => {
    render(<AiReportSection scanId="s1" />);
    expect(screen.getByText('固定三审流水线：分析 → 撰写 → 复核，结论需人工确认')).toBeTruthy();
  });

  it('按钮可访问名保持「AI 分析」，无 scanId 时禁用', () => {
    const { rerender } = render(<AiReportSection scanId="s1" />);
    expect((screen.getByRole('button', { name: 'AI 分析' }) as HTMLButtonElement).disabled).toBe(false);
    rerender(<AiReportSection scanId={null} />);
    expect((screen.getByRole('button', { name: 'AI 分析' }) as HTMLButtonElement).disabled).toBe(true);
  });
});
