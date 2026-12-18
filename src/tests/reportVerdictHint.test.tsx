// ReportVerdictHint 回归（D399）：
//   真机验收时发现「// [D399] 标签改…」这行注释被写进了 JSX 子节点，直接渲染成页面文字。
//   类型检查与 ESLint（本仓未装 eslint-plugin-react，缺 jsx-no-comment-textnodes）都抓不到，
//   因此用组件测试把「只显示报告概览标题、不渲染任何注释残留」钉住。
import { describe, it, expect } from 'vitest';
import { render, screen } from '@testing-library/react';
import ReportVerdictHint from '../components/ReportVerdictHint';

describe('ReportVerdictHint', () => {
  it('标题显示「报告概览」而不是与页头重复的「检测报告」', () => {
    render(<ReportVerdictHint />);
    expect(screen.getByText('报告概览')).toBeTruthy();
  });

  it('不把源码注释渲染成正文', () => {
    const { container } = render(<ReportVerdictHint />);
    expect(container.textContent).not.toContain('//');
    expect(container.textContent).not.toContain('D399');
  });
});