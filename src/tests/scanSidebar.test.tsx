// ScanSidebar 可折叠面板回归（D401）：
//   空闲态右栏原本比左侧向导高一大截，左侧下方空出约 300px 白；改手风琴后默认收起，
//   这里钉住「默认不渲染细节 / 展开可见 / 一次只开一块」，防止有人把默认态改回全展开。
import { describe, it, expect } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import ScanSidebar from '../components/ScanSidebar';
import { DEFAULT_SQLMAP_CONFIG } from '../shared/constants';

const expandButtons = () => screen.getAllByRole('button', { name: '展开详情' });

describe('ScanSidebar 可折叠面板', () => {
  it('默认收起：只留标题与一句话说明，不渲染细节条目', () => {
    render(<ScanSidebar />);
    expect(screen.getByText('授权与扫描边界')).toBeTruthy();
    expect(screen.getByText('CI 门禁退出码')).toBeTruthy();
    expect(screen.queryByText(/未填写 scope 时不启用额外授权白名单/)).toBeNull();
    expect(screen.queryByText('0 — 未发现高危漏洞')).toBeNull();
    expect(expandButtons()).toHaveLength(2);
  });

  it('展开后显示细节；再展开另一块时前一块自动收起（手风琴）', () => {
    render(<ScanSidebar />);
    fireEvent.click(expandButtons()[0]);
    expect(screen.getByText(/未填写 scope 时不启用额外授权白名单/)).toBeTruthy();
    expect(screen.queryByText('0 — 未发现高危漏洞')).toBeNull();

    fireEvent.click(expandButtons()[0]);
    expect(screen.queryByText(/未填写 scope 时不启用额外授权白名单/)).toBeNull();
    expect(screen.getByText('0 — 未发现高危漏洞')).toBeTruthy();
  });

  it('再次点击已展开的面板会收起', () => {
    render(<ScanSidebar />);
    fireEvent.click(expandButtons()[0]);
    fireEvent.click(screen.getByRole('button', { name: '收起详情' }));
    expect(screen.queryByText(/未填写 scope 时不启用额外授权白名单/)).toBeNull();
  });

  it('[D415] sqlmap 模式摘要展示实际生效的 level/risk/线程数，不再显示内置「标准扫描」', () => {
    const { container } = render(<ScanSidebar
      url="http://t/?id=1"
      engine="sqlmap"
      sqlmapConfig={{ ...DEFAULT_SQLMAP_CONFIG, level: 2, risk: 1, threads: 3 }}
    />);
    const text = container.textContent ?? '';
    expect(text).toContain('检测等级 level');
    expect(text).toContain('检测线程数');
    const rowText = (label: string) => screen.getByText(label).parentElement?.textContent ?? '';
    expect(rowText('检测等级 level')).toContain('2');
    expect(rowText('检测线程数')).toContain('3');
    expect(text).not.toContain('标准扫描');
  });
});
