// [D403] 顶栏「扫描中」呼吸灯：批量队列在跑时不能因为两条扫描交接而熄灭。
import { describe, it, expect, beforeEach } from 'vitest';
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import TopNav from '../components/TopNav';
import { useScanStore } from '../store/scanStore';

function renderNav() {
  return render(<MemoryRouter initialEntries={['/history']}><TopNav /></MemoryRouter>);
}

beforeEach(() => {
  useScanStore.setState({ status: 'pending', batchRunning: false });
});

describe('TopNav 扫描中呼吸灯', () => {
  it('空闲时不亮', () => {
    renderNav();
    expect(screen.queryByText('扫描中')).toBeNull();
  });

  it('单条扫描在跑时亮', () => {
    useScanStore.setState({ status: 'running' });
    renderNav();
    expect(screen.getByText('扫描中')).toBeTruthy();
  });

  it('批量队列在跑、当前扫描已收尾（下一条还没开始）时仍亮', () => {
    useScanStore.setState({ status: 'completed', batchRunning: true });
    renderNav();
    expect(screen.getByText('扫描中')).toBeTruthy();
  });
});
