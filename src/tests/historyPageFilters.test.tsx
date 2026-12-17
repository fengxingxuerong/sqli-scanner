import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import HistoryPage from '../pages/HistoryPage';
import { useScanStore } from '../store/scanStore';
import type { HistoryRecord, ReportModel } from '../shared/types';

vi.mock('../hooks/useServerHistory', () => ({
  useServerHistory: () => ({ rows: [], loading: false, error: '' }),
}));

function makeRecord(scanId: string, target: string): HistoryRecord {
  const report = {
    scanId,
    target: { baseUrl: target },
    vulns: [],
    engine: 'builtin',
  } as unknown as ReportModel;
  return {
    schemaVersion: 1,
    scanId,
    target,
    riskLevel: 'Low',
    finishedAt: '2026-12-17T00:00:00.000Z',
    report,
  };
}

beforeEach(() => {
  localStorage.removeItem('sqli_scan_history_v1');
  useScanStore.setState({ history: [], report: null, status: 'pending' });
});

describe('HistoryPage 搜索 / 筛选 / 空态 / 删除确认', () => {
  beforeEach(() => {
    useScanStore.setState({
      history: [
        makeRecord('scan-alpha', 'http://shop.test/items?id=1'),
        makeRecord('scan-beta', 'http://blog.test/post?id=2'),
      ],
    });
  });

  it('按关键词过滤列表并显示筛选计数；清空关键词恢复全部', () => {
    render(<MemoryRouter><HistoryPage /></MemoryRouter>);
    expect(screen.getByText('http://shop.test/items?id=1')).toBeTruthy();
    expect(screen.getByText('http://blog.test/post?id=2')).toBeTruthy();

    const search = screen.getByLabelText('搜索历史记录');
    fireEvent.change(search, { target: { value: 'blog' } });
    expect(screen.queryByText('http://shop.test/items?id=1')).toBeNull();
    expect(screen.getByText('http://blog.test/post?id=2')).toBeTruthy();
    expect(screen.getByText('共 2 条记录，当前筛选匹配 1 条')).toBeTruthy();
    expect(screen.getByText('筛选结果：1 / 2 条')).toBeTruthy();

    fireEvent.change(search, { target: { value: '' } });
    expect(screen.getByText('http://shop.test/items?id=1')).toBeTruthy();
    expect(screen.queryByText(/筛选结果/)).toBeNull();
  });

  it('无匹配结果时显示筛选空态，并可通过「清除筛选」恢复列表', () => {
    render(<MemoryRouter><HistoryPage /></MemoryRouter>);
    fireEvent.change(screen.getByLabelText('搜索历史记录'), { target: { value: 'no-such-target' } });
    expect(screen.getByText('没有匹配的历史记录')).toBeTruthy();
    expect(screen.queryByText('http://shop.test/items?id=1')).toBeNull();

    // 工具栏与空态都提供「清除筛选」入口，点空态里的那个
    const clearButtons = screen.getAllByRole('button', { name: '清除筛选' });
    fireEvent.click(clearButtons[clearButtons.length - 1]);
    expect(screen.getByText('http://shop.test/items?id=1')).toBeTruthy();
    expect(screen.getByText('http://blog.test/post?id=2')).toBeTruthy();
  });

  it('删除需二次确认：取消保留记录，确认后才删除并给出反馈', () => {
    render(<MemoryRouter><HistoryPage /></MemoryRouter>);
    fireEvent.click(screen.getAllByLabelText('删除')[0]);
    const dialog = screen.getByRole('dialog');
    expect(within(dialog).getByText('删除本地历史记录')).toBeTruthy();
    fireEvent.click(within(dialog).getByRole('button', { name: '取消' }));
    expect(useScanStore.getState().history).toHaveLength(2);

    fireEvent.click(screen.getAllByLabelText('删除')[0]);
    fireEvent.click(screen.getByRole('button', { name: '确认删除' }));
    expect(useScanStore.getState().history.map((r) => r.scanId)).toEqual(['scan-beta']);
    expect(screen.getByText('已删除本地历史记录')).toBeTruthy();
  });
});
