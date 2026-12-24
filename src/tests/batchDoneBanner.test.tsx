// [D411-UI] 批量扫描整批结束后的收口提示：只有整批结束才出现，点击回到向导看清单。
import { describe, expect, it, beforeEach } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import '../i18n';
import BatchDoneBanner from '../components/BatchDoneBanner';
import { useScanStore } from '../store/scanStore';
import { buildBatchItemsFromUrlList } from '../shared/scanBatch';

function seedBatch(statuses: Array<'completed' | 'pending' | 'failed'>, vulns: number[], running = false) {
  const { items } = buildBatchItemsFromUrlList(
    statuses.map((_, i) => `http://t.local/p${i}?id=1`).join('\n'),
  );
  useScanStore.setState({
    batchItems: items.map((it, i) => ({
      ...it,
      status: statuses[i],
      vulnCount: vulns[i] ?? 0,
    })),
    batchRunning: running,
    status: 'completed',
  });
}

describe('BatchDoneBanner', () => {
  beforeEach(() => {
    useScanStore.setState({ batchItems: [], batchRunning: false, status: 'pending' });
  });

  it('整批结束：显示 3/3 与累计漏洞数', () => {
    seedBatch(['completed', 'completed', 'completed'], [3, 3, 0]);
    render(<BatchDoneBanner />);
    expect(screen.getByText(/整批已结束 3\/3，累计 6 个漏洞/)).toBeTruthy();
  });

  it('仍有目标未结束时不出提示', () => {
    seedBatch(['completed', 'pending'], [3, 0]);
    const { container } = render(<BatchDoneBanner />);
    expect(container.firstChild).toBeNull();
  });

  it('整批运行中（batchRunning）不出提示', () => {
    seedBatch(['completed', 'completed'], [1, 2], true);
    const { container } = render(<BatchDoneBanner />);
    expect(container.firstChild).toBeNull();
  });

  it('回到向导（status=pending）后不再重复提示', () => {
    seedBatch(['completed'], [1]);
    useScanStore.setState({ status: 'pending' });
    const { container } = render(<BatchDoneBanner />);
    expect(container.firstChild).toBeNull();
  });

  it('点「查看清单」结束会话、回到向导', () => {
    seedBatch(['completed', 'failed'], [2, 0]);
    render(<BatchDoneBanner />);
    fireEvent.click(screen.getByRole('button', { name: '查看清单' }));
    expect(useScanStore.getState().status).toBe('pending');
    expect(useScanStore.getState().scanId).toBeNull();
  });
});