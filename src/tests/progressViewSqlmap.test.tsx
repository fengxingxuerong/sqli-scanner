// D415 回归：sqlmap 命中不得显示「✓ 安全」/ 不得展示内置引擎空点位卡
import { describe, it, expect, beforeEach, vi } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import ProgressView from '../components/ProgressView';
import { useScanStore } from '../store/scanStore';
import type { ScanEvent } from '../shared/types';

vi.mock('../shared/tauriBridge', () => ({
  tauriBridge: { saveFile: vi.fn().mockResolvedValue(undefined), isTauri: false },
}));

const sqlmapEvents = [
  {
    type: 'scan_started', scanId: 'sq1', ts: '2026-12-19T18:37:49.129Z',
    payload: { scanId: 'sq1', engine: 'sqlmap', target: { url: 'http://127.0.0.1:8140/product?id=1' } },
  },
  {
    type: 'sqlmap_log', scanId: 'sq1', ts: '2026-12-19T18:37:50.367Z',
    payload: { level: 'error', text: '[!] legal disclaimer: ...' },
  },
  {
    type: 'sqlmap_vuln', scanId: 'sq1', ts: '2026-12-19T18:37:56.851Z',
    payload: { param: 'id', technique: 'boolean-based blind / error-based / time-based blind / UNION query', raw: 'id=1' },
  },
  {
    type: 'scan_completed', scanId: 'sq1', ts: '2026-12-19T18:37:56.985Z',
    payload: { scanId: 'sq1', engine: 'sqlmap', state: 'completed', vulnCount: 1, logCount: 1 },
  },
] as unknown as ScanEvent[];

beforeEach(() => {
  useScanStore.getState().reset();
});

describe('ProgressView · sqlmap 命中统计', () => {
  it('收到 sqlmap_vuln 事件后显示「1 !」而不是「✓ 安全」', () => {
    useScanStore.setState({ scanId: 'sq1', scanEngine: 'sqlmap', status: 'completed', events: sqlmapEvents });
    render(<ProgressView />);
    expect(screen.getByText('1 !')).toBeInTheDocument();
    expect(screen.queryByText('✓ 安全')).not.toBeInTheDocument();
  });

  it('sqlmap 会话隐藏「检测点 / 已测试」两张空卡', () => {
    useScanStore.setState({ scanId: 'sq1', scanEngine: 'sqlmap', status: 'completed', events: sqlmapEvents });
    render(<ProgressView />);
    expect(screen.queryByText('检测点')).not.toBeInTheDocument();
    expect(screen.queryByText('已测试')).not.toBeInTheDocument();
    expect(screen.getByText('漏洞')).toBeInTheDocument();
  });

  it('sqlmap 事件流默认收起原始日志，点按钮可展开；开始/完成事件为人话文案', () => {
    useScanStore.setState({ scanId: 'sq1', scanEngine: 'sqlmap', status: 'completed', events: sqlmapEvents });
    render(<ProgressView />);
    expect(screen.queryByText(/legal disclaimer/)).not.toBeInTheDocument();
    expect(screen.getByText(/开始扫描 · sqlmap/)).toBeInTheDocument();
    expect(screen.getByText(/扫描完成 · 命中 1 个注入点/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: '显示 sqlmap 原始日志（1）' }));
    expect(screen.getByText(/legal disclaimer/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: '收起 sqlmap 原始日志' }));
    expect(screen.queryByText(/legal disclaimer/)).not.toBeInTheDocument();
  });

  it('内置引擎行为不变：无命中且已完成时仍显示「✓ 安全」', () => {
    const builtinEvents = [
      { type: 'scan_started', scanId: 'b1', ts: '2026-12-19T18:37:49.000Z', payload: { engine: 'builtin' } },
      { type: 'scan_completed', scanId: 'b1', ts: '2026-12-19T18:37:50.000Z', payload: {} },
    ] as unknown as ScanEvent[];
    useScanStore.setState({ scanId: 'b1', scanEngine: 'builtin', status: 'completed', events: builtinEvents });
    render(<ProgressView />);
    expect(screen.getByText('✓ 安全')).toBeInTheDocument();
    expect(screen.getByText('检测点')).toBeInTheDocument();
  });
});