// HomePage 首页补测（原覆盖 75%）：
//   ① 空历史：引导三步卡片 + 空态文案
//   ② 有历史：统计卡数值（总扫描/漏洞数/高危/目标去重）与最近记录渲染（sqlmap 徽标 + 风险 Chip）
//   ③ 点击记录回溯报告（navigate /report/:id）
//   ④ formatTime 容错：非法时间不崩溃
// [D408] 首页数据源与历史页统一为「服务端台账 ∪ 本地历史」：
//   ⑤ 服务端清单驱动统计卡与最近记录（本机历史为空时也能看到）
//   ⑥ 首次加载中显示读取态，不闪「还没有扫描记录」
//   ⑦ 服务端失败且本机无记录：空态下补降级说明
//   ⑧ inconclusive 行不编风险等级：显示「风险未知」+「结论不可信」
import { describe, it, expect, beforeEach, vi } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { MemoryRouter, Routes, Route } from 'react-router-dom';

const hookState = vi.hoisted(() => ({
  rows: [] as Array<Record<string, unknown>>,
  loading: false,
  error: '',
}));

vi.mock('../hooks/useServerHistory', () => ({
  useServerHistory: () => hookState,
}));

import HomePage from '../pages/HomePage';
import { useScanStore } from '../store/scanStore';
import type { HistoryRecord } from '../shared/types';

function makeRecord(overrides: Partial<HistoryRecord> = {}): HistoryRecord {
  return {
    schemaVersion: 1,
    scanId: 'r1',
    target: 'http://t/a.php?id=1',
    riskLevel: 'Low',
    finishedAt: '2026-08-31T10:00:00Z',
    report: { engine: 'builtin', riskLevel: 'Low', vulns: [], target: { baseUrl: 'http://t/a.php?id=1' } } as any,
    ...overrides,
  };
}

function makeServerRow(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    scanId: 'srv-1',
    target: 'http://srv/a?id=1',
    method: 'GET',
    startedAt: null,
    finishedAt: '2026-12-18T19:00:00.000Z',
    points: 1,
    vulns: 2,
    riskLevel: 'High',
    dbms: 'MySQL',
    verdict: 'vulnerability_detected',
    source: 'ledger',
    ...overrides,
  };
}

function renderHome() {
  return render(
    <MemoryRouter initialEntries={['/']}>
      <Routes>
        <Route path="/" element={<HomePage />} />
        <Route path="/scan" element={<div>SCAN_PROBE</div>} />
        <Route path="/report/:id" element={<div>REPORT_PROBE</div>} />
      </Routes>
    </MemoryRouter>
  );
}

/** 取统计卡的数值文本（CyberStat：大号数字与标签在同一个 Stack 里） */
function statText(label: string): string {
  return screen.getByText(label).parentElement?.textContent ?? '';
}

beforeEach(() => {
  localStorage.removeItem('sqli_scan_history_v1');
  useScanStore.setState({ history: [] });
  hookState.rows = [];
  hookState.loading = false;
  hookState.error = '';
});

describe('HomePage · 空历史', () => {
  it('显示空态文案与三步引导', () => {
    renderHome();
    expect(screen.getByText(/还没有扫描记录/)).toBeTruthy();
    expect(screen.getByText('输入目标 URL')).toBeTruthy();
    expect(screen.getByText('一键开始检测')).toBeTruthy();
    expect(screen.getByText('查看检测报告')).toBeTruthy();
  });
});

describe('HomePage · 统计与最近记录', () => {
  it('统计卡数值：总扫描/漏洞数/高危/去重目标', () => {
    useScanStore.setState({
      history: [
        makeRecord({
          scanId: 'r1',
          riskLevel: 'High',
          report: { engine: 'sqlmap', riskLevel: 'High', vulns: [{}, {}, {}], target: { baseUrl: 'http://a/' } } as any,
        }),
        makeRecord({ scanId: 'r2', target: 'http://b/', report: { engine: 'builtin', riskLevel: 'Low', vulns: [{}, {}], target: { baseUrl: 'http://b/' } } as any }),
        makeRecord({ scanId: 'r3', target: 'http://b/', report: { engine: 'builtin', riskLevel: 'Low', vulns: [], target: { baseUrl: 'http://b/' } } as any }),
      ],
    });
    renderHome();
    // 统计标签存在（数值渲染于同一卡片）
    expect(statText('总扫描次数')).toContain('3');
    expect(statText('发现漏洞')).toContain('5');
    expect(statText('高危风险')).toContain('1');
    expect(statText('已检测目标')).toContain('2');
    // 最近记录渲染：sqlmap 徽标 + 目标 URL（合并行取本地记录的 target，与历史页同口径）
    expect(screen.getByText('sqlmap')).toBeTruthy();
    expect(screen.getByText('http://t/a.php?id=1')).toBeTruthy();
  });

  it('服务端清单驱动首页统计与最近记录（本机历史为空也能看到）', () => {
    hookState.rows = [
      makeServerRow(),
      makeServerRow({ scanId: 'srv-2', target: 'http://srv/a?id=2', riskLevel: 'Low', vulns: 0, verdict: 'clean' }),
    ];
    renderHome();
    expect(statText('总扫描次数')).toContain('2');
    expect(statText('发现漏洞')).toContain('2');
    expect(statText('高危风险')).toContain('1');
    expect(statText('已检测目标')).toContain('2');
    expect(screen.getByText('http://srv/a?id=1')).toBeTruthy();
    expect(screen.queryByText(/还没有扫描记录/)).toBeNull();
  });

  it('首次加载中显示读取态，不闪「还没有扫描记录」', () => {
    hookState.loading = true;
    renderHome();
    expect(screen.getByText('正在读取扫描记录…')).toBeTruthy();
    expect(screen.queryByText(/还没有扫描记录/)).toBeNull();
  });

  it('服务端失败且本机无记录：空态下补降级说明', () => {
    hookState.error = 'Request failed with status code 502';
    renderHome();
    expect(screen.getByText(/还没有扫描记录/)).toBeTruthy();
    expect(screen.getByText('本地引擎未响应，当前只显示本机保存的历史记录')).toBeTruthy();
  });

  it('inconclusive 行不编风险等级：显示「风险未知」+「结论不可信」', () => {
    hookState.rows = [makeServerRow({ riskLevel: 'Low', vulns: 0, verdict: 'inconclusive' })];
    renderHome();
    expect(screen.getByText('风险未知')).toBeTruthy();
    expect(screen.getByText(/结论不可信/)).toBeTruthy();
    expect(screen.queryByText(/未发现漏洞/)).toBeNull();
  });

  it('点击记录回溯报告页', async () => {
    useScanStore.setState({ history: [makeRecord()] });
    renderHome();
    fireEvent.click(screen.getByText('http://t/a.php?id=1'));
    await waitFor(() => expect(screen.getByText('REPORT_PROBE')).toBeTruthy());
  });

  it('非法时间戳不崩溃（formatTime 容错）', () => {
    useScanStore.setState({ history: [makeRecord({ finishedAt: 'not-a-date' })] });
    renderHome();
    expect(screen.getByText('http://t/a.php?id=1')).toBeTruthy();
  });
});