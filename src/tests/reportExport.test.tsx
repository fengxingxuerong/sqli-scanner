// ReportExport 导出组件补测（原覆盖 69%）：
//   ① 无 scanId：导出按钮禁用 + 无拖库数据提示
//   ② 有 scanId：整份报告导出路由 + 拖库 CSV 走 tauriBridge.saveFile
//   ③ 导出失败：P1-6 用户可见错误 Alert
//   ④ AI 报告：成功渲染内容与模型 / success=false 与异常 → aiFailed
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import ReportExport from '../components/ReportExport';
import { useScanStore } from '../store/scanStore';
import { tauriBridge } from '../shared/tauriBridge';
import { apiClient } from '../shared/apiClient';
import type { ReportModel } from '../shared/types';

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
  apiClient: {
    get: vi.fn(),
    post: vi.fn(),
    report: { ai: vi.fn() },
  },
}));

beforeEach(() => {
  vi.clearAllMocks();
  useScanStore.setState({ scanId: null, report: null, events: [] });
  // 静音 console.error（P1-6 失败路径会打日志）
  vi.spyOn(console, 'error').mockImplementation(() => undefined);
});

describe('ReportExport · 无 scanId', () => {
  it('[D418] 整份导出按钮禁用；无拖库数据时整组拖库控件隐藏（不再留一排禁用按钮+灰提示）', () => {
    render(<ReportExport />);
    for (const label of ['整套报告 (ZIP)', 'JSON', 'HTML', 'CSV', 'Markdown', 'SARIF']) {
      expect((screen.getByRole('button', { name: label }) as HTMLButtonElement).disabled).toBe(true);
    }
    for (const label of ['拖库 CSV', '拖库 JSON', '拖库 db-json']) {
      expect(screen.queryByRole('button', { name: label })).toBeNull();
    }
    expect(screen.queryByText('本次扫描未提取到拖库数据，不可导出')).toBeNull();
  });
});

describe('ReportExport · 有 scanId', () => {
  beforeEach(() => {
    useScanStore.setState({ scanId: 's1' });
  });

  it('点击 JSON 走 exportReport(scanId, json)', () => {
    exportReportMock.mockResolvedValueOnce(undefined);
    render(<ReportExport />);
    fireEvent.click(screen.getByRole('button', { name: 'JSON' }));
    expect(exportReportMock).toHaveBeenCalledWith('s1', 'json');
  });

  // [D433] 「整套报告」不是一种单格式，前端必须以 bundle 伪格式走打包端点
  it('点击整套报告走 exportReport(scanId, bundle)', () => {
    exportReportMock.mockResolvedValue(undefined);
    render(<ReportExport />);
    fireEvent.click(screen.getByRole('button', { name: '整套报告 (ZIP)' }));
    expect(exportReportMock).toHaveBeenCalledWith('s1', 'bundle');
  });

  // 暴露链回归：后端 ReportGenerator.toSARIF / scanRoutes 早已支持 sarif，
  // 但前端此前没有入口 ⇒ 用户拿不到 GitHub Security/DefectDojo 标准格式。
  // 用持久 mock 而非 *Once：本用例若在 getByRole 处先抛，未消费的 once 队列会泄漏给
  // 下一用例的 rejection mock（mockClear 不清 once 队列），把别人的红伪装成本用例的锅。
  it('点击 SARIF 走 exportReport(scanId, sarif)', () => {
    exportReportMock.mockResolvedValue(undefined);
    render(<ReportExport />);
    fireEvent.click(screen.getByRole('button', { name: 'SARIF' }));
    expect(exportReportMock).toHaveBeenCalledWith('s1', 'sarif');
  });

  it('导出失败渲染用户可见错误（P1-6）', async () => {
    exportReportMock.mockRejectedValueOnce(new Error('HTTP 500'));
    render(<ReportExport />);
    fireEvent.click(screen.getByRole('button', { name: 'CSV' }));
    await waitFor(() => expect(screen.getByText('导出报告失败：HTTP 500')).toBeTruthy());
  });

  it('有拖库数据：拖库 CSV 纯客户端生成并经 tauriBridge.saveFile 落盘', () => {
    useScanStore.setState({
      report: {
        scanId: 's1',
        data: { databases: [{ name: 'db1' }], tables: { db1: ['users'] }, rows: { 'db1.users': [['a']] } },
      } as any,
    });
    vi.mocked(tauriBridge.saveFile).mockResolvedValueOnce(undefined);
    render(<ReportExport />);
    expect(screen.queryByText('本次扫描未提取到拖库数据，不可导出')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: '拖库 CSV' }));
    expect(tauriBridge.saveFile).toHaveBeenCalledWith(
      'dump_s1.dump.csv',
      expect.stringContaining('db1'),
      'text/csv; charset=utf-8'
    );
  });
});

describe('ReportExport · 深链报告（store.scanId 为空）', () => {
  it('按当前展示报告的 scanId 启用导出，并把该 id 传给 exportReport', () => {
    useScanStore.setState({ scanId: null, report: { scanId: 'deep-link-id' } as ReportModel });
    exportReportMock.mockResolvedValueOnce(undefined);
    render(<ReportExport />);
    const btn = screen.getByRole('button', { name: 'JSON' }) as HTMLButtonElement;
    expect(btn.disabled).toBe(false);
    fireEvent.click(btn);
    expect(exportReportMock).toHaveBeenCalledWith('deep-link-id', 'json');
  });
});

describe('ReportExport · [D409] sqlmap 报告导出面', () => {
  it('只展示 JSON / HTML / Markdown（隐藏内置引擎专属 CSV / SARIF / 拖库导出）', () => {
    useScanStore.setState({
      scanId: 'sm1',
      report: { scanId: 'sm1', engine: 'sqlmap' } as ReportModel,
    });
    render(<ReportExport />);
    for (const label of ['JSON', 'HTML', 'Markdown']) {
      expect((screen.getByRole('button', { name: label }) as HTMLButtonElement).disabled).toBe(false);
    }
    for (const label of ['CSV', 'SARIF', '拖库 CSV', '拖库 JSON', '拖库 db-json']) {
      expect(screen.queryByRole('button', { name: label })).toBeNull();
    }
  });
});

describe('ReportExport · AI 报告', () => {
  beforeEach(() => {
    useScanStore.setState({ scanId: 's1' });
  });

  it('生成成功：渲染内容与模型标签', async () => {
    vi.mocked(apiClient.report.ai).mockResolvedValueOnce({
      success: true, model: 'gpt-test', content: 'AI 分析结论',
    });
    render(<ReportExport />);
    fireEvent.click(screen.getByRole('button', { name: 'AI 分析' }));
    await waitFor(() => expect(screen.getByText('AI 分析结论')).toBeTruthy());
    expect(screen.getByText('AI 模型: gpt-test')).toBeTruthy();
  });

  it('[D275] partial / ⚠️ 未过审：渲染不完整警告与审阅状态，不得只显示正文', async () => {
    vi.mocked(apiClient.report.ai).mockResolvedValueOnce({
      success: true,
      model: 'gpt-test',
      content: 'AI 分析结论',
      reviewNote: '⚠️ 安全审阅角色部分完成（3/5 章节），其余未审阅',
      stepwise: { enabled: true, partial: true, reviewedSections: 3, writerSteps: 5 },
    });
    render(<ReportExport />);
    fireEvent.click(screen.getByRole('button', { name: 'AI 分析' }));
    await waitFor(() => expect(screen.getByText('AI 分析结论')).toBeTruthy());
    expect(screen.getByText(/本次 AI 报告不完整或未经全文审阅/)).toBeTruthy();
    expect(screen.getByText(/安全审阅角色部分完成/)).toBeTruthy();
  });

  it('[D275] cached：显式标注缓存结果', async () => {
    vi.mocked(apiClient.report.ai).mockResolvedValueOnce({
      success: true, model: 'gpt-test', content: 'AI 分析结论', cached: true,
    });
    render(<ReportExport />);
    fireEvent.click(screen.getByRole('button', { name: 'AI 分析' }));
    await waitFor(() => expect(screen.getByText('AI 分析结论')).toBeTruthy());
    expect(screen.getByText(/缓存结果/)).toBeTruthy();
  });

  it('success=false 与请求异常均展示 aiFailed / 原始错误', async () => {
    vi.mocked(apiClient.report.ai).mockResolvedValueOnce({ success: false, model: '', content: '' });
    render(<ReportExport />);
    fireEvent.click(screen.getByRole('button', { name: 'AI 分析' }));
    await waitFor(() => expect(screen.getByText('AI 报告生成失败')).toBeTruthy());

    vi.mocked(apiClient.report.ai).mockRejectedValueOnce(new Error('quota exceeded'));
    fireEvent.click(screen.getByRole('button', { name: 'AI 分析' }));
    await waitFor(() => expect(screen.getByText('quota exceeded')).toBeTruthy());
  });
});
