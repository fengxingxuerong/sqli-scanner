// ScanPage 扫描页补测（原覆盖 63.9%）：
//   ① 组装渲染 ScanWizard；无 scanId 时不渲染进度卡片
//   ② 运行中：进度卡片 + 状态 Chip + 百分比文案（H2 聚合值消费）
//   ③ 空 URL 点开始 → 「请填写目标 URL」错误护栏
//   ④ 已完成（有 report）：ScanResult 展示查看报告入口
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { MemoryRouter, Routes, Route } from 'react-router-dom';
import ScanPage from '../pages/ScanPage';
import { useScanStore } from '../store/scanStore';
import { sqlmapClient } from '../shared/apiClient';

const { startScanMock, stopScanMock, pauseScanMock, resumeScanMock } = vi.hoisted(() => ({
  startScanMock: vi.fn(),
  stopScanMock: vi.fn(),
  pauseScanMock: vi.fn(),
  resumeScanMock: vi.fn(),
}));

vi.mock('../hooks/useScan', () => ({
  useScan: () => ({
    startScan: startScanMock,
    stopScan: stopScanMock,
    pauseScan: pauseScanMock,
    resumeScan: resumeScanMock,
  }),
}));

// useEvents 内部依赖 EventSource，扫描页级测试统一 mock 掉
vi.mock('../hooks/useEvents', () => ({ useEvents: vi.fn() }));

vi.mock('../shared/apiClient', () => ({
  API_BASE: 'http://test/api',
  getApiBase: () => 'http://test/api',
  ApiError: class extends Error {},
  apiClient: { get: vi.fn(), post: vi.fn(), tampers: vi.fn().mockResolvedValue([]) },
  exploitClient: { capabilities: vi.fn() },
  sqlmapClient: { status: vi.fn() },
}));

vi.mock('../shared/tauriBridge', () => ({
  tauriBridge: { startEngine: vi.fn(), restartEngineAndApply: vi.fn().mockResolvedValue(null), ensureEngineReady: vi.fn().mockResolvedValue(undefined), stopEngine: vi.fn(), saveFile: vi.fn() },
}));

function renderPage() {
  return render(
    <MemoryRouter initialEntries={['/scan']}>
      <Routes>
        <Route path="/scan" element={<ScanPage />} />
        <Route path="/report/:id" element={<div>REPORT_PROBE</div>} />
      </Routes>
    </MemoryRouter>
  );
}

function resetStore(partial: Record<string, unknown> = {}) {
  useScanStore.setState({
    scanId: null,
    scanEngine: null,
    status: 'pending',
    engine: 'builtin',
    report: null,
    events: [],
    history: [],
    wafSuggestion: null,
    progressTotal: 0,
    processedPointIds: {},
    formUrl: '',
    ...partial,
  });
}

beforeEach(() => {
  vi.clearAllMocks();
  // 切 sqlmap 引擎时 ScanWizard 会做预检（status），避免 undefined.then 崩溃
  vi.mocked(sqlmapClient.status).mockResolvedValue({ available: true } as any);
  resetStore();
});

describe('ScanPage · 组装与进度', () => {
  it('渲染扫描向导；无 scanId 时不渲染进度卡片', () => {
    renderPage();
    expect(screen.getByText('SQL 注入检测')).toBeTruthy();
    expect(screen.queryByText('扫描进度')).toBeNull();
  });

  it('运行中：进度卡片 + 状态 Chip + 已处理百分比（H2 聚合值）', () => {
    resetStore({
      scanId: 's1',
      scanEngine: 'builtin',
      status: 'running',
      progressTotal: 4,
      processedPointIds: { p1: true, p2: true },
      processedCount: 2, // 与 processedPointIds 同步的增量计数（ScanPage 现订阅数字）
    });
    renderPage();
    // ProgressView 内也有「扫描进度」标题，断言至少渲染一处
    expect(screen.getAllByText('扫描进度').length).toBeGreaterThan(0);
    expect(screen.getAllByText('扫描中').length).toBeGreaterThan(0);
    expect(screen.getAllByText('已处理 2/4 个注入点（50%）').length).toBeGreaterThan(0);
  });

  it('空 URL 点开始：展示「请填写目标 URL」且不发起扫描', () => {
    renderPage();
    fireEvent.click(screen.getByRole('button', { name: '开始扫描' }));
    expect(screen.getByText('请填写目标 URL')).toBeTruthy();
    expect(startScanMock).not.toHaveBeenCalled();
  });

  it('无参数根 URL 开始扫描：自动带 crawlDepth=1 + crawlForms=true', async () => {
    startScanMock.mockResolvedValueOnce('s1');
    renderPage();
    fireEvent.change(screen.getAllByPlaceholderText('http://example.com/item.php?id=1')[0], {
      target: { value: 'http://t/' },
    });
    fireEvent.click(screen.getByRole('button', { name: '开始扫描' }));
    await waitFor(() => expect(startScanMock).toHaveBeenCalledTimes(1));
    const args = startScanMock.mock.calls[0][0];
    expect(args.config.crawlDepth).toBe(1);
    expect(args.config.crawlForms).toBe(true);
  });

  it('显式参数 URL 开始扫描：不自动开启爬虫', async () => {
    startScanMock.mockResolvedValueOnce('s1');
    renderPage();
    fireEvent.change(screen.getAllByPlaceholderText('http://example.com/item.php?id=1')[0], {
      target: { value: 'http://t/?id=1' },
    });
    fireEvent.click(screen.getByRole('button', { name: '开始扫描' }));
    await waitFor(() => expect(startScanMock).toHaveBeenCalledTimes(1));
    const args = startScanMock.mock.calls[0][0];
    expect(args.config.crawlDepth).toBe(0);
    expect(args.config.crawlForms).not.toBe(true);
  });

  // [D402] 真机实测：离开扫描页再回来，输入框被清空、右栏摘要显示「尚未填写目标地址」，
  // 下方却仍挂着上一次的结果卡/进度 —— 目标地址改由 store 持有后不再随卸载丢失。
  it('离开扫描页再回来：目标地址保留', () => {
    const first = renderPage();
    const placeholder = 'http://example.com/item.php?id=1';
    fireEvent.change(screen.getAllByPlaceholderText(placeholder)[0], { target: { value: 'http://t/?id=1' } });
    first.unmount();
    renderPage();
    expect((screen.getAllByPlaceholderText(placeholder)[0] as HTMLInputElement).value).toBe('http://t/?id=1');
  });

  it('有报告且扫描完成：ScanResult 提供查看报告入口', async () => {
    resetStore({
      scanId: 's1',
      scanEngine: 'builtin',
      status: 'completed',
      report: {
        scanId: 's1', engine: 'builtin', riskLevel: 'High',
        target: { baseUrl: 'http://t/' }, vulns: [], points: [], summary: {},
      } as any,
    });
    renderPage();
    await waitFor(() => expect(screen.getByText(/查看报告/)).toBeTruthy());
  });
});

// [D418] 会话态：隐藏整块配置表单与过期右栏；紧凑任务条保留停止/暂停与「修改配置」
describe('ScanPage · 扫描会话条', () => {
  it('扫描中：隐藏向导与右栏摘要，紧凑条展示目标/状态/停止/暂停', () => {
    resetStore({
      scanId: 's1', scanEngine: 'builtin', status: 'running',
      progressTotal: 2, processedCount: 1, formUrl: 'http://t/?id=1',
    });
    renderPage();
    expect(screen.queryByPlaceholderText('http://example.com/item.php?id=1')).toBeNull();
    expect(screen.queryByRole('button', { name: '开始扫描' })).toBeNull();
    expect(screen.queryByText('本次扫描摘要')).toBeNull();
    expect(screen.getByText('http://t/?id=1')).toBeTruthy();
    expect(screen.getByRole('button', { name: /停止扫描/ })).toBeTruthy();
    expect(screen.getByRole('button', { name: /暂停扫描/ })).toBeTruthy();
    expect(screen.getAllByText('扫描进度').length).toBeGreaterThan(0);
  });

  it('完成态点「修改配置」回到向导且 URL 保留', () => {
    resetStore({
      scanId: 's1', scanEngine: 'builtin', status: 'completed', formUrl: 'http://t/?id=1',
      report: {
        scanId: 's1', engine: 'builtin', riskLevel: 'High',
        target: { baseUrl: 'http://t/?id=1' }, vulns: [], points: [], summary: {},
      } as any,
    });
    renderPage();
    fireEvent.click(screen.getByRole('button', { name: /修改配置/ }));
    expect(useScanStore.getState().status).toBe('pending');
    expect(useScanStore.getState().scanId).toBeNull();
    expect((screen.getAllByPlaceholderText('http://example.com/item.php?id=1')[0] as HTMLInputElement).value).toBe('http://t/?id=1');
    expect(screen.getByRole('button', { name: '开始扫描' })).toBeTruthy();
  });
});

describe('ScanPage · 拖库二次确认（builtin）', () => {
  // [P1-CFG] enableExtract 默认已翻转为 false（安全基线：不显式开启就不拖库）。
  // 两个用例随新默认重写场景，护栏双向都钉住：关 = 无框直发；开 = 必过确认框。
  it('默认关闭拖库：点开始直接发起，无二次确认对话框', async () => {
    startScanMock.mockResolvedValueOnce('s1');
    renderPage();
    // 填 URL（无需展开高级设置，enableExtract 默认 false）
    fireEvent.change(screen.getAllByPlaceholderText('http://example.com/item.php?id=1')[0], {
      target: { value: 'http://t/item.php?id=1' },
    });

    fireEvent.click(screen.getByRole('button', { name: '开始扫描' }));
    await waitFor(() => expect(startScanMock).toHaveBeenCalledTimes(1));
    expect(screen.queryByText('确认执行数据提取（拖库）？')).toBeNull();
    const args = startScanMock.mock.calls[0][0];
    expect(args.url).toBe('http://t/item.php?id=1');
    expect(args.engine).toBe('builtin');
    expect(args.config.enableExtract).toBe(false);
  });

  it('显式开启拖库：点开始 → ConfirmExtract；取消不发起，确认后带 enableExtract 发起', async () => {
    startScanMock.mockResolvedValueOnce('s1');
    renderPage();
    // 展开两层高级设置并切换 enableExtract(true)（默认 false）
    fireEvent.click(screen.getAllByText('高级设置')[0]);
    fireEvent.click(screen.getAllByText('高级设置')[1]);
    fireEvent.click(screen.getByLabelText('启用数据提取（拖库）'));
    fireEvent.change(screen.getAllByPlaceholderText('http://example.com/item.php?id=1')[0], {
      target: { value: 'http://t/item.php?id=1' },
    });

    // 点开始 → 拖库二次确认对话框，未发起请求
    fireEvent.click(screen.getByRole('button', { name: '开始扫描' }));
    expect(screen.getByText('确认执行数据提取（拖库）？')).toBeTruthy();
    expect(startScanMock).not.toHaveBeenCalled();

    // 取消 → 对话框关闭，仍不发起
    fireEvent.click(screen.getByText('取消'));
    await waitFor(() => expect(screen.queryByText('确认执行数据提取（拖库）？')).toBeNull());
    expect(startScanMock).not.toHaveBeenCalled();

    // 再次开始 → 确认 → 发起
    fireEvent.click(screen.getByRole('button', { name: '开始扫描' }));
    fireEvent.click(screen.getByText('我已知晓，继续'));
    await waitFor(() => expect(startScanMock).toHaveBeenCalledTimes(1));
    const args = startScanMock.mock.calls[0][0];
    expect(args.url).toBe('http://t/item.php?id=1');
    expect(args.engine).toBe('builtin');
    expect(args.config.enableExtract).toBe(true);
  });
});

describe('ScanPage · sqlmap 破坏性二次确认', () => {
  it('切 sqlmap 引擎勾选拖库 → ConfirmSqlmap；确认后携带 engine=sqlmap + dump 发起', async () => {
    startScanMock.mockResolvedValueOnce('m1');
    renderPage();
    fireEvent.click(screen.getAllByText('高级设置')[0]);
    fireEvent.click(screen.getByText('sqlmap 深度检测'));
    await waitFor(() => expect(screen.getByText('拖库 --dump')).toBeTruthy());
    fireEvent.click(screen.getByText('拖库 --dump'));
    fireEvent.change(screen.getAllByPlaceholderText('http://example.com/item.php?id=1')[0], {
      target: { value: 'http://t/item.php?id=1' },
    });

    fireEvent.click(screen.getByRole('button', { name: '开始扫描' }));
    expect(screen.getByText('确认执行 sqlmap 破坏性操作？')).toBeTruthy();
    expect(startScanMock).not.toHaveBeenCalled();

    fireEvent.click(screen.getByText('我已知晓，继续'));
    await waitFor(() => expect(startScanMock).toHaveBeenCalledTimes(1));
    const args = startScanMock.mock.calls[0][0];
    expect(args.engine).toBe('sqlmap');
    expect(args.sqlmapConfig.dump).toBe(true);
  });

  it('sqlmap 引擎 + 未勾选破坏性操作：直接发起，无二次确认对话框', async () => {
    startScanMock.mockResolvedValueOnce('m1');
    renderPage();
    fireEvent.click(screen.getAllByText('高级设置')[0]);
    fireEvent.click(screen.getByText('sqlmap 深度检测'));
    fireEvent.change(screen.getAllByPlaceholderText('http://example.com/item.php?id=1')[0], {
      target: { value: 'http://t/item.php?id=1' },
    });
    fireEvent.click(screen.getByRole('button', { name: '开始扫描' }));
    await waitFor(() => expect(startScanMock).toHaveBeenCalledTimes(1));
    expect(screen.queryByText('确认执行 sqlmap 破坏性操作？')).toBeNull();
    expect(startScanMock.mock.calls[0][0].sqlmapConfig.dump).toBe(false);
  });
});
