// [D403] 批量扫描面板：导入（粘贴 / 文件）、清单渲染、开始与停止入口；[D404] 引擎 / 破坏性整批确认。
import { describe, it, expect, vi, beforeEach } from 'vitest';
import type { ComponentProps } from 'react';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import ScanBatchPanel from '../components/ScanBatchPanel';
import ScanBatchConfirmDialog from '../components/ScanBatchConfirmDialog';
import { DEFAULT_CONFIG, DEFAULT_SQLMAP_CONFIG } from '../shared/constants';
import { buildBatchItemsFromUrlList } from '../shared/scanBatch';
import { useScanStore } from '../store/scanStore';

const { postMock, openTextFile, ensureEngineReady, startBatchScanMock, stopBatchScanMock } = vi.hoisted(() => ({
  postMock: vi.fn(),
  openTextFile: vi.fn(),
  ensureEngineReady: vi.fn(),
  startBatchScanMock: vi.fn(),
  stopBatchScanMock: vi.fn(),
}));

vi.mock('../shared/apiClient', () => ({
  API_BASE: 'http://test/api',
  getApiBase: () => 'http://test/api',
  getApiToken: () => '',
  ApiError: class extends Error {},
  apiClient: { get: vi.fn(), post: postMock },
}));

vi.mock('../shared/tauriBridge', () => ({ tauriBridge: { ensureEngineReady, openTextFile } }));

vi.mock('../store/batchRunner', () => ({
  startBatchScan: startBatchScanMock,
  stopBatchScan: stopBatchScanMock,
}));

const EMPTY_PARSE = { format: null, total: 0, truncated: false, items: [], warnings: [] };
const RAW_POST = 'POST /login HTTP/1.1\r\nHost: t.local\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nuser=admin';

function renderPanel(props: Partial<ComponentProps<typeof ScanBatchPanel>> = {}) {
  return render(
    <MemoryRouter>
      <ScanBatchPanel
        engine="builtin"
        config={{ ...DEFAULT_CONFIG }}
        sqlmapConfig={{ ...DEFAULT_SQLMAP_CONFIG }}
        activePreset={null}
        autoDiscover
        {...props}
      />
    </MemoryRouter>
  );
}

function seedOne() {
  useScanStore
    .getState()
    .setBatchImport(buildBatchItemsFromUrlList('http://t.local/a?id=1').items, { source: 'paste', warnings: [] });
}

async function pasteAndImport(text: string) {
  fireEvent.click(screen.getByText('批量扫描'));
  fireEvent.click(screen.getByText('粘贴 URL 列表'));
  fireEvent.change(screen.getByRole('textbox', { name: '粘贴目标列表' }), { target: { value: text } });
  fireEvent.click(screen.getByText('导入'));
}

beforeEach(() => {
  vi.clearAllMocks();
  ensureEngineReady.mockResolvedValue(undefined);
  startBatchScanMock.mockResolvedValue(undefined);
  stopBatchScanMock.mockResolvedValue(undefined);
  useScanStore.setState({ batchItems: [], batchRunning: false, batchStopRequested: false, batchSource: '', batchWarnings: [] });
});

describe('ScanBatchPanel', () => {
  it('没有清单时只占一行：标题可见，导入区与空态文案不渲染', () => {
    renderPanel();
    expect(screen.getByText('批量扫描')).toBeTruthy();
    expect(screen.queryByText('粘贴 URL 列表')).toBeNull();
    expect(screen.queryByText('尚未导入目标。')).toBeNull();
  });

  it('粘贴 URL 列表 → 调用解析端点并渲染清单', async () => {
    postMock.mockResolvedValue(EMPTY_PARSE);
    renderPanel();
    await pasteAndImport('http://t.local/a?id=1\nhttp://t.local/b');

    await waitFor(() => expect(screen.getByText('已导入 2 个目标（来源：粘贴）')).toBeTruthy());
    expect(postMock).toHaveBeenCalledWith('/collection/parse', { text: 'http://t.local/a?id=1\nhttp://t.local/b' });
    // 导入成功后对话框关闭（退场动画期间主内容仍被 aria-hidden 屏蔽，角色查询要等它卸载）
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(screen.getByRole('button', { name: '开始批量扫描（2）' })).toBeTruthy();
    expect(screen.getByText('http://t.local/a?id=1')).toBeTruthy();
  });

  it('集合文件走服务端解析出的条目，并透出服务端警告', async () => {
    postMock.mockResolvedValue({
      format: 'burp',
      total: 1,
      truncated: false,
      items: [{ method: 'POST', url: 'http://t.local/login', label: 'POST /login', raw: RAW_POST }],
      warnings: ['已跳过 1 条'],
    });
    renderPanel();
    await pasteAndImport('<burp></burp>');

    await waitFor(() => expect(screen.getByText('http://t.local/login')).toBeTruthy());
    expect(screen.getByText('已跳过 1 条')).toBeTruthy();
    expect(screen.getByText('1 个参数')).toBeTruthy();
  });

  it('解析不出目标时给出错误提示，不写入清单', async () => {
    postMock.mockResolvedValue(EMPTY_PARSE);
    renderPanel();
    await pasteAndImport('login: admin');

    await waitFor(() => expect(screen.getByText(/未识别到可扫描的目标/)).toBeTruthy());
    expect(useScanStore.getState().batchItems).toHaveLength(0);
  });

  it('导入文件：取消选择不请求，取消按钮可用', async () => {
    openTextFile.mockResolvedValue(null);
    renderPanel();
    fireEvent.click(screen.getByText('批量扫描'));
    fireEvent.click(screen.getByText('导入集合文件'));
    await waitFor(() => expect(openTextFile).toHaveBeenCalledTimes(1));
    expect(postMock).not.toHaveBeenCalled();
  });

  it('点击开始 → 把当前配置交给执行器；取消勾选后按钮计数变化', () => {
    seedOne();
    renderPanel();
    fireEvent.click(screen.getByRole('button', { name: '开始批量扫描（1）' }));
    expect(startBatchScanMock).toHaveBeenCalledWith({
      engine: 'builtin',
      config: expect.any(Object),
      sqlmapConfig: expect.any(Object),
      activePreset: null,
      autoDiscover: true,
    });

    fireEvent.click(screen.getByLabelText('http://t.local/a?id=1'));
    const btn = screen.getByRole('button', { name: '开始批量扫描（0）' }) as HTMLButtonElement;
    expect(btn.disabled).toBe(true);
  });

  it('队列在跑：显示进度与「停止整批」，点击调用执行器停止', () => {
    seedOne();
    useScanStore.setState({ batchRunning: true });
    useScanStore.getState().patchBatchItem('b0', { status: 'running', scanId: 's1' });
    renderPanel();
    fireEvent.click(screen.getByText('停止整批'));
    expect(stopBatchScanMock).toHaveBeenCalledTimes(1);
    expect(screen.getByText('扫描中')).toBeTruthy();
    expect((screen.getByRole('button', { name: '开始批量扫描（0）' }) as HTMLButtonElement).disabled).toBe(true);
  });
});

// [D404] 批量不再禁用 sqlmap 引擎与拖库：破坏性开关由整批二次确认兜底
describe('ScanBatchPanel · 引擎与破坏性整批确认', () => {
  it('sqlmap 引擎可以开始批量：engine / sqlmapConfig 交给执行器，并提示当前引擎', () => {
    seedOne();
    renderPanel({ engine: 'sqlmap' });
    expect(screen.getByText(/当前引擎：sqlmap 深度检测（图形化）/)).toBeTruthy();
    const btn = screen.getByRole('button', { name: '开始批量扫描（1）' }) as HTMLButtonElement;
    expect(btn.disabled).toBe(false);
    fireEvent.click(btn);
    expect(startBatchScanMock).toHaveBeenCalledWith({
      engine: 'sqlmap',
      config: expect.any(Object),
      sqlmapConfig: expect.any(Object),
      activePreset: null,
      autoDiscover: true,
    });
  });

  it('开启拖库：点开始先弹整批确认，取消不启动', () => {
    seedOne();
    renderPanel({ config: { ...DEFAULT_CONFIG, enableExtract: true } });
    expect(screen.getByText(/已开启「拖库」/)).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: '开始批量扫描（1）' }));
    expect(startBatchScanMock).not.toHaveBeenCalled();
    expect(screen.getByText('确认对整批目标开启「拖库」？')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: '取消' }));
    expect(startBatchScanMock).not.toHaveBeenCalled();
  });

  it('开启拖库：整批确认「我已知晓」后才启动', () => {
    seedOne();
    renderPanel({ config: { ...DEFAULT_CONFIG, enableExtract: true } });
    fireEvent.click(screen.getByRole('button', { name: '开始批量扫描（1）' }));
    fireEvent.click(screen.getByRole('button', { name: '我已知晓，继续' }));
    expect(startBatchScanMock).toHaveBeenCalledWith({
      engine: 'builtin',
      config: expect.objectContaining({ enableExtract: true }),
      sqlmapConfig: expect.any(Object),
      activePreset: null,
      autoDiscover: true,
    });
  });

  it('sqlmap 破坏性选项：弹 sqlmap 确认，确认后带 sqlmapConfig 启动', () => {
    seedOne();
    renderPanel({ engine: 'sqlmap', sqlmapConfig: { ...DEFAULT_SQLMAP_CONFIG, dump: true } });
    expect(screen.getByText(/已开启 sqlmap 破坏性操作/)).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: '开始批量扫描（1）' }));
    expect(startBatchScanMock).not.toHaveBeenCalled();
    expect(screen.getByText('确认对整批目标执行 sqlmap 破坏性操作？')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: '我已知晓，继续' }));
    expect(startBatchScanMock).toHaveBeenCalledWith({
      engine: 'sqlmap',
      config: expect.any(Object),
      sqlmapConfig: expect.objectContaining({ dump: true }),
      activePreset: null,
      autoDiscover: true,
    });
  });

  it('关闭退场期间不会闪成另一套确认文案（真机实测：sqlmap 弹窗取消后退场帧变成「拖库」弹窗）', () => {
    const { rerender } = render(
      <MemoryRouter>
        <ScanBatchConfirmDialog kind="sqlmap" count={1} onCancel={vi.fn()} onConfirm={vi.fn()} />
      </MemoryRouter>,
    );
    expect(screen.getByText('确认对整批目标执行 sqlmap 破坏性操作？')).toBeTruthy();
    rerender(
      <MemoryRouter>
        <ScanBatchConfirmDialog kind={null} count={1} onCancel={vi.fn()} onConfirm={vi.fn()} />
      </MemoryRouter>,
    );
    expect(screen.queryByText('确认对整批目标开启「拖库」？')).toBeNull();
  });
});

// 真机实测：默认窗口下清单与「开始批量扫描」落在首屏之外，导入后必须自己滚进可视区
describe('ScanBatchPanel · 导入后把卡片滚进右栏可视区', () => {
  function stubScrollIntoView() {
    const spy = vi.fn();
    Object.defineProperty(Element.prototype, 'scrollIntoView', { configurable: true, writable: true, value: spy });
    return spy;
  }
  function restoreScrollIntoView() {
    delete (Element.prototype as { scrollIntoView?: unknown }).scrollIntoView;
  }

  it('折叠态首次导入：等展开动画结束后滚一次', async () => {
    const scrollIntoView = stubScrollIntoView();
    try {
      postMock.mockResolvedValue(EMPTY_PARSE);
      renderPanel();
      await pasteAndImport('http://t.local/a?id=1');
      await waitFor(() => expect(screen.getByText('已导入 1 个目标（来源：粘贴）')).toBeTruthy());
      await waitFor(() => expect(scrollIntoView).toHaveBeenCalledTimes(1));
      expect(scrollIntoView.mock.calls[0][0]).toMatchObject({ block: 'nearest' });
    } finally {
      restoreScrollIntoView();
    }
  });

  it('面板已展开时导入：清单更新后立即滚', async () => {
    const scrollIntoView = stubScrollIntoView();
    try {
      postMock.mockResolvedValue(EMPTY_PARSE);
      renderPanel();
      fireEvent.click(screen.getByText('批量扫描'));
      fireEvent.click(screen.getByText('粘贴 URL 列表'));
      fireEvent.change(screen.getByRole('textbox', { name: '粘贴目标列表' }), { target: { value: 'http://t.local/a?id=1' } });
      fireEvent.click(screen.getByText('导入'));
      await waitFor(() => expect(scrollIntoView).toHaveBeenCalledTimes(1));
    } finally {
      restoreScrollIntoView();
    }
  });

  it('带着旧清单（面板因清单而展开）再导入：立即滚', async () => {
    const scrollIntoView = stubScrollIntoView();
    try {
      seedOne();
      postMock.mockResolvedValue(EMPTY_PARSE);
      renderPanel();
      fireEvent.click(screen.getByText('粘贴 URL 列表'));
      fireEvent.change(screen.getByRole('textbox', { name: '粘贴目标列表' }), { target: { value: 'http://t.local/b?id=2' } });
      fireEvent.click(screen.getByText('导入'));
      await waitFor(() => expect(screen.getByText('已导入 1 个目标（来源：粘贴）')).toBeTruthy());
      expect(scrollIntoView).toHaveBeenCalledTimes(1);
    } finally {
      restoreScrollIntoView();
    }
  });

  it('只是带着已有清单重新挂载（切页回来）：不滚', () => {
    const scrollIntoView = stubScrollIntoView();
    try {
      seedOne();
      renderPanel();
      expect(screen.getByText('已导入 1 个目标（来源：粘贴）')).toBeTruthy();
      expect(scrollIntoView).not.toHaveBeenCalled();
    } finally {
      restoreScrollIntoView();
    }
  });
});
