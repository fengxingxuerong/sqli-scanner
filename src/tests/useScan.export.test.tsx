// ============================================================================
// useScan.export.test.tsx —— 报告另存盘的真行为（token / 错误体 / 产物判别式）
//
// 为什么值得单独测（2026-09-25，输出层审计执行复现）：
//   `exportReport` 是 src/ 里**唯一一处绕开 apiClient 的 fetch**（它要拿原始响应体做另存盘）。
//   代价是历史上它既不带鉴权头、也不看响应是不是产物：
//     · 服务端设了 SCAN_API_TOKEN ⇒ 所有导出必 401（实测：裸 fetch 401 / 带 x-api-token 200）
//     · 扫描已被回收 ⇒ 后端旧行为返回 **200 + JSON 错误信封**，而这里只判 `res.ok`
//       就把 `{"code":2001,...}` 存成 report_xxx.csv —— 用户看到"报告打不开"，真因是扫描没了
//   后端已改成 404（见 server/tests/api.exportNotFound.test.js），这里钉前端这一侧：
//   **任何"没带文件名头"的响应都不许落到盘上**。少一条断言，这个洞就会以另一种形态回来。
// ============================================================================
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { renderHook } from '@testing-library/react';
import { useScan } from '../hooks/useScan';
import { useScanStore } from '../store/scanStore';
import { getApiToken } from '../shared/apiClient';
import { tauriBridge } from '../shared/tauriBridge';

vi.mock('../shared/apiClient', () => ({
  API_BASE: 'http://test/api',
  getApiBase: () => 'http://test/api',
  apiClient: { get: vi.fn(), post: vi.fn() },
  ApiError: class ApiError extends Error {},
  getApiToken: vi.fn(() => 'tok123'),
}));
vi.mock('../shared/tauriBridge', () => ({
  tauriBridge: {
    saveFile: vi.fn().mockResolvedValue(undefined),
    saveBinaryFile: vi.fn().mockResolvedValue(undefined),
    isTauri: false,
  },
}));

const CSV = 'url,param,technique\nhttp://t/?id=1,id,union\n';
const fetchMock = vi.fn();

const resp = (init: { status?: number; headers?: Record<string, string>; body?: string }) => ({
  ok: (init.status ?? 200) >= 200 && (init.status ?? 200) < 300,
  status: init.status ?? 200,
  headers: new Headers(init.headers || {}),
  text: async () => init.body ?? '',
}) as unknown as Response;

/** [D433] ZIP 响应：只实现 bundle 分支用到的 arrayBuffer + 文件名头。 */
const zipResp = (filename: string) => ({
  ok: true,
  status: 200,
  headers: new Headers({
    'content-disposition': `attachment; filename="${filename}"`,
    'content-type': 'application/zip',
  }),
  text: async () => '不应走文本分支',
  arrayBuffer: async () => new Uint8Array([0x50, 0x4b, 0x03, 0x04]).buffer,
}) as unknown as Response;

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal('fetch', fetchMock);
  vi.mocked(tauriBridge.saveFile).mockClear();
  vi.mocked(tauriBridge.saveBinaryFile).mockClear();
});
afterEach(() => {
  vi.unstubAllGlobals();
  useScanStore.setState({ scanId: null, scanEngine: null, engine: 'builtin' });
});

describe('useScan.exportReport · 文本导出', () => {

  it('带 x-api-token 请求，并把响应体按格式存盘', async () => {
    fetchMock.mockResolvedValue(
      resp({ headers: { 'content-disposition': 'attachment; filename="report_s1.csv"', 'content-type': 'text/csv' }, body: CSV })
    );
    const { result } = renderHook(() => useScan());
    await result.current.exportReport('s1', 'csv');

    const [url, init] = fetchMock.mock.calls[0];
    expect(String(url)).toBe('http://test/api/scan/s1/report/export?format=csv');
    expect((init as RequestInit).headers).toMatchObject({ 'x-api-token': 'tok123' });
    expect(vi.mocked(getApiToken)).toHaveBeenCalled();
    expect(tauriBridge.saveFile).toHaveBeenCalledWith('report_s1.csv', CSV, expect.any(String));
  });

  it('sarif：文件名后缀与 MIME 与后端 content-type 对齐（此前前端无入口）', async () => {
    fetchMock.mockResolvedValue(
      resp({ headers: { 'content-disposition': 'attachment; filename="report_s1.sarif"', 'content-type': 'application/sarif+json' }, body: '{"version":"2.1.0"}' })
    );
    const { result } = renderHook(() => useScan());
    await result.current.exportReport('s1', 'sarif');
    const [url] = fetchMock.mock.calls[0];
    expect(String(url)).toBe('http://test/api/scan/s1/report/export?format=sarif');
    expect(tauriBridge.saveFile).toHaveBeenCalledWith(
      'report_s1.sarif',
      '{"version":"2.1.0"}',
      'application/sarif+json; charset=utf-8'
    );
  });

  it('401 时抛出，不写盘', async () => {
    fetchMock.mockResolvedValue(resp({ status: 401 }));
    const { result } = renderHook(() => useScan());
    await expect(result.current.exportReport('s1', 'csv')).rejects.toThrow(/401/);
    expect(tauriBridge.saveFile).not.toHaveBeenCalled();
  });

  it('200 但不带文件名头 = 错误信封：抛错并带上服务端原因，绝不存盘', async () => {
    fetchMock.mockResolvedValue(
      resp({ status: 200, headers: { 'content-type': 'application/json' }, body: '{"code":2001,"message":"扫描不存在或已结束"}' })
    );
    const { result } = renderHook(() => useScan());
    await expect(result.current.exportReport('gone', 'csv')).rejects.toThrow(/扫描不存在或已结束/);
    expect(tauriBridge.saveFile).not.toHaveBeenCalled();
  });

  it('未设 token 时不发空头（本机默认形态不被污染）', async () => {
    vi.mocked(getApiToken).mockReturnValueOnce('');
    fetchMock.mockResolvedValue(
      resp({ headers: { 'content-disposition': 'attachment; filename="report_s1.json"' }, body: '{}' })
    );
    const { result } = renderHook(() => useScan());
    await result.current.exportReport('s1', 'json');
    const [, init] = fetchMock.mock.calls[0];
    // 断言的是不变式"不许发出空的鉴权头"（服务端严格比对时会把 '' 当成错误凭据），
    // 不是 init.headers 的偶然形状（无 token 时它是 {}，写死 undefined 会测到实现细节）
    const headers = ((init as RequestInit).headers || {}) as Record<string, string>;
    expect(headers['x-api-token']).toBeUndefined();
  });

  // [D409] sqlmap 报告导出断链修复：旧实现固定打 /scan，sqlmap 报告点导出 404/SCAN_NOT_FOUND
  it('sqlmap 报告：导出走 /sqlmap/:id/report/export（含 HTML 交付面）', async () => {
    useScanStore.setState({ scanId: 'sm1', scanEngine: 'sqlmap', engine: 'builtin' });
    try {
      fetchMock.mockResolvedValue(
        resp({ headers: { 'content-disposition': 'attachment; filename="sqlmap-sm1.html"', 'content-type': 'text/html' }, body: '<html>ok</html>' })
      );
      const { result } = renderHook(() => useScan());
      await result.current.exportReport('sm1', 'html');
      const [url] = fetchMock.mock.calls[0];
      expect(String(url)).toBe('http://test/api/sqlmap/sm1/report/export?format=html');
      expect(tauriBridge.saveFile).toHaveBeenCalledWith('report_sm1.html', '<html>ok</html>', 'text/html; charset=utf-8');
    } finally {
      useScanStore.setState({ scanId: null, scanEngine: null, engine: 'builtin' });
    }
  });
});

describe('useScan.exportReport · bundle（D433）', () => {
  it('内置引擎：请求 /report/bundle，并按后端文件名保存二进制 ZIP', async () => {
    fetchMock.mockResolvedValue(zipResp('sqli-report-s1.zip'));
    const { result } = renderHook(() => useScan());
    await result.current.exportReport('s1', 'bundle');

    expect(String(fetchMock.mock.calls[0][0])).toBe('http://test/api/scan/s1/report/bundle');
    expect(tauriBridge.saveBinaryFile).toHaveBeenCalledWith(
      'sqli-report-s1.zip',
      expect.any(Uint8Array),
      'application/zip'
    );
    expect(tauriBridge.saveFile).not.toHaveBeenCalled();
  });

  it('sqlmap 引擎：走 /sqlmap/:id/report/bundle（不再 404）', async () => {
    useScanStore.setState({ scanId: 'sm1', scanEngine: 'sqlmap', engine: 'builtin' });
    fetchMock.mockResolvedValue(zipResp('sqlmap-report-sm1.zip'));
    const { result } = renderHook(() => useScan());
    await result.current.exportReport('sm1', 'bundle');

    expect(String(fetchMock.mock.calls[0][0])).toBe('http://test/api/sqlmap/sm1/report/bundle');
    expect(tauriBridge.saveBinaryFile).toHaveBeenCalledWith(
      'sqlmap-report-sm1.zip',
      expect.any(Uint8Array),
      'application/zip'
    );
  });
});
