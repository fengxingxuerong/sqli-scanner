// D362：浏览器历史存储层（IndexedDB）覆盖率补齐。
// 背景：`npm run test:coverage` 实测 statements 85.53% < 阈值 88%（真实红，不是采集故障），
// 缺口最大的一块是 src/store/historyDatabase.ts（58 条语句未覆盖，14.7%）。
// 该文件此前无任何测试，原因是没有 IndexedDB 实现可用。这里用 fake-indexeddb
// （已在 devDependencies 的 v6.2.8）驱动**真实 IDB 语义**：真实的 open/upgrade/事务/游标，
// 不是对被试管道的打桩，因此不属于 mock 自证。
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import 'fake-indexeddb/auto';
import { IDBFactory } from 'fake-indexeddb';
import { readHistoryIndex, readHistoryReport, commitHistory } from '../store/historyDatabase';
import type { HistoryRecord, ReportModel } from '../shared/types';

const DB_NAME = 'sqli-history';

function record(scanId: string, extra: Partial<HistoryRecord> = {}): HistoryRecord {
  return {
    schemaVersion: 2,
    scanId,
    target: `http://${scanId}.test`,
    riskLevel: 'Low',
    finishedAt: '2026-12-03T00:00:00.000Z',
    ...extra,
  };
}

/** 最小可克隆的 ReportModel；auth/proxy 用于验证落库前脱敏。 */
function report(scanId: string): ReportModel {
  // 只给本测试关心的 target.baseUrl 与 config.auth/proxy。补全 Target/ScanConfig 的十几个
  // 必填字段是类型练习，与「落库前脱敏」这条判据无关。
  // 用 @ts-expect-error 而不是 as unknown as：它是**自反**的 —— 哪天这里不再报错，
  // 指令本身就会红（cast 会静默继续生效，把检查永久关掉）。
  const target = { baseUrl: `http://${scanId}.test`, config: { auth: { cookie: 'session=secret' }, proxy: 'http://127.0.0.1:7890' } };
  return {
    scanId,
    // @ts-expect-error 故意构造不完整 Target（只保留脱敏相关字段），补全其余字段与判据无关
    target,
    startedAt: '2026-12-03T00:00:00.000Z',
    finishedAt: '2026-12-03T00:00:01.000Z',
    dbms: null,
    points: [],
    vulns: [],
    data: null,
    riskLevel: 'Low',
    summary: {},
  };
}

const originalIndexedDB = globalThis.indexedDB;

beforeEach(() => {
  // 每个用例一个全新的 IDBFactory，避免跨用例串库。
  globalThis.indexedDB = new IDBFactory();
});

afterEach(() => {
  globalThis.indexedDB = originalIndexedDB;
});

describe('D362 historyDatabase 空库读取', () => {
  it('索引与报告都返回空', async () => {
    await expect(readHistoryIndex()).resolves.toEqual([]);
    await expect(readHistoryReport('missing')).resolves.toBeUndefined();
  });

  it('打开时就地建出两个 object store（onupgradeneeded）', async () => {
    await commitHistory([record('a')]);
    const db = await new Promise<IDBDatabase>((resolve, reject) => {
      const req = indexedDB.open(DB_NAME);
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
    expect([...db.objectStoreNames].sort()).toEqual(['history', 'reports']);
    db.close();
  });
});

describe('D362 historyDatabase 提交与读取', () => {
  it('按 historyOrder 升序还原索引，且索引行不含 report 正文', async () => {
    await commitHistory([
      record('first', { report: report('first') }),
      record('second'),
      record('third'),
    ]);

    const rows = await readHistoryIndex();
    expect(rows.map((r) => r.scanId)).toEqual(['first', 'second', 'third']);
    expect(rows.map((r) => r.historyOrder)).toEqual([0, 1, 2]);
    // 正文单独存 reports store，索引行必须已剥离。
    expect(rows[0].report).toBeUndefined();
    expect(rows[0].hasReport).toBe(true);
    expect(rows[1].hasReport).toBe(false);
  });

  it('报告正文落 reports store，且 auth/proxy 在落库前被脱敏', async () => {
    await commitHistory([record('a', { report: report('a') })]);

    const body = await readHistoryReport('a');
    expect(body?.scanId).toBe('a');
    const config = (body?.target as { config?: { auth?: unknown; proxy?: unknown } }).config;
    expect(config?.auth).toBeNull();
    expect(config?.proxy).toBeNull();
  });

  it('无 report 的记录不写 reports store', async () => {
    await commitHistory([record('no-body')]);
    await expect(readHistoryReport('no-body')).resolves.toBeUndefined();
  });

  it('再次提交时删掉已不在索引里的孤儿报告（游标裁剪）', async () => {
    await commitHistory([record('a', { report: report('a') }), record('b', { report: report('b') })]);
    expect(await readHistoryReport('b')).toBeDefined();

    await commitHistory([record('a', { report: report('a') })]);

    expect((await readHistoryIndex()).map((r) => r.scanId)).toEqual(['a']);
    await expect(readHistoryReport('b')).resolves.toBeUndefined();
    expect(await readHistoryReport('a')).toBeDefined();
  });

  it('提交空数组会清空索引与全部报告', async () => {
    await commitHistory([record('a', { report: report('a') })]);
    await commitHistory([]);

    expect(await readHistoryIndex()).toEqual([]);
    await expect(readHistoryReport('a')).resolves.toBeUndefined();
  });
});

describe('D362 historyDatabase 失败路径', () => {
  it('宿主没有 IndexedDB 时读取与提交都明确拒绝，而不是静默返回空', async () => {
    // @ts-expect-error 故意移除全局实现，模拟非浏览器宿主
    delete globalThis.indexedDB;

    await expect(readHistoryIndex()).rejects.toThrow('IndexedDB unavailable');
    await expect(commitHistory([record('a')])).rejects.toThrow('IndexedDB unavailable');
  });

  it('记录含不可结构化克隆的值时提交被拒绝（事务回滚，不落半份数据）', async () => {
    // 函数不可结构化克隆 —— 用变量中转，避免对象字面量的多余属性检查（也就不需要 cast）
    const poisoned = { ...record('poison'), fn: () => undefined };
    poisoned.fn = () => undefined; // 函数不可结构化克隆

    await expect(commitHistory([poisoned])).rejects.toBeTruthy();
  });
});

// ── 事件级故障：这几条路径真实可达（另一标签页占着 upgrade、私密模式受限、磁盘 I/O 中断），
// 但无法用 fake-indexeddb 稳定触发。这里只仿真 IDBOpenDBRequest / IDBTransaction 的**事件派发**，
// 被测逻辑（handler 的错误映射与资源释放）仍是真代码，仿真边界仅限浏览器 API 这一层。
interface FakeOpenRequest {
  onupgradeneeded: (() => void) | null;
  onblocked: (() => void) | null;
  onerror: (() => void) | null;
  onsuccess: (() => void) | null;
  result: { close: () => void; createObjectStore: () => void; onversionchange: (() => void) | null };
  error: DOMException;
}

function stubOpenDatabase(fire: (request: FakeOpenRequest) => void) {
  const close = vi.fn();
  const request: FakeOpenRequest = {
    onupgradeneeded: null,
    onblocked: null,
    onerror: null,
    onsuccess: null,
    result: { close, createObjectStore: vi.fn(), onversionchange: null },
    error: new DOMException('quota exceeded', 'QuotaExceededError'),
  };
  // handler 在 openDatabase 返回后的同步段才赋上，故延到宏任务再派发。
  // @ts-expect-error 只实现 open 的最小仿真，其余 IDBFactory 成员本用例用不到
  globalThis.indexedDB = { open: () => { setTimeout(() => fire(request), 0); return request; } };
  return { request, close };
}

describe('D362 historyDatabase 事件级故障', () => {
  it('另一标签页占着 upgrade 时拒绝并给出可读原因（onblocked）', async () => {
    const { close } = stubOpenDatabase((request) => {
      request.onblocked?.();
      request.onsuccess?.(); // 被阻塞后仍可能收到 success：必须关掉连接，不能泄漏
    });

    await expect(readHistoryIndex()).rejects.toThrow('History database blocked by another tab');
    expect(close).toHaveBeenCalled();
  });

  it('打开请求报错时把原始 error 透传出去（onerror）', async () => {
    stubOpenDatabase((request) => request.onerror?.());

    await expect(readHistoryIndex()).rejects.toBeInstanceOf(DOMException);
  });

  it('版本变更时关闭连接，避免占住别的标签页（onversionchange）', async () => {
    const close = vi.fn();
    const transaction = {
      objectStore: () => ({ getAll: () => ({ result: [] as unknown[] }) }),
      oncomplete: null as null | (() => void),
      onabort: null as null | (() => void),
      error: null,
    };
    const request = {
      onupgradeneeded: null as null | (() => void),
      onblocked: null as null | (() => void),
      onerror: null as null | (() => void),
      onsuccess: null as null | (() => void),
      error: null,
      result: {
        close,
        createObjectStore: vi.fn(),
        onversionchange: null as null | (() => void),
        transaction: () => { setTimeout(() => transaction.oncomplete?.(), 0); return transaction; },
      },
    };
    globalThis.indexedDB = {
      // @ts-expect-error 只实现 open 的最小仿真，其余 IDBFactory 成员本用例用不到
      open: () => {
        setTimeout(() => {
          request.onsuccess?.();
          // 连接建立后另一个标签页发起 upgrade：必须让位
          request.result.onversionchange?.();
        }, 0);
        return request;
      },
    };

    await expect(readHistoryIndex()).resolves.toEqual([]);
    expect(close).toHaveBeenCalled();
  });

  it('读事务被中止时拒绝，而不是永远挂着（tx.onabort）', async () => {
    const abortError = new DOMException('read aborted', 'AbortError');
    const transaction = {
      objectStore: () => ({ getAll: () => ({ result: [] as unknown[] }), get: () => ({ result: undefined }) }),
      oncomplete: null as null | (() => void),
      error: abortError,
    };
    // 赋值即派发 abort：readValue 注册完 handler 后立刻中止事务。
    Object.defineProperty(transaction, 'onabort', {
      set: (handler: () => void) => { setTimeout(handler, 0); },
      get: () => null,
    });
    const request = {
      onsuccess: null as null | (() => void),
      result: { close: vi.fn(), transaction: () => transaction },
    };
    globalThis.indexedDB = {
      // @ts-expect-error 只实现 open + transaction 的最小仿真，其余 IDBFactory 成员本用例用不到
      open: () => { setTimeout(() => request.onsuccess?.(), 0); return request; },
    };

    await expect(readHistoryIndex()).rejects.toThrow('read aborted');
  });

  it('索引记录缺 historyOrder 时按 0 排序，不产生 NaN 乱序', async () => {
    await commitHistory([record('seeded')]);
    const db = await new Promise<IDBDatabase>((resolve, reject) => {
      const req = indexedDB.open(DB_NAME);
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction('history', 'readwrite');
      // 绕过 commitHistory，直接写入没有 historyOrder 的历史结构行
      tx.objectStore('history').put({ schemaVersion: 2, scanId: 'no-order', target: 'x', riskLevel: 'Low', finishedAt: null });
      tx.oncomplete = () => resolve();
      tx.onabort = () => reject(tx.error);
    });
    db.close();

    const rows = await readHistoryIndex();
    expect(rows.map((r) => r.scanId)).toEqual(['no-order', 'seeded']);
  });
});
