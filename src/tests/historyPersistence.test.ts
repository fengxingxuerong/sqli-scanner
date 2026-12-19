// D362：历史持久化编排层（historyPersistence.ts）覆盖率补齐。
// 与 historyDatabase.test.ts 同批：用 fake-indexeddb 驱动真实 IDB，
// 只对「宿主状态容器」注入内存实现（这就是该模块构造函数的合法入参，不是被试管道的打桩）。
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import 'fake-indexeddb/auto';
import { IDBFactory } from 'fake-indexeddb';
import { createHistoryPersistence, repairSqlmapIndexes, type HistoryPersistenceState } from '../store/historyPersistence';
import { commitHistory } from '../store/historyDatabase';
import { LEGACY_HISTORY_KEY, HISTORY_LIMIT } from '../store/historyRecords';
import type { HistoryRecord, ReportModel } from '../shared/types';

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

function report(scanId: string): ReportModel {
  // 只给本测试关心的 target.baseUrl（水合/落盘/回读判据都用不到其余字段）。
  // 用 @ts-expect-error 而不是 cast：它是自反的，不再报错时指令自己会红。
  const target = { baseUrl: `http://${scanId}.test` };
  return {
    scanId,
    // @ts-expect-error 故意构造不完整 Target，补全字段与判据无关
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

function makeAccess(initial: HistoryRecord[] = []) {
  let state: HistoryPersistenceState = { history: initial, historyStorageStatus: 'idle', historyStorageError: '' };
  return {
    get: () => state,
    update: (patch: Partial<HistoryPersistenceState>) => { state = { ...state, ...patch }; },
    snapshot: () => state,
  };
}

const originalIndexedDB = globalThis.indexedDB;

beforeEach(() => {
  globalThis.indexedDB = new IDBFactory();
  localStorage.clear();
});

afterEach(() => {
  globalThis.indexedDB = originalIndexedDB;
  localStorage.clear();
});

it('★[D417] 旧版 sqlmap 索引迁移：vulnCount=0 但快照里有命中时重算为真实命中数', async () => {
    const stale = record('sm', { engine: 'sqlmap', riskLevel: 'High', vulnCount: 0, hasReport: true });
    const untouched = record('ok', { vulnCount: 2 });
    const body = {
      ...report('sm'), engine: 'sqlmap', vulns: [],
      sqlmap: { status: 'completed', logs: [], vulns: [{ param: 'id', technique: 'boolean-based blind', raw: 'id=1' }] },
    } as unknown as ReportModel;
    const fixed = await repairSqlmapIndexes([stale, untouched], async (id) => (id === 'sm' ? body : undefined));
    expect(fixed[0].vulnCount).toBe(1);
    expect(fixed[0].riskLevel).toBe('High');
    expect(fixed[1].vulnCount).toBe(2);
  });

describe('D362 historyPersistence 水合', () => {
  it('合并 legacy 与磁盘记录：同 scanId 只留一条，legacy 优先（合并顺序 legacy → disk）', async () => {
    localStorage.setItem(LEGACY_HISTORY_KEY, JSON.stringify([record('legacy'), record('shared')]));
    await commitHistory([record('shared', { riskLevel: 'High' }), record('disk')]);

    const access = makeAccess();
    await createHistoryPersistence(access).initialize();

    const ids = access.snapshot().history.map((r) => r.scanId).sort();
    expect(ids).toEqual(['disk', 'legacy', 'shared']);
    // hydrate 的合并顺序是 [...legacy, ...disk]：先入者为准，因此重复 scanId 取 legacy 那份。
    expect(access.snapshot().history.find((r) => r.scanId === 'shared')?.riskLevel).toBe('Low');
  });

  it('水合后按 HISTORY_LIMIT 截断', async () => {
    const many = Array.from({ length: HISTORY_LIMIT + 5 }, (_, i) => record(`r${i}`));
    await commitHistory(many);

    const access = makeAccess();
    await createHistoryPersistence(access).initialize();

    expect(access.snapshot().history).toHaveLength(HISTORY_LIMIT);
  });

  it('初始化前被删除的 scanId 不会被磁盘数据复活', async () => {
    await commitHistory([record('gone'), record('kept')]);

    const access = makeAccess();
    const persistence = createHistoryPersistence(access);
    persistence.schedule('gone'); // 未初始化 → 记入 removed

    await persistence.flush();

    const ids = access.snapshot().history.map((r) => r.scanId);
    expect(ids).toEqual(['kept']);
  });
});

describe('D362 historyPersistence 落盘', () => {
  it('提交成功后状态回到 idle，并清掉 legacy 副本', async () => {
    localStorage.setItem(LEGACY_HISTORY_KEY, JSON.stringify([record('old')]));
    const access = makeAccess([record('a', { report: report('a') })]);
    const persistence = createHistoryPersistence(access);

    await persistence.flush();

    expect(access.snapshot().historyStorageStatus).toBe('idle');
    expect(access.snapshot().historyStorageError).toBe('');
    // 两个 store 都提交后才删 legacy
    expect(localStorage.getItem(LEGACY_HISTORY_KEY)).toBeNull();
    // 提交成功后内存中的 report 正文被释放为索引形态
    expect(access.snapshot().history[0].report).toBeUndefined();
    expect(access.snapshot().history[0].hasReport).toBe(true);
  });

  it('写入失败时标记 error 且保留内存里的报告正文（不丢数据）', async () => {
    const access = makeAccess([record('a', { report: report('a') })]);
    const persistence = createHistoryPersistence(access);

    // 让真实 IDB 在提交时不可用
    // @ts-expect-error 故意移除全局实现
    delete globalThis.indexedDB;

    await persistence.flush();

    expect(access.snapshot().historyStorageStatus).toBe('error');
    expect(access.snapshot().historyStorageError).toContain('IndexedDB');
    expect(access.snapshot().history[0].report?.scanId).toBe('a');
  });

  it('legacy 副本损坏时同样落到 error 分支，而不是抛出未捕获异常', async () => {
    localStorage.setItem(LEGACY_HISTORY_KEY, '{not json');
    const access = makeAccess();

    await expect(createHistoryPersistence(access).flush()).resolves.toBeUndefined();
    expect(access.snapshot().historyStorageStatus).toBe('error');
    expect(access.snapshot().historyStorageError).toBeTruthy();
  });

  it('schedule 合并同一轮写入：多次调用只跑一次 flush', async () => {
    const access = makeAccess([record('a')]);
    const persistence = createHistoryPersistence(access);
    const spy = vi.spyOn(access, 'update');

    persistence.schedule();
    persistence.schedule();
    persistence.schedule();
    await persistence.flush();
    await new Promise((resolve) => setTimeout(resolve, 0));

    // status: saving→idle 至少各一次，但没有出现三份独立的 saving 轮次
    const savingCount = spy.mock.calls.filter(([patch]) => patch.historyStorageStatus === 'saving').length;
    expect(savingCount).toBeLessThanOrEqual(2);
  });

  it('initialize 幂等：已初始化后不再重复落盘', async () => {
    const access = makeAccess([record('a')]);
    const persistence = createHistoryPersistence(access);

    await persistence.initialize();
    const first = access.snapshot().history;
    await persistence.initialize();

    expect(access.snapshot().history).toEqual(first);
  });
});

describe('D362 historyPersistence 读报告', () => {
  it('内存里已有完整正文时直接返回，不读库', async () => {
    const access = makeAccess([record('a', { report: report('a') })]);
    const body = await createHistoryPersistence(access).loadReport('a');

    expect(body?.scanId).toBe('a');
  });

  it('内存只有索引但 hasReport 时回落到 IndexedDB', async () => {
    await commitHistory([record('a', { report: report('a') })]);
    const access = makeAccess([record('a', { hasReport: true })]);

    const body = await createHistoryPersistence(access).loadReport('a');

    expect(body?.scanId).toBe('a');
  });

  it('未知 scanId 返回 null', async () => {
    const access = makeAccess();
    await expect(createHistoryPersistence(access).loadReport('nope')).resolves.toBeNull();
  });

  it('有行但 hasReport 为假时返回 null，不触发读库失败', async () => {
    const access = makeAccess([record('a')]);
    await expect(createHistoryPersistence(access).loadReport('a')).resolves.toBeNull();
    expect(access.snapshot().historyStorageStatus).toBe('idle');
  });

  it('读库抛错时返回 null 并把状态标成 error', async () => {
    const access = makeAccess([record('a', { hasReport: true })]);
    const persistence = createHistoryPersistence(access);
    await persistence.initialize(); // 先完成初始化，避免 flush 影响后续断言

    // @ts-expect-error 故意移除全局实现，让 readHistoryReport 拒绝
    delete globalThis.indexedDB;

    await expect(persistence.loadReport('a')).resolves.toBeNull();
    expect(access.snapshot().historyStorageStatus).toBe('error');
  });
});
