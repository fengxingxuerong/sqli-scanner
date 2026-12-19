import { historyIndex, legacyHistory, HISTORY_LIMIT, LEGACY_HISTORY_KEY } from './historyRecords';
import type { HistoryRecord, ReportModel } from '../shared/types';
import { commitHistory, readHistoryIndex, readHistoryReport } from './historyDatabase';
import { storageRemove } from '../shared/safeStorage';

export interface HistoryPersistenceState {
  history: HistoryRecord[];
  historyStorageStatus: 'idle' | 'saving' | 'error';
  historyStorageError: string;
}

interface HistoryAccess {
  get: () => HistoryPersistenceState;
  update: (state: Partial<HistoryPersistenceState>) => void;
}

/**
 * [D417] 迁移旧版 sqlmap 历史索引：老版本把 sqlmap 扫描的 vulnCount 恒记为 0
 * （命中实际在 report.sqlmap.vulns），导致历史卡片「风险 高危 + 未发现漏洞」自相矛盾。
 * 只对可疑行（sqlmap + 0 + 有报告）按报告快照重算索引，正常情况下零额外读库。
 */
export async function repairSqlmapIndexes(
  rows: HistoryRecord[],
  loadReport: (scanId: string) => Promise<ReportModel | undefined> = readHistoryReport
): Promise<HistoryRecord[]> {
  const out: HistoryRecord[] = [];
  for (const row of rows) {
    if (row.engine === 'sqlmap' && row.vulnCount === 0 && row.hasReport) {
      const body = await loadReport(row.scanId).catch(() => undefined);
      if (body) { out.push(historyIndex({ ...row, report: body })); continue; }
    }
    out.push(row);
  }
  return out;
}

/** Coalesce writes, retain failed bodies, and do not resurrect deletions during hydration. */
class HistoryPersistence {
  private initialized = false;
  private writing: Promise<void> | undefined;
  private revision = 0;
  private scheduled = false;
  private removed = new Set<string>();
  constructor(private access: HistoryAccess) {}

  private fail(error: unknown) {
    this.access.update({ historyStorageStatus: 'error', historyStorageError: error instanceof Error ? error.message : 'History storage failed' });
  }

  private async hydrate() {
    const disk = await repairSqlmapIndexes(await readHistoryIndex());
    const legacy = legacyHistory();
    const merged = new Map(this.access.get().history.map((record) => [record.scanId, record]));
    for (const record of [...legacy, ...disk]) {
      if (!this.removed.has(record.scanId) && !merged.has(record.scanId)) merged.set(record.scanId, record);
    }
    this.access.update({ history: [...merged.values()].slice(0, HISTORY_LIMIT) });
    this.initialized = true;
    this.removed.clear();
  }

  private async persist() {
    this.access.update({ historyStorageStatus: 'saving', historyStorageError: '' });
    try {
      if (!this.initialized) await this.hydrate();
      let savedRevision;
      do {
        savedRevision = this.revision;
        const snapshot = this.access.get().history;
        await commitHistory(snapshot);
        const saved = new Set(snapshot);
        this.access.update({ history: this.access.get().history.map((record) => saved.has(record) ? historyIndex(record) : record) });
      } while (this.revision !== savedRevision);
      // Do not discard the legacy copy until both database stores have committed.
      storageRemove(LEGACY_HISTORY_KEY);
      this.access.update({ historyStorageStatus: 'idle', historyStorageError: '' });
    } catch (error) { this.fail(error); }
  }

  flush = (): Promise<void> => {
    if (!this.writing) this.writing = this.persist().finally(() => { this.writing = undefined; });
    return this.writing;
  };

  initialize = (): Promise<void> => this.initialized ? Promise.resolve() : this.flush();

  schedule = (scanId?: string) => {
    if (scanId && !this.initialized) this.removed.add(scanId);
    this.revision += 1;
    if (this.scheduled) return;
    this.scheduled = true;
    queueMicrotask(() => { this.scheduled = false; void this.flush(); });
  };

  loadReport = async (scanId: string): Promise<ReportModel | null> => {
    const row = this.access.get().history.find((record) => record.scanId === scanId);
    const pending = row?.report;
    if (pending?.scanId === scanId && pending.target) return pending;
    if (!row?.hasReport) return null;
    try { return await readHistoryReport(scanId) ?? null; }
    catch (error) { this.fail(error); return null; }
  };
}

export function createHistoryPersistence(access: HistoryAccess) {
  const persistence = new HistoryPersistence(access);
  return { initialize: persistence.initialize, schedule: persistence.schedule, flush: persistence.flush, loadReport: persistence.loadReport };
}
