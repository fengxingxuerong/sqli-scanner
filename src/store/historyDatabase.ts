import type { HistoryRecord, ReportModel } from '../shared/types';
import { historyIndex, sanitizeHistoryReport } from './historyRecords';

const DATABASE = 'sqli-history';
const INDEX = 'history';
const REPORTS = 'reports';

function openDatabase(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    if (typeof indexedDB === 'undefined') { reject(new Error('IndexedDB unavailable')); return; }
    const request = indexedDB.open(DATABASE, 1);
    let blocked = false;
    request.onupgradeneeded = () => {
      request.result.createObjectStore(INDEX, { keyPath: 'scanId' });
      request.result.createObjectStore(REPORTS);
    };
    request.onblocked = () => { blocked = true; reject(new Error('History database blocked by another tab')); };
    request.onerror = () => reject(request.error);
    request.onsuccess = () => {
      if (blocked) { request.result.close(); return; }
      request.result.onversionchange = () => request.result.close();
      resolve(request.result);
    };
  });
}

async function readValue<T>(store: string, key?: string): Promise<T> {
  const db = await openDatabase();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(store, 'readonly');
    const request = key === undefined ? tx.objectStore(store).getAll() : tx.objectStore(store).get(key);
    tx.oncomplete = () => { db.close(); resolve(request.result as T); };
    tx.onabort = () => { db.close(); reject(tx.error || new Error('History read aborted')); };
  });
}

export async function readHistoryIndex(): Promise<HistoryRecord[]> {
  const rows = await readValue<HistoryRecord[]>(INDEX);
  return rows.sort((a, b) => (a.historyOrder ?? 0) - (b.historyOrder ?? 0));
}
export const readHistoryReport = (scanId: string): Promise<ReportModel | undefined> => readValue(REPORTS, scanId);

/** Commit the index and report updates together; report bodies are never JSON-stringified. */
export async function commitHistory(records: HistoryRecord[]): Promise<void> {
  const db = await openDatabase();
  return new Promise((resolve, reject) => {
    const tx = db.transaction([INDEX, REPORTS], 'readwrite');
    tx.oncomplete = () => { db.close(); resolve(); };
    tx.onabort = () => { db.close(); reject(tx.error || new Error('History write aborted')); };
    try {
      const index = tx.objectStore(INDEX);
      const reports = tx.objectStore(REPORTS);
      const keep = new Set(records.map((record) => record.scanId));
      index.clear();
      for (const [position, record] of records.entries()) {
        index.put({ ...historyIndex(record), historyOrder: position });
        if (record.report) reports.put(sanitizeHistoryReport(record.report), record.scanId);
      }
      const cursor = reports.openKeyCursor();
      cursor.onsuccess = () => {
        const item = cursor.result;
        if (!item) return;
        if (!keep.has(String(item.key))) reports.delete(item.key);
        item.continue();
      };
    } catch (error) {
      tx.abort();
      reject(error);
    }
  });
}
