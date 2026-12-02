/* global window, IDBObjectStore, IDBFactory */
import assert from 'node:assert/strict';
import { mkdir, writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';
import { chromium } from 'playwright';
import { preview } from 'vite';

const root = fileURLToPath(new URL('../', import.meta.url));
const output = new URL('../output/history-storage/', import.meta.url);
const legacyKey = 'sqli_scan_history_v1';

function fixture(scanId, bytes = 0) {
  return {
    scanId, engine: 'builtin',
    target: { baseUrl: 'https://example.test/history', method: 'GET', bodyParams: {}, cookieParams: {}, headerParams: {},
      config: { auth: { cookie: 'secret-cookie' }, proxy: 'secret-proxy', sessionDefault: true } },
    startedAt: '2026-12-02T00:00:00Z', finishedAt: '2026-12-02T00:01:00Z',
    dbms: null, points: [], vulns: [], data: null, riskLevel: 'Low',
    summary: { verdict: 'no_vulnerability_detected', storageFixture: 'x'.repeat(bytes) },
  };
}

async function harness(page, base, script) {
  await page.route('**/history-harness', (route) => route.fulfill({ contentType: 'text/html', body: '<!doctype html><title>History storage verification</title>' }));
  await page.route('**/history-harness.js', (route) => route.fulfill({ contentType: 'text/javascript', body: script }));
  await page.goto(`${base}/history-harness`);
  await page.evaluate(async () => { window.historyTest = await import('/history-harness.js'); });
}

async function verifyMigration(page, report) {
  await page.evaluate(({ report, legacyKey }) => {
    localStorage.setItem(legacyKey, JSON.stringify([{ schemaVersion: 1, scanId: report.scanId, target: report.target.baseUrl, riskLevel: 'Low', finishedAt: report.finishedAt, report }]));
  }, { report, legacyKey });
  await page.reload();
  await page.evaluate(async () => {
    window.historyTest = await import('/history-harness.js');
    await window.historyTest.useScanStore.getState().initializeHistory();
  });
  const result = await page.evaluate(async (key) => {
    const state = window.historyTest.useScanStore.getState();
    const stored = await state.loadHistoryReport('legacy');
    return { removed: localStorage.getItem(key) === null, body: stored, summaryOnly: !state.history[0].report, status: state.historyStorageStatus };
  }, legacyKey);
  assert.equal(result.status, 'idle');
  assert.equal(result.removed, true);
  assert.equal(result.summaryOnly, true);
  assert.equal(result.body.target.config.auth, null);
  assert.equal(result.body.target.config.proxy, null);
  assert.equal(result.body.target.config.sessionDefault, true);
}

async function verifyLargeReport(page) {
  const report = fixture('large', 10 * 1024 * 1024);
  const result = await page.evaluate(async (value) => {
    const state = window.historyTest.useScanStore.getState();
    let baselineError = '';
    const before = performance.now();
    try { localStorage.setItem('old-history-probe', JSON.stringify([{ report: value }])); }
    catch (error) { baselineError = error.name; }
    const baselineMs = performance.now() - before;
    localStorage.removeItem('old-history-probe');
    let previous = performance.now();
    let maxGap = 0;
    const timer = setInterval(() => { const now = performance.now(); maxGap = Math.max(maxGap, now - previous); previous = now; }, 4);
    const started = performance.now();
    state.saveScanToHistory(value);
    const callMs = performance.now() - started;
    await state.flushHistory();
    clearInterval(timer);
    const body = await state.loadHistoryReport('large');
    return { baselineMs, baselineError, callMs, maxGap, bytes: body.summary.storageFixture.length,
      status: window.historyTest.useScanStore.getState().historyStorageStatus };
  }, report);
  assert.equal(result.bytes, 10 * 1024 * 1024);
  assert.equal(result.status, 'idle');
  assert.ok(result.callMs < 250, `10MB history save synchronous work exceeded 250ms: ${result.callMs}`);
  assert.ok(result.maxGap < 250, `10MB write stalled event loop: ${result.maxGap}`);
  return result;
}

async function verifyRetention(page) {
  await page.evaluate(async (sample) => {
    const state = window.historyTest.useScanStore.getState();
    for (let i = 0; i < 105; i++) state.saveScanToHistory({ ...sample, scanId: `record-${i}` });
    await state.flushHistory();
  }, fixture('sample', 256 * 1024));
  await page.reload();
  const result = await page.evaluate(async () => {
    window.historyTest = await import('/history-harness.js');
    const state = window.historyTest.useScanStore.getState();
    await state.initializeHistory();
    const rows = window.historyTest.useScanStore.getState().history;
    const last = await state.loadHistoryReport('record-104');
    const pruned = await window.historyTest.readHistoryReport('legacy');
    state.removeHistory('record-104');
    await state.flushHistory();
    const deleted = await window.historyTest.readHistoryReport('record-104');
    return { count: rows.length, first: rows[0].scanId, summaryOnly: rows.every((row) => !row.report),
      bytes: last.summary.storageFixture.length, pruned: !pruned, deleted: !deleted, legacy: localStorage.getItem('sqli_scan_history_v1') };
  });
  assert.equal(result.count, 100);
  assert.equal(result.first, 'record-104');
  assert.equal(result.summaryOnly, true);
  assert.equal(result.bytes, 256 * 1024);
  assert.equal(result.pruned, true);
  assert.equal(result.deleted, true);
  assert.equal(result.legacy, null);
}

async function verifyOfflineUi(page, base) {
  const errors = [];
  page.on('pageerror', (error) => errors.push(error.message));
  page.on('console', (message) => { if (message.type() === 'error') errors.push(message.text()); });
  await page.evaluate(() => { localStorage.setItem('sqli_disclaimer', '1'); localStorage.setItem('sqli_lang', 'en'); });
  await page.route('**/api/**', (route) => route.fulfill({ json: { code: 2001, message: 'No server-side report', data: null } }));
  await page.goto(`${base}/report/record-103`);
  await page.getByRole('tablist', { name: 'Scan Report' }).waitFor();
  await page.screenshot({ path: fileURLToPath(new URL('offline-report.png', output)), fullPage: true });
  await page.goto(`${base}/history`);
  const cards = page.locator('.MuiCard-root[role="button"]');
  await cards.first().waitFor();
  assert.equal(await cards.count(), 20);
  const firstPage = await cards.allTextContents();
  await page.getByRole('button', { name: 'Go to page 2', exact: true }).click();
  assert.equal(await cards.count(), 20);
  assert.notDeepEqual(await cards.allTextContents(), firstPage);
  await page.screenshot({ path: fileURLToPath(new URL('history-page-2.png', output)), fullPage: true });
  assert.deepEqual(errors, []);
}

async function verifyConcurrentUpdates(page) {
  const result = await page.evaluate(async (sample) => {
    const state = window.historyTest.useScanStore.getState();
    state.saveScanToHistory({ ...sample, summary: { revision: 1 } });
    const firstWrite = state.flushHistory();
    state.saveScanToHistory({ ...sample, summary: { revision: 2 } });
    await firstWrite;
    await state.flushHistory();
    return (await window.historyTest.readHistoryReport(sample.scanId)).summary.revision;
  }, fixture('overlapping'));
  assert.equal(result, 2, 'A report saved during an earlier write must persist the newer version');
}

async function verifyRollback(page, report) {
  const result = await page.evaluate(async ({ report, legacyKey }) => {
    localStorage.setItem(legacyKey, JSON.stringify([{ schemaVersion: 1, scanId: report.scanId, target: report.target.baseUrl, riskLevel: 'Low', finishedAt: report.finishedAt, report }]));
    const original = IDBObjectStore.prototype.put;
    IDBObjectStore.prototype.put = function (...args) {
      if (this.name === 'reports') throw new DOMException('Injected storage quota failure', 'QuotaExceededError');
      return original.apply(this, args);
    };
    const state = window.historyTest.useScanStore.getState();
    state.saveScanToHistory(report);
    await state.flushHistory();
    const failed = window.historyTest.useScanStore.getState();
    const protectedLegacy = localStorage.getItem(legacyKey) !== null;
    const errorStatus = failed.historyStorageStatus;
    IDBObjectStore.prototype.put = original;
    await state.flushHistory();
    return { protectedLegacy, errorStatus, finalStatus: window.historyTest.useScanStore.getState().historyStorageStatus,
      restored: (await state.loadHistoryReport(report.scanId)).scanId, removedAfterRetry: localStorage.getItem(legacyKey) === null };
  }, { report, legacyKey });
  assert.equal(result.protectedLegacy, true);
  assert.equal(result.errorStatus, 'error');
  assert.equal(result.finalStatus, 'idle');
  assert.equal(result.restored, 'retry');
  assert.equal(result.removedAfterRetry, true);
}

async function verifyFailureUi(browser, base) {
  const page = await browser.newPage({ viewport: { width: 390, height: 844 } });
  const errors = [];
  page.on('pageerror', (error) => errors.push(error.message));
  page.on('console', (message) => { if (message.type() === 'error') errors.push(message.text()); });
  try {
    await page.addInitScript(() => {
      localStorage.setItem('sqli_disclaimer', '1');
      localStorage.setItem('sqli_lang', 'en');
      window.realHistoryOpen = IDBFactory.prototype.open;
      IDBFactory.prototype.open = function () { throw new DOMException('Storage permission denied', 'SecurityError'); };
    });
    await page.route('**/api/**', (route) => route.fulfill({ json: { code: 0, data: { scans: [], total: 0 } } }));
    await page.goto(`${base}/history`);
    await page.locator('#main-content .MuiContainer-root').first().waitFor();
    await page.getByRole('button', { name: 'Retry save' }).waitFor();
    await page.screenshot({ path: fileURLToPath(new URL('storage-failed.png', output)), fullPage: true, animations: 'disabled' });
    await page.evaluate(() => { IDBFactory.prototype.open = window.realHistoryOpen; });
    await page.getByRole('button', { name: 'Retry save' }).click();
    await page.getByRole('button', { name: 'Retry save' }).waitFor({ state: 'hidden' });
    await page.screenshot({ path: fileURLToPath(new URL('storage-recovered.png', output)), fullPage: true, animations: 'disabled' });
    assert.deepEqual(errors, []);
  } finally { await page.close(); }
}

async function main() {
  const script = await build({ stdin: { contents: "export {useScanStore} from './src/store/scanStore'; export {readHistoryReport} from './src/store/historyDatabase';", resolveDir: root, loader: 'ts' }, bundle: true, write: false, format: 'esm', platform: 'browser' });
  const browser = await chromium.launch({ channel: process.env.UI_BROWSER_CHANNEL || (process.platform === 'win32' ? 'msedge' : undefined) });
  const server = await preview({ root, preview: { host: '127.0.0.1', port: 0, strictPort: false } });
  try {
    await mkdir(output, { recursive: true });
    const base = server.resolvedUrls.local[0].replace(/\/$/, '');
    const page = await browser.newPage();
    await harness(page, base, script.outputFiles[0].text);
    await verifyMigration(page, fixture('legacy'));
    const performance = await verifyLargeReport(page);
    await verifyRetention(page);
    await verifyRollback(page, fixture('retry'));
    await verifyConcurrentUpdates(page);
    await verifyOfflineUi(page, base);
    await page.close();
    await verifyFailureUi(browser, base);
    await writeFile(new URL('results.json', output), JSON.stringify({ passed: ['migration', '10MB roundtrip', '100 records and reload', 'retention and deletion', 'rollback and retry', 'overlapping writes', 'offline report page', 'pagination', 'visible failure and recovery'], performance }, null, 2));
    console.log('PASS 9 real-browser history storage scenarios', JSON.stringify(performance));
  } finally { await browser.close(); await new Promise((resolve) => server.httpServer.close(resolve)); }
}

main().catch((error) => { console.error(error); process.exitCode = 1; });
