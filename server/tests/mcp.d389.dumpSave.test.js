// ============================================================================
// tests/mcp.d389.dumpSave.test.js —— [D389] MCP 拖库参数透传 + save_report 落盘
// ============================================================================
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildToolDispatch, createToolContext } from '../src/mcp/tools.js';

const parse = (result) => JSON.parse(result.content[0].text);

function capturingManager(report) {
  const started = [];
  return {
    started,
    scans: new Map(),
    async start(sanitized) { started.push(sanitized); return 'scan-d389'; },
    status: () => ({ scanId: 'scan-d389', status: 'finished', vulns: 0, points: 0 }),
    getReport: (id) => (id === 'scan-d389' ? report : null),
    exportReport: (_id, fmt, rep) => (fmt === 'markdown' ? `# 报告 ${rep.scanId}` : JSON.stringify(rep, null, 2)),
  };
}

test('[D389] run_scan 透传拖库/定库参数（dbms/unionCols/hex/knownPoint/dumpWhere/extractScope）', async () => {
  const manager = capturingManager({ scanId: 'scan-d389', vulns: [] });
  const dispatch = buildToolDispatch(createToolContext({ scanManager: manager }));
  const run = parse(await dispatch.callTool('run_scan', {
    url: 'http://example.invalid/item?id=1',
    testParameter: 'id',
    dump: true,
    dbms: 'SQLite',
    unionCols: 5,
    hex: true,
    knownPoint: { param: 'id', quote: "'", techniques: ['error', 'boolean'] },
    dumpWhere: 'id > 0',
    extractScope: { mode: 'tables', tables: ['products'], keyword: 'pro', user: 'admin', excludeSysdbs: true, blindDump: true },
  }));
  assert.equal(run.status, 'started');
  assert.equal(manager.started.length, 1);
  const cfg = manager.started[0].config;
  assert.equal(cfg.enableExtract, true);
  assert.equal(cfg.dbms, 'SQLite');
  assert.equal(cfg.unionCols, '5');
  assert.equal(cfg.hex, true);
  assert.deepEqual(cfg.knownPoint, { param: 'id', quote: "'", techniques: ['error', 'boolean'] });
  assert.equal(cfg.dumpWhere, 'id > 0');
  assert.equal(cfg.extractScope.mode, 'tables');
  assert.deepEqual(cfg.extractScope.tables, ['products']);
  assert.equal(cfg.extractScope.keyword, 'pro');
  assert.equal(cfg.extractScope.user, 'admin');
  assert.equal(cfg.extractScope.excludeSysdbs, true);
  assert.equal(cfg.extractScope.blindDump, undefined, 'extractScope 不得夹带 blindDump，只能走顶层显式参数');
});

test('[D389] 顶层 blindDump 仍保留 opt-in 语义；非法的 unionCols 由 sanitizeStart 丢弃', async () => {
  const manager = capturingManager({ scanId: 'scan-d389', vulns: [] });
  const dispatch = buildToolDispatch(createToolContext({ scanManager: manager }));
  await dispatch.callTool('run_scan', { url: 'http://example.invalid/item?id=1', blindDump: true, unionCols: 9999 });
  const cfg = manager.started[0].config;
  assert.equal(cfg.extractScope.blindDump, true);
  assert.equal(cfg.enableExtract, true);
  assert.equal(cfg.unionCols, undefined);
});

test('[D389] save_report 将完整报告落盘到 SQLI_MCP_REPORT_DIR 并返回 savedPath', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'mcp-d389-report-'));
  const previous = process.env.SQLI_MCP_REPORT_DIR;
  process.env.SQLI_MCP_REPORT_DIR = dir;
  try {
    const report = { scanId: 'scan-d389', summary: { verdict: 'vulnerability_found' }, vulns: [] };
    const dispatch = buildToolDispatch(createToolContext({ scanManager: capturingManager(report) }));
    const saved = parse(await dispatch.callTool('save_report', { scanId: 'scan-d389', format: 'markdown', fileName: 'pentest-report' }));
    assert.equal(saved.savedPath, join(dir, 'pentest-report.md'));
    assert.equal(existsSync(saved.savedPath), true);
    assert.equal(readFileSync(saved.savedPath, 'utf8'), '# 报告 scan-d389');
    assert.ok(saved.bytes > 0);
    const auto = parse(await dispatch.callTool('save_report', { scanId: 'scan-d389', format: 'json' }));
    assert.equal(auto.savedPath, join(dir, 'scan-d389.json'));
    assert.deepEqual(JSON.parse(readFileSync(auto.savedPath, 'utf8')).scanId, 'scan-d389');
  } finally {
    if (previous === undefined) delete process.env.SQLI_MCP_REPORT_DIR;
    else process.env.SQLI_MCP_REPORT_DIR = previous;
    rmSync(dir, { recursive: true, force: true });
  }
});

test('[D389] save_report 拒绝路径穿越文件名、非法格式与不存在的 scanId', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'mcp-d389-report-'));
  const previous = process.env.SQLI_MCP_REPORT_DIR;
  process.env.SQLI_MCP_REPORT_DIR = dir;
  try {
    const dispatch = buildToolDispatch(createToolContext({
      scanManager: capturingManager({ scanId: 'scan-d389', vulns: [] }),
    }));
    const traversal = await dispatch.callTool('save_report', { scanId: 'scan-d389', format: 'markdown', fileName: '../evil.md' });
    assert.equal(traversal.isError, true);
    assert.equal(parse(traversal).error.code, 'INVALID_PARAM');
    assert.equal(existsSync(join(dir, '..', 'evil.md')), false);
    const badFormat = await dispatch.callTool('save_report', { scanId: 'scan-d389', format: 'pdf' });
    assert.equal(badFormat.isError, true);
    assert.equal(parse(badFormat).error.code, 'INVALID_PARAM');
    const missing = await dispatch.callTool('save_report', { scanId: 'missing-d389', format: 'markdown' });
    assert.equal(missing.isError, true);
    assert.equal(parse(missing).error.code, 'SCAN_NOT_FOUND');
  } finally {
    if (previous === undefined) delete process.env.SQLI_MCP_REPORT_DIR;
    else process.env.SQLI_MCP_REPORT_DIR = previous;
    rmSync(dir, { recursive: true, force: true });
  }
});
