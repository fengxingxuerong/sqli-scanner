// [D355] 服务端终结路径 → 台账队列的集成测试（真实 fs，不 mock 落盘层）。
//
// 覆盖的是「接线」而不是队列本身（队列单测在 ledgerQueue.test.js）：
//   ① 扫描终结事件真的会经 persistScan → enqueueLedgerWrite → recordScanAsync 落到 <dir>/<scanId>/；
//   ② scan_error 不落盘（出错扫描没有可交付结论）；
//   ③ 写盘失败不打断扫描终结，但必须在 /api/health 的 ledger.queue 上看得见（failed/lastError）。
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const { trackScanTerminal } = await import('../src/api/scanGovernance.js');
const { flushLedgerWrites, ledgerQueueStats, ledgerQueueHealth, _resetLedgerQueueForTest } =
  await import('../src/services/ledgerQueue.js');

const SCAN_ID = 'd355-persist-1';

function makeReport(scanId = SCAN_ID) {
  return {
    scanId,
    target: { url: 'http://t.test/?id=1', method: 'GET' },
    startedAt: '2026-12-02T00:00:00.000Z',
    finishedAt: '2026-12-02T00:10:00.000Z',
    dbms: 'MySQL',
    summary: { verdict: 'vulnerability_detected' },
    points: [{ id: 'p1', url: 'http://t.test/?id=1', method: 'GET' }],
    vulns: [{
      id: 'v1', pointId: 'p1', type: 'boolean-blind', severity: 'high',
      payloads: ["' AND 1=1-- -"],
      poc: { payload: "' AND 1=1-- -", raw: 'GET /?id=1 HTTP/1.1\r\nHost: t.test\r\n\r\n', curl: "curl 'http://t.test/?id=1'" },
    }],
  };
}

/** 假 ScanManager：只提供 persistScan 真正会碰到的那几个成员。 */
function makeSm(report) {
  return {
    scans: new Map([[SCAN_ID, { status: 'running' }]]),
    reportGen: {
      attachPoc: (r) => ({ ...r, pocAttached: true }),
      toHTML: () => '<html><body>d355</body></html>',
      toMarkdown: () => '# d355',
    },
    getReport: (id) => (id === report.scanId ? report : null),
  };
}

function withLedgerDir(fn) {
  const dir = mkdtempSync(join(tmpdir(), 'ledger-persist-'));
  const prev = process.env.SQLI_LEDGER_DIR;
  process.env.SQLI_LEDGER_DIR = dir;
  _resetLedgerQueueForTest();
  return Promise.resolve()
    .then(() => fn(dir))
    .finally(async () => {
      await flushLedgerWrites({ timeoutMs: 2000 }); // 别把队列里的写抛到下一个用例的目录
      if (prev === undefined) delete process.env.SQLI_LEDGER_DIR;
      else process.env.SQLI_LEDGER_DIR = prev;
      rmSync(dir, { recursive: true, force: true });
      _resetLedgerQueueForTest();
    });
}

/** 触发一次终结事件（trackScanTerminal 用 bus.create(scanId) 拿发射器）。 */
function emitTerminal(type, scanId = SCAN_ID) {
  const em = new EventEmitter();
  const bus = { create: () => em };
  const sm = makeSm(makeReport(scanId));
  trackScanTerminal(sm, bus, scanId, () => {});
  em.emit('event', { type });
}

/**
 * 等 persistScan 的 setImmediate 真正跑完并入队。
 * 直接 flush 会扑空：此刻队列还是空的，`chain` 早已 resolved，flush 立刻返回 true。
 */
async function waitEnqueued() {
  await new Promise((r) => setImmediate(r)); // persistScan 自己的 setImmediate
  await new Promise((r) => setImmediate(r)); // 队列首任务开始跑（挂到链上）
}

test('[D355] 扫描终结 → 队列 → 台账目录（html/md/report.json/poc/meta 全落）', async () => {
  await withLedgerDir(async (dir) => {
    emitTerminal('scan_completed');
    await waitEnqueued();
    assert.equal(await flushLedgerWrites({ timeoutMs: 5000 }), true, '队列必须能排空');

    const out = join(dir, SCAN_ID);
    assert.ok(existsSync(out), `台账目录必须存在：${out}`);
    for (const f of ['report.json', 'report.html', 'report.md', 'meta.json']) {
      assert.ok(existsSync(join(out, f)), `${f} 必须落盘`);
    }
    assert.ok(readdirSync(join(out, 'poc')).length >= 1, 'poc/ 至少一条（attachPoc 后的形态才能取到）');

    const meta = JSON.parse(readFileSync(join(out, 'meta.json'), 'utf8'));
    assert.equal(meta.scanId, SCAN_ID);
    assert.equal(meta.verdict, 'vulnerability_detected');
    assert.equal(meta.files.at(-1), 'meta.json', 'meta.json 必须排在 files 末位');

    const idx = readFileSync(join(dir, 'index.jsonl'), 'utf8').trim().split('\n');
    assert.equal(idx.length, 1, '一次扫描只追加一行索引');
    assert.equal(JSON.parse(idx[0]).scanId, SCAN_ID);

    const st = ledgerQueueStats();
    assert.equal(st.completed, 1);
    assert.equal(st.failed, 0);
  });
});

test('[D355] scan_error 不落台账（出错扫描没有可交付结论）', async () => {
  await withLedgerDir(async (dir) => {
    emitTerminal('scan_error');
    await waitEnqueued();
    assert.equal(await flushLedgerWrites({ timeoutMs: 2000 }), true);
    assert.equal(existsSync(join(dir, SCAN_ID)), false, 'scan_error 不得建目录');
    assert.equal(ledgerQueueStats().completed, 0, '根本没有入队');
  });
});

test('[D355] 写盘失败：不抛到终结路径，但 health 的 ledger.queue 看得见', async () => {
  await withLedgerDir(async (dir) => {
    // 把台账目录指到一个「同名普通文件」上：mkdir 必失败（Windows/Linux 都不需要权限位）
    const blocked = join(dir, 'blocked');
    writeFileSync(blocked, 'not a dir');
    process.env.SQLI_LEDGER_DIR = blocked;

    assert.doesNotThrow(() => emitTerminal('scan_completed'), '落盘失败不能抛回终结路径');
    await waitEnqueued();
    assert.equal(await flushLedgerWrites({ timeoutMs: 5000 }), true);

    const st = ledgerQueueStats();
    assert.equal(st.failed, 1, '失败必须计数');
    assert.equal(st.completed, 0);

    const health = ledgerQueueHealth();
    assert.equal(health.lastError, 'write-failed', 'health 只给类别，不给含路径的原始错误串');
    assert.equal(health.failureRate, 1, '[D358] 唯一一条落盘失败 → 失败率 1（真实代码路径）');
    assert.ok(!JSON.stringify(health).includes(blocked), 'health 不得回显路径');
  });
});

test('[D355] SCAN_LEDGER=0 时不落盘（关闭开关仍有效）', async () => {
  await withLedgerDir(async (dir) => {
    const prev = process.env.SCAN_LEDGER;
    process.env.SCAN_LEDGER = '0';
    try {
      emitTerminal('scan_completed');
      await waitEnqueued();
      await flushLedgerWrites({ timeoutMs: 2000 });
      assert.equal(existsSync(join(dir, SCAN_ID)), false);
      assert.equal(ledgerQueueStats().completed, 0);
    } finally {
      if (prev === undefined) delete process.env.SCAN_LEDGER;
      else process.env.SCAN_LEDGER = prev;
    }
  });
});
