// [D386] 台账数据安全：原子写、索引尾部半行自愈、备份与完整性计数。
// 全部基于真实临时文件系统（不 mock fs），验证崩溃残留形态下数据仍可读、可继续追加。
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  mkdtempSync, mkdirSync, rmSync, readFileSync, writeFileSync, appendFileSync,
  existsSync, readdirSync, truncateSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const scanLedger = await import('../src/services/scanLedger.js');

function withLedger(fn) {
  const dir = mkdtempSync(join(tmpdir(), 'ledger-durability-'));
  const prev = process.env.SQLI_LEDGER_DIR;
  process.env.SQLI_LEDGER_DIR = dir;
  try {
    return fn(dir);
  } finally {
    if (prev === undefined) delete process.env.SQLI_LEDGER_DIR;
    else process.env.SQLI_LEDGER_DIR = prev;
    rmSync(dir, { recursive: true, force: true });
  }
}

function withPolicy(policy, fn) {
  const prevMax = process.env.SCAN_LEDGER_MAX;
  const prevDays = process.env.SCAN_LEDGER_MAX_DAYS;
  if (policy.max != null) process.env.SCAN_LEDGER_MAX = String(policy.max); else delete process.env.SCAN_LEDGER_MAX;
  if (policy.maxDays != null) process.env.SCAN_LEDGER_MAX_DAYS = String(policy.maxDays); else delete process.env.SCAN_LEDGER_MAX_DAYS;
  try {
    return fn();
  } finally {
    if (prevMax === undefined) delete process.env.SCAN_LEDGER_MAX; else process.env.SCAN_LEDGER_MAX = prevMax;
    if (prevDays === undefined) delete process.env.SCAN_LEDGER_MAX_DAYS; else process.env.SCAN_LEDGER_MAX_DAYS = prevDays;
  }
}

function mkReport(scanId, extra = {}) {
  return {
    scanId,
    target: { url: 'http://127.0.0.1:8151/items?cat=1', method: 'GET', config: {} },
    startedAt: '2026-12-17T01:00:00.000Z',
    finishedAt: '2026-12-17T01:00:05.000Z',
    points: [],
    vulns: [],
    summary: { verdict: 'no_vulnerability_detected' },
    ...extra,
  };
}

test('recordScan: 原子写产物完整且不残留 .tmp 临时文件', () => {
  withLedger((dir) => {
    const rec = scanLedger.recordScan(mkReport('atomic-1'), { html: '<html/>', markdown: '# md', json: '{"k":1}' });
    const names = readdirSync(join(dir, 'atomic-1'));
    assert.ok(names.includes('report.json'));
    assert.ok(names.includes('meta.json'));
    assert.equal(names.some((n) => n.includes('.tmp')), false, `不得残留临时文件：${names.join(',')}`);
    assert.deepEqual(JSON.parse(readFileSync(join(rec.dir, 'report.json'), 'utf8')), { k: 1 });
  });
});

test('appendIndexRow: 尾部半行自愈（备份残留片段后截断，新记录不被粘连）', () => {
  withLedger((dir) => {
    scanLedger.recordScan(mkReport('heal-a'));
    const idx = join(dir, 'index.jsonl');
    const goodBefore = readFileSync(idx, 'utf8');
    // 模拟 append 中途崩溃：写入半截 JSON 且没有换行结尾
    appendFileSync(idx, '{"scanId":"torn-part', 'utf-8');
    scanLedger.recordScan(mkReport('heal-b'));

    const after = readFileSync(idx, 'utf8');
    assert.ok(after.endsWith('\n'), '索引必须以换行结尾');
    const rows = after.split('\n').filter(Boolean).map((l) => JSON.parse(l));
    assert.deepEqual(rows.map((r) => r.scanId), ['heal-a', 'heal-b']);
    assert.ok(after.startsWith(goodBefore), '已有完整记录不得被改动');
    const corrupt = readdirSync(dir).filter((n) => n.startsWith('index.jsonl.corrupt-') && n.endsWith('.bak'));
    assert.equal(corrupt.length, 1, '残留半行必须备份留证');
    assert.equal(readFileSync(join(dir, corrupt[0]), 'utf-8'), '{"scanId":"torn-part');
    assert.deepEqual(scanLedger.listScans(10).map((r) => r.scanId), ['heal-b', 'heal-a']);
  });
});

test('appendIndexRow: 整文件只有半行时截断为空后继续追加', () => {
  withLedger((dir) => {
    writeFileSync(join(dir, 'index.jsonl'), '{"scanId":"only-half', 'utf-8');
    scanLedger.recordScan(mkReport('fresh'));
    const rows = readFileSync(join(dir, 'index.jsonl'), 'utf-8').trim().split('\n').map((l) => JSON.parse(l));
    assert.deepEqual(rows.map((r) => r.scanId), ['fresh']);
  });
});

test('pruneLedger: 重写索引前滚动备份 index.jsonl.bak', () => {
  withLedger((dir) => {
    const oldIso = '2026-01-01T00:00:00.000Z';
    const newIso = '2026-12-17T00:00:00.000Z';
    for (const [id, iso] of [['old-1', oldIso], ['new-1', newIso]]) {
      mkdirSync(join(dir, id), { recursive: true });
      appendFileSync(join(dir, 'index.jsonl'), `${JSON.stringify({ scanId: id, recordedAt: iso })}\n`, 'utf-8');
    }
    const before = readFileSync(join(dir, 'index.jsonl'), 'utf-8');
    withPolicy({ max: 1, maxDays: null }, () => scanLedger.pruneLedger({ now: Date.parse(newIso) }));
    const bak = join(dir, 'index.jsonl.bak');
    assert.equal(existsSync(bak), true, '破坏性重写前必须有备份');
    assert.equal(readFileSync(bak, 'utf-8'), before, '备份内容必须是重写前的完整索引');
    assert.equal(existsSync(join(dir, 'old-1')), false);
  });
});

test('ledgerSummary: 暴露完整性计数（坏行/尾部半行/重复行/备份）且不含路径', () => {
  withLedger((dir) => {
    const empty = scanLedger.ledgerSummary();
    assert.equal(empty.entries, null);
    assert.deepEqual(empty.integrity, { badLines: 0, tornTail: false, duplicateLines: 0, backupPresent: false });

    const idx = join(dir, 'index.jsonl');
    writeFileSync(idx, [
      JSON.stringify({ scanId: 's1' }),
      JSON.stringify({ scanId: 's1' }), // 重复登记
      '{ broken json',
    ].join('\n') + '\n{"scanId":"torn', 'utf-8'); // 尾部半行

    const s = scanLedger.ledgerSummary();
    assert.equal(s.entries, 1);
    assert.equal(s.integrity.badLines, 2, '1 条非法 JSON 行 + 1 条半行均无法解析');
    assert.equal(s.integrity.tornTail, true);
    assert.equal(s.integrity.duplicateLines, 1);
    assert.equal(s.integrity.backupPresent, false);
    assert.ok(!JSON.stringify(s).includes(dir), '不得回显绝对路径');
    // 截掉半行后 tornTail 归零（纯只读检查不改文件）
    truncateSync(idx, Buffer.byteLength(readFileSync(idx, 'utf-8').split('\n').slice(0, -1).join('\n') + '\n'));
    const s2 = scanLedger.ledgerSummary();
    assert.equal(s2.integrity.tornTail, false);
    assert.equal(s2.integrity.badLines, 1);
  });
});

test('getScan: meta.json 损坏时返回 null 而不是抛错拖垮接口', () => {
  withLedger((dir) => {
    mkdirSync(join(dir, 'broken-meta'), { recursive: true });
    writeFileSync(join(dir, 'broken-meta', 'meta.json'), '{ not json', 'utf-8');
    assert.doesNotThrow(() => scanLedger.getScan('broken-meta'));
    assert.equal(scanLedger.getScan('broken-meta'), null);
  });
});
