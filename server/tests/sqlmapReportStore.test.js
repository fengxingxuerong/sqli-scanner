// [D412] sqlmap 报告快照存储单测：落盘/回读/脱敏/淘汰/非法 id
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  mkdtempSync, rmSync, readFileSync, writeFileSync, readdirSync, utimesSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  sqlmapReportStoreDir, buildSqlmapSnapshot, saveSqlmapReportSnapshot, readSqlmapReportSnapshot,
} from '../src/services/sqlmapReportStore.js';

/** 用独立临时目录隔离每个用例的 SQLI_SQLMAP_REPORT_DIR（读完还原环境变量并删目录）。 */
function withStore(fn) {
  const dir = mkdtempSync(join(tmpdir(), 'sqlmap-snap-'));
  const prev = process.env.SQLI_SQLMAP_REPORT_DIR;
  process.env.SQLI_SQLMAP_REPORT_DIR = dir;
  try {
    return fn(dir);
  } finally {
    if (prev === undefined) delete process.env.SQLI_SQLMAP_REPORT_DIR;
    else process.env.SQLI_SQLMAP_REPORT_DIR = prev;
    rmSync(dir, { recursive: true, force: true });
  }
}

/** 构造一份带「脏字段」的桥报告：target 里混着 cookie/headers，日志里有 Cookie 行与内嵌凭据 URL。 */
function dirtyReport() {
  return {
    engine: 'sqlmap',
    status: 'completed',
    logs: [
      { level: 'info', text: "Cookie: sid=super-secret", ts: 't1' },
      { level: 'info', text: "url 'http://alice:hunter2@target.example/item?id=1'", ts: 't2' },
    ],
    vulns: [{ param: 'id', technique: 'boolean-based blind', raw: 'id=1 AND 1=1' }],
    target: {
      url: 'http://alice:hunter2@target.example/item?id=1',
      method: 'get',
      cookie: 'sid=super-secret',
      headers: 'Authorization: Bearer super-secret',
      data: 'user=admin&pass=123456',
    },
    startedAt: '2026-12-19T01:00:00.000Z',
    finishedAt: '2026-12-19T01:00:09.000Z',
  };
}

test('sqlmapReportStoreDir：未设 SQLI_SQLMAP_REPORT_DIR 时落在台账根目录的 _sqlmap-reports/', () => {
  const prevSnap = process.env.SQLI_SQLMAP_REPORT_DIR;
  const prevLedger = process.env.SQLI_LEDGER_DIR;
  delete process.env.SQLI_SQLMAP_REPORT_DIR;
  process.env.SQLI_LEDGER_DIR = join(tmpdir(), 'sqlmap-snap-ledger-root');
  try {
    const dir = sqlmapReportStoreDir();
    assert.match(dir, /_sqlmap-reports$/);
    assert.ok(dir.includes('sqlmap-snap-ledger-root'), '应跟台账根目录同源');
  } finally {
    if (prevSnap === undefined) delete process.env.SQLI_SQLMAP_REPORT_DIR;
    else process.env.SQLI_SQLMAP_REPORT_DIR = prevSnap;
    if (prevLedger === undefined) delete process.env.SQLI_LEDGER_DIR;
    else process.env.SQLI_LEDGER_DIR = prevLedger;
  }
});

test('buildSqlmapSnapshot：target 只留 {url,method}，url/日志凭据打码，vulns 与时间保留', () => {
  const s = buildSqlmapSnapshot(dirtyReport());
  assert.equal(s.engine, 'sqlmap');
  assert.equal(s.status, 'completed');
  assert.deepEqual(Object.keys(s.target).sort(), ['method', 'url']);
  assert.equal(s.target.method, 'get');
  assert.ok(!s.target.url.includes('hunter2'), 'url 内嵌凭据必须打码');
  assert.match(s.target.url, /\[REDACTED\]/);
  assert.ok(!JSON.stringify(s).includes('super-secret'), 'Cookie/Authorization 明文不得进快照');
  assert.ok(!JSON.stringify(s).includes('123456'), 'body 凭据不得进快照');
  assert.ok(!s.logs[0].text.includes('super-secret'), '日志 Cookie 行必须打码');
  assert.ok(!s.logs[1].text.includes('hunter2'), '日志 URL 内嵌凭据必须打码');
  assert.deepEqual(s.vulns, [{ param: 'id', technique: 'boolean-based blind', raw: 'id=1 AND 1=1' }]);
  assert.equal(s.startedAt, '2026-12-19T01:00:00.000Z');
  assert.equal(s.finishedAt, '2026-12-19T01:00:09.000Z');
});

test('buildSqlmapSnapshot：畸形入参不崩（logs/vulns/target 缺省），非对象日志原样保留', () => {
  const s = buildSqlmapSnapshot({ logs: ['plain-line', null], status: undefined });
  assert.equal(s.status, 'unknown');
  assert.deepEqual(s.logs, ['plain-line', null]);
  assert.deepEqual(s.vulns, []);
  assert.deepEqual(s.target, { url: '', method: 'GET' });
});

test('save/read 往返：落盘文件存在且读回同形；畸形 id 与损坏文件返回 null', () => {
  withStore((dir) => {
    const saved = saveSqlmapReportSnapshot('snap-ok_1', dirtyReport());
    assert.equal(saved, join(dir, 'snap-ok_1.json'));
    assert.ok(readdirSync(dir).includes('snap-ok_1.json'));
    const disk = JSON.parse(readFileSync(saved, 'utf-8'));
    assert.equal(disk.status, 'completed');
    assert.equal(disk.vulns.length, 1);

    const back = readSqlmapReportSnapshot('snap-ok_1');
    assert.deepEqual(back, disk, '读回与落盘一致');

    // 路径穿越 / 空 id / 非字符串：一律 null，不落文件
    assert.equal(saveSqlmapReportSnapshot('../evil', dirtyReport()), null);
    assert.equal(saveSqlmapReportSnapshot('a/b', dirtyReport()), null);
    assert.equal(saveSqlmapReportSnapshot('', dirtyReport()), null);
    assert.equal(readSqlmapReportSnapshot('../evil'), null);
    assert.equal(saveSqlmapReportSnapshot('snap-null', null), null);

    // 未落过快照的合法 id：null
    assert.equal(readSqlmapReportSnapshot('never-saved'), null);

    // 内容损坏：warn 后 null，不抛
    writeFileSync(join(dir, 'broken.json'), '{not-json', 'utf-8');
    assert.equal(readSqlmapReportSnapshot('broken'), null);
  });
});

test('SQLMAP_SNAPSHOT_MAX：超出上限按 mtime 淘汰最旧快照', () => {
  withStore((dir) => {
    const prevMax = process.env.SQLMAP_SNAPSHOT_MAX;
    process.env.SQLMAP_SNAPSHOT_MAX = '2';
    try {
      saveSqlmapReportSnapshot('old-1', dirtyReport());
      const oldFile = join(dir, 'old-1.json');
      const past = new Date(Date.now() - 60_000);
      utimesSync(oldFile, past, past);
      saveSqlmapReportSnapshot('new-2', dirtyReport());
      saveSqlmapReportSnapshot('new-3', dirtyReport());
      const left = readdirSync(dir).filter((f) => f.endsWith('.json')).sort();
      assert.deepEqual(left, ['new-2.json', 'new-3.json'], '最旧的 old-1 应被淘汰');
    } finally {
      if (prevMax === undefined) delete process.env.SQLMAP_SNAPSHOT_MAX;
      else process.env.SQLMAP_SNAPSHOT_MAX = prevMax;
    }
  });
});