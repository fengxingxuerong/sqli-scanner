// [D426] sqlmap 枚举/拖库结构化解析器单测：块解析/行上限/产物线索/Markdown+HTML 渲染/桥接 SQLite 格式补全
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  createSqlmapResultCollector, parseSqlmapStructured, hasSqlmapStructured,
  sqlmapStructuredMarkdown, sqlmapStructuredHtml,
} from '../src/engine/sqlmapResultParser.js';
import { buildArgs } from '../src/engine/sqlmapBridge.js';

const SAMPLE = [
  '[10:00:00] [INFO] the back-end DBMS is MySQL',
  'back-end DBMS: MySQL >= 5.7',
  "current database: 'appdb'",
  "current user: 'app'@'localhost'",
  "hostname: 'db01'",
  'current user is DBA: False',
  'available databases [2]:',
  '[*] appdb',
  '[*] archive_db',
  'Database: appdb',
  '[2 tables]',
  '+----------+',
  '| orders   |',
  '| users    |',
  '+----------+',
  'Database: appdb',
  'Table: users',
  '[2 columns]',
  '+----------+---------+',
  '| Column   | Type    |',
  '+----------+---------+',
  '| id       | int(11) |',
  '| name     | varchar |',
  '+----------+---------+',
  'Database: appdb',
  'Table: users',
  '[3 entries]',
  '+----+--------+',
  '| id | name   |',
  '+----+--------+',
  '| 1  | alice  |',
  '| 2  | <bob>  |',
  '| 3  | 张三   |',
  '+----+--------+',
  "[10:00:01] [INFO] table 'appdb.users' dumped to SQLITE database '/tmp/x/127.0.0.1/dump/appdb.sqlite3'",
  '[*] ending @ 10:00:01 /2026-12-21/',
].join('\n').split('\n');

test('[D426] 解析 --dbs/--tables/--columns/--dump 全链路输出与元信息', () => {
  const r = parseSqlmapStructured(SAMPLE);
  assert.equal(r.info.dbms, 'MySQL >= 5.7');
  assert.equal(r.info.currentDb, 'appdb');
  assert.equal(r.info.currentUser, "app'@'localhost");
  assert.equal(r.info.hostname, 'db01');
  assert.equal(r.info.isDba, false);
  assert.deepEqual(r.databases, ['appdb', 'archive_db']);
  assert.deepEqual(r.tables, [{ database: 'appdb', name: 'orders' }, { database: 'appdb', name: 'users' }]);
  assert.deepEqual(r.columns, [
    { database: 'appdb', table: 'users', name: 'id', type: 'int(11)' },
    { database: 'appdb', table: 'users', name: 'name', type: 'varchar' },
  ]);
  assert.equal(r.dumps.length, 1);
  const d = r.dumps[0];
  assert.equal(d.database, 'appdb');
  assert.equal(d.table, 'users');
  assert.deepEqual(d.columns, ['id', 'name']);
  assert.equal(d.rowCount, 3);
  assert.equal(d.truncated, false);
  assert.deepEqual(d.rows, [{ id: '1', name: 'alice' }, { id: '2', name: '<bob>' }, { id: '3', name: '张三' }]);
  assert.deepEqual(r.artifacts, [{ file: 'appdb.sqlite3', database: 'appdb', tables: ['users'] }]);
  assert.deepEqual(r.counts, { databases: 2, tables: 2, columns: 2, dumpTables: 1, dumpRows: 3 });
  assert.equal(hasSqlmapStructured(r), true);
});

test('[D426] 拖库行数超上限时截断保留前 N 行并标记 truncated / rowCount 仍为真实总数', () => {
  const c = createSqlmapResultCollector({ rowCap: 2 });
  for (const line of SAMPLE) c.feed(line);
  c.finish();
  const r = c.snapshot();
  const d = r.dumps[0];
  assert.equal(d.rows.length, 2);
  assert.equal(d.rowCount, 3);
  assert.equal(d.truncated, true);
  assert.equal(r.counts.dumpRows, 2);
});

test('[D426] 无枚举输出时 hasSqlmapStructured=false；日志碎片不会误报', () => {
  const logs = ['GET parameter id is vulnerable', 'sqlmap identified 1 injection point', '[INFO] ending'];
  const r = parseSqlmapStructured(logs);
  assert.equal(hasSqlmapStructured(r), false);
  assert.equal(r.counts.tables, 0);
  assert.deepEqual(sqlmapStructuredMarkdown({ result: r }), []);
  assert.equal(sqlmapStructuredHtml({ result: r }), '');
});

test('[D426] Markdown/HTML 片段渲染结构化结果与 SQLite 产物并做转义', () => {
  const result = parseSqlmapStructured(SAMPLE);
  const report = {
    result,
    artifacts: [{ id: 'appdb.sqlite3', name: 'appdb.sqlite3', kind: 'sqlite', size: 8192 }],
  };
  const md = sqlmapStructuredMarkdown(report).join('\n');
  assert.match(md, /## 提取结果/);
  assert.match(md, /表清单/);
  assert.match(md, /\| appdb \| users \|/);
  assert.match(md, /拖库数据：appdb\.users/);
  assert.match(md, /<bob>/);
  assert.match(md, /appdb\.sqlite3（8192 字节，SQLite）/);
  const html = sqlmapStructuredHtml(report);
  assert.match(html, /<h2>提取结果<\/h2>/);
  assert.match(html, /&lt;bob&gt;/, 'HTML 必须转义');
  assert.ok(!html.includes('<b>'), '不得渲染原始 HTML');
  assert.match(html, /appdb\.sqlite3/);
});

test('[D426] 桥接 buildArgs：拖库自动补 --dump-format=SQLITE，显式指定或其他动作不补', () => {
  const mk = (sqlmap) => ({ target: { url: 'http://t.local/a?id=1' }, config: { sqlmap } });
  const dumpExtra = buildArgs(mk({ extraArgs: '--dump -T users' }));
  assert.ok(dumpExtra.includes('--dump-format=SQLITE'));
  assert.equal(dumpExtra.at(-1), '--batch');
  const explicit = buildArgs(mk({ extraArgs: '--dump -T users --dump-format=CSV' }));
  assert.ok(explicit.includes('--dump-format'));
  assert.equal(explicit[explicit.indexOf('--dump-format') + 1], 'CSV');
  assert.ok(!explicit.includes('--dump-format=SQLITE'));
  const tables = buildArgs(mk({ extraArgs: '--tables' }));
  assert.ok(!tables.some((a) => a.startsWith('--dump-format')));
  const structuredDump = buildArgs(mk({ dump: true }));
  assert.ok(structuredDump.includes('--dump'));
  assert.ok(structuredDump.includes('--dump-format=SQLITE'));
});