// [D426] sqlmap SQLite 拖库产物：落盘/读取/路径防护/快照清理/临时目录清理/下载与导出路由
import { test } from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import {
  mkdtempSync, mkdirSync, writeFileSync, rmSync, existsSync, readFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  captureSqlmapArtifacts, resolveSqlmapArtifactPath, cleanupSqlmapOutDir,
  buildSqlmapSnapshot, saveSqlmapReportSnapshot, readSqlmapReportSnapshot,
} from '../src/services/sqlmapReportStore.js';
import { sqlmapRoutes, bridge } from '../src/api/sqlmapRoutes.js';
import { listenAppSafe } from './support/listenSafe.js';

function withStore(fn) {
  const dir = mkdtempSync(join(tmpdir(), 'sqlmap-d426-store-'));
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

function fakeOutDir() {
  const out = mkdtempSync(join(tmpdir(), 'sqli-scanner-sqlmap-'));
  mkdirSync(join(out, '127.0.0.1', 'dump'), { recursive: true });
  writeFileSync(join(out, '127.0.0.1', 'dump', 'appdb.sqlite3'), Buffer.from('SQLite format 3\0dummy'));
  writeFileSync(join(out, '127.0.0.1', 'session.sqlite'), 'not-a-dump');
  return out;
}

test('[D426] capture：只复制 dump/ 下的 .sqlite3，元数据齐全，session.sqlite 不落盘', () => {
  withStore(() => {
    const out = fakeOutDir();
    try {
      const list = captureSqlmapArtifacts('scanA1', out, {
        artifacts: [{ file: 'appdb.sqlite3', database: 'appdb', tables: ['users'] }],
      });
      assert.equal(list.length, 1);
      assert.equal(list[0].id, 'appdb.sqlite3');
      assert.equal(list[0].kind, 'sqlite');
      assert.equal(list[0].database, 'appdb');
      assert.deepEqual(list[0].tables, ['users']);
      assert.ok(list[0].size > 0);
      const p = resolveSqlmapArtifactPath('scanA1', 'appdb.sqlite3');
      assert.ok(p && existsSync(p));
      assert.match(readFileSync(p, 'utf8'), /^SQLite format 3/);
      assert.equal(resolveSqlmapArtifactPath('scanA1', '../scanA1.json'), null, '路径穿越必须拒绝');
      assert.equal(resolveSqlmapArtifactPath('scanA1', 'nope.sqlite3'), null);
    } finally { rmSync(out, { recursive: true, force: true }); }
  });
});

test('[D426] cleanup：只删除 os.tmpdir() 下 sqli-scanner-sqlmap-* 目录', () => {
  const out = fakeOutDir();
  cleanupSqlmapOutDir(out);
  assert.equal(existsSync(out), false);
  const other = mkdtempSync(join(tmpdir(), 'other-dir-'));
  try {
    cleanupSqlmapOutDir(other);
    assert.equal(existsSync(other), true, '非桥接前缀目录不得删除');
  } finally { rmSync(other, { recursive: true, force: true }); }
});

test('[D426] 快照保留 result/artifacts；淘汰旧快照时同步清理其产物目录', () => {
  withStore((dir) => {
    const out = fakeOutDir();
    try {
      const artifacts = captureSqlmapArtifacts('oldScan', out, {});
      const report = { status: 'completed', logs: [], vulns: [], artifacts, result: { databases: ['appdb'] } };
      assert.deepEqual(buildSqlmapSnapshot(report).result, { databases: ['appdb'] });
      assert.equal(buildSqlmapSnapshot(report).artifacts.length, 1);
      const prevMax = process.env.SQLMAP_SNAPSHOT_MAX;
      process.env.SQLMAP_SNAPSHOT_MAX = '1';
      try {
        saveSqlmapReportSnapshot('oldScan', report);
        saveSqlmapReportSnapshot('newScan', report);
      } finally {
        if (prevMax === undefined) delete process.env.SQLMAP_SNAPSHOT_MAX;
        else process.env.SQLMAP_SNAPSHOT_MAX = prevMax;
      }
      assert.equal(readSqlmapReportSnapshot('oldScan'), null);
      assert.equal(readSqlmapReportSnapshot('newScan')?.result?.databases?.[0], 'appdb');
      assert.equal(existsSync(join(dir, 'artifacts', 'oldScan')), false, '旧产物目录应随快照淘汰删除');
    } finally { rmSync(out, { recursive: true, force: true }); }
  });
});

test('[D426] 路由：产物下载返回二进制 + attachment；JSON/MD/HTML 导出带结构化结果与产物', async () => {
  await withStoreAsync(async () => {
    const out = fakeOutDir();
    const id = 'd426route';
    const artifacts = captureSqlmapArtifacts(id, out, { artifacts: [{ file: 'appdb.sqlite3', database: 'appdb', tables: ['users'] }] });
    const result = {
      info: { dbms: 'SQLite', currentDb: 'appdb', currentUser: null, hostname: null, isDba: null },
      databases: [], tables: [{ database: 'appdb', name: 'users' }], columns: [], dumps: [], artifacts: [],
      counts: { databases: 0, tables: 1, columns: 0, dumpTables: 0, dumpRows: 0 },
    };
    bridge.scans.set(id, {
      logs: [], vulns: [], state: 'completed', startedAt: Date.now(), result, artifacts,
      target: { url: 'http://target.local/a?id=1', method: 'GET' },
    });
    const app = express();
    app.use(express.json());
    app.use('/sqlmap', sqlmapRoutes);
    const server = await listenAppSafe(app);
    const { port } = server.address();
    try {
      const dl = await fetch(`http://127.0.0.1:${port}/sqlmap/${id}/artifacts/appdb.sqlite3`);
      assert.equal(dl.status, 200);
      assert.match(dl.headers.get('content-disposition') || '', /attachment; filename="appdb\.sqlite3"/);
      assert.match(Buffer.from(await dl.arrayBuffer()).toString('utf8'), /^SQLite format 3/);

      const miss = await fetch(`http://127.0.0.1:${port}/sqlmap/${id}/artifacts/not-there.sqlite3`);
      assert.equal(miss.status, 404);

      const j = await (await fetch(`http://127.0.0.1:${port}/sqlmap/${id}/report/export?format=json`)).json();
      assert.equal(j.result.tables[0].name, 'users');
      assert.equal(j.artifacts[0].name, 'appdb.sqlite3');
      const md = await (await fetch(`http://127.0.0.1:${port}/sqlmap/${id}/report/export?format=markdown`)).text();
      assert.match(md, /## 提取结果/);
      assert.match(md, /appdb\.sqlite3/);
      const html = await (await fetch(`http://127.0.0.1:${port}/sqlmap/${id}/report/export?format=html`)).text();
      assert.match(html, /提取结果/);
    } finally {
      bridge.scans.delete(id);
      await new Promise((r) => server.close(r));
      rmSync(out, { recursive: true, force: true });
    }
  });
});

// [D435] 整套报告 ZIP 纳入拖库 SQLite 产物：报告 + 拖出来的数据一起归档，不再分两次下载。
test('★[D435] bundle：sqlmap 整套报告 ZIP 纳入拖库 SQLite 产物（artifacts/ + manifest 登记）', async () => {
  await withStoreAsync(async () => {
    const out = fakeOutDir();
    const id = 'd435bundle';
    const artifacts = captureSqlmapArtifacts(id, out, { artifacts: [{ file: 'appdb.sqlite3', database: 'appdb', tables: ['users'] }] });
    bridge.scans.set(id, {
      logs: [], vulns: [], state: 'completed', startedAt: Date.now(), artifacts,
      target: { url: 'http://target.local/a?id=1', method: 'GET' },
    });
    const app = express();
    app.use(express.json());
    app.use('/sqlmap', sqlmapRoutes);
    const server = await listenAppSafe(app);
    const { port } = server.address();
    try {
      const res = await fetch(`http://127.0.0.1:${port}/sqlmap/${id}/report/bundle`);
      assert.equal(res.status, 200);
      assert.equal(res.headers.get('content-type'), 'application/zip');
      const buf = Buffer.from(await res.arrayBuffer());
      const text = buf.toString('utf8');
      assert.ok(text.includes(`sqlmap-report-${id}/report.json`), '报告 JSON 仍在包内');
      assert.ok(text.includes(`sqlmap-report-${id}/report.html`), '报告 HTML 仍在包内');
      assert.ok(text.includes(`sqlmap-report-${id}/report.md`), '报告 Markdown 仍在包内');
      assert.ok(text.includes(`sqlmap-report-${id}/manifest.json`), 'manifest 仍在包内');
      assert.ok(text.includes(`sqlmap-report-${id}/artifacts/appdb.sqlite3`), '拖库 SQLite 产物必须进包');
      assert.match(text, /"name": "artifacts\/appdb\.sqlite3",\s*"bytes": \d+,\s*"mime": "application\/vnd\.sqlite3"/, 'manifest 逐文件登记产物字节数与 MIME');
      assert.ok(buf.includes(Buffer.from('SQLite format 3\0dummy', 'latin1')), '包内产物必须是原始 SQLite 字节（不是文本化后的内容）');
    } finally {
      bridge.scans.delete(id);
      await new Promise((r) => server.close(r));
      rmSync(out, { recursive: true, force: true });
    }
  });
});

test('★[D435] bundle：产物文件已不在磁盘 ⇒ 跳过该文件仍出包（200），manifest 不登记缺失产物', async () => {
  await withStoreAsync(async () => {
    const out = fakeOutDir();
    const id = 'd435missing';
    const artifacts = captureSqlmapArtifacts(id, out, {});
    const stored = resolveSqlmapArtifactPath(id, 'appdb.sqlite3');
    assert.ok(stored, '测试前置：产物应已落盘');
    rmSync(stored, { force: true });
    bridge.scans.set(id, {
      logs: [], vulns: [], state: 'completed', startedAt: Date.now(), artifacts,
      target: { url: 'http://target.local/a?id=1', method: 'GET' },
    });
    const app = express();
    app.use(express.json());
    app.use('/sqlmap', sqlmapRoutes);
    const server = await listenAppSafe(app);
    const { port } = server.address();
    try {
      const res = await fetch(`http://127.0.0.1:${port}/sqlmap/${id}/report/bundle`);
      assert.equal(res.status, 200, '缺一个过期产物不能让整套报告下载失败');
      const text = Buffer.from(await res.arrayBuffer()).toString('utf8');
      assert.ok(text.includes(`sqlmap-report-${id}/report.md`), '报告本体仍在包内');
      assert.ok(!text.includes('artifacts/appdb.sqlite3'), '缺失产物不得作为 ZIP 条目或 manifest 文件出现');
    } finally {
      bridge.scans.delete(id);
      await new Promise((r) => server.close(r));
      rmSync(out, { recursive: true, force: true });
    }
  });
});

async function withStoreAsync(fn) {
  const dir = mkdtempSync(join(tmpdir(), 'sqlmap-d426-route-'));
  const prev = process.env.SQLI_SQLMAP_REPORT_DIR;
  process.env.SQLI_SQLMAP_REPORT_DIR = dir;
  try {
    return await fn(dir);
  } finally {
    if (prev === undefined) delete process.env.SQLI_SQLMAP_REPORT_DIR;
    else process.env.SQLI_SQLMAP_REPORT_DIR = prev;
    rmSync(dir, { recursive: true, force: true });
  }
}