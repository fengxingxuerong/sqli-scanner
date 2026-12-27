// ============================================================================
// reportBundle.test.js —— GUI「整套报告」ZIP 端点
//
// 守三件事：
//   ① 缺扫描 → 404 且不带文件名头（与单格式导出一致的失败契约）；
//   ② 成功包内同时有 HTML/JSON/Markdown/CSV/SARIF 与 manifest.json；
//   ③ manifest 的字节数与包内真实内容一致（清单不是手写装饰）。
// ============================================================================
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createRoutes } from '../src/api/scanRoutes.js';
import { crc32 } from '../src/services/zipStore.js';
import { listenAppSafe } from './support/listenSafe.js';

const TMP = mkdtempSync(join(tmpdir(), 'sqli-bundle-test-'));
process.env.SQLI_LEDGER_DIR = join(TMP, 'ledger');
process.env.SQLI_TRIAGE_FILE = join(TMP, 'triage.json');
after(() => rmSync(TMP, { recursive: true, force: true }));

const CONTENT = {
  html: '<html>report</html>',
  json: '{"scanId":"good"}',
  markdown: '# report',
  csv: 'url,param\nhttp://x?id=1,id\n',
  sarif: '{"version":"2.1.0"}',
};

const stubManager = {
  getReport: (id) => (id === 'good' ? { scanId: 'good', points: [], vulns: [] } : null),
  exportReport: (id, format) => (id === 'good' ? CONTENT[format] ?? null : null),
};

/** 顺序读取 store ZIP 条目（本地头）。 */
function readZip(buf) {
  const out = new Map();
  let off = 0;
  while (off + 30 <= buf.length && buf.readUInt32LE(off) === 0x04034b50) {
    const crc = buf.readUInt32LE(off + 14);
    const size = buf.readUInt32LE(off + 18);
    const nameLen = buf.readUInt16LE(off + 26);
    const extraLen = buf.readUInt16LE(off + 28);
    const name = buf.subarray(off + 30, off + 30 + nameLen).toString('utf8');
    const start = off + 30 + nameLen + extraLen;
    const data = buf.subarray(start, start + size);
    assert.equal(crc32(data), crc, `${name} CRC 不一致`);
    out.set(name, data);
    off = start + size;
  }
  return out;
}

async function withApp(fn) {
  const app = express();
  app.use('/api', createRoutes({ scanManager: stubManager }));
  const server = await listenAppSafe(app);
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    await fn(base);
  } finally {
    await new Promise((r) => server.close(r));
  }
}

test('整套报告：缺扫描 → 404，且不伪装成可存盘的 ZIP', async () => {
  await withApp(async (base) => {
    const res = await fetch(`${base}/api/scan/gone/report/bundle`);
    assert.equal(res.status, 404);
    assert.equal(res.headers.get('content-disposition'), null);
    assert.match(String((await res.json()).message), /不存在/);
  });
});

test('整套报告：包内含五种格式 + manifest，且清单字节数与内容一致', async () => {
  await withApp(async (base) => {
    const res = await fetch(`${base}/api/scan/good/report/bundle`);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('content-type'), 'application/zip');
    assert.match(String(res.headers.get('content-disposition')), /filename="sqli-report-good\.zip"/);

    const entries = readZip(Buffer.from(await res.arrayBuffer()));
    const prefix = 'sqli-report-good/';
    for (const name of ['report.html', 'report.json', 'report.md', 'report.csv', 'report.sarif', 'manifest.json']) {
      assert.ok(entries.has(prefix + name), `包内缺 ${name}`);
    }
    assert.equal(entries.get(`${prefix}report.html`).toString('utf8'), CONTENT.html);

    const manifest = JSON.parse(entries.get(`${prefix}manifest.json`).toString('utf8'));
    assert.equal(manifest.tool, 'sqli-scanner');
    assert.equal(manifest.engine, 'builtin');
    assert.equal(manifest.scanId, 'good');
    assert.equal(manifest.files.length, 5);
    for (const file of manifest.files) {
      assert.equal(file.bytes, entries.get(`${prefix}${file.name}`).length, `${file.name} 字节数不符`);
    }
  });
});