// [D397] AI 报告「台账兜底」回归测试：
// 桌面端 Worker 模式下扫描终态后内存镜像会被回收，AI 报告接口必须能从台账读到报告，
// 不能因为 sm.scans 里没有这条而返回 404「扫描任务不存在」。
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const ledgerDir = mkdtempSync(join(tmpdir(), 'sqli-ai-ledger-'));
const scanId = 'ledger-fallback-1';
mkdirSync(join(ledgerDir, scanId), { recursive: true });
writeFileSync(join(ledgerDir, scanId, 'report.json'), JSON.stringify({
  scanId,
  target: { baseUrl: 'https://example.com/ledger' },
  dbms: 'MySQL',
  vulns: [{ technique: 'error', dbms: 'MySQL', riskLevel: 'High' }],
}), 'utf-8');

process.env.SQLI_LEDGER_DIR = ledgerDir;
process.env.AI_REPORT_API_BASE = 'http://127.0.0.1:9/v1/chat/completions';
process.env.AI_REPORT_KEY_1 = 'rt-key-1';
const { createApp } = await import('../index.js');

function post(app, path) {
  return new Promise((resolve, reject) => {
    const server = app.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      const req = http.request({ host: '127.0.0.1', port, method: 'POST', path }, (res) => {
        let body = '';
        res.on('data', (c) => (body += c));
        res.on('end', () => {
          server.close();
          let parsed = null;
          try { parsed = JSON.parse(body || '{}'); } catch { parsed = body; }
          resolve({ status: res.statusCode, body: parsed });
        });
      });
      req.on('error', (e) => { server.close(); reject(e); });
      req.end();
    });
  });
}

test('POST AI 报告：内存镜像不存在时回落到台账 report.json 并成功生成', async () => {
  const origFetch = globalThis.fetch;
  globalThis.fetch = async () => ({
    ok: true, status: 200,
    json: async () => ({ choices: [{ message: { content: '# 台账 AI 报告' } }] }),
  });
  try {
    const res = await post(createApp(), `/api/scan/${scanId}/report/ai`);
    assert.equal(res.status, 200);
    assert.equal(res.body.code, 0);
    assert.equal(res.body.data.success, true);
    assert.ok(res.body.data.content.startsWith('# 台账 AI 报告'), '台账报告也能进入 AI 流水线');
  } finally {
    globalThis.fetch = origFetch;
    rmSync(ledgerDir, { recursive: true, force: true });
  }
});