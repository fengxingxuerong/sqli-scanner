// [D395] LLM API 设置（扫描页高级设置）：落盘 / 掩码 / 校验 / 环境变量回填 / 路由 / 热重载
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdtempSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const dir = mkdtempSync(join(tmpdir(), 'sqli-llm-settings-'));
process.env.SQLI_LLM_SETTINGS_FILE = join(dir, 'llm-settings.json');

const {
  getPublicLlmSettings,
  saveLlmSettings,
  applyLlmSettingsToEnv,
  readLlmSettings,
  llmSettingsPath,
  maskApiKey,
} = await import('../src/services/llmSettings.js');
const { isAiReportEnabled, listAiConfigs, reloadAiConfig } = await import('../src/services/ReportAI.js');
const { createApp } = await import('../index.js');

function request(app, method, path, body) {
  return new Promise((resolve, reject) => {
    const server = app.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      const payload = body === undefined ? undefined : JSON.stringify(body);
      const req = http.request({
        host: '127.0.0.1',
        port,
        method,
        path,
        headers: payload ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) } : {},
      }, (res) => {
        let data = '';
        res.on('data', (c) => (data += c));
        res.on('end', () => {
          server.close();
          let parsed = null;
          try { parsed = JSON.parse(data || '{}'); } catch { parsed = data; }
          resolve({ status: res.statusCode, body: parsed });
        });
      });
      req.on('error', (e) => { server.close(); reject(e); });
      if (payload) req.write(payload);
      req.end();
    });
  });
}

test('maskApiKey：短 key 全遮，长 key 只露末 4 位', () => {
  assert.equal(maskApiKey(''), '');
  assert.equal(maskApiKey('abcd'), '****');
  assert.equal(maskApiKey('sk-test-abcd'), '****abcd');
});

test('saveLlmSettings：落盘、掩码回显、留空保持旧 Key、clearKey 清除', () => {
  const saved = saveLlmSettings({
    apiBase: 'https://llm.example.com/v1/chat/completions',
    apiKey: 'sk-secret-1234',
    models: { analyst: 'm-a', writer: 'm-w', reviewer: 'm-r' },
  });
  assert.equal(saved.apiKey, 'sk-secret-1234');
  assert.ok(existsSync(llmSettingsPath()));
  const pub = getPublicLlmSettings();
  assert.equal(pub.apiBase, 'https://llm.example.com/v1/chat/completions');
  assert.equal(pub.hasKey, true);
  assert.equal(pub.keyMasked, '****1234');
  assert.equal(pub.enabled, true);
  assert.equal(JSON.stringify(pub).includes('sk-secret-1234'), false, '对外结果不得含明文 Key');

  // 留空 = 保持旧 Key
  saveLlmSettings({ apiBase: 'https://llm.example.com/v1/chat/completions', apiKey: '' });
  assert.equal(readLlmSettings()?.apiKey, 'sk-secret-1234');
  // clearKey 清除
  saveLlmSettings({ apiBase: 'https://llm.example.com/v1/chat/completions', clearKey: true });
  assert.equal(readLlmSettings()?.apiKey, '');
  assert.equal(getPublicLlmSettings().enabled, false);
});

test('saveLlmSettings：非法地址 / 含空白 Key 被拒绝', () => {
  assert.throws(() => saveLlmSettings({ apiBase: 'not a url' }), /合法 URL/);
  assert.throws(() => saveLlmSettings({ apiBase: 'ftp://example.com/x' }), /http/);
  assert.throws(() => saveLlmSettings({ apiBase: 'https://a.example.com/x', apiKey: 'sk bad key' }), /空白/);
});

test('PUT /api/settings/llm：保存后立即生效（reloadAiConfig）', async () => {
  const app = createApp();
  const before = await request(app, 'GET', '/api/settings/llm');
  assert.equal(before.status, 200);
  assert.equal(before.body.code, 0);

  const put = await request(app, 'PUT', '/api/settings/llm', {
    apiBase: 'https://gw.example.com/v1/chat/completions',
    apiKey: 'sk-live-9876',
    models: { analyst: 'gw-a', writer: 'gw-w', reviewer: 'gw-r' },
  });
  assert.equal(put.status, 200);
  assert.equal(put.body.data.enabled, true);
  assert.equal(put.body.data.keyMasked, '****9876');
  assert.equal(isAiReportEnabled(), true);
  assert.deepEqual(listAiConfigs().map((c) => c.model), ['gw-a', 'gw-w', 'gw-r']);

  const bad = await request(app, 'PUT', '/api/settings/llm', { apiBase: 'not-a-url' });
  assert.equal(bad.status, 400);
  assert.equal(bad.body.code, 1003);
});

test('applyLlmSettingsToEnv：force=false 不覆盖已有 env；force=true 覆盖并清空', () => {
  const prevBase = process.env.AI_REPORT_API_BASE;
  const prevModel = process.env.AI_REPORT_MODEL_1;
  process.env.AI_REPORT_API_BASE = 'https://from-env.example.com/v1/chat/completions';
  // 上一条路由用例已把 Key 写进 env；这里先清掉，验证「未设置 env 时才由文件补齐」
  delete process.env.AI_REPORT_KEY_1;
  try {
    applyLlmSettingsToEnv({ apiBase: 'https://from-file.example.com/v1/chat/completions', apiKey: 'k', models: { analyst: 'a', writer: 'w', reviewer: 'r' } }, { force: false });
    assert.equal(process.env.AI_REPORT_API_BASE, 'https://from-env.example.com/v1/chat/completions');
    assert.equal(process.env.AI_REPORT_KEY_1, 'k');

    applyLlmSettingsToEnv({ apiBase: '', apiKey: '', models: { analyst: 'a2', writer: 'w2', reviewer: 'r2' } }, { force: true });
    assert.equal(process.env.AI_REPORT_API_BASE, undefined);
    assert.equal(process.env.AI_REPORT_KEY_1, undefined);
    assert.equal(process.env.AI_REPORT_MODEL_1, 'a2');
  } finally {
    if (prevBase === undefined) delete process.env.AI_REPORT_API_BASE; else process.env.AI_REPORT_API_BASE = prevBase;
    if (prevModel === undefined) delete process.env.AI_REPORT_MODEL_1; else process.env.AI_REPORT_MODEL_1 = prevModel;
    delete process.env.AI_REPORT_KEY_1;
    reloadAiConfig();
    rmSync(dir, { recursive: true, force: true });
  }
});