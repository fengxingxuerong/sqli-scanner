// D368 守卫：AI 只解释与复核，不改写检测结论（D205 的硬约束落到可复验行为）。
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HERE, '..', '..');
const read = (rel) => readFileSync(path.join(REPO, rel), 'utf8').replace(/\r\n/g, '\n');

test('① 设计文档、路由分字段返回、ReportAI 不内嵌 findings', () => {
  const doc = read('docs/ReportAI-人在回路边界-D368.md');
  for (const phrase of ['不改写检测结论', '不决定测试行为', 'aiReport']) {
    assert.ok(doc.includes(phrase), `设计文档缺 ${phrase}`);
  }
  const routes = read('server/src/api/reportAiRoutes.js');
  assert.match(routes, /data:\s*result/, 'AI 结果必须作为独立 data 返回');
  assert.ok(!/\.\.\.result/.test(routes), 'AI 结果不得 spread 回扫描报告');
  const src = read('server/src/services/ReportAI.js');
  assert.ok(!/\bvulns:\s*[^)]*result/.test(src), 'ReportAI 不得改写 vulns');
});

// env 在模块加载期读取：用唯一查询串导入隔离实例，不动全局其余测试。
process.env.AI_REPORT_KEY_1 = 'd368-test-key';
process.env.AI_REPORT_API_BASE = 'http://127.0.0.1:9/v1/chat/completions';
const gen = await import('../src/services/ReportAI.js?d368-human-in-loop');

function installFetch() {
  const orig = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (_url, opts) => {
    calls.push(opts);
    return {
      ok: true,
      status: 200,
      json: async () => ({ choices: [{ message: { content: 'AI 正文' } }] }),
    };
  };
  return { calls, restore() { globalThis.fetch = orig; } };
}

test('② generateAiReport 返回纯文本产物：无 findings 字段，输入报告逐字段不变', async () => {
  const report = {
    scanId: 'd368-human-in-loop',
    target: { baseUrl: 'https://example.com/a?b=1' },
    dbms: 'MySQL',
    vulns: [{ technique: 'boolean', riskLevel: 'High', evidence: 'e', verdict: 'vulnerability_detected' }],
    summary: { risk: 'High' },
  };
  const snapshot = JSON.stringify(report);
  const fh = installFetch();
  try {
    const result = await gen.generateAiReport(report, 600000);
    assert.equal(result.success, true);
    assert.equal(fh.calls.length, 3, 'analyst/writer/reviewer 三角色都应执行');
    for (const forbidden of ['vulns', 'summary', 'riskLevel', 'verdict', 'dbms']) {
      assert.ok(!(forbidden in result), `AI 结果不得包含检测字段 ${forbidden}`);
    }
    assert.ok(typeof result.content === 'string' && result.content.length > 0, 'AI 正文应存在');
    assert.equal(JSON.stringify(report), snapshot, 'AI 不得修改输入报告对象');
  } finally {
    fh.restore();
  }
});

test('③ 反例自证：含 vulns 的 AI 结果形态必须被判据抓住', () => {
  const bad = { success: true, content: 'x', vulns: [] };
  assert.throws(() => {
    for (const forbidden of ['vulns', 'summary', 'riskLevel', 'verdict', 'dbms']) {
      assert.ok(!(forbidden in bad), `AI 结果不得包含检测字段 ${forbidden}`);
    }
  }, /vulns/);
});
