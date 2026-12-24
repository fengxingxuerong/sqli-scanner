// [2026-12-25 真 key 实测] 模型名不存在时的归因判据（guard 类）
//
// 复现的真实场景（AMD Token Factory，默认模型名 deepseek-v4-flash）：
//   第 1 级 analyst 收到 404 {"error":{"message":"Model deepseek-v4-flash is not available"}}
//   → 单 key 被打入 10s 冷却 → 第 2/3 级一步没发就抛「角色 X 无可用 key（全部冷却中）」
//   旧实现把第 3 级那句冷却噪声当主因，用户看到「key 不可用」，
//   真正原因 model_not_found 被压到「首轮原因」里（实测误导过一次）。
//
// 钉住：主因必须是真实下游错误；模型不存在时要多给一句可操作提示；
// 「冷却中」只能作为次要信息出现在后面。
import { test } from 'node:test';
import assert from 'node:assert/strict';

process.env.AI_REPORT_API_BASE = 'http://127.0.0.1:9/v1/chat/completions';
process.env.AI_REPORT_KEY_1 = 'only-one-key';
delete process.env.AI_REPORT_KEY_2;
delete process.env.AI_REPORT_KEY_3;
process.env.AI_REPORT_SHORT_RETRY = '0'; // 只看角色降级这一层，不掺短重试

// 本文件只导入一次模块：node --test 每个测试文件独立进程，天然隔离 keyHealth。
// （同一文件内需要多实例的用例才用 `?query`，那类文件必须登记进覆盖率排除名单。）
const g = await import('../src/services/ReportAI.js');

function installFetch(handler) {
  const orig = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (url, opts) => {
    calls.push({ url, body: JSON.parse(opts.body) });
    return handler(calls.length);
  };
  return { calls, restore() { globalThis.fetch = orig; } };
}

const modelMissing404 = () => ({
  ok: false,
  status: 404,
  text: async () => JSON.stringify({
    detail: { error: { message: 'Model deepseek-v4-flash is not available', type: 'invalid_request_error', code: 'model_not_found' } },
  }),
});

function baseReport(scanId) {
  return {
    scanId,
    target: { baseUrl: 'http://127.0.0.1:8140/search?q=1', method: 'GET' },
    dbms: 'SQLite',
    startedAt: '2026-01-01T00:00:00Z',
    points: [{ param: 'q', location: 'url', originalValue: '1' }],
    vulns: [{ technique: 'union', dbms: 'SQLite', riskLevel: 'High', evidence: '响应差异', payloads: ["1 UNION SELECT 1"] }],
  };
}

test('[归因] 模型名 404 + 单 key 冷却：主因必须是 model_not_found，不是「冷却中」', async () => {
  const fh = installFetch(() => modelMissing404());
  try {
    let seen = null;
    await assert.rejects(
      () => g.generateAiReport(baseReport('attr-model-missing')),
      (e) => { seen = e; return true; },
    );
    const msg = String(seen.message);
    assert.match(msg, /model_not_found|is not available/, '必须带上网关的真实报错');
    assert.match(msg, /模型名在网关侧不存在/, '必须给出可操作提示（去核对模型配置）');
    const idxModel = msg.search(/model_not_found|is not available/);
    const idxCool = msg.indexOf('冷却中');
    assert.ok(idxCool === -1 || idxModel < idxCool, '真实原因必须出现在冷却噪声之前');
    assert.equal(fh.calls.length, 1, '单 key 冷却后不应继续发请求（链路自身不再打网关）');
  } finally { fh.restore(); }
});