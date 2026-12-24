// bench/ai-report-smoke.mjs —— AI 报告链路的「真网关」冒烟（需真 key，不进 CI）
//
// 为什么必须有它：服务端 20+ 个 reportAi* 测试、前端 aiReportSection 渲染断言，全部
// mock provider。mock 能证明「代码按契约走」，证明不了「真 provider 认这套契约」。
// 2026-12-25 首次真跑就暴露了两个 mock 永远发现不了的问题：
//   ① 默认模型名（deepseek-v4-flash / glm-5.2 / sensenova-6.8-flash-lite）在真实网关
//      侧已下线 → HTTP 404 model_not_found；
//   ② 三级降级把「模型不存在」误报成「key 全部冷却」，用户会去查 key。
//
// 为什么不在 CI：要外部网关 + 真 key + 额度，且单次 25s–125s（推理模型波动）。
// 定位是「发版前/接新网关时人工跑一次」的判据，不是每次 push 的门禁。
//
// 用法：
//   AI_SMOKE_BASE=https://host/v1/chat/completions \
//   AI_SMOKE_KEY=sk-xxx \
//   AI_SMOKE_MODELS="analyst=DeepSeek-V4.1-Flash,writer=GLM-5.3-Flash,reviewer=DeepSeek-V4-Flash" \
//   node bench/ai-report-smoke.mjs
//
//   AI_SMOKE_MODELS 省略时进入「软校验」模式：故意用默认模型名保存，断言被 400 拦下
//   且消息里带可用模型清单（对应 fix(settings) 保存时软校验）。
//   可选环境变量：AI_SMOKE_API（默认 http://127.0.0.1:4567）、
//                AI_SMOKE_TARGET（默认 http://127.0.0.1:8140/search?q=1）、
//                AI_SMOKE_TIMEOUT_MS（默认 300000）
import process from 'node:process';

const API = process.env.AI_SMOKE_API || 'http://127.0.0.1:4567';
const TARGET = process.env.AI_SMOKE_TARGET || 'http://127.0.0.1:8140/search?q=1';
const BASE = (process.env.AI_SMOKE_BASE || '').trim();
const KEY = (process.env.AI_SMOKE_KEY || '').trim();
const MODELS_RAW = (process.env.AI_SMOKE_MODELS || '').trim();
const TIMEOUT = Number(process.env.AI_SMOKE_TIMEOUT_MS || 300000);

if (!BASE || !KEY) {
  console.error('缺少 AI_SMOKE_BASE / AI_SMOKE_KEY（见文件头用法）。不会回落到任何硬编码 key。');
  process.exit(2);
}
const mask = (k) => (k.length > 8 ? `${k.slice(0, 4)}…${k.slice(-4)}` : '****');
const results = [];
const check = (name, ok, detail = '') => {
  results.push({ name, ok });
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? `  —— ${detail}` : ''}`);
};

async function call(method, path, body) {
  const t0 = Date.now();
  const res = await fetch(`${API}${path}`, {
    method,
    headers: { 'content-type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(TIMEOUT),
  });
  const text = await res.text();
  let json;
  try { json = JSON.parse(text); } catch { json = { raw: text.slice(0, 400) }; }
  return { status: res.status, json, ms: Date.now() - t0 };
}

const parseModels = (raw) => {
  const out = {};
  for (const part of raw.split(',')) {
    const [role, ...rest] = part.split('=');
    if (role && rest.length) out[role.trim()] = rest.join('=').trim();
  }
  return out;
};

// 0) 记下当前设置，跑完还原，避免把开发环境的 LLM 配置改成冒烟用的网关
const snapshot = await call('GET', '/api/settings/llm');
const before = snapshot.json?.data || null;
console.log(`[smoke] 后端 ${API}  目标 ${TARGET}`);
console.log(`[smoke] 网关 ${BASE}  key ${mask(KEY)}  ${MODELS_RAW ? '模式=真模型' : '模式=软校验'}`);

try {
  if (!MODELS_RAW) {
    // 1A) 软校验：默认模型名大概率不在网关清单里，必须保存即被拒
    const put = await call('PUT', '/api/settings/llm', { apiBase: BASE, apiKey: KEY });
    const msg = String(put.json?.message || '');
    check('默认模型名保存时被 400 拦下', put.status === 400 && /模型名在网关侧不存在/.test(msg), msg.slice(0, 160));
    check('拦截消息列出可用模型', /可用模型/.test(msg));
    check('被拦下时不落盘（状态仍未启用）',
      (await call('GET', '/api/settings/llm')).json?.data?.enabled === false);
  } else {
    // 1B) 真模型：应当存得进
    const put = await call('PUT', '/api/settings/llm', { apiBase: BASE, apiKey: KEY, models: parseModels(MODELS_RAW) });
    check('真模型名保存成功', put.status === 200 && put.json?.code === 0, JSON.stringify(put.json?.message || '').slice(0, 160));
    const got = (await call('GET', '/api/settings/llm')).json?.data || {};
    check('保存后 enabled=true 且 key 只回显掩码', got.enabled === true && /^\*+/.test(String(got.keyMasked || '')), `keyMasked=${got.keyMasked}`);

    // 2) 真扫描 + 真报告
    const start = await call('POST', '/api/scan/start', { url: TARGET, config: { maxDepth: 0 } });
    const scanId = start.json?.data?.scanId;
    check('启动扫描', start.json?.code === 0 && !!scanId, scanId || JSON.stringify(start.json).slice(0, 120));
    if (scanId) {
      for (let i = 0; i < 80; i++) {
        await new Promise((s) => setTimeout(s, 1500));
        const st = (await call('GET', `/api/scan/${scanId}/status`)).json?.data || {};
        if (['completed', 'failed', 'stopped'].includes(st.status || st.state)) break;
      }
      const rep = await call('POST', `/api/scan/${scanId}/report/ai`);
      const data = rep.json?.data || {};
      const body = JSON.stringify(data);
      check('AI 报告 HTTP 200', rep.status === 200 && rep.json?.code === 0, `${rep.ms}ms ${String(rep.json?.message || '').slice(0, 140)}`);
      check('报告正文非空（>200 字符）', body.length > 200, `${body.length} 字符`);
      check('报告带 usage/boundary 等证据字段',
        ['usage', 'trace', 'boundary'].filter((k) => k in data).length >= 2,
        Object.keys(data).slice(0, 10).join(','));
    }
  }
} finally {
  // 还原设置（没有原配置就清掉，避免留下半套配置）
  const restore = before && before.apiBase
    ? { apiBase: before.apiBase, ...(before.models ? { models: before.models } : {}) }
    : { apiBase: '', apiKey: '' };
  const r = await call('PUT', '/api/settings/llm', restore).catch(() => null);
  console.log(`[smoke] 已还原设置（${r?.status ?? 'n/a'}）`);
}

const failed = results.filter((r) => !r.ok);
console.log(`\n[smoke] ${results.length - failed.length}/${results.length} 通过${failed.length ? '，失败：' + failed.map((f) => f.name).join('；') : ''}`);
process.exit(failed.length ? 1 : 0);