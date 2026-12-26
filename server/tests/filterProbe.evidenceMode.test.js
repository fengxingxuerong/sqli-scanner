// ============================================================================
// filterProbe.evidenceMode.test.js —— 「error-only ⇒ 静默过滤重跑」的 A/B 判据
// ============================================================================
// 背景：`planFilterAdaptive` 原来只要「有 5xx + 存在 error-only 点」就直接换算子链重跑。
// 在 waf=off 的真机上，负载超时会把一个常规点降级成 error-only，于是白烧一轮链式重跑
// （real-world-lab `/s?q=` 事故：请求 134 → 363）。严格模式要求先过静默过滤探针
// （原始探针 5xx + 双写真假稳定显著不同）才触发。
// 这里用假 httpClient 钉住四条判据，不依赖数据库。
// ============================================================================
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { planFilterAdaptive } from '../src/core/waf/filterProbe.js';

const FILLER = 'x'.repeat(400);
const point = { id: 'p1', param: 'id', originalValue: '1', location: 'url' };
const target = { baseUrl: 'http://x/?id=1', url: 'http://x/?id=1', method: 'GET' };
const foundByPoint = new Map([['p1', { point, found: [{ technique: 'error' }] }]]);

/** @param {(value:string)=>number} statusFor @returns {{request:(req:any)=>Promise<any>}} */
function fakeClient(statusFor) {
  return {
    request: async (req) => {
      const value = decodeURIComponent(String(req?.url ?? req?.path ?? '')).replace(/\+/g, ' ');
      return { status: statusFor(value), data: value.includes('1=2') ? `no rows ${FILLER}` : `row A ${FILLER}` };
    },
  };
}

test('★无过滤目标：error-only + 5xx 在旧口径下触发，严格口径下不触发', async () => {
  const httpClient = fakeClient(() => 200);
  const base = { enabled: true, fiveXx: 1, points: [point], foundByPoint, httpClient, target };
  const old = await planFilterAdaptive({ ...base, strictEvidence: false });
  assert.equal(old.triggered, true, '旧口径应被 error-only 直接触发');
  assert.equal(old.evidence.mode, 'errorOnly');
  const strict = await planFilterAdaptive({ ...base, strictEvidence: true });
  assert.equal(strict.triggered, false, '严格口径下没有过滤证据就不该重跑');
});

test('★真静默过滤：error-only 点原始探针 5xx + 双写稳定不同 → 严格口径仍触发', async () => {
  const httpClient = fakeClient((v) => (v.includes('AND 1=1-- -') && !v.includes('ANANDD') ? 500 : 200));
  const strict = await planFilterAdaptive({
    enabled: true, fiveXx: 2, points: [point], foundByPoint, httpClient,
    target, strictEvidence: true,
  });
  assert.equal(strict.triggered, true);
  assert.equal(strict.evidence.mode, 'errorOnly+probe');
  assert.equal(strict.evidence.rawStatus, 500);
  assert.deepEqual(strict.retryPoints, [point], '重跑对象仍是全部 error-only 点');
});

test('无 error-only 点时两条口径一致：靠未命中点的静默探针触发', async () => {
  const httpClient = fakeClient((v) => (v.includes('AND 1=1-- -') && !v.includes('ANANDD') ? 500 : 200));
  const args = { enabled: true, fiveXx: 1, points: [point], foundByPoint: new Map(), httpClient, target };
  const a = await planFilterAdaptive(args);
  const b = await planFilterAdaptive({ ...args, strictEvidence: true });
  assert.equal(a.triggered, true);
  assert.equal(b.triggered, true);
  assert.equal(b.evidence.mode, undefined, '走的是探针证据本身，不打 error-only 标记');
});

test('开关/5xx 计数为 0 时严格模式也不做任何探测', async () => {
  let calls = 0;
  const httpClient = { request: async () => { calls += 1; return { status: 500, data: FILLER }; } };
  const off = await planFilterAdaptive({ enabled: false, fiveXx: 3, points: [point], foundByPoint, httpClient, target: {}, strictEvidence: true });
  const zero = await planFilterAdaptive({ enabled: true, fiveXx: 0, points: [point], foundByPoint, httpClient, target: {}, strictEvidence: true });
  assert.equal(off.triggered, false);
  assert.equal(zero.triggered, false);
  assert.equal(calls, 0);
});

