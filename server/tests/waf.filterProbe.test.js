import { test } from 'node:test';
import assert from 'node:assert/strict';
import { planFilterAdaptive, probeSilentKeywordFilter } from '../src/core/waf/filterProbe.js';

const target = { url: 'http://mock.test/bl?k=Keyboard', baseUrl: 'http://mock.test/bl?k=Keyboard', method: 'GET' };
const point = { id: 'bl', location: 'url', param: 'k', originalValue: 'Keyboard', boundary: "'", dbms: 'MySQL' };
const ALL_ROWS = '<table><tr><td>Mechanical Keyboard</td></tr><tr><td>Mouse</td></tr></table>';
const NO_ROWS = '<p>No results found.</p>';

function filtered(value) {
  return value.replace(/union|select|and|or|sleep|benchmark|--|\/\*|\*/gi, '');
}

function makeClient({ rawStatus = 500, sameBody = false } = {}) {
  return {
    async request(opts) {
      const value = new URL(opts.url).searchParams.get('k') || '';
      const afterFilter = filtered(value);
      if (afterFilter.includes('AND 1=1#')) return { status: 200, data: ALL_ROWS };
      if (afterFilter.includes('AND 1=2#')) return { status: 200, data: sameBody ? ALL_ROWS : NO_ROWS };
      if (afterFilter.includes("'  1=1") || afterFilter.includes("'  1=2")) {
        return { status: rawStatus, data: rawStatus >= 500 ? 'SQL syntax error' : ALL_ROWS };
      }
      return { status: 200, data: ALL_ROWS };
    },
  };
}

test('静默过滤探针：原始探针 5xx + 双写真假探针稳定显著不同 → 返回证据', async () => {
  const out = await probeSilentKeywordFilter({ httpClient: makeClient(), target, point, config: {} });
  assert.equal(out.point, point);
  assert.deepEqual(out.plugins, ['keywordinterleave', 'dash2hash']);
  assert.equal(out.rawStatus, 500);
  assert.ok(out.similarity < 0.85);
});

test('静默过滤探针：普通闭合探测为空时自行验证并保存引号边界', async () => {
  const unknownPoint = { ...point, id: 'silent', boundary: '' };
  const values = [];
  const httpClient = {
    async request(opts) {
      const value = new URL(opts.url).searchParams.get('k') || '';
      values.push(value);
      return makeClient().request(opts);
    },
  };
  const out = await probeSilentKeywordFilter({ httpClient, target, point: unknownPoint, config: {} });
  assert.equal(out.boundary, "'");
  assert.equal(unknownPoint.boundary, "'");
  assert.ok(values.some((value) => value.startsWith('Keyboard AND 1=1')));
  assert.ok(values.some((value) => value.startsWith("Keyboard' AND 1=1")));
  assert.ok(values.some((value) => value.includes('ANANDD 1=1#')));
});

test('静默过滤探针：未知方言下通用注释被删时，验证 # 形态并返回方言提示', async () => {
  const unknownPoint = { ...point, id: 'silent', boundary: '', dbms: null };
  const values = [];
  const httpClient = {
    async request(opts) {
      const value = new URL(opts.url).searchParams.get('k') || '';
      values.push(value);
      return makeClient().request(opts);
    },
  };
  const out = await probeSilentKeywordFilter({ httpClient, target, point: unknownPoint, config: {} });
  assert.equal(out.boundary, "'");
  assert.equal(out.dbmsHint, 'MySQL');
  assert.ok(values.some((value) => value.includes('ANANDD 1=1-- ')));
  assert.ok(values.some((value) => value.includes('ANANDD 1=1#')));
});

test('原始探针不是 5xx → 不触发静默过滤重跑', async () => {
  const out = await probeSilentKeywordFilter({ httpClient: makeClient({ rawStatus: 200 }), target, point, config: {} });
  assert.equal(out, null);
});

test('双写真假响应同形 → 不触发静默过滤重跑', async () => {
  let calls = 0;
  const httpClient = {
    async request(opts) {
      calls += 1;
      return makeClient({ sameBody: true }).request(opts);
    },
  };
  const out = await probeSilentKeywordFilter({ httpClient, target, point, config: {} });
  assert.equal(out, null);
  assert.equal(calls, 3);
});

test('planFilterAdaptive：无 error-only 命中时用探针补证据并只重跑该点', async () => {
  const out = await planFilterAdaptive({
    enabled: true,
    fiveXx: 1,
    points: [point],
    foundByPoint: new Map(),
    httpClient: makeClient(),
    target,
    config: {},
  });
  assert.equal(out.triggered, true);
  assert.deepEqual(out.retryPoints, [point]);
  assert.equal(out.probePoint, point);
  assert.equal(out.evidence.mode, undefined);
});

test('planFilterAdaptive：已有 error-only 证据时不发额外探针', async () => {
  let calls = 0;
  const out = await planFilterAdaptive({
    enabled: true,
    fiveXx: 1,
    points: [point],
    foundByPoint: new Map([['bl', { point, found: [{ technique: 'error' }] }]]),
    httpClient: { async request() { calls += 1; throw new Error('should not be called'); } },
    target,
    config: {},
  });
  assert.equal(calls, 0);
  assert.equal(out.triggered, true);
  assert.deepEqual(out.retryPoints, [point]);
  assert.equal(out.evidence.mode, 'errorOnly');
});

test('planFilterAdaptive：开关关闭或零 5xx → 零请求、不触发', async () => {
  let calls = 0;
  const httpClient = { async request() { calls += 1; return { status: 200, data: '' }; } };
  const off = await planFilterAdaptive({ enabled: false, fiveXx: 1, points: [point], foundByPoint: new Map(), httpClient, target, config: {} });
  const no5xx = await planFilterAdaptive({ enabled: true, fiveXx: 0, points: [point], foundByPoint: new Map(), httpClient, target, config: {} });
  assert.equal(off.triggered, false);
  assert.equal(no5xx.triggered, false);
  assert.equal(calls, 0);
});
