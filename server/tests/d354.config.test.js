// ============================================================================
// d354.config.test.js —— [D354] requestConcurrency 的三个入口同一口径
//
// 一个"引擎真读"的旋钮必须在 REST / MCP / CLI 档案三处都可达，否则就是本仓反复
// 记录过的「传了不生效 → 静默假阴性/假限流」。本文件逐入口真调，不做 grep 猜测：
//   ① REST/MCP：sanitizeStart 白名单透传 + clamp；
//   ② CLI：--config 档案键合法（不会被未知键硬拒）+ buildConfig 落 cfg；
//   ③ 引擎：scanClient 把 cfg.requestConcurrency 交给 forScan（视图注入）。
// ============================================================================
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { sanitizeStart } from '../src/api/scanRoutes.js';
import { buildConfig } from '../bin/cli/config.js';
import { parseArgs } from '../bin/cli/args.js';
import { buildKnownArgKeys } from '../bin/cli/configFile.js';
import { resolvePerScanLimit } from '../src/core/http/requestGate.js';
import { getConnector, getScanClient } from '../src/engine/scan/scanClient.js';

const URL0 = 'http://shop.example.com/item?id=1';
const SAN = (config) => sanitizeStart({ url: URL0, config }).config;

test('[D354] REST/MCP：requestConcurrency 透传，0 与缺省都不写入非法值', () => {
  assert.equal(SAN({ requestConcurrency: 6 }).requestConcurrency, 6);
  assert.equal(SAN({ requestConcurrency: 0 }).requestConcurrency, 0, '0 = 自动，是合法值');
  assert.equal('requestConcurrency' in SAN({}), false, '缺省不写入（引擎按自动推导）');
});

test('[D354] REST/MCP：clamp 到 [0,64]，不把"写个天文数字"当成不限', () => {
  assert.equal(SAN({ requestConcurrency: 999 }).requestConcurrency, 64);
  assert.equal(SAN({ requestConcurrency: -3 }).requestConcurrency, 0);
  assert.equal(SAN({ requestConcurrency: 'abc' }).requestConcurrency, 0, '非数字回退默认（0=自动），不静默放大');
});

test('[D354] CLI：--config 档案可载 requestConcurrency（不被未知键硬拒）', () => {
  const known = buildKnownArgKeys(parseArgs);
  assert.ok(known.has('requestConcurrency'), '档案键集缺 requestConcurrency ⇒ CLI 用户对该旋钮零可达');
});

test('[D354] CLI：档案预载 → buildConfig 落 cfg.requestConcurrency', () => {
  const args = parseArgs(['-u', URL0], { requestConcurrency: 3 });
  assert.equal(args.requestConcurrency, 3);
  const cfg = buildConfig(args);
  assert.equal(cfg.requestConcurrency, 3);
});

test('[D354] CLI：不传则不落键（引擎走自动推导，零行为变化）', () => {
  const cfg = buildConfig(parseArgs(['-u', URL0]));
  assert.equal(cfg.requestConcurrency, undefined);
});

test('[D354] 三入口同一推导：0/缺省 → 点级并发 × 4（≥8）', () => {
  assert.equal(resolvePerScanLimit(SAN({}).requestConcurrency, 4), 16);
  assert.equal(resolvePerScanLimit(SAN({ requestConcurrency: 0 }).requestConcurrency, 4), 16);
  assert.equal(resolvePerScanLimit(SAN({ requestConcurrency: 5 }).requestConcurrency, 4), 5);
});

test('[D354] 引擎接线：scanClient 把 cfg.requestConcurrency 交给 forScan（不是只到白名单为止）', () => {
  const calls = [];
  const request = async () => ({ status: 200, data: '' });
  const headRequest = async () => ({ status: 200, headers: {}, data: '' });
  const base = {
    request,
    headRequest,
    forScan(...args) {
      calls.push(args);
      return { request, headRequest };
    },
  };
  const self = { httpClient: base, _scanClients: new Map(), _waitWhilePaused: async () => {} };
  self.getConnector = (target) => getConnector.call(self, target);
  getScanClient.call(self, 'd354-wire', { mode: 'http', config: { requestConcurrency: 3, ratePerSec: 5 } });
  assert.equal(calls.length, 1, '每次扫描只建一次视图');
  assert.equal(calls[0][0], 'd354-wire');
  assert.equal(calls[0][3], 3, '第 4 参必须是 requestConcurrency —— 漏传则引擎仍按自动值，配置静默失效');
});

