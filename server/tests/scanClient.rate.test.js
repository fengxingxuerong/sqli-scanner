// ============================================================================
// scanClient.rate.test.js —— [2026-12-24] 回环目标限速放开的判据
//
// 背景：默认 ratePerSec=10（公网礼貌限速）会把本地靶场 113 个请求拖成 ~11s。
// 规则：只有「仍是默认 10」+「回环目标」+「未显式关闭 rateBypassLocal」三者同时成立
// 才放到 0（不限速）；公网/私网、显式 --rate、逃生口都必须保持原语义。
// ============================================================================
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { deriveBucketOptions, isLoopbackTarget } from '../src/engine/scan/scanClient.js';

const mk = (url, extra = {}) => ({ url, config: { ratePerSec: 10, ...extra } });

test('回环识别：只认 localhost/127.0.0.1/::1，不碰私网段', () => {
  assert.equal(isLoopbackTarget(mk('http://127.0.0.1:3000/x')), true);
  assert.equal(isLoopbackTarget(mk('http://localhost:3000/x')), true);
  assert.equal(isLoopbackTarget(mk('http://[::1]:3000/x')), true);
  assert.equal(isLoopbackTarget(mk('http://192.168.1.10/x')), false);
  assert.equal(isLoopbackTarget(mk('https://example.com/x')), false);
  assert.equal(isLoopbackTarget({}), false);
});

test('回环 + 默认 10 rps → 不限速；公网/私网仍 10 rps', () => {
  assert.equal(deriveBucketOptions(mk('http://127.0.0.1:3000/x')).ratePerSec, 0);
  assert.equal(deriveBucketOptions(mk('http://localhost:3000/x')).ratePerSec, 0);
  assert.equal(deriveBucketOptions(mk('http://192.168.1.10/x')).ratePerSec, 10);
  assert.equal(deriveBucketOptions(mk('https://example.com/x')).ratePerSec, 10);
});

test('显式限速、reqRate 与逃生口优先于回环放开', () => {
  assert.equal(deriveBucketOptions(mk('http://127.0.0.1/x', { ratePerSec: 20 })).ratePerSec, 20);
  assert.equal(deriveBucketOptions(mk('http://127.0.0.1/x', { ratePerSec: 10, reqRate: 5 })).ratePerSec, 5);
  assert.equal(
    deriveBucketOptions({ url: 'http://127.0.0.1/x', config: { ratePerSec: 10, rateBypassLocal: false } }).ratePerSec,
    10,
  );
});