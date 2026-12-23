// ============================================================================
// cli.fastProfile.test.js —— [2026-12-24] --fast 提速档的判据
//
// 只压布尔确认的重复采样（3/5/3 → 2/3/2），不动判据与阈值；与 --unstable 互斥。
// 数据来源：bench/bool-sampling.mjs（三目标、boolean 单技术，请求 -9%~-12%）。
// ============================================================================
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseArgs } from '../bin/cli.js';
import { buildConfig } from '../bin/cli/config.js';

const URL = 'http://127.0.0.1:3000/rest/products/search?q=apple';

test('--fast 被解析，采样降档但判据开关不变', () => {
  const args = parseArgs(['--fast', '-u', URL]);
  assert.equal(args.fast, true);
  const cfg = buildConfig(args);
  assert.equal(cfg.blindRobust.enabled, true);
  assert.equal(cfg.blindRobust.booleanSamples, 2);
  assert.equal(cfg.blindRobust.baselineSamples, 3);
  assert.equal(cfg.boolStableDiffSamples, 2);
  assert.equal(cfg.boolStableDiff === false, false); // 未关闭二级判据
});

test('默认档不写覆盖键（引擎仍用 3/5/3 默认值）', () => {
  const cfg = buildConfig(parseArgs(['-u', URL]));
  assert.equal(cfg.blindRobust, undefined);
  assert.equal(cfg.boolStableDiffSamples, undefined);
});

test('--fast 与 --unstable 互斥', () => {
  assert.throws(() => buildConfig(parseArgs(['--fast', '--unstable', '-u', URL])), /互斥/);
});