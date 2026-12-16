// [D380 对标 sqlmap --abort-code / --unstable] 单测：守卫中止语义 + CLI 配置映射
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseArgs } from '../bin/cli/args.js';
import { buildConfig } from '../bin/cli/config.js';
import { ScanValidityGuard } from '../src/core/scanValidityGuard.js';

const RES = (status) => ({ status, data: 'x', headers: {} });
const REQ = { url: 'http://t/?id=1' };

test('abort-code：命中配置状态码 ⇒ 粘滞 aborted + shouldAbort + 可信度不可靠', () => {
  const g = new ScanValidityGuard({ abortCodes: [403] });
  g.observe({ req: REQ, res: RES(200) });
  assert.equal(g.summary().status, 'ok');
  assert.equal(g.shouldAbort, false);
  g.observe({ req: REQ, res: RES(403) });
  const s = g.summary();
  assert.equal(s.status, 'aborted');
  assert.equal(s.reliable, false);
  assert.ok(s.reason.includes('403'), '原因必须点出命中的状态码');
  assert.equal(s.counts.abortCode, 403);
  assert.equal(s.counts.abortHits, 1);
  assert.equal(g.shouldAbort, true, '命中 abort-code 后应中止剩余检测');
});

test('abort-code：未命中不改变状态；空配置零行为变化', () => {
  const g = new ScanValidityGuard({ abortCodes: [429] });
  g.observe({ req: REQ, res: RES(200) });
  g.observe({ req: REQ, res: RES(404) });
  assert.equal(g.summary().status, 'ok');
  assert.equal(g.shouldAbort, false);
  const off = new ScanValidityGuard();
  off.observe({ req: REQ, res: RES(429) });
  assert.equal(off.summary().status, 'ok', '未配置 abortCodes 时 429 不应触发中止');
});

test('abort-code：CLI → config.abortCodes（逗号分隔、去重、非法值拒绝）', () => {
  const cfg = buildConfig(parseArgs(['-u', 'http://t/?id=1', '--abort-code', '403,429,403']));
  assert.deepEqual(cfg.abortCodes, [403, 429]);
  assert.throws(() => buildConfig(parseArgs(['-u', 'http://t/?id=1', '--abort-code', 'abc'])), /abort-code/);
  const off = buildConfig(parseArgs(['-u', 'http://t/?id=1']));
  assert.equal(off.abortCodes, undefined);
});

test('unstable：默认 retry/timeoutMs/timeBlindSleepSec 翻倍（retry 受 5 上限）', () => {
  const cfg = buildConfig(parseArgs(['-u', 'http://t/?id=1', '--unstable']));
  assert.equal(cfg.timeoutMs, 60000);
  assert.equal(cfg.retry, 5);
  assert.equal(cfg.timeBlindSleepSec, 4);
  const off = buildConfig(parseArgs(['-u', 'http://t/?id=1']));
  assert.equal(off.timeoutMs, undefined, '未给 --unstable 不得写入超时覆盖（零回归）');
  assert.equal(off.retry, undefined);
  assert.equal(off.timeBlindSleepSec, undefined);
});

test('unstable：显式给出的 --retries/--http-timeout/--time-sec 不被覆盖（只翻默认值）', () => {
  const cfg = buildConfig(parseArgs(['-u', 'http://t/?id=1', '--unstable', '--retries', '2', '--http-timeout', '5000', '--time-sec', '1']));
  assert.equal(cfg.retry, 2);
  assert.equal(cfg.timeoutMs, 5000);
  assert.equal(cfg.timeBlindSleepSec, 1);
});

import { sanitizeStart } from '../src/api/scanRoutes.js';
test('abortCodes：REST 透传（1..9 合法过滤 + 去重）', () => {
  const out = sanitizeStart({
    target: { url: 'http://shop.example.com/item?id=1' },
    config: { abortCodes: [403, 'x', true, 429, 403, 999] },
  });
  assert.deepEqual(out.config.abortCodes, [403, 429]);
});
