// D423 单测：--rate 0=不限速（对比 sqlmap 暴露的解析缺陷）、--tor-type、--csrf-retries、-v/--verbose
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseArgs } from '../bin/cli/args.js';
import { buildConfig } from '../bin/cli/config.js';
import { withCsrf, clampCsrfRetries } from '../src/core/csrfKeeper.js';
import { setVerbosity } from '../src/core/logger.js';
import { defaults } from '../src/config/defaults.js';

const URL = 'http://t.local/product?id=1';
const HTML_OK = '<form><input type="hidden" name="csrf_token" value="tok-9"></form>';
const HTML_NONE = '<p>no form</p>';

// ── --rate 0 ────────────────────────────────────────────────────────────────
test('D423 --rate：显式 0 = 不限速（旧实现 || 默认值把它吃成 10）', () => {
  assert.equal(parseArgs(['-u', URL, '--rate', '0']).ratePerSec, 0);
  assert.equal(parseArgs(['-u', URL, '--ratePerSec', '0']).ratePerSec, 0);
  assert.equal(buildConfig(parseArgs(['-u', URL, '--rate', '0'])).ratePerSec, 0);
});

test('D423 --rate：缺省/非法/负数回落默认值，超大值夹 10000', () => {
  assert.equal(parseArgs(['-u', URL]).ratePerSec, 10);
  assert.equal(parseArgs(['-u', URL, '--rate', 'abc']).ratePerSec, 10);
  assert.equal(parseArgs(['-u', URL, '--rate', '-5']).ratePerSec, 10);
  assert.equal(parseArgs(['-u', URL, '--rate', '1200']).ratePerSec, 1200);
  assert.equal(parseArgs(['-u', URL, '--rate', '99999']).ratePerSec, 10000);
});

// ── --tor-type ──────────────────────────────────────────────────────────────
test('D423 --tor-type：socks4/socks5/http 映射到 config.proxy 对应 scheme', () => {
  assert.equal(buildConfig(parseArgs(['-u', URL, '--tor'])).proxy, 'socks5://127.0.0.1:9050');
  assert.equal(buildConfig(parseArgs(['-u', URL, '--tor', '--tor-type', 'socks5'])).proxy, 'socks5://127.0.0.1:9050');
  assert.equal(buildConfig(parseArgs(['-u', URL, '--tor', '--tor-type', 'socks4'])).proxy, 'socks4://127.0.0.1:9050');
  assert.equal(buildConfig(parseArgs(['-u', URL, '--tor', '--tor-type', 'HTTP'])).proxy, 'http://127.0.0.1:9050');
});

test('D423 --tor-type：独立使用或非法值硬拒（不静默直连）', () => {
  assert.throws(() => buildConfig(parseArgs(['-u', URL, '--tor-type', 'socks4'])), /--tor-type 需要与 --tor 同用/);
  assert.throws(() => buildConfig(parseArgs(['-u', URL, '--tor', '--tor-type', 'ftp'])), /--tor-type 仅支持/);
  // 显式 --proxy 优先：--tor 不覆盖，--tor-type 仅做合法性校验
  const c = buildConfig(parseArgs(['-u', URL, '--proxy', 'http://127.0.0.1:8080', '--tor', '--tor-type', 'socks4']));
  assert.equal(c.proxy, 'http://127.0.0.1:8080');
});

// ── --csrf-retries ──────────────────────────────────────────────────────────
test('D423 --csrf-retries：参数解析 / 配置透传 / 夹取 0-10 / 默认 0', () => {
  assert.equal(defaults.csrfRetries, 0);
  assert.equal(parseArgs(['-u', URL, '--csrf-retries', '3']).csrfRetries, 3);
  assert.equal(
    buildConfig(parseArgs(['-u', URL, '--csrf-url', 'http://t.local/csrfpage', '--csrf-retries', '3'])).csrfRetries,
    3,
  );
  assert.equal(
    buildConfig(parseArgs(['-u', URL, '--csrf-url', 'http://t.local/csrfpage', '--csrf-retries', '99'])).csrfRetries,
    10,
  );
  // 不传旗标时 config 不写该键，引擎侧回落 defaults.csrfRetries=0（旧行为）
  assert.equal(buildConfig(parseArgs(['-u', URL, '--csrf-url', 'http://t.local/csrfpage'])).csrfRetries ?? defaults.csrfRetries, 0);
  assert.deepEqual([clampCsrfRetries(-1), clampCsrfRetries('abc'), clampCsrfRetries(2.9), clampCsrfRetries(20)], [0, 0, 2, 10]);
});

test('D423 --csrf-retries：页面缺 token → 重试至拿到 token 并携带', async () => {
  const seen = [];
  let pages = 0;
  const client = {
    request: async (o) => {
      seen.push(o);
      if (o.url.includes('csrfpage')) {
        pages += 1;
        return { status: 200, data: pages < 3 ? HTML_NONE : HTML_OK };
      }
      return { status: 200, data: 'ok' };
    },
  };
  const wrapped = withCsrf(client, { csrfUrl: 'http://t.local/csrfpage', csrfTokenName: 'csrf_token', refreshFreq: 100, csrfRetries: 2 });
  await wrapped.request({ method: 'GET', url: 'http://t.local/target?id=1' });
  assert.equal(pages, 3, '前两次无 token，第三次拿到（1 次首取 + 2 次重试）');
  const targetReq = seen.find((o) => o.url.includes('/target'));
  assert.ok(targetReq.url.includes('csrf_token=tok-9'), '重试拿到的 token 应挂到扫描请求');
});

test('D423 --csrf-retries：取页抛错 → 重试生效；重试耗尽不阻断扫描', async () => {
  let calls = 0;
  const client = {
    request: async (o) => {
      if (o.url.includes('csrfpage')) {
        calls += 1;
        if (calls <= 2) throw new Error('ECONNRESET');
        return { status: 200, data: HTML_OK };
      }
      return { status: 200, data: 'ok' };
    },
  };
  const okWrap = withCsrf(client, { csrfUrl: 'http://t.local/csrfpage', csrfTokenName: 'csrf_token', refreshFreq: 100, csrfRetries: 2 });
  const res = await okWrap.request({ method: 'GET', url: 'http://t.local/target?id=1' });
  assert.equal(res.status, 200);
  assert.equal(calls, 3, '两次异常后第三次成功');

  let failCalls = 0;
  const failClient = {
    request: async (o) => {
      if (o.url.includes('csrfpage')) {
        failCalls += 1;
        throw new Error('ECONNREFUSED');
      }
      return { status: 200, data: 'ok' };
    },
  };
  const exhausted = withCsrf(failClient, { csrfUrl: 'http://t.local/csrfpage', csrfRetries: 2 });
  const r2 = await exhausted.request({ method: 'GET', url: 'http://t.local/target?id=1' });
  assert.equal(r2.status, 200, '重试耗尽仍降级为无 token 照扫');
  assert.equal(failCalls, 3, '1 次首取 + 2 次重试');
});

test('D423 --csrf-retries：默认 0 时保持旧行为（只取一次）', async () => {
  let pages = 0;
  const client = {
    request: async (o) => {
      if (o.url.includes('csrfpage')) {
        pages += 1;
        return { status: 200, data: HTML_NONE };
      }
      return { status: 200, data: 'ok' };
    },
  };
  const wrapped = withCsrf(client, { csrfUrl: 'http://t.local/csrfpage', csrfTokenName: 'csrf_token', refreshFreq: 100 });
  await wrapped.request({ method: 'GET', url: 'http://t.local/target?id=1' });
  assert.equal(pages, 1);
});

// ── -v / --verbose ──────────────────────────────────────────────────────────
test('D423 -v/--verbose：0-6 映射到日志级别，非法值不生效', () => {
  try {
    // OPTIONAL_VALUE_FLAGS 路径：值以原始字符串落 args（与 --load-cookies 等值型旗标同构）
    assert.equal(Number(parseArgs(['-u', URL, '-v', '0']).verbose), 0);
    assert.equal(Number(parseArgs(['-u', URL, '--verbose', '3']).verbose), 3);
    assert.equal(setVerbosity(parseArgs(['-u', URL, '-v', '0']).verbose), 'error');
    assert.equal(setVerbosity(parseArgs(['-u', URL, '--verbose', '3']).verbose), 'debug');
    assert.equal(setVerbosity(0), 'error');
    assert.equal(setVerbosity(1), 'info');
    assert.equal(setVerbosity(2), 'debug');
    assert.equal(setVerbosity(6), 'debug');
    assert.equal(setVerbosity(999), 'debug');
    assert.equal(setVerbosity(-3), 'error');
    assert.equal(setVerbosity('abc'), null);
    assert.equal(setVerbosity(undefined), null);
  } finally {
    setVerbosity(1); // 还原默认 info，避免污染同进程后续用例
  }
});