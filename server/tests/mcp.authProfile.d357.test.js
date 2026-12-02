// ============================================================================
// mcp.authProfile.d357.test.js —— D357 第二批：认证配置不另造发送旁路
//
// 断言口径：
//   ① bearer/header/cookie 进入 sanitizeStart 的 target（预检与开打同形态）；
//   ② basic/digest 进入 config.auth（Basic 头由 mergeAuthHeaders 生成，Digest 走挑战-重放）；
//   ③ 非法配置在启动前硬拒，不留下“配了认证但其实没带”的假扫描。
// ============================================================================
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildToolDispatch, createToolContext } from '../src/mcp/tools.js';

const parse = (result) => JSON.parse(result.content[0].text);

function manager(overrides = {}) {
  return {
    scans: new Map(),
    status: () => null,
    getReport: () => null,
    async start() { return 'fake-scan'; },
    ...overrides,
  };
}

async function run(args) {
  let started;
  const sm = manager({
    async start(input) { started = input; return 'auth-scan'; },
  });
  const dispatch = buildToolDispatch(createToolContext({ scanManager: sm }));
  const result = await dispatch.callTool('run_scan', args);
  return { result, started };
}

test('[D357] authProfile bearer：Authorization 进入 target，不另设 config.auth', async () => {
  const { result, started } = await run({
    url: 'http://example.invalid/item?id=1',
    authProfile: { type: 'bearer', token: 'tok-123' },
  });
  assert.equal(result.isError, undefined);
  assert.equal(started.headerParams.Authorization, 'Bearer tok-123');
  assert.equal(started.config.auth, undefined, 'bearer 不应重复写 config.auth');
});

test('[D357] authProfile header：自定义头进入 target', async () => {
  const { started } = await run({
    url: 'http://example.invalid/item?id=1',
    authProfile: { type: 'header', name: 'X-API-Key', value: 'k-1' },
  });
  assert.equal(started.headerParams['X-API-Key'], 'k-1');
});

test('[D357] authProfile cookie：Cookie 进入 target，可被识别为注入面', async () => {
  const { started } = await run({
    url: 'http://example.invalid/item?id=1',
    authProfile: { type: 'cookie', cookie: 'session=abc; uid=7' },
  });
  assert.equal(started.cookieParams.session, 'abc');
  assert.equal(started.cookieParams.uid, '7');
});

test('[D357] authProfile basic：进入 config.auth，密码不出现在 target', async () => {
  const { started } = await run({
    url: 'http://example.invalid/item?id=1',
    authProfile: { type: 'basic', username: 'alice', password: 's3cret' },
  });
  assert.equal(started.config.auth.basic.username, 'alice');
  assert.equal(started.config.auth.basic.password, 's3cret');
  assert.equal(started.headerParams?.Authorization, undefined);
});

test('[D357] authProfile digest：进入 config.auth.digest，交给挑战-重放', async () => {
  const { started } = await run({
    url: 'http://example.invalid/item?id=1',
    authProfile: { type: 'digest', username: 'alice', password: 's3cret' },
  });
  assert.equal(started.config.auth.digest.username, 'alice');
  assert.equal(started.config.auth.digest.password, 's3cret');
});

test('[D357] authProfile 非法：未知类型/缺 token/头名换行均在启动前拒绝', async () => {
  let starts = 0;
  const sm = manager({ async start() { starts += 1; return 'should-not-start'; } });
  const dispatch = buildToolDispatch(createToolContext({ scanManager: sm }));
  const cases = [
    { type: 'none' },
    { type: 'bearer', token: '' },
    { type: 'header', name: 'X-Bad\r\nInjected', value: 'x' },
    { type: 'cookie', cookie: 'a=1\r\nX: y' },
  ];
  for (const authProfile of cases) {
    const res = await dispatch.callTool('run_scan', {
      url: 'http://example.invalid/item?id=1',
      authProfile,
    });
    assert.equal(res.isError, true, `应拒绝：${JSON.stringify(authProfile)}`);
    assert.equal(parse(res).error.code, 'INVALID_PARAM');
  }
  assert.equal(starts, 0, '非法认证配置不得启动扫描');
});
