// ============================================================================
// sqlmapMode.test.js —— [D411] CLI --engine sqlmap 的判据
//
// 此前 sqlmap 只在 GUI / REST 可用；CLI/MCP 只能跑内置引擎。本文件钉住三件事：
//   ① --engine 旗标真进 parseArgs（不是只在 help 里写了却没人消费）；
//   ② CLI 技术名 → sqlmap 字母的映射，未知名显式拒绝（不静默丢技术位）；
//   ③ 入口早拒：批量/直连/不支持的 format/非法目标 都不该启动桥（避免"扫了但没算"。
// ============================================================================
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseArgs } from '../bin/cli.js';
import { buildSqlmapInput, runSqlmapMode } from '../bin/cli/sqlmapMode.js';
import { mapSqlmapTechniques } from '../src/engine/sqlmapBridge.js';

test('[D411] parseArgs: --engine sqlmap 被解析（不是 help 里的死旗标）', () => {
  const args = parseArgs(['--engine', 'sqlmap', '-u', 'http://127.0.0.1:8140/product?id=1']);
  assert.equal(args.engine, 'sqlmap');
  assert.match(args.url, /product\?id=1/);
  assert.equal(parseArgs(['-u', 'http://x']).engine, undefined);
});

test('[D411] 技术名映射：名字/字母都接受，未知名显式报错', () => {
  assert.deepEqual(mapSqlmapTechniques('union,error,boolean'), ['U', 'E', 'B']);
  assert.deepEqual(mapSqlmapTechniques('B,E,U'), ['B', 'E', 'U']);
  assert.equal(mapSqlmapTechniques(undefined), undefined);
  assert.throws(() => mapSqlmapTechniques('second_order'), /不支持的技术位/);
});

test('[D411] buildSqlmapInput：CLI 的 method/body/cookie/header/level/risk 进入 sqlmap 输入', () => {
  const input = buildSqlmapInput({
    url: 'http://127.0.0.1:8140/api/item',
    method: 'post',
    body: '{"id":1}',
    cookie: 'uid=1',
    headers: 'Content-Type: application/json',
    level: 2,
    risk: 1,
    technique: 'union,boolean',
    httpTimeoutMs: 5000,
  });
  assert.equal(input.target.url, 'http://127.0.0.1:8140/api/item');
  assert.equal(input.target.method, 'POST');
  assert.equal(input.target.data, '{"id":1}');
  assert.equal(input.target.cookie, 'uid=1');
  assert.match(input.target.headers, /application\/json/);
  assert.equal(input.config.sqlmap.level, 2);
  assert.equal(input.config.sqlmap.risk, 1);
  assert.deepEqual(input.config.sqlmap.techniques, ['U', 'B']);
  assert.equal(input.config.sqlmap.timeoutMs, 5000);
});

test('[2026-12-23] buildSqlmapInput：--ignore-code 进入 sqlmap 配置（401 基线不再静默漏报）', () => {
  const input = buildSqlmapInput({ url: 'http://127.0.0.1:8140/rest/user/login', ignoreCode: '401' });
  assert.equal(input.config.sqlmap.ignoreCode, 401);
  // 多值取第一个合法码；越界不写入（避免给 sqlmap 传垃圾参数）
  assert.equal(buildSqlmapInput({ url: 'http://x', ignoreCode: '401,403' }).config.sqlmap.ignoreCode, 401);
  assert.equal(buildSqlmapInput({ url: 'http://x', ignoreCode: '999' }).config.sqlmap.ignoreCode, undefined);
  assert.equal(buildSqlmapInput({ url: 'http://x' }).config.sqlmap.ignoreCode, undefined);
});

test('[D411] 入口早拒：批量/直连与 csv/sarif 格式不得启动桥（返回 1）', async () => {
  assert.equal(await runSqlmapMode({ engine: 'sqlmap', batch: 'urls.txt', url: 'http://x' }), 1);
  assert.equal(await runSqlmapMode({ engine: 'sqlmap', direct: 'sqlite://x' }), 1);
  assert.equal(await runSqlmapMode({ engine: 'sqlmap', url: 'http://x', format: 'csv' }), 1);
  assert.equal(await runSqlmapMode({ engine: 'sqlmap', url: 'http://x', format: 'sarif' }), 1);
});

test('[D411] 非法目标在启动桥之前被 SSRF 闸拒绝（返回 1）', async () => {
  const code = await runSqlmapMode({ engine: 'sqlmap', url: 'not-a-url' });
  assert.equal(code, 1);
});

test('[D425] --sqlmap-args：原样消费含 -- 开头的参数串，不记未知开关，进入桥接 extraArgs', () => {
  const args = parseArgs([
    '--engine', 'sqlmap', '-u', 'http://127.0.0.1:8140/product?id=1',
    '--sqlmap-args', '--dbs --tables --proxy-file proxies.txt', '--format', 'json',
  ]);
  assert.equal(args.sqlmapArgs, '--dbs --tables --proxy-file proxies.txt');
  assert.equal(args.format, 'json');
  assert.equal(args.unknownFlags.length, 0, `不应记未知开关：${args.unknownFlags.join(' ')}`);
  const input = buildSqlmapInput(args);
  assert.equal(input.config.sqlmap.extraArgs, '--dbs --tables --proxy-file proxies.txt');
});

test('[D425] --sqlmap-args 缺值/空值硬拒；未传时不产生 extraArgs 键', () => {
  assert.throws(() => buildSqlmapInput({ url: 'http://x', sqlmapArgs: true }), /缺少参数值/);
  assert.throws(() => buildSqlmapInput({ url: 'http://x', sqlmapArgs: '   ' }), /缺少参数值/);
  const input = buildSqlmapInput({ url: 'http://x' });
  assert.ok(!('extraArgs' in input.config.sqlmap));
});
