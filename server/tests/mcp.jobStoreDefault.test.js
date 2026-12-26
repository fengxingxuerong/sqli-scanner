// ============================================================================
// mcp.jobStoreDefault.test.js —— JobStore 开关的默认值与 opt-out 解析
// ============================================================================
// 2026-12-27 起默认走账本（键绑定与任务创建同一条 append，崩溃窗口归零）。
// 旧 claim 文件链路保留为 opt-out：SQLI_JOBSTORE=0 / false / off / no 才退回。
// 这里只钉解析函数本身（纯函数零副作用），账本行为由 jobStore.idempotencyKey.test.js 覆盖。
// 反面形态要防的是「拼错的值把生产悄悄切回补偿链路」和「空字符串误判成关闭」。
// ============================================================================
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { resolveJobStoreEnabled } from '../src/mcp/index.js';

test('★默认开启：环境变量缺失或为空都走账本', () => {
  assert.equal(resolveJobStoreEnabled({}), true);
  assert.equal(resolveJobStoreEnabled({ SQLI_JOBSTORE: '' }), true);
  assert.equal(resolveJobStoreEnabled({ SQLI_JOBSTORE: '   ' }), true);
});

test('显式开启的各种写法都认（1/true/on/yes）', () => {
  for (const v of ['1', 'true', 'TRUE', 'on', 'yes', ' On ']) {
    assert.equal(resolveJobStoreEnabled({ SQLI_JOBSTORE: v }), true, `值 ${JSON.stringify(v)} 应开启`);
  }
});

test('★只有明确的否定值才退回 claim 链路（0/false/off/no，大小写与空格容错）', () => {
  for (const v of ['0', 'false', 'False', 'off', 'OFF', 'no', ' 0 ']) {
    assert.equal(resolveJobStoreEnabled({ SQLI_JOBSTORE: v }), false, `值 ${JSON.stringify(v)} 应关闭`);
  }
});

test('拼错的值不会静默降级（仍走默认的账本路径）', () => {
  for (const v of ['2', 'enable', 'disabled', 'nope']) {
    assert.equal(resolveJobStoreEnabled({ SQLI_JOBSTORE: v }), true, `值 ${JSON.stringify(v)} 不应关闭账本`);
  }
});