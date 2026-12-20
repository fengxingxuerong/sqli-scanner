// [D419] 空请求体归一：GET 不得携带 "{}" 体。
// 根因：buildInjectionRequest 默认产出 data:{}，axios 把 {} 序列化成 JSON 体 "{}"
// （Content-Length: 2 + Content-Type: application/json）—— 连 GET 都带 body。
// 不读 GET 体的服务端（如 Python http.server）会把它留在 keep-alive 缓冲区，下一条请求
// 变成 `{}GET /...` 501（实测整轮扫描大面积假阴性）。
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { normalizeRequestBody } from '../src/core/http/transport.js';

test('[D419] normalizeRequestBody：空对象/空串 → undefined，非空/类实例原样保留', () => {
  assert.equal(normalizeRequestBody({}), undefined, '空对象 {} 必须归一为 undefined（GET 不带 body）');
  assert.equal(normalizeRequestBody(''), undefined, '空串归一为 undefined');
  assert.equal(normalizeRequestBody(null), undefined);
  assert.equal(normalizeRequestBody(undefined), undefined);
  assert.deepEqual(normalizeRequestBody({ a: 1 }), { a: 1 }, '非空对象原样保留（HPP 的 GET body 等）');
  assert.equal(normalizeRequestBody('a=1'), 'a=1');
  const usp = new URLSearchParams('a=1');
  assert.equal(normalizeRequestBody(usp), usp, 'URLSearchParams 是类实例，不得被当成空对象');
  const fd = new FormData();
  assert.equal(normalizeRequestBody(fd), fd, 'FormData 原样保留');
});

test('[D419] 接线：axios 与 undici(h2) 两条通道都经 normalizeRequestBody', () => {
  const src = readFileSync(new URL('../src/core/http/transport.js', import.meta.url), 'utf8');
  assert.match(src, /applyChunkedBody\(opts, normalizeRequestBody\(opts\.data\), headers\)/, 'axios 通道未归一空体');
  assert.match(src, /body: normalizeRequestBody\(opts\.data\)/, 'undici(h2) 通道未归一空体');
});
