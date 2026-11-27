import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const PROBE = `
  process.argv = [process.execPath, 'entry-probe.js', ...(process.env.PROBE_MODE === 'mcp' ? ['mcp'] : [])];
  await import('./server/bin/cli.js');
  const { isBlockedIp } = await import('./server/src/core/http/egressGuard.js');
  console.log(JSON.stringify({
    loopback: isBlockedIp('127.0.0.1'),
    private: isBlockedIp('10.0.0.1'),
    metadata: isBlockedIp('169.254.169.254'),
  }));
`;

function probe(mode, overrides = {}) {
  const env = { ...process.env, PROBE_MODE: mode };
  for (const key of ['SSRF_STRICT', 'SSRF_ALLOW_PRIVATE', 'SSRF_ALLOW_CIDRS', 'HOST']) delete env[key];
  Object.assign(env, overrides);
  const result = spawnSync(process.execPath, ['--input-type=module', '-e', PROBE], {
    cwd: ROOT,
    env,
    encoding: 'utf8',
    timeout: 15000,
  });
  assert.equal(result.status, 0, result.stderr || String(result.error || 'probe failed'));
  return JSON.parse(result.stdout.trim());
}

test('入口默认姿态：CLI 允许回环/私网，MCP 默认严格拒绝', () => {
  assert.deepEqual(probe('cli'), { loopback: false, private: false, metadata: true });
  assert.deepEqual(probe('mcp'), { loopback: true, private: true, metadata: true });
});

test('MCP 显式放行只解锁回环/私网，云元数据仍无条件拒绝', () => {
  assert.deepEqual(probe('mcp', { SSRF_ALLOW_PRIVATE: '1' }), { loopback: false, private: false, metadata: true });
  assert.deepEqual(probe('mcp', { SSRF_ALLOW_CIDRS: '127.0.0.0/8' }), { loopback: false, private: true, metadata: true });
  assert.deepEqual(probe('mcp', { SSRF_ALLOW_CIDRS: '169.254.169.254/32' }), { loopback: true, private: true, metadata: true });
});

test('CLI 可显式启用严格层；MCP 显式 SSRF_STRICT=0 保留用户覆盖权', () => {
  assert.deepEqual(probe('cli', { SSRF_STRICT: '1' }), { loopback: true, private: true, metadata: true });
  assert.deepEqual(probe('mcp', { SSRF_STRICT: '0' }), { loopback: false, private: false, metadata: true });
});
