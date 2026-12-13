// [realcap 2026-12-13] 真靶场边界实测缺陷回归：
// ① --technique bogus 静默回落默认池全量扫描；BEUSTQ 字母被静默吞掉
// ② 未知开关拒绝启动却 exit 2，与「2=Critical/High 检出」语义冲突，CI 误读
// ③ one-click 的 --format 被收下不消费，静默按默认格式产出
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildConfig } from '../bin/cli/config.js';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CLI = path.join(HERE, '..', 'bin', 'cli.js');
const ONE_CLICK = path.join(HERE, '..', '..', 'scripts', 'one-click-scan.mjs');
const run = (file, argv) => spawnSync(process.execPath, [file, ...argv], {
  encoding: 'utf8', timeout: 60000, env: { ...process.env, SQLI_NO_FILE_LOG: '1' },
});

test('未知 technique 硬拒，不回落默认池', () => {
  assert.throws(() => buildConfig({ technique: 'bogus' }), /--technique 未知技术：bogus/);
  assert.throws(() => buildConfig({ technique: 'union,bogus' }), /未知技术/);
});

test('BEUSTQ 字母映射到技术通道', () => {
  assert.deepEqual(buildConfig({ technique: 'BEUSTQ' }).techniques,
    ['boolean', 'error', 'union', 'stacked', 'time', 'inline']);
  assert.deepEqual(buildConfig({ technique: 'U,B' }).techniques, ['union', 'boolean']);
});

test('未知开关拒绝启动且 exit 1（2 专属高危检出）', () => {
  const r = run(CLI, ['-u', 'http://127.0.0.1:9/x?id=1', '--scope-typo', '10.0.0.0/8']);
  assert.equal(r.status, 1, `实际 ${r.status}\n${r.stdout}${r.stderr}`);
  const r2 = run(ONE_CLICK, ['-u', 'http://127.0.0.1:9/x?id=1', '--bogus-flag']);
  assert.equal(r2.status, 1, `实际 ${r2.status}\n${r2.stdout}${r2.stderr}`);
});

test('one-click --format 硬拒并提示 -F', () => {
  const r = run(ONE_CLICK, ['-u', 'http://127.0.0.1:9/x?id=1', '--format', 'bogus']);
  assert.equal(r.status, 1);
  assert.match(`${r.stdout}${r.stderr}`, /-F\/--formats/);
});
