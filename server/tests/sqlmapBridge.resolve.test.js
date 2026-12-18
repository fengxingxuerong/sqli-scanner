// [D405] sqlmapBridge 解释器 / 脚本路径解析：
//   - 默认解释器：Windows 是 'python'（官方安装没有 python3.exe，桌面启动器最小 PATH 里也只有 python.exe），
//     其它平台仍是 'python3'；PYTHON_PATH / SQLMAP_PYTHON 显式配置优先。
//   - 默认脚本路径：桌面端 sidecar 是 SEA 单文件 exe（__dirname = exe 所在目录），只按
//     ../../tools/sqlmap 找会落到 src-tauri/target/tools/... 永远不命中；必须还能从 cwd（启动器
//     把 cwd 设在仓库根）或 exe 旁的 tools/sqlmap 命中。
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { resolveInterpreter, resolveSqlmapScript } from '../src/engine/sqlmapBridge.js';

test('resolveInterpreter: 显式配置优先；默认按平台选 python / python3', () => {
  assert.equal(resolveInterpreter({ PYTHON_PATH: 'C:/py/python.exe' }, 'win32'), 'C:/py/python.exe');
  assert.equal(resolveInterpreter({ SQLMAP_PYTHON: '/usr/bin/python3.9' }, 'linux'), '/usr/bin/python3.9');
  assert.equal(resolveInterpreter({}, 'win32'), 'python');
  assert.equal(resolveInterpreter({}, 'linux'), 'python3');
  assert.equal(resolveInterpreter({}, 'darwin'), 'python3');
});

test('resolveSqlmapScript: SQLMAP_PATH 优先，不探测文件', () => {
  const got = resolveSqlmapScript({ SQLMAP_PATH: 'Z:/nope/sqlmap.py' }, process.cwd(), process.cwd());
  assert.equal(got, 'Z:/nope/sqlmap.py');
});

test('resolveSqlmapScript: 源码形态（__dirname=server/src/engine）命中 server/tools/sqlmap', () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'sqlmap-resolve-src-'));
  try {
    const dirname = path.join(base, 'server', 'src', 'engine');
    const script = path.join(base, 'server', 'tools', 'sqlmap', 'sqlmap.py');
    fs.mkdirSync(dirname, { recursive: true });
    fs.mkdirSync(path.dirname(script), { recursive: true });
    fs.writeFileSync(script, '# stub\n');
    assert.equal(resolveSqlmapScript({}, dirname, base), script);
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test('resolveSqlmapScript: SEA exe 形态（__dirname=exe 目录）回退到 cwd/server/tools/sqlmap', () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'sqlmap-resolve-sea-'));
  try {
    const exeDir = path.join(base, 'src-tauri', 'target', 'debug');
    const script = path.join(base, 'server', 'tools', 'sqlmap', 'sqlmap.py');
    fs.mkdirSync(exeDir, { recursive: true });
    fs.mkdirSync(path.dirname(script), { recursive: true });
    fs.writeFileSync(script, '# stub\n');
    // 旧实现只算 path.resolve(exeDir, '../../tools/sqlmap/sqlmap.py') → 落在 target/tools 下（不存在）
    assert.equal(resolveSqlmapScript({}, exeDir, base), script);
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test('resolveSqlmapScript: exe 同目录 tools/sqlmap（打包预留）也能命中；都没有时返回默认候选', () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'sqlmap-resolve-beside-'));
  try {
    const exeDir = path.join(base, 'app');
    const cwd = path.join(base, 'elsewhere');
    const beside = path.join(exeDir, 'tools', 'sqlmap', 'sqlmap.py');
    fs.mkdirSync(path.dirname(beside), { recursive: true });
    fs.mkdirSync(cwd, { recursive: true });
    fs.writeFileSync(beside, '# stub\n');
    assert.equal(resolveSqlmapScript({}, exeDir, cwd), beside);
    fs.rmSync(beside);
    assert.equal(resolveSqlmapScript({}, exeDir, cwd), path.resolve(exeDir, '../../tools/sqlmap/sqlmap.py'));
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});