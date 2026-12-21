// [D405/D424] sqlmapBridge 解释器 / 脚本路径解析：
//   - 默认解释器：优先内置运行时（exe 旁 tools/python、源码树 server/tools/python）；
//     没有内置时 Windows 是 'python'（官方安装没有 python3.exe，桌面启动器最小 PATH 里也只有
//     python.exe），其它平台仍是 'python3'；PYTHON_PATH / SQLMAP_PYTHON 显式配置优先。
//   - 默认脚本路径：桌面端 sidecar 是 SEA 单文件 exe（__dirname = exe 所在目录），只按
//     ../../tools/sqlmap 找会落到 src-tauri/target/tools/... 永远不命中；必须还能从 cwd（启动器
//     把 cwd 设在仓库根）或 exe 旁的 tools/sqlmap 命中。
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { resolveInterpreter, resolveSqlmapScript } from '../src/engine/sqlmapBridge.js';

/** 空目录沙盒：确保不命中仓库里真实的 server/tools/python */
function emptyBase(tag) {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), `sqlmap-resolve-${tag}-`));
  const dirname = path.join(base, 'no-src', 'engine');
  const cwd = path.join(base, 'no-cwd');
  fs.mkdirSync(dirname, { recursive: true });
  fs.mkdirSync(cwd, { recursive: true });
  return { base, dirname, cwd };
}

test('resolveInterpreter: 显式配置优先；无内置运行时时按平台选 python / python3', () => {
  const { base, dirname, cwd } = emptyBase('default');
  try {
    assert.equal(resolveInterpreter({ PYTHON_PATH: 'C:/py/python.exe' }, 'win32', dirname, cwd), 'C:/py/python.exe');
    assert.equal(resolveInterpreter({ SQLMAP_PYTHON: '/usr/bin/python3.9' }, 'linux', dirname, cwd), '/usr/bin/python3.9');
    assert.equal(resolveInterpreter({}, 'win32', dirname, cwd), 'python');
    assert.equal(resolveInterpreter({}, 'linux', dirname, cwd), 'python3');
    assert.equal(resolveInterpreter({}, 'darwin', dirname, cwd), 'python3');
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test('resolveInterpreter: 内置运行时优先于 PATH 默认；显式 PYTHON_PATH 仍压过内置', () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'sqlmap-resolve-bundled-'));
  try {
    const exeDir = path.join(base, 'portable');
    const py = path.join(exeDir, 'tools', 'python', 'python.exe');
    fs.mkdirSync(path.dirname(py), { recursive: true });
    fs.writeFileSync(py, 'stub');
    // 便携包形态：sidecar exe 旁的 tools/python/python.exe 直接命中
    assert.equal(resolveInterpreter({}, 'win32', exeDir, path.join(base, 'other')), py);
    // 显式配置优先级不变
    assert.equal(resolveInterpreter({ PYTHON_PATH: 'Z:/py/python.exe' }, 'win32', exeDir, base), 'Z:/py/python.exe');
    // 源码形态：__dirname=server/src/engine → server/tools/python/python.exe
    const srcDir = path.join(base, 'repo', 'server', 'src', 'engine');
    const srcPy = path.join(base, 'repo', 'server', 'tools', 'python', 'python.exe');
    fs.mkdirSync(srcDir, { recursive: true });
    fs.mkdirSync(path.dirname(srcPy), { recursive: true });
    fs.writeFileSync(srcPy, 'stub');
    assert.equal(resolveInterpreter({}, 'win32', srcDir, path.join(base, 'repo')), srcPy);
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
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