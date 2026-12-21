#!/usr/bin/env node
// ============================================================================
// scripts/prepare-sqlmap-runtime.mjs —— [D424 2026-12-21] 内置 sqlmap 运行时准备
//
// 目标：便携包/本机都不再依赖「宿主机自己装 Python + 自己 clone sqlmap」——
//   ① sqlmap 1.10.12 源码 → server/tools/sqlmap/（固定归档 SHA256）；
//   ② Windows 嵌入版 Python 3.9.13 → server/tools/python/（固定归档 SHA256），
//      并在 python39._pth 里写入 ../sqlmap，让嵌入版（无 site）能直接 import lib.*;
//   ③ 用内置 python 跑一次 `sqlmap.py --version`，版本号对不上就硬失败。
//
// 两个目录都被 .gitignore 忽略（体积大、版本自管）；build-portable 会把它们复制进
// 便携包 tools/ 下，sidecar 运行时由 sqlmapBridge 优先解析 exe 旁的这一份。
//
// 用法：
//   node scripts/prepare-sqlmap-runtime.mjs            # 缺什么补什么（已有且校验通过跳过）
//   node scripts/prepare-sqlmap-runtime.mjs --force    # 重新下载/解压两份
// 非 Windows：只准备 sqlmap 源码；嵌入版 Python 仅 Windows 产物（见 --help 文案）。
// ============================================================================
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { failWith, isDirectRun } from './lib/portable.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const TAG = '[tools]';
const fail = (msg) => failWith(TAG, msg);
const CACHE_DIR = path.join(ROOT, '.cache-tools');
const TOOLS_DIR = path.join(ROOT, 'server', 'tools');

const SQLMAP_VERSION = '1.10.12';
const SQLMAP_URL = `https://codeload.github.com/sqlmapproject/sqlmap/tar.gz/refs/tags/${SQLMAP_VERSION}`;
const SQLMAP_SHA256 = '7a05c99470b7cef521250d7b84b47e52155464555363d3b8cd2986420dbf04fb';

const PYTHON_VERSION = '3.9.13';
const PYTHON_URL = `https://www.python.org/ftp/python/${PYTHON_VERSION}/python-${PYTHON_VERSION}-embed-amd64.zip`;
const PYTHON_SHA256 = '938a1f3b80d580320836260612084d74ce094a261e36f9ff3ac7b9463df5f5e4';

/** 下载并校验 SHA256；本地缓存命中且哈希一致则跳过网络 */
async function fetchPinned(url, file, expectedSha, force) {
  if (fs.existsSync(file) && !force) {
    const got = createHash('sha256').update(fs.readFileSync(file)).digest('hex');
    if (got === expectedSha) return file;
  }
  fs.mkdirSync(path.dirname(file), { recursive: true });
  console.log(`${TAG} 下载 ${url}`);
  const res = await fetch(url);
  if (!res.ok) fail(`下载失败 HTTP ${res.status}：${url}`);
  const buf = Buffer.from(await res.arrayBuffer());
  const got = createHash('sha256').update(buf).digest('hex');
  if (got !== expectedSha) fail(`SHA256 不符：${path.basename(file)}\n  期望 ${expectedSha}\n  实际 ${got}`);
  fs.writeFileSync(file, buf);
  return file;
}

/** 校验 tar 可用（Windows 10+ 自带 bsdtar；缺失时给出可操作提示） */
function assertTar() {
  const r = spawnSync('tar', ['--version'], { encoding: 'utf8' });
  if (r.status !== 0) fail('找不到 tar 命令：准备内置运行环境需要系统 tar（Windows 10+ 自带；Linux/macOS 默认有）');
}

/** 解压到同盘临时目录再整体替换目标目录（失败不留下半成品；同盘 rename 避免 EXDEV） */
function replaceDirFromArchive(archive, dest, modeFlag, label) {
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  const tmp = fs.mkdtempSync(path.join(path.dirname(dest), `.tmp-${label}-`));
  const r = spawnSync('tar', [modeFlag, archive, '-C', tmp], { encoding: 'utf8' });
  if (r.status !== 0) {
    fs.rmSync(tmp, { recursive: true, force: true });
    fail(`解压 ${label} 失败（exit=${r.status}）：${(r.stderr || '').trim().slice(0, 300)}`);
  }
  // codeload 的 tar.gz 顶层自带 sqlmap-<version>/ 单目录：只剩一个子目录时下沉一层
  // （不依赖 GNU/bsdtar 的 --strip-components 位置差异）
  const entries = fs.readdirSync(tmp);
  const only = entries.length === 1 ? path.join(tmp, entries[0]) : null;
  const root = only && fs.statSync(only).isDirectory() ? only : tmp;
  fs.rmSync(dest, { recursive: true, force: true });
  fs.renameSync(root, dest);
  if (root !== tmp) fs.rmSync(tmp, { recursive: true, force: true });
}

/** 嵌入版 Python 的 ._pth 是路径白名单（无 site）：写入 ../sqlmap 才能 import sqlmap 的 lib.* */
function patchEmbedPth(pyDir) {
  const pthFile = fs.readdirSync(pyDir).find((n) => n.endsWith('._pth'));
  if (!pthFile) fail(`嵌入版 Python 目录缺少 ._pth 文件：${pyDir}`);
  const full = path.join(pyDir, pthFile);
  const lines = fs.readFileSync(full, 'utf8').split(/\r?\n/).map((l) => l.trim());
  if (lines.includes('../sqlmap')) return;
  const kept = lines.filter((l) => l !== '');
  const siteIdx = kept.findIndex((l) => l.startsWith('#import site'));
  if (siteIdx >= 0) kept.splice(siteIdx, 0, '../sqlmap');
  else kept.push('../sqlmap');
  fs.writeFileSync(full, kept.join('\n') + '\n', 'utf8');
}

/** 用内置解释器跑 sqlmap --version，证明两件套能配合工作 */
function verifyPair(pyExe, sqlmapPy) {
  const r = spawnSync(pyExe, [sqlmapPy, '--version'], { input: '', encoding: 'utf8', timeout: 20000 });
  const out = `${r.stdout || ''}\n${r.stderr || ''}`;
  if (r.status !== 0 || !out.includes(SQLMAP_VERSION)) {
    fail(`内置 sqlmap 自检失败（exit=${r.status}）：\n${out.trim().slice(0, 500)}`);
  }
}

async function main() {
  const force = process.argv.includes('--force');
  assertTar();
  const sqlmapDir = path.join(TOOLS_DIR, 'sqlmap');
  const sqlmapPy = path.join(sqlmapDir, 'sqlmap.py');
  if (force || !fs.existsSync(sqlmapPy)) {
    const tgz = await fetchPinned(SQLMAP_URL, path.join(CACHE_DIR, `sqlmap-${SQLMAP_VERSION}.tar.gz`), SQLMAP_SHA256, force);
    // codeload tar.gz 顶层带 sqlmap-<version>/ 单目录（replaceDirFromArchive 自动下沉一层摊平）
    replaceDirFromArchive(tgz, sqlmapDir, '-xzf', 'sqlmap');
    console.log(`${TAG} ✓ sqlmap ${SQLMAP_VERSION} → server/tools/sqlmap/`);
  } else {
    console.log(`${TAG} · server/tools/sqlmap/ 已存在（跳过；--force 可重下）`);
  }

  if (process.platform !== 'win32') {
    console.log(`${TAG} · 非 Windows：跳过嵌入版 Python（当前只随 Windows 便携包分发）`);
    return;
  }
  const pyDir = path.join(TOOLS_DIR, 'python');
  const pyExe = path.join(pyDir, 'python.exe');
  if (force || !fs.existsSync(pyExe)) {
    const zip = await fetchPinned(PYTHON_URL, path.join(CACHE_DIR, `python-${PYTHON_VERSION}-embed-amd64.zip`), PYTHON_SHA256, force);
    replaceDirFromArchive(zip, pyDir, ['-xf'], 'python');
    console.log(`${TAG} ✓ Python ${PYTHON_VERSION} 嵌入版 → server/tools/python/`);
  } else {
    console.log(`${TAG} · server/tools/python/ 已存在（跳过；--force 可重下）`);
  }
  patchEmbedPth(pyDir);
  verifyPair(pyExe, sqlmapPy);
  console.log(`${TAG} ✓ 内置运行时自检通过：python ${PYTHON_VERSION} + sqlmap ${SQLMAP_VERSION}`);
}

if (isDirectRun(import.meta.url)) await main();