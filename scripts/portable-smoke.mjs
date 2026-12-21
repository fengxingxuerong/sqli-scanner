#!/usr/bin/env node
// ============================================================================
// scripts/portable-smoke.mjs —— [D142 2026-10-23] 免安装便携包「干净解压」冒烟
//
// 为什么不能在原地跑：D139 就吃过这个形态的亏 —— 在仓库里跑 exe 时它能向上找到
// package.json，于是版本自报 1.2.0；**复制到仓库外**才暴露 `0.0.0+unknown`。
// 便携包的价值就在于「换一台没装仓库的机器也能跑」，所以断言必须在**干净解压目录**里做。
//
// 断言（任一不满足即 exit 1，不假装通过）：
//   ① 解压后能启动壳，且壳**自己拉起 sidecar**（引擎端口开始监听）；
//   ② `/api/health` 自报版本 === package.json 版本（防 D128 那类「装到用户机器上版本是错的」）；
//   ③ `authEnabled === true`（壳注入一次性 token 的真实链路证据）；
//   ④ 退出后清理：不留进程、不留临时目录。
//
// 判定函数与命名约定见 scripts/lib/portable.mjs（与 build-portable 共用同一来源）。
//
// 用法：
//   node scripts/portable-smoke.mjs                     # 取 dist-portable/ 下最新的 zip
//   node scripts/portable-smoke.mjs --zip <path.zip>
//   node scripts/portable-smoke.mjs --dir <portable-dir>   # 已解压目录（跳过解压）
//   node scripts/portable-smoke.mjs --selftest             # 自证判定函数（不碰产物）
// 非 Windows 平台：输出 `[SKIP]` 并 exit 0（便携包目前只产 Windows 产物；SKIP 不计通过）。
// ============================================================================
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { failWith, fetchHealthData, isDirectRun, judgeHealth, portableLayout, readOpt, runSelftest, skipWith, smokeChecks } from './lib/portable.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const TAG = '[portable-smoke]';
const fail = (msg) => failWith(TAG, msg);
const skip = (msg) => skipWith(TAG, msg);

/**
 * 自证：判定函数必须对每条失败路径有反应（用例在 scripts/lib/portable.mjs）。
 * @returns {void} 失败时直接 exit 1
 */
function selftest() {
  runSelftest(TAG, smokeChecks(), '版本/鉴权/状态/缺失响应 四条失败路径');
}

/** 找监听端口（壳给 sidecar 选的端口是随机的） */
function listenPortsOf(pid) {
  const r = spawnSync('powershell', [
    '-NoProfile',
    '-Command',
    `(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object { $_.OwningProcess -eq ${pid} } | Select-Object -First 1).LocalPort`,
  ], { encoding: 'utf8' });
  const port = Number(String(r.stdout || '').trim());
  return Number.isFinite(port) && port > 0 ? port : null;
}

/** 取最近启动的同类进程（冒烟结束会清理所有 sqli-* 进程，避免误杀无关实例） */
function newestPidOf(name) {
  const r = spawnSync('powershell', [
    '-NoProfile',
    '-Command',
    `(Get-Process -Name ${name} -ErrorAction SilentlyContinue | Sort-Object StartTime -Descending | Select-Object -First 1).Id`,
  ], { encoding: 'utf8' });
  const pid = Number(String(r.stdout || '').trim());
  return Number.isFinite(pid) && pid > 0 ? pid : null;
}

/** 探 /api/health（实现与 sidecar 冒烟共用 scripts/lib/portable.mjs，避免两份实现漂移） */
const fetchHealth = fetchHealthData;

/** 目录非空判定：不采信命令自报的 exit 0（Expand-Archive 曾静默产出空目录） */
function nonEmptyDir(d) {
  try { return fs.existsSync(d) && fs.readdirSync(d).length > 0; } catch { return false; }
}

/**
 * 解压 zip 到目标目录。
 * 不用 Expand-Archive：2026-11-21 两个 tag 场实证 runner 的 PowerShell 7
 * Microsoft.PowerShell.Archive 模块在 ExtractToDirectory 上报
 * `MethodCountCouldNotFindBest`，且 Expand-Archive 未返回非 0 ⇒ 静默空目录，
 * 冒烟把「解压没成功」误判成「壳/边车缺失」。
 * 主路用 .NET ZipFile（PS 5.1 / 7 都有），回退系统 tar（Win10 自带 bsdtar）；
 * 两条路都以「目标目录非空」为成功，最终关键文件由 main() 再核一遍。
 * @param {string} zip zip 路径
 * @param {string} dest 解压目标（不存在时由解压器创建）
 * @returns {void} 两条路都失败时 exit 1
 */
function extractZip(zip, dest) {
  const q = (p) => `'${String(p).replace(/'/g, "''")}'`;
  fs.rmSync(dest, { recursive: true, force: true });

  const psCmd =
    'Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue; ' +
    `[System.IO.Compression.ZipFile]::ExtractToDirectory(${q(zip)}, ${q(dest)})`;
  const r = spawnSync('powershell', ['-NoProfile', '-Command', psCmd], { stdio: 'inherit' });
  if (r.status === 0 && nonEmptyDir(dest)) return;

  console.log(`${TAG} .NET 解压不可用（exit=${r.status}），回退 tar -xf`);
  fs.rmSync(dest, { recursive: true, force: true });
  fs.mkdirSync(dest, { recursive: true });
  const t = spawnSync('tar', ['-xf', zip, '-C', dest], { stdio: 'inherit' });
  if (t.status === 0 && nonEmptyDir(dest)) return;

  fail(`解压失败：${zip}（.NET exit=${r.status}, tar exit=${t.status}，目标目录仍为空或不存在）`);
}

/** 解析输入：--dir 直用；否则找 zip 解压到临时目录 */
function resolveWorkDir(argv) {
  const givenDir = readOpt(argv, '--dir');
  if (givenDir) return { workDir: path.resolve(givenDir), tempRoot: null };

  const givenZip = readOpt(argv, '--zip');
  const zip = givenZip
    ? path.resolve(givenZip)
    : (() => {
        const base = path.join(ROOT, 'dist-portable');
        if (!fs.existsSync(base)) return null;
        const zips = fs
          .readdirSync(base)
          .filter((f) => f.endsWith('.zip'))
          .map((f) => path.join(base, f))
          .sort((a, b) => fs.statSync(b).mtimeMs - fs.statSync(a).mtimeMs);
        return zips[0] ?? null;
      })();
  if (!zip || !fs.existsSync(zip)) {
    skip('没有可冒烟的 zip（先跑 node scripts/build-portable.mjs，或用 --zip/--dir 指定）');
  }
  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'sqli-portable-smoke-'));
  const workDir = path.join(tempRoot, 'extracted');
  extractZip(zip, workDir);
  console.log(`${TAG} 干净解压：${workDir}`);
  return { workDir, tempRoot };
}

/** 起壳并等 sidecar 监听；返回 { appPid, enginePid, port }（超时即 fail，不返回半成品） */
async function launchAndWait(workDir, layout) {
  const app = spawn(path.join(workDir, layout.shell), [], { cwd: workDir, stdio: 'ignore' });
  const appPid = app.pid;
  console.log(`${TAG} 启动壳：pid=${appPid}（cwd=${workDir}）`);
  let enginePid = null;
  let port = null;
  const deadline = Date.now() + 40000;
  while (Date.now() < deadline && (!enginePid || !port)) {
    await new Promise((r) => setTimeout(r, 1000));
    if (!enginePid) enginePid = newestPidOf(path.basename(layout.sidecarDst, '.exe'));
    if (enginePid) port = listenPortsOf(enginePid);
  }
  if (!enginePid) {
    try { process.kill(appPid); } catch { /* 已退出 */ }
    fail('壳起来了但**没有拉起 sidecar**（sqli-engine 进程未出现）—— 便携包里 sidecar 缺失或名字不对');
  }
  if (!port) {
    try { process.kill(appPid); process.kill(enginePid); } catch { /* 已退出 */ }
    fail(`sidecar（pid=${enginePid}）没有监听端口 —— 看壳的日志（引擎崩溃时这里会空）`);
  }
  console.log(`${TAG} sidecar 已拉起：pid=${enginePid}，监听 127.0.0.1:${port}`);
  return { appPid, enginePid, port };
}

/** 取空闲端口（内置 sqlmap 直启探测用，避免固定端口冲突） */
function freePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.once('error', reject);
    s.listen(0, '127.0.0.1', () => {
      const p = s.address().port;
      s.close(() => resolve(p));
    });
  });
}

/** 极简 JSON GET（带自定义头） */
function httpJson(port, urlPath, headers) {
  return new Promise((resolve) => {
    const q = http.get({ host: '127.0.0.1', port, path: urlPath, headers, timeout: 3000 }, (res) => {
      let body = '';
      res.setEncoding('utf8');
      res.on('data', (d) => { body += d; });
      res.on('end', () => {
        try { resolve(JSON.parse(body)); } catch { resolve(null); }
      });
    });
    q.on('error', () => resolve(null));
    q.on('timeout', () => { q.destroy(); resolve(null); });
  });
}

/** [D424] 最小 Windows 环境（PATH 只留 System32，不带 PYTHON_PATH/SQLMAP_PATH/PYTHONHOME） */
function minimalWindowsEnv() {
  const sysRoot = process.env.SystemRoot || 'C:\\Windows';
  const keys = ['windir', 'USERPROFILE', 'APPDATA', 'LOCALAPPDATA', 'TEMP', 'TMP'];
  const env = { SystemRoot: sysRoot, PATH: path.join(sysRoot, 'System32') };
  for (const k of keys) env[k] = process.env[k] || '';
  env.windir = env.windir || sysRoot;
  return env;
}

/** 用包内 python.exe 直接跑包内 sqlmap.py --version；通过返回 null */
function checkBundledSqlmapVersion(workDir, py, script) {
  const ver = spawnSync(py, [script, '--version'], {
    cwd: workDir,
    input: '',
    encoding: 'utf8',
    timeout: 25000,
    env: minimalWindowsEnv(),
  });
  const out = `${ver.stdout || ''}${ver.stderr || ''}`;
  if (ver.status !== 0 || !/1\.10\.\d+/.test(out)) {
    return `内置 sqlmap --version 失败（exit=${ver.status}）：${String(ver.stderr || ver.stdout || ver.error || '').trim().slice(0, 200)}`;
  }
  return null;
}

/** 等 sidecar stdout 吐出 ENGINE_TOKEN（最多 20s） */
async function readEngineToken(child) {
  let out = '';
  child.stdout.on('data', (d) => { out += d; });
  child.stderr.on('data', (d) => { out += d; });
  const deadline = Date.now() + 20000;
  while (Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, 300));
    const token = out.match(/ENGINE_TOKEN=([a-f0-9]{64})/)?.[1] ?? null;
    if (token) return { token, out };
  }
  return { token: null, out };
}

/** 结束子进程并等它真正退出（Windows 上进程退出前 exe 句柄仍占用，立刻删临时目录会 EPERM） */
async function killChildAndWait(child) {
  if (!child || child.exitCode !== null) return;
  await new Promise((resolve) => {
    const timer = setTimeout(resolve, 3000);
    child.once('exit', () => { clearTimeout(timer); resolve(); });
    try { child.kill(); } catch { clearTimeout(timer); resolve(); }
  });
}

/** 删临时目录（带重试：杀进程后句柄释放可能有几十到几百毫秒延迟） */
async function removeTempRoot(dir) {
  for (let i = 0; i < 8; i++) {
    try { fs.rmSync(dir, { recursive: true, force: true }); return; } catch { await new Promise((r) => setTimeout(r, 400)); }
  }
  fs.rmSync(dir, { recursive: true, force: true });
}

/** 直启解压目录里的 sidecar（最小 PATH）→ /api/sqlmap/status 必须 available:true */
async function probeSidecarSqlmapStatus(workDir, layout) {
  const port = await freePort();
  const child = spawn(path.join(workDir, layout.sidecarDst), [], {
    cwd: workDir,
    stdio: ['ignore', 'pipe', 'pipe'],
    windowsHide: true,
    env: { ...minimalWindowsEnv(), HOST: '127.0.0.1', PORT: String(port), SCAN_API_TOKEN_EMIT: '1' },
  });
  try {
    const { token, out } = await readEngineToken(child);
    if (!token) return `直启 sidecar 未拿到 ENGINE_TOKEN：${out.trim().slice(0, 200)}`;
    const res = await httpJson(port, '/api/sqlmap/status', { 'x-api-token': token });
    if (res?.data?.available !== true) {
      return `/api/sqlmap/status 未回报 available:true（收到 ${JSON.stringify(res?.data ?? null)}）—— sidecar 没解析到包内 tools/`;
    }
    return null;
  } finally {
    await killChildAndWait(child);
  }
}

/**
 * [D424] 验内置 sqlmap 运行时（干净解压 + 最小 PATH + 无 PYTHON_PATH/SQLMAP_PATH）：
 *   ① tools/sqlmap/sqlmap.py 与 tools/python/python.exe 在包内；
 *   ② 直接用包内 python.exe 跑包内 sqlmap.py --version → 版本号 1.10.x；
 *   ③ 直启解压目录里的 sidecar → GET /api/sqlmap/status 必须 available:true
 *      （证明 SEA 形态下 resolveSqlmapScript/resolveInterpreter 命中包内 tools/）。
 * @param {string} workDir 解压目录
 * @param {{ sidecarDst: string }} layout 便携包布局
 * @returns {Promise<string[]>} 问题列表（空 = 通过）
 */
async function probeBuiltinSqlmap(workDir, layout) {
  const py = path.join(workDir, 'tools', 'python', 'python.exe');
  const script = path.join(workDir, 'tools', 'sqlmap', 'sqlmap.py');
  const missing = [py, script]
    .filter((f) => !fs.existsSync(f))
    .map((f) => `便携包缺少内置运行时文件：${path.relative(workDir, f)}`);
  if (missing.length) return missing;
  const verProblem = checkBundledSqlmapVersion(workDir, py, script);
  if (verProblem) return [verProblem];
  const statusProblem = await probeSidecarSqlmapStatus(workDir, layout);
  return statusProblem ? [statusProblem] : [];
}

/** 清理：杀进程 + 删临时目录（幂等；清理失败不影响判定结论） */
function cleanup(ids, tempRoot) {
  for (const pid of ids) {
    try { process.kill(pid); } catch { /* 已退出 */ }
  }
  spawnSync('powershell', ['-NoProfile', '-Command', 'Get-Process -Name sqli-engine,sqli-scanner -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue'], { stdio: 'ignore' });
  if (tempRoot) fs.rmSync(tempRoot, { recursive: true, force: true });
}

// ── 主流程 ───────────────────────────────────────────────────────────────────
async function main() {
  const argv = process.argv.slice(2);
  if (process.platform !== 'win32') skip(`便携包目前只产 Windows 产物（当前平台 ${process.platform}）`);
  const layout = portableLayout(process.platform, process.arch);

  const { workDir, tempRoot } = resolveWorkDir(argv);
  for (const need of [layout.shell, layout.sidecarDst]) {
    if (!fs.existsSync(path.join(workDir, need))) {
      fail(
        `解压目录里没有 ${need}：${workDir}\n` +
          '  [Tauri 命名约定] sidecar 必须改名成 sqli-engine[.exe] —— 壳用 shell().sidecar("sqli-engine") 找它。'
      );
    }
  }

  const { appPid, enginePid, port } = await launchAndWait(workDir, layout);
  const health = await fetchHealth(port);
  const version = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')).version;
  const problems = judgeHealth(health, version);
  cleanup([enginePid, appPid], null);
  const bundledProblems = await probeBuiltinSqlmap(workDir, layout);
  problems.push(...bundledProblems);
  if (tempRoot) await removeTempRoot(tempRoot);

  if (problems.length) {
    console.error(`${TAG} ✗ 冒烟失败：`);
    for (const p of problems) console.error(`    · ${p}`);
    process.exit(1);
  }
  console.log(
    `${TAG} ✓ 冒烟通过：壳拉起 sidecar · /api/health version=${health.version}（source=${health.versionSource}）· authEnabled=true · 内置 sqlmap available:true · 已清理`
  );
}

if (process.argv.includes('--selftest')) {
  selftest();
  process.exit(0);
}

if (isDirectRun(import.meta.url)) await main();