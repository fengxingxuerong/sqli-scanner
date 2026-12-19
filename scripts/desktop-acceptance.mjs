#!/usr/bin/env node
/* global document */
// [D387] 桌面端验收自动化：连续启停 50 次 / 长稳采样（默认 8h）/ 异常数据与引擎强杀注入。
// 真实拉起已构建的 sqli-scanner.exe（经 AppData 启动器）并关闭清理，不 mock 进程。
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {
  DEFAULT_SOAK_LIMITS, USAGE, evaluateSoak, parseCliArgs, psQuote, runSelfTest,
} from './lib/desktopAcceptance.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const EXE_DIR = path.join(ROOT, 'src-tauri', 'target', 'debug');
const SIDECAR_EXE = path.join(EXE_DIR, 'sqli-engine.exe');
const HEALTH_URL = 'http://127.0.0.1:4567/api/health';
const LAUNCHER = path.join(process.env.LOCALAPPDATA || '', 'sqli-scanner', 'launch-sqli-scanner.pyw');
const REPORT_DIR = path.join(ROOT, 'logs', 'acceptance');
const POWERSHELL = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
const ROOT_PS = psQuote(ROOT);

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function stamp() {
  return new Date().toISOString().replace(/[:.]/g, '-');
}

function writeReport(name, report) {
  fs.mkdirSync(REPORT_DIR, { recursive: true });
  const file = path.join(REPORT_DIR, `${name}.json`);
  fs.writeFileSync(file, `${JSON.stringify(report, null, 2)}\n`, 'utf8');
  console.log(`[report] ${path.relative(ROOT, file)}`);
}

function runPS(script, timeout = 15000) {
  const result = spawnSync(
    POWERSHELL,
    ['-NoProfile', '-NonInteractive', '-Command', script],
    { encoding: 'utf8', windowsHide: true, timeout, maxBuffer: 8 * 1024 * 1024 },
  );
  if (result.error) throw result.error;
  return String(result.stdout || '').trim();
}

// 轻量进程探测：tasklist 原生命令 ~100ms，用于启动/退出就绪轮询；
// 完整指标（内存/句柄/响应）仍由 getProcesses 的 PowerShell 采样提供。
function tasklistPids(imageName) {
  const result = spawnSync(
    'tasklist',
    ['/FI', `IMAGENAME eq ${imageName}`, '/FO', 'CSV', '/NH'],
    { encoding: 'utf8', windowsHide: true, timeout: 5000 },
  );
  if (result.status !== 0 || !result.stdout) return [];
  const pids = [];
  const target = imageName.toLowerCase();
  for (const line of result.stdout.split(/\r?\n/)) {
    const cols = line.match(/"([^"]*)"/g);
    if (!cols || cols.length < 2) continue;
    const name = cols[0].slice(1, -1).toLowerCase();
    if (name !== target) continue;
    const pid = Number(cols[1].slice(1, -1));
    if (Number.isFinite(pid)) pids.push(pid);
  }
  return pids;
}

function getProcesses() {
  const script = [
    `$root = ${ROOT_PS}`,
    "$items = @(Get-Process -Name 'sqli-scanner','sqli-engine' -ErrorAction SilentlyContinue |",
    '  Where-Object { $_.Path -and $_.Path.StartsWith($root, [System.StringComparison]::OrdinalIgnoreCase) } |',
    '  ForEach-Object {',
    '      $cpu = 0',
    '      if ($_.CPU) { $cpu = [math]::Round($_.CPU, 1) }',
    '      [pscustomobject]@{ name = $_.ProcessName; pid = $_.Id; responding = [bool]$_.Responding; window = [bool]($_.MainWindowHandle.ToInt64() -ne 0); memMB = [math]::Round($_.WorkingSet64 / 1MB, 1); cpuSec = $cpu; handles = $_.HandleCount }',
    '    });',
    "if ($items.Count -eq 0) { '[]' } else { ConvertTo-Json -InputObject $items -Compress -Depth 4 }",
  ].join('\n');
  try {
    const parsed = JSON.parse(runPS(script, 12000) || '[]');
    return Array.isArray(parsed) ? parsed : [parsed];
  } catch {
    return [];
  }
}

async function getHealth(timeoutMs = 1500) {
  try {
    const response = await fetch(HEALTH_URL, { signal: AbortSignal.timeout(timeoutMs) });
    if (!response.ok) return { ok: false, error: `http-${response.status}` };
    const body = await response.json();
    const ok = body?.code === 0 && body?.data?.status === 'up';
    return { ok, version: body?.data?.version ?? null };
  } catch (error) {
    return { ok: false, error: String(error?.name || error) };
  }
}

async function waitFor(predicate, timeoutMs, intervalMs = 250) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await predicate()) return true;
    await sleep(intervalMs);
  }
  return false;
}

function resolvePython() {
  if (process.env.SQLI_LAUNCHER_PYTHON) return process.env.SQLI_LAUNCHER_PYTHON;
  const local = process.env.LOCALAPPDATA
    ? path.join(process.env.LOCALAPPDATA, 'Programs', 'Python', 'Python39', 'python.exe')
    : '';
  return local && fs.existsSync(local) ? local : 'python';
}

function launchApp(extraEnv = {}) {
  if (!fs.existsSync(LAUNCHER)) return { ok: false, error: `launcher missing: ${LAUNCHER}` };
  if (!fs.existsSync(SIDECAR_EXE)) return { ok: false, error: `sidecar missing: ${SIDECAR_EXE}` };
  // [D387] 默认隐藏窗口运行（不占用户前台）；需要看界面时设 SQLI_ACCEPTANCE_SHOW=1。
  const hidden = process.env.SQLI_ACCEPTANCE_SHOW === '1' ? '0' : '1';
  // [D416] 桌面壳关窗默认隐藏到托盘；验收脚本必须保留「关窗即退出」语义才能验证清理链路。
  const env = { ...process.env, SQLI_LAUNCHER_SILENT: '1', SQLI_ACCEPTANCE_HIDDEN: hidden, SQLI_CLOSE_EXITS: '1', ...extraEnv };
  const result = spawnSync(resolvePython(), [LAUNCHER], {
    env, encoding: 'utf8', timeout: 20000, windowsHide: true,
  });
  if (result.error) return { ok: false, error: String(result.error.message || result.error) };
  return { ok: result.status === 0, status: result.status, stderr: String(result.stderr || '').slice(-300) };
}

function killTargets() {
  const script = `Get-Process -Name 'sqli-scanner','sqli-engine' -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path.StartsWith(${ROOT_PS}, [System.StringComparison]::OrdinalIgnoreCase) } | Stop-Process -Force -ErrorAction SilentlyContinue`;
  try { runPS(script, 10000); } catch { /* 清理失败留给后续判据暴露 */ }
}

// 向目标 pid 的所有顶层窗口（含隐藏窗口）发 WM_CLOSE：正常关闭并触发应用退出清理，
// 隐藏验收模式下窗口没有 MainWindowHandle，CloseMainWindow() 无效只能干等超时。
const CLOSE_SCRIPT = [
  'Add-Type @"',
  'using System;',
  'using System.Runtime.InteropServices;',
  'public static class WinClose {',
  '  public delegate bool EnumProc(IntPtr hWnd, IntPtr lParam);',
  '  [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr lParam);',
  '  [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint pid);',
  '  [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);',
  '  public static int CloseAll(uint target) {',
  '    int count = 0;',
  '    EnumWindows((h, l) => { uint p; GetWindowThreadProcessId(h, out p); if (p == target) { PostMessage(h, 0x0010, IntPtr.Zero, IntPtr.Zero); count++; } return true; }, IntPtr.Zero);',
  '    return count;',
  '  }',
  '}',
  '"@',
  '[WinClose]::CloseAll(PID_PLACEHOLDER) | Out-Null',
].join('\n');

async function closeApp(pid) {
  try {
    runPS(CLOSE_SCRIPT.replace('PID_PLACEHOLDER', String(Number(pid))), 12000);
  } catch { /* 进程可能已退出或 Add-Type 失败，下面兜底强杀 */ }
  let gone = await waitFor(() => getProcesses().length === 0, 6000, 250);
  if (!gone) {
    killTargets();
    gone = await waitFor(() => getProcesses().length === 0, 4000, 250);
  }
  return gone;
}

async function waitAppReady(timeoutMs = 20000) {
  const deadline = Date.now() + timeoutMs;
  const requireWindow = process.env.SQLI_ACCEPTANCE_SHOW === '1';
  let last = { procs: [], app: null, engine: null, appCount: 0, engineCount: 0, health: { ok: false } };
  while (Date.now() < deadline) {
    // 快速路径全程不调 PowerShell：tasklist 确认进程 + /api/health 确认引擎可用。
    // PowerShell 偶发抖动（杀软扫描等 3~10s）不能拖到应用自动退出之后才判就绪。
    const appPids = tasklistPids('sqli-scanner.exe');
    const enginePids = tasklistPids('sqli-engine.exe');
    if (appPids.length === 0 || enginePids.length === 0) {
      last = { procs: [], app: null, engine: null, appCount: appPids.length, engineCount: enginePids.length, health: { ok: false } };
      await sleep(150);
      continue;
    }
    const health = await getHealth(1000);
    if (!health.ok) {
      last = { procs: [], app: null, engine: null, appCount: appPids.length, engineCount: enginePids.length, health };
      await sleep(150);
      continue;
    }
    let app = { name: 'sqli-scanner', pid: appPids[0], responding: true, window: false, memMB: 0, handles: 0 };
    let engine = { name: 'sqli-engine', pid: enginePids[0], responding: true, window: false, memMB: 0, handles: 0 };
    if (requireWindow) {
      const procs = getProcesses();
      app = procs.find((p) => p.name === 'sqli-scanner') || app;
      engine = procs.find((p) => p.name === 'sqli-engine') || engine;
      if (!app.window) {
        last = { procs, app, engine, appCount: appPids.length, engineCount: enginePids.length, health };
        await sleep(200);
        continue;
      }
    }
    last = { procs: [app, engine], app, engine, appCount: appPids.length, engineCount: enginePids.length, health };
    return { ok: true, ...last };
  }
  return { ok: false, ...last };
}

function soakLimits() {
  return { ...DEFAULT_SOAK_LIMITS, requireWindow: process.env.SQLI_ACCEPTANCE_SHOW === '1' };
}

function noTargetProcessesFast() {
  return tasklistPids('sqli-scanner.exe').length === 0 && tasklistPids('sqli-engine.exe').length === 0;
}

async function runLaunchCycle(index) {
  const started = Date.now();
  // 隐藏模式由应用自己定时 app.exit(0)（走正常退出清理，且不抢前台）；
  // 6s 留出充足就绪观察窗口，避免慢机/杀软扫描下未就绪就退出。
  const launch = launchApp({ SQLI_ACCEPTANCE_EXIT_AFTER_MS: '6000' });
  if (!launch.ok) {
    return { index, ok: false, stage: 'launch', error: launch.error || `exit=${launch.status} ${launch.stderr || ''}`, totalMs: Date.now() - started };
  }
  const ready = await waitAppReady(20000);
  if (!ready.ok) {
    killTargets();
    const detail = { app: !!ready.app, engine: !!ready.engine, window: !!ready.app?.window, health: ready.health };
    return { index, ok: false, stage: 'ready', error: JSON.stringify(detail), totalMs: Date.now() - started };
  }
  const launchMs = Date.now() - started;
  const appCount = ready.appCount;
  const engineCount = ready.engineCount;
  const exited = await waitFor(noTargetProcessesFast, 12000, 200);
  const totalMs = Date.now() - started;
  if (!exited) {
    killTargets();
    return { index, ok: false, stage: 'exit', error: 'process left after graceful exit', launchMs, totalMs };
  }
  if (appCount !== 1 || engineCount !== 1) {
    return { index, ok: false, stage: 'instances', error: `app=${appCount} engine=${engineCount}`, launchMs, totalMs };
  }
  return { index, ok: true, launchMs, totalMs, appPid: ready.app.pid, engineMemMB: ready.engine.memMB };
}

async function runLaunches(cfg) {
  if (getProcesses().length > 0) {
    console.error('[launches] 已有 sqli-scanner/sqli-engine 在运行，请先关闭后再执行');
    return 2;
  }
  const startedAt = new Date().toISOString();
  const cycles = [];
  let failure = null;
  for (let i = 1; i <= cfg.count; i += 1) {
    const record = await runLaunchCycle(i);
    cycles.push(record);
    if (!record.ok) {
      failure = record;
      console.error(`[launches] ✗ 第 ${i}/${cfg.count} 次失败：${record.stage} ${record.error}`);
      break;
    }
    if (i === 1 || i % 10 === 0 || i === cfg.count) {
      console.log(`[launches] ${i}/${cfg.count} 通过（最近一次 ${record.totalMs}ms）`);
    }
  }
  const report = {
    mode: 'launches', startedAt, finishedAt: new Date().toISOString(),
    requested: cfg.count, passed: cycles.filter((c) => c.ok).length,
    failed: failure ? 1 : 0, failure, cycles,
  };
  writeReport(`launches-${stamp()}`, report);
  if (failure) {
    console.error(`FAIL launches: ${report.passed}/${cfg.count}`);
    return 1;
  }
  console.log(`PASS launches: ${report.passed}/${cfg.count} 连续启动退出无异常`);
  return 0;
}

async function takeSample(elapsedSec) {
  const procs = getProcesses();
  const health = await getHealth(1500);
  return {
    at: new Date().toISOString(),
    elapsedSec: Math.round(elapsedSec),
    app: procs.find((p) => p.name === 'sqli-scanner') || null,
    engine: procs.find((p) => p.name === 'sqli-engine') || null,
    health,
  };
}

async function runSoak(cfg) {
  if (getProcesses().length > 0) {
    console.error('[soak] 已有 sqli-scanner/sqli-engine 在运行，请先关闭后再执行');
    return 2;
  }
  const soakTotalMs = cfg.soakMinutes * 60000;
  const launch = launchApp({ SQLI_ACCEPTANCE_EXIT_AFTER_MS: String(soakTotalMs + 5000) });
  if (!launch.ok) {
    console.error('[soak] 启动失败', launch);
    return 1;
  }
  const ready = await waitAppReady(20000);
  if (!ready.ok) {
    console.error('[soak] 启动未就绪', JSON.stringify(ready.health));
    killTargets();
    return 1;
  }
  const startedMs = Date.now();
  const totalMs = soakTotalMs;
  const intervalMs = Math.max(1, cfg.intervalSec) * 1000;
  const samples = [];
  let verdict = { ok: true, reasons: [] };
  for (;;) {
    const elapsedMs = Date.now() - startedMs;
    const sample = await takeSample(elapsedMs / 1000);
    samples.push(sample);
    verdict = evaluateSoak(samples, soakLimits());
    console.log(`[soak] t=${sample.elapsedSec}s app=${sample.app ? `${sample.app.memMB}MB/${sample.app.handles}h` : '-'} engine=${sample.engine ? `${sample.engine.memMB}MB/${sample.engine.handles}h` : '-'} health=${sample.health.ok ? 'up' : 'down'}`);
    if (!verdict.ok) {
      console.error(`[soak] ✗ 失稳：${verdict.reasons.join(', ')}`);
      break;
    }
    if (elapsedMs >= totalMs) break;
    await sleep(Math.min(intervalMs, Math.max(0, totalMs - elapsedMs)));
  }
  // 应用按启动时设定的定时自行优雅退出；等不到再兜底清理。
  const exited = await waitFor(() => getProcesses().length === 0, 9000, 300);
  if (!exited) await closeApp(ready.app.pid);
  const report = {
    mode: 'soak',
    startedAt: new Date(startedMs).toISOString(),
    finishedAt: new Date().toISOString(),
    requestedMinutes: cfg.soakMinutes,
    intervalSec: cfg.intervalSec,
    sampleCount: samples.length,
    verdict,
    samples,
  };
  writeReport(`soak-${stamp()}`, report);
  if (!verdict.ok) {
    console.error(`FAIL soak: ${verdict.reasons.join(', ')}`);
    return 1;
  }
  console.log(`PASS soak: 持续 ${cfg.soakMinutes} 分钟、采样 ${samples.length} 次，无崩溃/无内存或句柄越界`);
  return 0;
}

function corruptChildCode(moduleUrl) {
  return [
    `import { recordScan, listScans, getScan, readReport } from ${JSON.stringify(moduleUrl)};`,
    "recordScan({ scanId: 'inject-new', target: { url: 'http://inject.invalid', method: 'GET' }, points: [], vulns: [], summary: { verdict: 'no_vulnerability_detected' } });",
    'const rows = listScans(10).map((row) => row.scanId);',
    "console.log(JSON.stringify({ rows, corruptMeta: getScan('corrupt-meta'), corruptReport: readReport('corrupt-report') }));",
  ].join('\n');
}

function seedCorruptLedger(dir) {
  const good = JSON.stringify({ scanId: 'keep-1', target: 'http://keep.invalid', recordedAt: '2026-12-17T00:00:00.000Z' });
  fs.writeFileSync(path.join(dir, 'index.jsonl'), `${good}\n{ broken json\n{"scanId":"torn-part`, 'utf8');
  fs.mkdirSync(path.join(dir, 'corrupt-meta'), { recursive: true });
  fs.writeFileSync(path.join(dir, 'corrupt-meta', 'meta.json'), '{ not json', 'utf8');
  fs.mkdirSync(path.join(dir, 'corrupt-report'), { recursive: true });
  fs.writeFileSync(path.join(dir, 'corrupt-report', 'meta.json'), JSON.stringify({ scanId: 'corrupt-report', target: '-' }), 'utf8');
  fs.writeFileSync(path.join(dir, 'corrupt-report', 'report.json'), '{ broken report', 'utf8');
}

function parseChildJson(stdout) {
  const lines = String(stdout || '').trim().split(/\r?\n/);
  try { return JSON.parse(lines[lines.length - 1] || '{}'); } catch { return null; }
}

function evaluateCorruptCheck(child, parsed, dir) {
  const indexPath = path.join(dir, 'index.jsonl');
  const indexText = fs.existsSync(indexPath) ? fs.readFileSync(indexPath, 'utf8') : '';
  const backups = fs.readdirSync(dir).filter((name) => /^index\.jsonl\.corrupt-.*\.bak$/.test(name));
  const rows = Array.isArray(parsed && parsed.rows) ? parsed.rows : [];
  const corruptMeta = parsed ? parsed.corruptMeta : 'missing';
  const corruptReport = parsed ? parsed.corruptReport : 'missing';
  const tailHealed = indexText.endsWith('\n') && !indexText.includes('"torn-part');
  const rowsOk = rows.includes('inject-new') && rows.includes('keep-1');
  const badFilesSafe = parsed !== null && corruptMeta === null && corruptReport === null;
  const ok = child.status === 0 && tailHealed && rowsOk && badFilesSafe && backups.length >= 1;
  return {
    ok,
    detail: {
      exit: child.status, rows, corruptMeta, corruptReport, backups, tailHealed,
      stderr: String(child.stderr || '').slice(-300),
    },
  };
}

function runCorruptDataCheck() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sqli-accept-dir-'));
  try {
    seedCorruptLedger(dir);
    const moduleUrl = pathToFileURL(path.join(ROOT, 'server', 'src', 'services', 'scanLedger.js')).href;
    const child = spawnSync(process.execPath, ['--input-type=module', '-e', corruptChildCode(moduleUrl)], {
      env: { ...process.env, SQLI_LEDGER_DIR: dir }, encoding: 'utf8', timeout: 20000,
    });
    return evaluateCorruptCheck(child, parseChildJson(child.stdout), dir);
  } catch (error) {
    return { ok: false, detail: { error: String(error?.message || error) } };
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

async function waitPageRendered(page, timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const text = await page.evaluate(() => document.body.innerText || '').catch(() => '');
    if (text.length > 40 && text.includes('SQL')) return true;
    await sleep(300);
  }
  return false;
}

async function waitEngineFeedback(page, timeoutMs = 8000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const text = await page.evaluate(() => document.body.innerText || '').catch(() => '');
    if (/重连|已停止|未响应|reconnect|stopped/i.test(text)) return true;
    await sleep(120);
  }
  return false;
}

async function waitEngineRecovered(oldPid, timeoutMs = 20000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const engine = getProcesses().find((p) => p.name === 'sqli-engine' && p.pid !== oldPid);
    if (engine) {
      const health = await getHealth(1200);
      if (health.ok) return true;
    }
    await sleep(300);
  }
  return false;
}

async function verifyEngineCrashOnPage(page, oldEnginePid) {
  runPS(`Stop-Process -Id ${Number(oldEnginePid)} -Force -ErrorAction SilentlyContinue`, 8000);
  const feedbackSeen = await waitEngineFeedback(page, 8000);
  const recovered = await waitEngineRecovered(oldEnginePid, 20000);
  const afterText = await page.evaluate(() => document.body.innerText || '').catch(() => '');
  const uiAlive = afterText.length > 40;
  return { ok: recovered && uiAlive && feedbackSeen, oldEnginePid, recovered, feedbackSeen, uiAlive };
}

async function runEngineCrashCheck() {
  const port = 9345;
  const launch = launchApp({
    WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: `--remote-debugging-port=${port}`,
    // 足够长避免慢机/慢杀软下测试中途被定时退出打断；结束时由 finally 主动清理。
    SQLI_ACCEPTANCE_EXIT_AFTER_MS: '45000',
  });
  if (!launch.ok) return { ok: false, detail: { stage: 'launch', launch } };
  const ready = await waitAppReady(20000);
  if (!ready.ok) {
    killTargets();
    return { ok: false, detail: { stage: 'ready', health: ready.health } };
  }
  let browser = null;
  try {
    const { chromium } = await import('playwright');
    browser = await chromium.connectOverCDP(`http://127.0.0.1:${port}`);
    const pages = browser.contexts().flatMap((context) => context.pages());
    const page = pages.find((item) => item.url().includes('tauri.localhost')) || pages[0];
    if (!page) return { ok: false, detail: { stage: 'cdp', error: 'no page target' } };
    if (!(await waitPageRendered(page))) return { ok: false, detail: { stage: 'page', error: 'page not rendered' } };
    const result = await verifyEngineCrashOnPage(page, ready.engine.pid);
    return { ok: result.ok, detail: result };
  } catch (error) {
    return { ok: false, detail: { stage: 'cdp', error: String(error?.message || error) } };
  } finally {
    try { if (browser) await browser.close(); } catch { /* 断开 CDP 即可 */ }
    killTargets();
    await waitFor(noTargetProcessesFast, 6000, 150);
  }
}

async function runInject() {
  if (getProcesses().length > 0) {
    console.error('[inject] 已有 sqli-scanner/sqli-engine 在运行，请先关闭后再执行');
    return 2;
  }
  const corruptData = runCorruptDataCheck();
  console.log(corruptData.ok ? 'PASS inject corrupt-data: 坏行/尾部半行/损坏 meta/report 均被隔离并自愈' : `FAIL inject corrupt-data: ${JSON.stringify(corruptData.detail)}`);
  const engineCrash = await runEngineCrashCheck();
  console.log(engineCrash.ok ? 'PASS inject engine-crash: 引擎强杀后界面给出反馈并自动恢复' : `FAIL inject engine-crash: ${JSON.stringify(engineCrash.detail)}`);
  const report = {
    mode: 'inject', startedAt: new Date().toISOString(), finishedAt: new Date().toISOString(),
    corruptData, engineCrash,
  };
  writeReport(`inject-${stamp()}`, report);
  return corruptData.ok && engineCrash.ok ? 0 : 1;
}

async function main() {
  if (process.argv.includes('--selftest')) {
    runSelfTest();
    return 0;
  }
  const cfg = parseCliArgs(process.argv.slice(2));
  if (cfg.mode === 'launches') return runLaunches(cfg);
  if (cfg.mode === 'soak') return runSoak(cfg);
  if (cfg.mode === 'inject') return runInject();
  console.log(USAGE);
  return cfg.mode === 'help' ? 0 : 2;
}

main().then((code) => { process.exitCode = code; }).catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
