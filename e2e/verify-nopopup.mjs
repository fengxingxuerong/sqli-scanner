// e2e/verify-nopopup.mjs —— 零弹窗验收的进程树判据（2026-12-05）
//
// 旧口径「新增可见控制台窗口数 = 0」会把同机其他会话的窗口算进来：
// 基线复跑实测 4 个新窗口全部来自 prompt-master / 项目看板 / npm，与本仓无关。
// 本包装器用 watchdog3.ps1 按 RootPid 过滤进程树：
//   · NEW          —— 调用方进程树派生的可见控制台/终端窗口，必须为 0；
//   · EXTERNAL     —— 同机其他会话的窗口，只记录、不判红。
//
// 用法：node e2e/verify-nopopup.mjs -- node e2e/some-lab/run.mjs
// 退出码：被包装命令失败 → 透传其退出码；出现树内弹窗 → 1。
import { spawn } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '..');
const WATCHDOG = join(HERE, 'lib', 'watchdog3.ps1');

/** 从 watchdog 日志抽取结论；未收到 stop 行返回 null（不作为通过）。 */
export function parseWatchdogLog(text) {
  const lines = String(text).split(/\r?\n/).filter(Boolean);
  const stopLine = lines.find((l) => l.startsWith('watchdog stop '));
  if (!stopLine) return null;
  const count = stopLine.match(/newVisibleConsoleWindowsInTree=(\d+)/);
  const polls = stopLine.match(/polls=(\d+)/);
  return {
    polls: polls ? Number(polls[1]) : 0,
    newInTree: count ? Number(count[1]) : null,
    external: lines.filter((l) => l.startsWith('EXTERNAL ')).length,
    newLines: lines.filter((l) => l.startsWith('NEW ')),
  };
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function runCommand(cmd, args) {
  return new Promise((resolveCode) => {
    const child = spawn(cmd, args, {
      cwd: ROOT,
      stdio: 'inherit',
      windowsHide: true,
      env: { ...process.env },
    });
    child.once('error', (e) => {
      console.error(`[verify-nopopup] 启动失败：${e.message}`);
      resolveCode(1);
    });
    child.once('exit', (code) => resolveCode(code ?? 1));
  });
}

async function waitForStart(logFile, ps, timeoutMs = 20000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline && ps.exitCode === null) {
    try {
      if (readFileSync(logFile, 'utf8').includes('watchdog start ')) return true;
    } catch { /* 日志文件还没建出来 */ }
    await sleep(50);
  }
  return false;
}

async function main() {
  const argv = process.argv.slice(2);
  const sep = argv.indexOf('--');
  if (sep < 0 || !argv[sep + 1]) {
    console.error('用法：node e2e/verify-nopopup.mjs -- <command> [args...]');
    process.exit(2);
  }
  const [cmd, ...args] = argv.slice(sep + 1);

  // 非 Windows 无 ConsoleWindowClass/CASCADIA 判据，直接跑命令，不伪造弹窗结论。
  if (process.platform !== 'win32') {
    console.log('[verify-nopopup] 非 Windows 宿主：跳过窗口判据，仅执行命令');
    process.exit(await runCommand(cmd, args));
  }

  const dir = join(ROOT, 'logs', 'nopopup');
  mkdirSync(dir, { recursive: true });
  const tag = `${process.pid}-${Date.now()}`;
  const stopFile = join(dir, `${tag}.stop`);
  const logFile = join(dir, `${tag}.log`);
  const ps = spawn('powershell.exe', [
    '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', WATCHDOG,
    '-StopFile', stopFile, '-LogFile', logFile, '-RootPid', String(process.pid),
  ], { cwd: ROOT, windowsHide: true, stdio: 'ignore' });

  let commandCode = 1;
  try {
    if (!await waitForStart(logFile, ps)) throw new Error('看门狗未在 20s 内就绪');
    commandCode = await runCommand(cmd, args);
  } catch (e) {
    console.error(`[verify-nopopup] ${e.message}`);
  } finally {
    writeFileSync(stopFile, '');
    const deadline = Date.now() + 10000;
    while (ps.exitCode === null && Date.now() < deadline) await sleep(50);
    if (ps.exitCode === null) ps.kill('SIGKILL');
  }

  let summary = null;
  try { summary = parseWatchdogLog(readFileSync(logFile, 'utf8')); } catch { /* 日志缺失 = 判红 */ }
  if (!summary || summary.newInTree === null) {
    console.error(`[verify-nopopup] 无有效看门狗结论，日志：${logFile}`);
    process.exit(1);
  }
  console.log(`[verify-nopopup] 轮询 ${summary.polls} 次：树内新增可见窗口 ${summary.newInTree}（外部会话 ${summary.external} 条已忽略）`);
  for (const line of summary.newLines) console.error(`[verify-nopopup] ${line}`);
  console.log(`[verify-nopopup] 日志：${logFile}`);
  process.exit(summary.newInTree > 0 ? 1 : commandCode);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) await main();
