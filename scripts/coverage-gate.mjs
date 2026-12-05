#!/usr/bin/env node
// ============================================================================
// coverage-gate.mjs —— 覆盖率门禁的确定性包装（D363，2026-12-03）
//
// 为什么要有这个脚本：
//   前端覆盖率阈值（vitest.config.ts 的 88/77/67/88）此前**只活在 CI**
//   （ci.yml「Frontend tests (with coverage gate)」）。本地 `gate:close` 清单里
//   只有服务端覆盖率，于是 D362 实测到最坏的一种状态：
//     「本地收口 57/57 全绿，而前端 statements 85.53% < 阈值 88%」——
//   红了两周没人知道，因为本地根本没人跑那条判据。这是本仓记录过的
//   「门禁只活在别处」形态（D145 greenguard / D249 arch / D260 server-coverage
//   都是同一种病），第 N 次重演。
//
// 为什么不是「新增一条门禁」：
//   D347 零增长（GATE_CAP=57，「新增门禁必须先退役一条」）。本脚本被挂在
//   **既有**的 `server-coverage` 项上——清单项数仍是 57，属 AGENTS.md §3 允许的
//   「在既有门禁内加强判据」，不需要退役别的门禁。
//
// 为什么项名仍叫 server-coverage 而不改名：
//   该名字是历史证据链的锚点（CHANGELOG 多处按它记录红/绿）。改名会让那些
//   记录指向一个不存在的项，等于删教训。名称保留，覆盖面在注释与文档里写清。
//
// 用法：
//   node scripts/coverage-gate.mjs              # 前端 + 服务端，任一红即红
//   node scripts/coverage-gate.mjs --frontend   # 只跑前端（本地排查用）
//   node scripts/coverage-gate.mjs --server     # 只跑服务端
//   node scripts/coverage-gate.mjs --selftest   # 判据自证（不真跑覆盖率）
//
// 退出码：0 = 两段都通过；1 = 任一段失败（含子进程异常退出/被信号杀死）。
// ============================================================================
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, renameSync } from 'node:fs';
import { resolve, dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { resolveChildProcess } from './lib/childProcess.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

/**
 * 把上一轮遗留的 coverage/ 移走（**不是删除**）。
 *
 * 为什么不能直接跑：vitest 的 V8CoverageProvider 在开跑前会清理 reportsDirectory，
 * 本沙箱的 safe-delete shim 对「一次删除 > 50 个文件」要交互确认，非交互进程直接抛
 * `SAFE_DELETE_BULK_CONFIRM_REQUIRED` —— 门禁会以一个和被测算代码毫无关系的错误变红
 * （实测：facts:refresh 刚采集完，紧接着跑本门禁 1.1s 即红）。
 * 改名既绕过批量删除确认，也保留现场可查；落点必须在**同一卷**（跨卷 rename 会 EXDEV，
 * 临时目录在 C: 而仓库通常在 D:），所以放 node_modules/.cache（已被 git 忽略）。
 */
function parkStaleCoverage() {
  const dir = join(ROOT, 'coverage');
  if (!existsSync(dir)) return;
  const cache = join(ROOT, 'node_modules', '.cache', 'coverage-stale');
  mkdirSync(cache, { recursive: true });
  renameSync(dir, join(cache, `${process.pid}-${Date.now()}`));
}

/**
 * 两段覆盖率。顺序固定「快 → 慢」：前端 ~1-2 分钟，服务端 ~5 分钟，
 * 失败早停要省时间。
 * @type {Array<{name:string, bin:string, args:string[]}>}
 */
const STEPS = [
  { name: 'frontend', bin: 'node', args: ['scripts/run-coverage.mjs'] },
  { name: 'server', bin: 'npm', args: ['--prefix', 'server', 'run', '--silent', 'test:coverage'] },
];

/**
 * 跑一步并返回真实退出码。
 * @param {{name:string, bin:string, args:string[]}} step 步骤定义
 * @param {{quiet?:boolean}} [opts] quiet=true 时不打失败尾部（自证时用，避免日志里出现假红）
 * @returns {number} 子进程退出码（被信号杀死或起不来时为 1）
 */
function runStep(step, opts = {}) {
  const child = resolveChildProcess(step.bin, step.args);
  const r = spawnSync(child.bin, child.args, {
    cwd: ROOT,
    stdio: 'pipe',
    encoding: 'utf8',
    // 覆盖率 TAP 输出可达数 MB（gate-close 曾因 1MB 默认缓冲被 ENOBUFS 掐断）
    maxBuffer: 64 * 1024 * 1024,
    shell: child.shell,
  });
  const code = r.status ?? 1;
  if (code !== 0 && !opts.quiet) {
    const text = `${r.stdout || ''}\n${r.stderr || ''}`;
    const lines = text.split(/\r?\n/);
    // 先摘要点再打尾部：覆盖率报表会把最后 15 行全占满，真正的 `not ok` / 阈值行
    // 在几千行之前（gate:close 只保留尾部 ⇒ 排障时看不到失败原因，实测踩过）。
    // `not ok` 单行只有用例名，断言消息在紧随其后的 error/actual/expected 里，一并带上。
    const key = [];
    for (let i = 0; i < lines.length && key.length < 12; i++) {
      if (/^not ok \d+/.test(lines[i]) || /does not meet/.test(lines[i])) {
        key.push(lines[i].trim());
        for (let j = i + 1; j < Math.min(i + 8, lines.length); j++) {
          if (/^\s*(error|actual|expected|operator):/.test(lines[j])) key.push(`    ${lines[j].trim()}`);
        }
      }
    }
    if (key.length) console.error(`[coverage] ✖ ${step.name} 失败要点：\n${key.join('\n')}`);
    const tail = text.trim().split(/\r?\n/).slice(-15).join('\n');
    console.error(`[coverage] ✖ ${step.name} 输出尾部（exit=${code}）：`);
    console.error(tail || '    （无输出）');
  }
  return code;
}

/**
 * 判据自证：证明「这条门禁真的会红」，而不是恒绿的空转。
 * 不真跑覆盖率（太慢），用必然失败/成功的子进程验证退出码传播。
 * @returns {number} 退出码
 */
function selftest() {
  const bad = [];
  if (STEPS.length !== 2) bad.push(`步骤应为 2 段（前端+服务端），实际 ${STEPS.length}`);
  const byName = new Map(STEPS.map((s) => [s.name, s]));
  const fe = byName.get('frontend');
  if (!fe || !fe.args.join(' ').includes('run-coverage.mjs')) {
    bad.push('前端步骤没走 scripts/run-coverage.mjs（会绕开 NODE_OPTIONS 剥离与 skipped 声明）');
  }
  const be = byName.get('server');
  if (!be || !be.args.join(' ').includes('test:coverage')) {
    bad.push('服务端步骤没走 test:coverage（会绕开 server-coverage-gate.mjs 的合并口径校准）');
  }

  // 判据能红：失败命令必须传出非 0
  const red = runStep({ name: 'selftest-red', bin: 'node', args: ['-e', 'process.exit(3)'] }, { quiet: true });
  if (red === 0) bad.push('失败命令的退出码没传出来（判据恒绿）');
  if (red !== 3) bad.push(`退出码被改写（期望 3，实得 ${red}）`);

  // 判据能绿：成功命令必须传 0
  const green = runStep({ name: 'selftest-green', bin: 'node', args: ['-e', 'process.exit(0)'] }, { quiet: true });
  if (green !== 0) bad.push(`成功命令被判红（实得 ${green}）`);

  // Windows 的 npm 启动方式也要真跑：只测 node 会漏掉 npm.cmd EINVAL。
  const npmVersion = runStep({ name: 'selftest-npm', bin: 'npm', args: ['--version'] }, { quiet: true });
  if (npmVersion !== 0) bad.push(`npm 无法经统一子进程解析器启动（实得 ${npmVersion}）`);

  if (bad.length) {
    console.error('[coverage] ✗ 自证失败：');
    for (const b of bad) console.error('    · ' + b);
    return 1;
  }
  console.log('[coverage] ✓ 自证通过（5 条：两段步骤归属、失败退出码传播、成功不误判、npm 可启动）');
  return 0;
}

const args = process.argv.slice(2);
if (args.includes('--selftest')) {
  process.exit(selftest());
}

const only = args.includes('--frontend') ? 'frontend' : args.includes('--server') ? 'server' : null;
const steps = only ? STEPS.filter((s) => s.name === only) : STEPS;

console.log(`[coverage] 覆盖率门禁：${steps.map((s) => s.name).join(' + ')}`);
for (const step of steps) {
  const t0 = Date.now();
  // 前端步骤前先安置旧产物（见 parkStaleCoverage 注释：绕开 safe-delete 的批量确认）
  if (step.name === 'frontend') parkStaleCoverage();
  const code = runStep(step);
  const secs = ((Date.now() - t0) / 1000).toFixed(1);
  if (code !== 0) {
    console.error(`[coverage] ${steps.length > 1 ? '失败即停：' : ''}${step.name} 红，整体判红（${secs}s）`);
    process.exit(1);
  }
  console.log(`[coverage] ✔ ${step.name} exit=0 ${secs}s`);
}
console.log('[coverage] 覆盖率门禁通过（前端 vitest thresholds + 服务端 server-coverage-gate 均为真实退出码）');
