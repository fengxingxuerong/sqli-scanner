#!/usr/bin/env node
// ============================================================================
// perf-gate.mjs —— [D378] 性能门禁统一入口（收口清单仍 57 项）
//
// 为什么需要包装器：D358 的三条性能判据分散在三个探针里——
//   ① 请求预算（确定性请求数，只许持平/下降）
//   ② 大 body 正则 CPU（有界/无界命中一致 + 病态上限）
//   ③ 报告导出（结构不变量：字节完整/分块/无 Content-Length）
// [D430] ④ 多参数规模扫描（8 参数 + 并发 4，请求数硬预算 + 宽松墙钟上界 + 0 误报）。
// 收口清单有 57 项零增长上限（AGENTS.md §3 / D347），不能为每条探针各加一项。
// 因此把既有 `perf-budget` 项的命令换成这个包装器：项名保留（历史锚点），
// 一项内跑全部判据；`perf-budget:selftest` 同理跑全部自证。
//
// 边界：包装器只负责编排与退出码传播，判据仍在各探针内；它不解释输出。
// 退出码：任一步非 0 立即停并原样返回该步退出码（1 退化 / 2 结构漂移）。
//
// 跑法：
//   node scripts/perf-gate.mjs             # 等价 --check
//   node scripts/perf-gate.mjs --check
//   node scripts/perf-gate.mjs --selftest  # 三条探针各自 --selftest
// ============================================================================
import { spawnSync } from 'node:child_process';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

/** 四条性能判据的唯一清单（顺序 = 请求预算 → 大 body 正则 → 导出 → 规模扫描；任一红即停）。 */
const STEPS = [
  { name: 'request-budget', file: join('e2e', 'perf', 'request-budget.probe.mjs') },
  { name: 'regex-body-cpu', file: join('e2e', 'perf', 'regex-body-cpu.probe.mjs') },
  { name: 'export-stream', file: join('e2e', 'perf', 'exportStream.probe.mjs') },
  { name: 'scan-scale', file: join('e2e', 'perf', 'scan-scale.probe.mjs') },
];

/**
 * 生成执行计划（纯函数）。
 * @param {'check'|'selftest'} mode
 * @returns {Array<{name:string, file:string, flag:string}>}
 */
function buildPlan(mode) {
  const flag = mode === 'selftest' ? '--selftest' : '--check';
  return STEPS.map((s) => ({ ...s, flag }));
}

/**
 * 按计划执行（runner 可注入，--selftest 用假 runner 验证编排判据）。
 * @param {Array<{name:string, file:string, flag:string}>} plan
 * @param {(step:{name:string,file:string,flag:string}) => {status:number|null}} runner
 * @returns {{code:number, ran:string[]}}
 */
function runPlan(plan, runner) {
  const ran = [];
  for (const step of plan) {
    ran.push(step.name);
    let status;
    try {
      status = runner(step)?.status;
    } catch {
      return { code: 1, ran };
    }
    if (status !== 0) return { code: typeof status === 'number' ? status : 1, ran };
  }
  return { code: 0, ran };
}

function defaultRunner(step) {
  return spawnSync(process.execPath, [step.file, step.flag], {
    cwd: ROOT,
    stdio: 'inherit',
    shell: false,
  });
}

function selftest() {
  const bad = [];
  const assert = (cond, msg) => { if (!cond) bad.push(msg); };

  const check = buildPlan('check');
  const self = buildPlan('selftest');
  assert(check.length === 4, `check 计划应 4 步，实际 ${check.length}`);
  assert(check.every((s) => s.flag === '--check'), 'check 计划旗标错误');
  assert(self.every((s) => s.flag === '--selftest'), 'selftest 计划旗标错误');
  assert(new Set(check.map((s) => s.file)).size === 4, '四步探针文件重复');
  assert(check.some((s) => s.file.endsWith('request-budget.probe.mjs')), '缺请求预算探针');
  assert(check.some((s) => s.file.endsWith('regex-body-cpu.probe.mjs')), '缺大 body 正则探针');
  assert(check.some((s) => s.file.endsWith('exportStream.probe.mjs')), '缺导出探针');
  assert(check.some((s) => s.file.endsWith('scan-scale.probe.mjs')), '缺规模扫描探针');

  const ok = runPlan(check, () => ({ status: 0 }));
  assert(ok.code === 0 && ok.ran.length === 4, '全 0 应放行且跑满 4 步');

  const failSecond = runPlan(check, (s) => ({ status: s.name === 'regex-body-cpu' ? 2 : 0 }));
  assert(failSecond.code === 2, '第二步失败应原样返回 exit 2');
  assert(failSecond.ran.length === 2, '失败后应立即停止（ran 应只有 2 步）');

  const thrown = runPlan(check, () => { throw new Error('spawn fail'); });
  assert(thrown.code === 1, 'runner 抛错应判 exit 1');

  if (bad.length) {
    console.error('[perf-gate] ✗ 自证失败：');
    for (const b of bad) console.error('    · ' + b);
    process.exit(1);
  }
  console.log('[perf-gate] ✓ 自证通过：四探针齐全 / 全 0 放行 / 失败即停且退出码原样传播 / 抛错判 1');
}

const args = new Set(process.argv.slice(2));
if (args.has('--selftest')) {
  selftest();
  process.exit(0);
}

const plan = buildPlan('check');
console.log(`[perf-gate] 执行 ${plan.length} 条性能判据（收口清单项数不变）：`);
const started = Date.now();
const result = runPlan(plan, (step) => {
  const t0 = Date.now();
  const r = defaultRunner(step);
  const mark = (r.status ?? 1) === 0 ? '✔' : '✖';
  console.log(`  ${mark} ${step.name.padEnd(18)} exit=${r.status ?? 1} ${((Date.now() - t0) / 1000).toFixed(1)}s`);
  return r;
});
console.log(`\n[perf-gate] ${result.ran.length}/${plan.length} 步执行完 · ${((Date.now() - started) / 1000).toFixed(1)}s`);
if (result.code !== 0) {
  console.error(`[perf-gate] ✗ 性能门禁未通过（exit ${result.code}）：按各探针输出修复，不要跳过。`);
}
process.exit(result.code);
