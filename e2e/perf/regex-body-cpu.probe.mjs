#!/usr/bin/env node
// ============================================================================
// regex-body-cpu.probe.mjs —— [D378 / D358 任务 1] 大 body 正则 CPU 微基准
//
// 为什么需要：检测热路径会把目标可控的响应体（单响应上限 10MB）喂给报错签名、
// 回显剔除、WAF 通用拦截页识别与分块相似度。卡死风险报告 P0-1/P0-3 已用
// `matchBounded` / 先截后拼修掉「单次正则输入无界」与「先拼全量再截断」，
// 但修复后的真实成本没有可复跑数字，也没有判据防止再退化。
//
// 口径（别误读）：
//   · 测的是**当前真实函数**在 10MB 正文上的 CPU 时间（process.cpuUsage 差值），
//     不是另造一份仿真计时；body 构造不计入。
//   · 判红靠两条**结构判据**：
//       ① 语义等价：`matchBounded(body, ERROR_SIG)` 的命中与否必须与无界
//          `body.match(ERROR_SIG)` 一致（防窗口边界漏匹配）；
//       ② 病态上限：单次调用 CPU ≤ 各路径 ceiling（500–2000ms，实测值的 6–12 倍）。这是
//          「灾难性退化」的兜底闸，不是性能目标——本仓 D316/D358 已实测
//          Windows 上墙钟幅值随上下文漂移，不拿绝对值做细粒度回归判定。
//   · 指标落盘 docs/_perf-regex-cpu.json（--write）供跨版本对照；--check 不写盘，
//     避免门禁把工作树改脏。细粒度回溯复杂度仍由 scripts/redos-audit.mjs 守。
//
// 跑法：
//   node e2e/perf/regex-body-cpu.probe.mjs            # 打印
//   node e2e/perf/regex-body-cpu.probe.mjs --check    # 判据（exit 1 退化 / 2 结构漂移）
//   node e2e/perf/regex-body-cpu.probe.mjs --write    # 打印 + 落盘指标
//   node e2e/perf/regex-body-cpu.probe.mjs --selftest # 判据自证（构造超限/错配必须红）
// ============================================================================
import { writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { matchBounded } from '../../server/src/core/boundedMatch.js';
import { SQL_ERROR_SIG } from '../../server/src/core/errorSig.js';
import { stripEchoedPayload } from '../../server/src/engine/echoStrip.js';
import { detectGenericBlock } from '../../server/src/core/waf/blockSignatures.js';
import { chunkSimilarity } from '../../server/src/core/statsHelper.js';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const METRICS_PATH = join(ROOT, 'docs', '_perf-regex-cpu.json');
const MB = 1024 * 1024;
const BODY_SIZE = 10 * MB;
const RUNS = 3;

/** 单次调用 CPU 上限（毫秒）——病态退化兜底，不是性能目标。
 *  取实测值（78–172ms）的 6–12 倍余量：慢机上不因噪声假红，真灾难性回溯（秒级）必红。 */
const CEILING = {
  boundedMatch: 2000,
  stripEcho: 1000,
  genericBlock: 500,
  chunkSimilarity: 2000,
};

/**
 * 中位数（不修改入参）。
 * @param {number[]} nums
 * @returns {number}
 */
function median(nums) {
  if (!nums.length) return 0;
  const a = [...nums].sort((x, y) => x - y);
  return a[Math.floor(a.length / 2)];
}

/**
 * 跑一次并采集 CPU/墙钟（毫秒）。
 * @param {() => any} fn
 * @returns {{ value:any, cpuMs:number, wallMs:number, error?:string }}
 */
function measureOnce(fn) {
  const c0 = process.cpuUsage();
  const w0 = Date.now();
  try {
    const value = fn();
    const cpu = process.cpuUsage(c0);
    return { value, cpuMs: (cpu.user + cpu.system) / 1000, wallMs: Date.now() - w0 };
  } catch (e) {
    const cpu = process.cpuUsage(c0);
    return { value: undefined, cpuMs: (cpu.user + cpu.system) / 1000, wallMs: Date.now() - w0, error: e?.message ?? String(e) };
  }
}

/** 构造 10MB 级测试正文：安全页 / 尾部报错 / 中部报错 / 近似但不满 80 字符跨度的对抗串。 */
function makeBodies() {
  const size = BODY_SIZE;
  const err = 'You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version';
  const benign = 'A'.repeat(size);
  const tail = 'A'.repeat(Math.max(0, size - err.length)) + err;
  const midAt = Math.floor(size / 2);
  const middle = 'A'.repeat(midAt) + err + 'A'.repeat(Math.max(0, size - midAt - err.length));
  // 引号间故意放 300 字符：ERROR_SIG 的跨引号分支是 `[^\n]{0,80}?`，不应命中。
  const frag = "near '" + 'A'.repeat(300) + "' : syntax error ";
  const adversarial = frag.repeat(Math.ceil(size / frag.length)).slice(0, size);
  return { benign, tail, middle, adversarial };
}

/**
 * 检查测量结果（纯函数，--selftest 直接测）。
 * @param {Array<{id:string, cpuMs:number, ceilingMs:number, correctness:boolean, error?:string}>} cases
 * @param {string[]} expectedIds
 * @returns {{ok:boolean, issues:string[], missing:string[]}}
 */
function checkMetrics(cases, expectedIds) {
  const issues = [];
  const missing = [];
  const byId = new Map((cases || []).map((c) => [c.id, c]));
  for (const id of expectedIds) {
    const c = byId.get(id);
    if (!c) { missing.push(id); continue; }
    if (c.error) issues.push(`${id}: 抛错 ${c.error}`);
    if (!c.correctness) issues.push(`${id}: 语义/正确性判据不成立`);
    if (!(Number.isFinite(c.cpuMs) && c.cpuMs >= 0)) issues.push(`${id}: CPU 计数非法 ${c.cpuMs}`);
    if (Number.isFinite(c.cpuMs) && c.cpuMs > c.ceilingMs) {
      issues.push(`${id}: CPU ${c.cpuMs.toFixed(1)}ms > 上限 ${c.ceilingMs}ms（病态退化）`);
    }
  }
  return { ok: issues.length === 0 && missing.length === 0, issues, missing };
}

function selftest() {
  const bad = [];
  const assert = (cond, msg) => { if (!cond) bad.push(msg); };

  const pass = checkMetrics(
    [{ id: 'a', cpuMs: 1, ceilingMs: 10, correctness: true }],
    ['a'],
  );
  assert(pass.ok === true, '① 合法样本应放行');

  const hot = checkMetrics(
    [{ id: 'a', cpuMs: 11, ceilingMs: 10, correctness: true }],
    ['a'],
  );
  assert(hot.ok === false && hot.issues.some((s) => s.includes('病态退化')), '② 超上限必须判红');

  const wrong = checkMetrics(
    [{ id: 'a', cpuMs: 1, ceilingMs: 10, correctness: false }],
    ['a'],
  );
  assert(wrong.ok === false && wrong.issues.some((s) => s.includes('正确性')), '③ 语义不等价必须判红');

  const thrown = checkMetrics(
    [{ id: 'a', cpuMs: 1, ceilingMs: 10, correctness: true, error: 'boom' }],
    ['a'],
  );
  assert(thrown.ok === false && thrown.issues.some((s) => s.includes('抛错')), '④ 抛错必须判红');

  const miss = checkMetrics([], ['a']);
  assert(miss.ok === false && miss.missing.includes('a'), '⑤ 缺指标必须判结构漂移');

  const nan = checkMetrics(
    [{ id: 'a', cpuMs: NaN, ceilingMs: 10, correctness: true }],
    ['a'],
  );
  assert(nan.ok === false && nan.issues.some((s) => s.includes('CPU 计数非法')), '⑥ NaN 必须判红');

  assert(median([3, 1, 2]) === 2 && median([]) === 0, '⑦ 中位数实现错误');

  if (bad.length) {
    console.error('[regex-cpu] ✗ 自证失败：');
    for (const b of bad) console.error('    · ' + b);
    process.exit(1);
  }
  console.log('[regex-cpu] ✓ 自证通过：超限/错配/抛错/缺项/NaN 均有牙');
}

function buildCases(bodies) {
  const { benign, tail, middle, adversarial } = bodies;
  /** 有界匹配与无界匹配的命中与否必须一致（窗口边界不能漏）。 */
  const boundedVsUnbounded = (body) => {
    const bounded = matchBounded(body, SQL_ERROR_SIG);
    const unbounded = String(body).match(SQL_ERROR_SIG);
    return { value: bounded, correctness: (bounded !== null) === (unbounded !== null) };
  };
  const near = 'A'.repeat(BODY_SIZE - 1) + 'B';
  return [
    {
      id: 'bounded-benign', label: 'matchBounded(10MB 安全页, ERROR_SIG)', ceilingMs: CEILING.boundedMatch,
      run: () => boundedVsUnbounded(benign), correctnessOf: (r) => r.correctness,
    },
    {
      id: 'bounded-tail', label: 'matchBounded(10MB 尾部报错, ERROR_SIG)', ceilingMs: CEILING.boundedMatch,
      run: () => boundedVsUnbounded(tail), correctnessOf: (r) => r.correctness && r.value !== null,
    },
    {
      id: 'bounded-middle', label: 'matchBounded(10MB 中部报错, ERROR_SIG)', ceilingMs: CEILING.boundedMatch,
      run: () => boundedVsUnbounded(middle), correctnessOf: (r) => r.correctness && r.value !== null,
    },
    {
      id: 'bounded-adversarial', label: 'matchBounded(10MB 近似对抗串, ERROR_SIG)', ceilingMs: CEILING.boundedMatch,
      run: () => boundedVsUnbounded(adversarial), correctnessOf: (r) => r.correctness,
    },
    {
      id: 'strip-echo', label: 'stripEchoedPayload(10MB 无回显, payload)', ceilingMs: CEILING.stripEcho,
      run: () => {
        const out = stripEchoedPayload(benign, "' AND extractvalue(1,concat(0x7e,version()))--");
        return { value: out, correctness: typeof out === 'string' && out.length === benign.length };
      },
      correctnessOf: (r) => r.correctness,
    },
    {
      id: 'generic-block', label: 'detectGenericBlock(10MB 无特征 403)', ceilingMs: CEILING.genericBlock,
      run: () => {
        const out = detectGenericBlock({ status: 403, headers: { server: 'nginx' }, body: benign });
        return { value: out, correctness: out === null };
      },
      correctnessOf: (r) => r.correctness,
    },
    {
      id: 'chunk-similarity', label: 'chunkSimilarity(10MB vs 尾部 1 字节差异)', ceilingMs: CEILING.chunkSimilarity,
      run: () => {
        const sim = chunkSimilarity(benign, near);
        return { value: sim, correctness: Number.isFinite(sim) && sim > 0.99 };
      },
      correctnessOf: (r) => r.correctness,
    },
  ];
}

function runAll() {
  const bodies = makeBodies();
  const cases = buildCases(bodies);
  const out = [];
  for (const c of cases) {
    // 预热一次（JIT/缓存），再取 3 次中位数；body 构造已移出计时。
    measureOnce(c.run);
    const runs = [];
    let last;
    for (let i = 0; i < RUNS; i++) {
      const r = measureOnce(c.run);
      runs.push(r);
      last = r;
    }
    let correctness = false;
    if (last && !last.error) {
      try { correctness = c.correctnessOf(last.value); } catch { correctness = false; }
    }
    out.push({
      id: c.id,
      label: c.label,
      cpuMs: median(runs.map((r) => r.cpuMs)),
      wallMs: median(runs.map((r) => r.wallMs)),
      ceilingMs: c.ceilingMs,
      correctness,
      error: runs.map((r) => r.error).find(Boolean),
    });
  }
  return out;
}

function print(rows) {
  console.log('=== 大 body（10MB）正则 CPU 微基准 ===');
  console.log('路径'.padEnd(46) + 'CPU ms'.padStart(9) + '墙钟 ms'.padStart(9) + '上限'.padStart(7) + '  语义');
  console.log('-'.repeat(84));
  for (const r of rows) {
    console.log(
      `${r.label.padEnd(46)}${r.cpuMs.toFixed(1).padStart(9)}${r.wallMs.toFixed(1).padStart(9)}${String(r.ceilingMs).padStart(7)}  ${r.correctness ? '✓' : '✗'}${r.error ? ' ERR:' + r.error : ''}`
    );
  }
  console.log('-'.repeat(84));
  console.log('判据：有界/无界命中一致 + 单次 CPU ≤ 上限（病态退化兜底）；绝对值只做跨版本对照。');
}

const args = process.argv.slice(2);
if (args.includes('--selftest')) {
  selftest();
  process.exit(0);
}

const rows = runAll();
const EXPECTED_IDS = [
  'bounded-benign', 'bounded-tail', 'bounded-middle', 'bounded-adversarial',
  'strip-echo', 'generic-block', 'chunk-similarity',
];
const r = checkMetrics(rows, EXPECTED_IDS);
print(rows);

if (!r.ok) {
  for (const s of r.missing) console.error(`[regex-cpu] ✗ 结构漂移：缺指标 ${s}`);
  for (const s of r.issues) console.error(`[regex-cpu] ✗ ${s}`);
  process.exit(r.missing.length ? 2 : 1);
}

if (args.includes('--write')) {
  const doc = {
    note: '[D378 / D358] 10MB 正文正则 CPU 微基准（真实函数、process.cpuUsage 差值）。'
      + '只供跨版本对照：判据是「有界/无界命中一致 + 单次 CPU ≤ ceiling」的结构/病态兜底，'
      + '不拿墙钟幅值做细粒度性能门禁（D316/D358 已实测 Windows 幅值漂移）。',
    generatedAt: new Date().toISOString(),
    input: { bytes: BODY_SIZE, runs: RUNS },
    cases: rows,
  };
  writeFileSync(METRICS_PATH, JSON.stringify(doc, null, 2) + '\n');
  console.log(`[regex-cpu] 指标落盘 ${METRICS_PATH}`);
}

console.log(`[regex-cpu] ✓ ${rows.length} 条路径通过（有界/无界一致 + 病态上限）`);
