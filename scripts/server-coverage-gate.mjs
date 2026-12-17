#!/usr/bin/env node
// ============================================================================
// server-coverage-gate.mjs —— 服务端覆盖率门禁的确定性包装（D260，2026-11-06）
//
// 问题（实测，非推断）：Node 的 `--experimental-test-coverage` 在**存在 `?query`
// 模块实例**时，同一源文件的多进程快照合并会退化成「只取一个进程快照」：
//   · Node 22.22.2：最小样本连跑 5 次，同一文件 branch 在 66.67% / 57.14% 之间跳；
//   · Node 24.22.1（CI 同款）：稳定取单快照（66.67% / funcs 33.33%），不再 union；
//   · 去掉 `?query` 实例后，两个版本都稳定 union（57.14% / funcs 100%）。
// 本仓 9 个测试文件用 `?tag` 动态 import 拿模块隔离实例（env 在 import 期读取），
// 正是它们让 CI 的 `Server coverage gate` 从 77% 掉到 73.18% branch（< 74 阈值）。
//
// 修法（校准**合并口径**，不动阈值、不动 include、不放宽任何断言）：
//   覆盖率测量排除这 9 个文件（D275 增 2 个 AI 链路 guard、D368 增 aiHumanInLoop 1 个）；
//   它们仍在 `cd server && npm test` 全量执行。
//   排除名单由静态扫描 + 双向校验钉死：新增 `?query` 导入而没进名单会当场判红，
//   名单里的文件不再含 `?query` 也会判红（防名单静默腐烂）。
//   Node 24 实测：479 个文件 / 4129 用例 / 0 fail，all files 95.08 / 81.75 / 88.93（exit 0）。
//
// [D378] 另有三组计时敏感用例（timeDrift / timeCharset / fetchUsing 的时间通道）：
//   覆盖率插桩会放大墙钟抖动，同一断言在插桩下随机翻面（Windows 实测单字节腐蚀、
//   请求数通胀）。门禁模式先以 `--test-concurrency=1` **无插桩**预跑这三组（断言原样），
//   再把它们移出覆盖率测量；`--report-only` 不预跑（facts 采集前已跑 `npm test` 全量）。
//   它们仍由 `cd server && npm test` 全量执行，覆盖率门禁不是它们唯一的执行点。
//
// 用法：
//   node scripts/server-coverage-gate.mjs --test-coverage-lines=85 \
//        --test-coverage-branches=74 --test-coverage-functions=77   # 门禁（有阈值）
//   node scripts/server-coverage-gate.mjs --report-only              # 只出报表（facts 采集）
//   node scripts/server-coverage-gate.mjs --selftest                 # 判据自证
// 其余未识别参数（如 `--test-reporter=tap`）原样转发给 node --test。
// ============================================================================
import { readdirSync, readFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ensureEnvTest } from '../server/scripts/ensure-env-test.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const SERVER = join(ROOT, 'server');
const TEST_DIR = join(SERVER, 'tests');
const REL_SCRIPT = 'scripts/server-coverage-gate.mjs';

/** 用 `?query` 隔离实例的测试文件：不参与覆盖率测量，仍参与 `npm test` 全量。 */
const EXCLUDED = Object.freeze([
  'aiHumanInLoop.guard.test.js',
  'exploitRoutes.edge.test.js',
  'reportAI.service.test.js',
  'reportAi.boundary.guard.test.js',
  'reportAi.budget.guard.test.js',
  'reportAi.shortRetry.guard.test.js',
  'reportAi.stepwise.d275.guard.test.js',
  'reportAi.stepwise.guard.test.js',
  'ssrf.ipv6.test.js',
].sort());

/**
 * 计时敏感测试：断言依赖真实墙钟，覆盖率插桩会改变其判定（不是放宽断言，而是换到
 * 无插桩的独立预跑）。它们不参与覆盖率测量，仍参与 `npm test` 全量。
 * 名单由静态校验钉住：文件缺失、与 `?query` 名单重叠都判红。
 */
const TIMING_SENSITIVE = Object.freeze([
  'extractor.timeCharset.test.js',
  'extractor.timeDrift.test.js',
  'fetchUsing.test.js',
].sort());

/** 只认「指向 src/ 且带 ? 后缀」的 import 说明符，注释里的泛泛提及不算。 */
const QUERY_IMPORT_RE = /src\/[^'"`\s]*\.js\?/;
const THRESHOLDS = { lines: 85, branches: 74, functions: 77 };

/** @param {Map<string,string>} contents 文件名 → 源码 */
function findQueryImportFiles(contents) {
  return [...contents.entries()]
    .filter(([, src]) => QUERY_IMPORT_RE.test(src))
    .map(([name]) => name)
    .sort();
}

/**
 * 双向校验排除名单：多排（会少测）、漏排（会破坏合并）都判红。
 * 计时敏感名单同时校验存在性与互斥性（不能与 `?query` 名单重叠）。
 * @param {Map<string,string>} contents
 * @param {{excluded?: readonly string[], timing?: readonly string[]}} [lists] 自证可注入样本
 * @returns {{files: string[], queryFiles: string[], timingFiles: string[]}}
 */
function validateExclusions(contents, { excluded = EXCLUDED, timing = TIMING_SENSITIVE } = {}) {
  const queryFiles = findQueryImportFiles(contents);
  const excludedSet = new Set(excluded);
  const timingSet = new Set(timing);
  const extra = queryFiles.filter((f) => !excludedSet.has(f));
  const stale = excluded.filter((f) => !queryFiles.includes(f));
  const absent = excluded.filter((f) => !contents.has(f));
  const timingAbsent = timing.filter((f) => !contents.has(f));
  const overlap = timing.filter((f) => excludedSet.has(f));
  const bad = [];
  if (extra.length) bad.push(`含 ?query 导入但未排除（会破坏覆盖率合并）：${extra.join(', ')}`);
  if (stale.length) bad.push(`排除名单已过期（文件不再含 ?query 导入，应恢复测量）：${stale.join(', ')}`);
  if (absent.length) bad.push(`排除名单里的文件不存在：${absent.join(', ')}`);
  if (timingAbsent.length) bad.push(`计时敏感名单里的文件不存在：${timingAbsent.join(', ')}`);
  if (overlap.length) bad.push(`计时敏感名单与 ?query 排除名单重叠（分类必须互斥）：${overlap.join(', ')}`);
  if (bad.length) throw new Error(bad.join('\n  · '));
  const files = [...contents.keys()]
    .filter((f) => !excludedSet.has(f) && !timingSet.has(f))
    .sort();
  if (files.length < 400) throw new Error(`参与测量的测试文件仅 ${files.length} 个，收集口径可能坏了`);
  return { files, queryFiles, timingFiles: [...timing] };
}

/** 解析本脚本参数：阈值、report-only、其余转发给 node --test。 */
function parseArgs(argv) {
  const out = { reportOnly: false, selftest: false, dryRun: false, thresholds: { ...THRESHOLDS }, forward: [] };
  for (const a of argv) {
    if (a === '--report-only') out.reportOnly = true;
    else if (a === '--selftest') out.selftest = true;
    else if (a === '--dry-run') out.dryRun = true;
    else if (/^--test-coverage-(lines|branches|functions)=[\d.]+$/.test(a)) {
      const [, key, val] = /^--test-coverage-(lines|branches|functions)=([\d.]+)$/.exec(a);
      out.thresholds[key] = Number(val);
    } else out.forward.push(a);
  }
  return out;
}

/** 纯函数，便于自证：组装 node --test 参数。 */
function buildChildArgs({ reportOnly, thresholds, forward, files }) {
  const args = [
    '--env-file=.env.test',
    '--import=./tests/_setup.mjs',
    '--experimental-test-coverage',
    '--test',
    '--test-coverage-include=src/**/*.js',
    '--test-concurrency=3',
    ...forward,
  ];
  if (!reportOnly) {
    args.push(
      `--test-coverage-lines=${thresholds.lines}`,
      `--test-coverage-branches=${thresholds.branches}`,
      `--test-coverage-functions=${thresholds.functions}`,
    );
  }
  return [...args, ...files.map((f) => `tests/${f}`)];
}

/**
 * 计时敏感用例的预跑参数：**不带** `--experimental-test-coverage`，串行执行。
 * 断言与标定原样保留；换的只是「不插桩 + 不并发」的量测环境。
 * @param {string[]} files
 * @returns {string[]}
 */
function buildTimingArgs(files) {
  return [
    '--env-file=.env.test',
    '--import=./tests/_setup.mjs',
    '--test',
    '--test-concurrency=1',
    ...files.map((f) => `tests/${f}`),
  ];
}

function mkSample(names, queryNames) {
  return new Map(names.map((n) => [n, queryNames.includes(n) ? "import('../src/x.js?tag')" : '// plain']));
}

function sampleNames() {
  const base = Array.from({ length: 405 }, (_, i) => `t${i}.test.js`);
  return [...base, ...EXCLUDED, ...TIMING_SENSITIVE];
}

/** 断言 fn 会抛错（自证用例的「判红」方向）。 */
function expectsThrow(fn) {
  try { fn(); return false; } catch { return true; }
}

/** 自证用例：每个用例独立成小函数，避免 selftest 本体超出圈复杂度上限。 */
const SELFTEST_CASES = [
  ['合法样本通过', (all) => {
    const r = validateExclusions(mkSample(all, EXCLUDED));
    return r.files.length === 405 && r.queryFiles.length === EXCLUDED.length
      && r.timingFiles.length === TIMING_SENSITIVE.length;
  }],
  ['新增 ?query 导入未排除会判红', (all) => expectsThrow(() => validateExclusions(mkSample(all, [...EXCLUDED, 't0.test.js'])))],
  ['排除名单过期会判红', (all) => expectsThrow(() => validateExclusions(mkSample(all, EXCLUDED.slice(1))))],
  ['排除名单文件缺失会判红', (all) => {
    const m = mkSample(all, EXCLUDED);
    m.delete(EXCLUDED[0]);
    return expectsThrow(() => validateExclusions(m));
  }],
  ['计时敏感名单文件缺失会判红', (all) => {
    const m = mkSample(all, EXCLUDED);
    m.delete(TIMING_SENSITIVE[0]);
    return expectsThrow(() => validateExclusions(m));
  }],
  ['计时敏感名单与 ?query 排除重叠会判红', (all) =>
    expectsThrow(() => validateExclusions(mkSample(all, EXCLUDED), { timing: [...TIMING_SENSITIVE, EXCLUDED[0]] }))],
  ['门禁模式带三个阈值', () => {
    const a = buildChildArgs({ reportOnly: false, thresholds: THRESHOLDS, forward: [], files: ['a.test.js'] });
    return a.includes('--test-coverage-branches=74') && a.includes('tests/a.test.js');
  }],
  ['report-only 不带阈值', () => {
    const a = buildChildArgs({ reportOnly: true, thresholds: THRESHOLDS, forward: ['--test-reporter=tap'], files: [] });
    return !a.some((x) => x.startsWith('--test-coverage-lines=')) && a.includes('--test-reporter=tap');
  }],
  ['阈值可由 argv 覆盖', () => parseArgs(['--test-coverage-branches=90']).thresholds.branches === 90],
  ['计时敏感预跑不带覆盖率插桩且逐文件列出', () => {
    const a = buildTimingArgs(TIMING_SENSITIVE);
    return !a.includes('--experimental-test-coverage')
      && a.includes('--test-concurrency=1')
      && TIMING_SENSITIVE.every((f) => a.includes(`tests/${f}`));
  }],
];

function selftest() {
  const all = sampleNames();
  const failures = [];
  for (const [name, fn] of SELFTEST_CASES) {
    let ok = false;
    try {
      ok = fn(all) === true;
    } catch (e) {
      failures.push(`${name}：${e.message}`);
      continue;
    }
    if (!ok) failures.push(`${name}：判据未命中`);
  }

  if (failures.length) {
    console.error('[server-coverage] ✗ 自证失败：');
    for (const f of failures) console.error('  · ' + f);
    process.exit(1);
  }
  console.log(`[server-coverage] ✓ 自证通过（${SELFTEST_CASES.length} 条；?query 排除 ${EXCLUDED.length} 个、计时敏感 ${TIMING_SENSITIVE.length} 个、双向/互斥/预跑判据均有效）`);
}

const args = parseArgs(process.argv.slice(2));
if (args.selftest) { selftest(); process.exit(0); }

const contents = new Map(
  readdirSync(TEST_DIR)
    .filter((f) => f.endsWith('.test.js'))
    .map((f) => [f, readFileSync(join(TEST_DIR, f), 'utf8')]),
);
let files;
let timingFiles;
try {
  const validated = validateExclusions(contents);
  files = validated.files;
  timingFiles = validated.timingFiles;
} catch (e) {
  console.error(`[server-coverage] ✗ 排除名单校验失败（${REL_SCRIPT}）：\n  · ${e.message}`);
  process.exit(1);
}

console.error(
  `[server-coverage] 测量 ${files.length} 个测试文件；排除 ${EXCLUDED.length} 个含 ?query 隔离实例的文件、` +
    `${timingFiles.length} 个计时敏感文件（均仍由 npm test 全量执行）`
);
console.error(`[server-coverage]   ?query：${EXCLUDED.join(', ')}`);
console.error(`[server-coverage]   计时敏感：${timingFiles.join(', ')}`);
if (args.dryRun) {
  console.log(`[server-coverage] dry-run：计时预跑 args = ${buildTimingArgs(timingFiles).join(' ')}`);
  console.log(`[server-coverage] dry-run：覆盖率 child args = ${buildChildArgs({ ...args, files }).slice(0, 9).join(' ')} …（共 ${files.length} 个文件）`);
  process.exit(0);
}
// 全新 clone 没有 server/.env.test（gitignore），子进程的 --env-file 会在
// 加载测试前 exit 9。npm 入口有 pre 钩子兜底，直跑本脚本时在这里自举，
// 与 server/package.json 共用同一份 ensureEnvTest，不写第二份复制逻辑。
if (ensureEnvTest(SERVER) === 'created') {
  console.error('[server-coverage] 已从 .env.test.example 生成 server/.env.test（gitignore，不入库）。');
}
// [D378] 门禁模式先无插桩预跑计时敏感用例：插桩会放大墙钟抖动，让时间盲注断言随机翻面。
// 断言与标定原样；`--report-only` 不预跑（facts 采集前已跑 npm test 全量）。
if (!args.reportOnly) {
  console.error(`[server-coverage] 预跑 ${timingFiles.length} 个计时敏感测试（无覆盖率插桩、concurrency=1）…`);
  const timing = spawnSync(process.execPath, buildTimingArgs(timingFiles), {
    cwd: SERVER, stdio: 'inherit', env: process.env, windowsHide: true,
  });
  if (timing.status !== 0) process.exit(timing.status ?? 1);
}
const child = spawnSync(process.execPath, buildChildArgs({ ...args, files }), {
  cwd: SERVER, stdio: 'inherit', env: process.env, windowsHide: true,
});
process.exit(child.status ?? 1);
