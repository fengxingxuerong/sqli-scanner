// [D387] 桌面端验收自动化的纯逻辑：参数解析、长稳判据与自证（不碰进程/文件系统）。
import assert from 'node:assert/strict';

export const USAGE = `桌面端验收自动化（默认读取 D:\\projects\\sqli-scanner 的 debug 构建）
用法：
  node scripts/desktop-acceptance.mjs launches [--count 50]         # 连续启动/退出压测与单实例检查
  node scripts/desktop-acceptance.mjs soak [--hours 8] [--interval 30]  # 长稳采样（内存/句柄/健康/响应）
  node scripts/desktop-acceptance.mjs soak --minutes 2 --interval 10    # 短时冒烟
  node scripts/desktop-acceptance.mjs inject                         # 异常数据文件注入 + 引擎强杀恢复
  node scripts/desktop-acceptance.mjs --selftest                     # 判据自证（不启动桌面端）
默认以隐藏窗口运行（不显示窗口、不抢前台）；需要观察界面时设 SQLI_ACCEPTANCE_SHOW=1。
报告写入 logs/acceptance/*.json（logs/ 已被 .gitignore 忽略）。`;

export const DEFAULT_SOAK_LIMITS = {
  maxAppMemMB: 1536,
  maxEngineMemMB: 1024,
  maxAppGrowthMB: 200,
  maxEngineGrowthMB: 150,
  maxGrowthRatio: 1.5,
  requireWindow: true,
};

/** PowerShell 单引号字符串转义（路径/参数注入用）。 */
export function psQuote(value) {
  return `'${String(value ?? '').replace(/'/g, "''")}'`;
}

/** 解析 CLI 参数：模式取第一个非选项参数；数值非法/缺失回退默认值。 */
export function parseCliArgs(argv) {
  const mode = argv.find((arg) => !arg.startsWith('-')) || 'help';
  const readNumber = (flag, fallback) => {
    const index = argv.indexOf(flag);
    if (index < 0) return fallback;
    const value = Number(argv[index + 1]);
    return Number.isFinite(value) && value > 0 ? value : fallback;
  };
  const minutes = readNumber('--minutes', 0);
  const hours = readNumber('--hours', 8);
  return {
    mode,
    count: Math.floor(readNumber('--count', 50)),
    intervalSec: readNumber('--interval', 30),
    minutes,
    hours,
    soakMinutes: minutes > 0 ? minutes : hours * 60,
  };
}

function processIssues(sample, limits) {
  const issues = [];
  if (!sample.app) issues.push('app-missing');
  else {
    if (!sample.app.responding) issues.push('app-unresponsive');
    if (limits.requireWindow !== false && !sample.app.window) issues.push('app-window-missing');
    if (sample.app.memMB > limits.maxAppMemMB) issues.push(`app-memory-exceeded:${sample.app.memMB}`);
  }
  if (!sample.engine) issues.push('engine-missing');
  else if (sample.engine.memMB > limits.maxEngineMemMB) issues.push(`engine-memory-exceeded:${sample.engine.memMB}`);
  if (!sample.health || !sample.health.ok) issues.push('engine-health-failed');
  return issues;
}

function growthIssues(samples, limits) {
  const base = samples[0];
  const latest = samples[samples.length - 1];
  const issues = [];
  if (!base || !latest) return issues;
  if (base.app && latest.app) {
    const growth = latest.app.memMB - base.app.memMB;
    if (growth > limits.maxAppGrowthMB && latest.app.memMB > base.app.memMB * limits.maxGrowthRatio) {
      issues.push(`app-memory-growth:${growth.toFixed(1)}MB`);
    }
  }
  if (base.engine && latest.engine) {
    const growth = latest.engine.memMB - base.engine.memMB;
    if (growth > limits.maxEngineGrowthMB && latest.engine.memMB > base.engine.memMB * limits.maxGrowthRatio) {
      issues.push(`engine-memory-growth:${growth.toFixed(1)}MB`);
    }
  }
  return issues;
}

/** 长稳判据：进程存活/响应/窗口 + 引擎健康 + 内存绝对上限与相对增长上限。 */
export function evaluateSoak(samples, limits = DEFAULT_SOAK_LIMITS) {
  if (!samples || samples.length === 0) return { ok: false, reasons: ['no-samples'] };
  const latest = samples[samples.length - 1];
  const reasons = [...processIssues(latest, limits), ...growthIssues(samples, limits)];
  return { ok: reasons.length === 0, reasons };
}

/** 判据自证：合成样本验证每条失败分支都能被抓到，健康样本不被误杀。 */
export function runSelfTest() {
  const healthy = {
    app: { responding: true, window: true, memMB: 220, handles: 120 },
    engine: { responding: true, window: false, memMB: 90, handles: 80 },
    health: { ok: true },
  };
  const withApp = (over) => ({ ...healthy, app: { ...healthy.app, ...over } });
  const withEngine = (over) => ({ ...healthy, engine: { ...healthy.engine, ...over } });
  const cases = [
    ['healthy', evaluateSoak([healthy, withApp({ memMB: 240 })]).ok, true],
    ['no-samples', evaluateSoak([]).ok, false],
    ['app-missing', evaluateSoak([{ ...healthy, app: null }]).reasons.includes('app-missing'), true],
    ['app-unresponsive', evaluateSoak([withApp({ responding: false })]).reasons.includes('app-unresponsive'), true],
    ['app-window-missing', evaluateSoak([withApp({ window: false })]).reasons.includes('app-window-missing'), true],
    ['engine-missing', evaluateSoak([{ ...healthy, engine: null }]).reasons.includes('engine-missing'), true],
    ['health-failed', evaluateSoak([{ ...healthy, health: { ok: false } }]).reasons.includes('engine-health-failed'), true],
    ['app-memory-exceeded', evaluateSoak([withApp({ memMB: 2000 })]).reasons.some((r) => r.startsWith('app-memory-exceeded')), true],
    ['engine-memory-exceeded', evaluateSoak([withEngine({ memMB: 1500 })]).reasons.some((r) => r.startsWith('engine-memory-exceeded')), true],
    ['app-growth', evaluateSoak([withApp({ memMB: 400 }), withApp({ memMB: 700 })]).reasons.some((r) => r.startsWith('app-memory-growth')), true],
    ['engine-growth', evaluateSoak([withEngine({ memMB: 200 }), withEngine({ memMB: 400 })]).reasons.some((r) => r.startsWith('engine-memory-growth')), true],
    ['small-fluctuation-ok', evaluateSoak([withApp({ memMB: 400 }), withApp({ memMB: 450 })]).ok, true],
    ['hidden-mode-window-not-required', evaluateSoak([withApp({ window: false })], { ...DEFAULT_SOAK_LIMITS, requireWindow: false }).ok, true],
  ];
  for (const [name, actual, expected] of cases) assert.equal(actual, expected, `selftest ${name}`);
  const launchCfg = parseCliArgs(['launches']);
  assert.equal(launchCfg.count, 50);
  const soakCfg = parseCliArgs(['soak', '--hours', '8', '--interval', '15']);
  assert.equal(soakCfg.soakMinutes, 480);
  assert.equal(soakCfg.intervalSec, 15);
  assert.equal(parseCliArgs(['soak', '--minutes', '2']).soakMinutes, 2);
  assert.equal(parseCliArgs(['launches', '--count', 'abc']).count, 50, '非法数值回退默认');
  assert.equal(psQuote("D:\\a'b"), "'D:\\a''b'");
  console.log(`PASS desktop-acceptance selftest: ${cases.length} 条长稳判据 + CLI 解析`);
}
