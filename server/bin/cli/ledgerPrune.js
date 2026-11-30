// ============================================================================
// ledgerPrune.js —— `ledger prune` 子命令（[D344] 自 cli.js 拆出）
//
// 为什么独立成模块：cli.js 顶到 arch 门禁 1200 行硬上限，且 main 是复杂度棘轮
// 基线函数（只许持平或变浅）——prune 实现内联在 main 既顶行数又顶复杂度
// （D90 拆 dispatchSideEffects / cli/scanOutcome.js 的同款理由）。
//
// 契约：函数内所有路径都以 process.exit 收尾（与 cli.js 里其余子命令一致）。
// ============================================================================

/**
 * 读取子命令参数值，`--name=<v>` 与 `--name <v>` 两种形态都认。
 * [2026-09-29 收口] args.js 已把 --max/--days 登记为「已识别」（见 cli.unknownFlags.test.js），
 * 这里若只认 `--max=<N>` 等号形态，空格形态会被静默忽略 —— 用户以为传上了，实际跑的是
 * 环境变量/默认值，比报错更糟。
 * @param {string[]} argvRaw 原始 argv
 * @param {string} name 参数名（不带前导 --）
 * @returns {string|null} 参数值；未提供时 null
 */
function ledgerFlagValue(argvRaw, name) {
  const eq = argvRaw.find((a) => a.startsWith(`--${name}=`));
  if (eq !== undefined) return eq.slice(name.length + 3) || null; // '--name=' 共 name+3 个字符
  const i = argvRaw.indexOf(`--${name}`);
  if (i !== -1) {
    const v = argvRaw[i + 1];
    if (v !== undefined && !v.startsWith('--')) return v;
  }
  return null;
}

/**
 * [D344] `ledger prune`：保留策略一次性收敛 + `--dry-run` 预览。
 * 参数优先于环境变量；两者都没给就拒绝执行 —— 默认必须是不删东西。
 * --dry-run 与真实删除走同一段 keep/drop 计算（scanLedger.pruneLedger 的 dryRun 分支），
 * 不会出现「预览一套、实删另一套」。
 * @param {string[]} argvRaw 原始 argv（含 --max / --days / --dry-run）
 * @returns {Promise<void>} 不返回 —— 所有路径 process.exit 收尾
 */
export async function runLedgerPruneSubcommand(argvRaw) {
  // 动态 import 保持 cli.js 其余子命令的懒加载语义（scanLedger 不进每次 CLI 启动）
  const { pruneLedger, retentionPolicy } = await import('../../src/services/scanLedger.js');
  const cur = retentionPolicy();
  const max = Number(ledgerFlagValue(argvRaw, 'max')) || cur.max;
  const maxDays = Number(ledgerFlagValue(argvRaw, 'days')) || cur.maxDays;
  // [D344] --dry-run：只预览将删除的条目（零写入）。台账子命令豁免 unknownFlagError
  // （scanId 可含 -），但这里仍显式识别，避免用户误以为 --dry-run 会被吞掉。
  const dryRun = argvRaw.includes('--dry-run');
  if (!max && !maxDays) {
    console.error('未指定保留策略：用 ledger prune --max=<N> / --days=<N>（可加 --dry-run 预览），或设置 SCAN_LEDGER_MAX / SCAN_LEDGER_MAX_DAYS');
    process.exit(2);
  }
  const r = pruneLedger({ policy: { max, maxDays }, dryRun });
  if (dryRun) {
    const willDrop = r.dryRunIds || [];
    console.log(`台账清理预览（--dry-run，未做任何改动）：将保留 ${r.kept} 条，将删除 ${willDrop.length} 条`);
    if (willDrop.length) console.log(`  将删除: ${willDrop.join(', ')}`);
    console.log('  确认执行：去掉 --dry-run 重跑同一命令');
    process.exit(0);
  }
  console.log(`台账清理：保留 ${r.kept} 条，删除 ${r.removed} 条`);
  if (r.removedIds.length) console.log(`  已删除: ${r.removedIds.join(', ')}`);
  if (r.failed.length) {
    console.log(`  删除失败 ${r.failed.length} 条: ${r.failed.map((f) => `${f.id}(${f.error})`).join(', ')}`);
  }
  process.exit(r.failed.length ? 1 : 0);
}
