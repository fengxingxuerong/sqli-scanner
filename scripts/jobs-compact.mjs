#!/usr/bin/env node
// ============================================================================
// jobs-compact.mjs —— 任务账本离线压缩（D356/D357 账本的清理策略）
// ============================================================================
// 用法：
//   node scripts/jobs-compact.mjs                 # 按默认账本位置压缩，保留 7 天内终态任务
//   node scripts/jobs-compact.mjs --dry-run       # 只报数字，不落盘
//   node scripts/jobs-compact.mjs --max-age-days=1
//   node scripts/jobs-compact.mjs --file=D:/tmp/jobs.jsonl
//
// 为什么必须加锁：扫描进程用 O_APPEND 追加 start/beat/finish。压缩是「读全文 → 重写」，
// 不锁的话期间追加的事件会被 rename 覆盖掉 → 账本里任务凭空消失。这里复用服务端同一把
// `jobs.jsonl.lock`，与 claimJobWithKey 的临界区互斥；抢不到锁就退出（宁可这次不压）。
// ============================================================================
import { existsSync, readFileSync, renameSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { ledgerFile } from '../server/src/services/jobStore.js';
import { withFileLock } from '../server/src/services/fileLock.js';
import { compactJobEvents } from '../server/src/services/jobLedgerCompact.js';

const TAG = '[jobs-compact]';

/** @param {string} name @returns {string|null} */
function argValue(name) {
  const hit = process.argv.find((a) => a.startsWith(`--${name}=`));
  return hit ? hit.slice(name.length + 3) : null;
}

const dryRun = process.argv.includes('--dry-run');
const maxAgeDays = Number(argValue('max-age-days') ?? '7');
const file = String(argValue('file') || ledgerFile('jobs.jsonl'));

if (!Number.isFinite(maxAgeDays) || maxAgeDays < 0) {
  console.error(`${TAG} --max-age-days 需要 ≥0 的数字`);
  process.exit(2);
}
if (!existsSync(file)) {
  console.log(`${TAG} 账本不存在，无需压缩：${file}`);
  process.exit(0);
}

const beforeBytes = statSync(file).size;
const raw = readFileSync(file, 'utf8');
const { text, stats } = compactJobEvents(raw, { terminalMaxAgeMs: maxAgeDays * 86400_000 });

if (dryRun) {
  console.log(`${TAG} [dry-run] ${JSON.stringify(stats)}  字节 ${beforeBytes} → ${Buffer.byteLength(text)}`);
  process.exit(0);
}

try {
  withFileLock(`${file}.lock`, () => {
    // 锁内重读一次：锁外读到的内容可能已被别的进程追加过
    const locked = readFileSync(file, 'utf8');
    const result = compactJobEvents(locked, { terminalMaxAgeMs: maxAgeDays * 86400_000 });
    if (result.stats.linesAfter === result.stats.linesBefore && result.stats.beatsRemoved === 0) {
      console.log(`${TAG} 没有可压缩内容：${JSON.stringify(result.stats)}`);
      return;
    }
    const tmp = join(dirname(file), `.jobs-compact-${process.pid}.tmp`);
    writeFileSync(tmp, result.text, 'utf8');
    renameSync(tmp, file);
    console.log(`${TAG} 已压缩 ${JSON.stringify(result.stats)}  字节 ${beforeBytes} → ${Buffer.byteLength(result.text)}`);
  }, { timeoutMs: 5000, staleMs: 30_000 });
} catch (e) {
  console.error(`${TAG} 压缩失败（未改动账本）：${/** @type {any} */ (e)?.message || e}`);
  process.exit(1);
}

