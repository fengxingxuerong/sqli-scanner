// ============================================================================
// fileLock.test.js —— [D356-4] 跨进程文件锁的直接判据
//
// 之前 fileLock 只被 jobStore/rateLimitStore 间接覆盖，gate-fast 会提示「没有映射到测试」。
// 这里直接钉住四个承诺：正常释放、异常也释放、stale 锁可清理、活锁超时报 AppError 而不是裸 Error。
// ============================================================================
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, rmSync, statSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { withFileLock } from '../src/services/fileLock.js';
import { AppError } from '../src/core/errors.js';

const DIR = mkdtempSync(join(tmpdir(), 'sqli-filelock-'));

after(() => rmSync(DIR, { recursive: true, force: true }));

test('[D356-4] fileLock：正常执行返回值，结束后锁文件删除', () => {
  const file = join(DIR, 'normal.lock');
  const result = withFileLock(file, () => {
    assert.ok(existsSync(file), '临界区内应存在锁文件');
    return 42;
  });
  assert.equal(result, 42);
  assert.equal(existsSync(file), false, 'finally 必须删除锁文件');
  // 再次获取同一路径必须成功（锁没有残留）
  assert.equal(withFileLock(file, () => 'again'), 'again');
});

test('[D356-4] fileLock：fn 抛错会原样抛出，锁仍释放', () => {
  const file = join(DIR, 'throw.lock');
  const boom = new Error('临界区爆炸');
  assert.throws(() => withFileLock(file, () => { throw boom; }), (e) => e === boom);
  assert.equal(existsSync(file), false, '异常路径也必须释放锁');
});

test('[D356-4] fileLock：超过 staleMs 的残留锁会被清理并重新获取', () => {
  const file = join(DIR, 'stale.lock');
  writeFileSync(file, JSON.stringify({ pid: 999999, at: 'old' }), 'utf8');
  const old = new Date(Date.now() - 20_000);
  utimesSync(file, old, old);
  assert.ok(statSync(file).mtimeMs < Date.now() - 10_000);

  const value = withFileLock(file, () => 'stale-recovered', { staleMs: 1000, timeoutMs: 500 });
  assert.equal(value, 'stale-recovered');
  assert.equal(existsSync(file), false);
});

test('[D356-4] fileLock：活锁超过 timeoutMs 抛 AppError（不是裸 Error），且不误删别人的锁', () => {
  const file = join(DIR, 'busy.lock');
  writeFileSync(file, JSON.stringify({ pid: process.pid, at: 'live' }), 'utf8');
  try {
    let caught;
    try {
      withFileLock(file, () => 'never', { timeoutMs: 30, staleMs: 60_000 });
    } catch (e) {
      caught = e;
    }
    assert.ok(caught instanceof AppError, `应抛 AppError，实际 ${caught?.constructor?.name}`);
    assert.match(caught.message, /获取文件锁超时/);
    assert.ok(existsSync(file), '超时方不得删除仍有效的锁');
  } finally {
    rmSync(file, { force: true });
  }
});

test('[D356-4] fileLock：stale 锁无法 unlink（目录占位）必须超时或改名兜底，不得死循环', () => {
  // 用目录充当锁路径：openSync('wx') → EEXIST；stale 后 unlinkSync 对目录抛 EPERM/EISDIR。
  // 旧实现在 catch 里无条件 continue（跳过超时判定）→ 同步死循环把事件循环钉死
  // （2026-12-19 实测：宿主删除守卫拒绝 unlink 后 api-range-lab 引擎卡死、请求 60s 超时）。
  // 现实现：unlink 失败时把 stale 锁改名挪走（固定 .stale 落点）→ 锁路径释放后可正常获取。
  const dir = join(DIR, 'stale-dir.lock');
  mkdirSync(dir);
  const old = new Date(Date.now() - 20_000);
  utimesSync(dir, old, old);
  const t0 = Date.now();
  const value = withFileLock(dir, () => 'recovered', { timeoutMs: 300, staleMs: 1000 });
  assert.equal(value, 'recovered');
  assert.ok(Date.now() - t0 < 5000, '必须在超时附近收场（旧实现会死循环）');
  assert.equal(existsSync(dir), false, '锁路径必须已释放');
});
