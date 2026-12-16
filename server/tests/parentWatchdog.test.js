// parentWatchdog 单测：桌面 sidecar 父进程存活探测与看门狗触发/停止。
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { isProcessAlive, startParentWatchdog } from '../src/core/parentWatchdog.js';

test('isProcessAlive：当前进程为存活；非法 pid 视为存活（不误杀）', () => {
  assert.equal(isProcessAlive(process.pid), true);
  assert.equal(isProcessAlive(0), true);
  assert.equal(isProcessAlive(-5), true);
  assert.equal(isProcessAlive('not-a-pid'), true);
});

test('isProcessAlive：已退出进程判定为不存在', () => {
  // 起一个立即退出的子进程，拿到 pid 后确认它已不在
  const r = spawnSync(process.execPath, ['-e', 'process.exit(0)'], { windowsHide: true });
  assert.equal(r.status, 0);
  // spawnSync 未返回 pid；改用不可能存在的极大 pid（Windows/Linux 均不会分配）
  assert.equal(isProcessAlive(0x7ffffff0), false);
});

test('startParentWatchdog：未配置 pid 或回调时完全 no-op', () => {
  const stop1 = startParentWatchdog({ pid: undefined, onExit: () => { throw new Error('should not fire'); } });
  const stop2 = startParentWatchdog({ pid: 12345, onExit: undefined });
  assert.equal(typeof stop1, 'function');
  assert.equal(typeof stop2, 'function');
  stop1();
  stop2();
});

test('startParentWatchdog：父进程不存在时按间隔触发一次 onExit', async () => {
  const calls = [];
  const stop = startParentWatchdog({
    pid: 0x7ffffff0,
    intervalMs: 20,
    onExit: (pid) => calls.push(pid),
  });
  await new Promise((r) => setTimeout(r, 120));
  stop();
  assert.deepEqual(calls, [0x7ffffff0]);
});

test('startParentWatchdog：父进程存活时不触发；stop 后不再检查', async () => {
  let calls = 0;
  const stop = startParentWatchdog({
    pid: process.pid,
    intervalMs: 15,
    onExit: () => { calls += 1; },
  });
  await new Promise((r) => setTimeout(r, 60));
  stop();
  const dead = startParentWatchdog({
    pid: 0x7ffffff0,
    intervalMs: 15,
    onExit: () => { calls += 1; },
  });
  dead();
  await new Promise((r) => setTimeout(r, 60));
  assert.equal(calls, 0);
});
