// ============================================================================
// scanManager.scanId.test.js —— [D356-4] 外部 scanId 的入口校验
//
// 路由 claim 后把同一个 scanId 传给 ScanManager；如果引擎不校验形状/重复，账本 id 与
// 引擎 id 可能错位，或者两个任务共用一个内存槽。这里直接钉住 start() 的两条拒绝分支。
// ============================================================================
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ScanManager } from '../src/engine/ScanManager.js';
import { ErrorCode } from '../src/core/errors.js';

const INPUT = { url: 'http://127.0.0.1:9/?id=1', config: { techniques: [] } };

test('[D356-4] ScanManager.start：非法外部 scanId 抛 SCAN_ID_INVALID，不建扫描', async () => {
  const sm = new ScanManager();
  await assert.rejects(
    () => sm.start(INPUT, { scanId: 'bad id/../x' }),
    (e) => e.code === ErrorCode.SCAN_ID_INVALID,
  );
  assert.equal(sm.scans.size, 0);
});

test('[D356-4] ScanManager.start：重复外部 scanId 抛 SCAN_ID_INVALID，不覆盖已有槽', async () => {
  const sm = new ScanManager();
  sm.scans.set('dup-1', { status: 'running', scanId: 'dup-1' });
  await assert.rejects(
    () => sm.start(INPUT, { scanId: 'dup-1' }),
    (e) => e.code === ErrorCode.SCAN_ID_INVALID,
  );
  assert.equal(sm.scans.get('dup-1').status, 'running');
  assert.equal(sm.scans.size, 1);
});
