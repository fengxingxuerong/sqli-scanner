// ============================================================================
// tests/dbmsAttribution.test.js —— [D418] 时间盲注不得覆盖更强的 DBMS 归因
// ============================================================================
// 真实走查（DVWA/MySQL）暴露：报错检测器已根据报错回显归因 MySQL，随后慢速层时间盲注
// 在未知库路径里试出 ClickHouse 并覆盖 point.dbms，导致报告头「未知数据库」、
// 漏洞卡 MySQL/ClickHouse 自相矛盾。修复：point.dbms 已有值时保留原归因，
// result.dbms 同步为最终归因；仅在无既有归因时才采用候选库。
// ============================================================================
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { TimeBlindDetector } from '../src/engine/detectors/TimeBlindDetector.js';
import { attributeHitDbms } from '../src/engine/detectorSupport/dbmsAttribution.js';

test('attributeHitDbms：candidate 为 null（ctx.dbms 未知的布尔命中）不得清空已有 MySQL', () => {
  const point = { dbms: 'MySQL' };
  const result = {};
  attributeHitDbms(point, result, null);
  assert.equal(point.dbms, 'MySQL');
  assert.equal(result.dbms, 'MySQL');
  const emptyPoint = {};
  attributeHitDbms(emptyPoint, {}, null);
  assert.equal(emptyPoint.dbms, undefined);
});

function makeCtx(pointDbms, ctxDbms) {
  const httpClient = {
    async request(opts) {
      const url = decodeURIComponent(opts.url || '');
      if (/sleep/i.test(url)) await new Promise((r) => setTimeout(r, 80));
      return { data: 'page', status: 200, headers: {} };
    },
  };
  return {
    httpClient,
    target: { method: 'GET', baseUrl: 'http://mock/?q=1', headerParams: {}, cookieParams: {} },
    point: { id: 'p1', location: 'url', param: 'q', originalValue: '1', dbms: pointDbms },
    dbms: ctxDbms,
    config: {
      timeoutMs: 2000, retry: 0, timeThresholdMs: 50, timeBlindSamples: 2,
      timeBlindSleepSec: 0.05, blindRobust: { enabled: false },
    },
  };
}

test('TimeBlindDetector：已有 MySQL 归因时，ClickHouse 候选命中不得覆盖 point.dbms/result.dbms', async () => {
  const ctx = makeCtx('MySQL', 'ClickHouse');
  const r = await new TimeBlindDetector().detect(ctx);
  assert.ok(r.vulnerable, '延迟达到阈值应判定命中');
  assert.equal(ctx.point.dbms, 'MySQL', 'point.dbms 应保留更强的既有归因');
  assert.equal(r.dbms, 'MySQL', 'result.dbms 应与最终归因一致');
});

test('TimeBlindDetector：无既有归因时（未知库路径）仍正常采用候选库', async () => {
  const ctx = makeCtx(undefined, null);
  const r = await new TimeBlindDetector().detect(ctx);
  assert.ok(r.vulnerable, '未知库路径粗筛+确认应命中');
  assert.equal(ctx.point.dbms, 'MySQL', '未知库默认从 MySQL 开始试，命中后应写入候选库');
  assert.equal(r.dbms, 'MySQL');
});