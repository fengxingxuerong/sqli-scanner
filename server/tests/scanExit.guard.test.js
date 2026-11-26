// [D253 2026-11-05] 单目标扫描退出码判据（外部裁判靶场实测抓出的假绿回归面）
//
// 修前实测：`--param-filter=path` 删光注入点 → 引擎日志 `[错误]`，cli.js 与
// one-click-scan.mjs 却都 exit 0，还产出 0 洞报告。证据见
// docs/cli-compat-external-labs-2026-11-05.txt。
//
// [D329 2026-11-26] 外部评价 P-1 实证补洞：目标不可达 / 被守卫全拦（verdict=inconclusive、
// validity.reliable=false）与被 --timeout 截断（finishedAt、verdict 缺失）同样 exit 0。
// 本文件钉住新契约：**执行失败/未完成 1 优先于阳性 2；阳性 2 优先于其余不可信 1；其余 0**。
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { scanExitCode, scanExecutionError, scanIncompleteReason, scanInconclusiveReason } from '../src/services/scanExit.js';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
// 正常完成的报告必有 finishedAt + verdict（scanRunner.applyValidity / finalize 写入）：
// 缺一即「未完成」，因此夹具必须带上，否则测的就不是「正常报告」。
const makeReport = (riskLevel, summary = {}) => ({
  riskLevel,
  finishedAt: '2026-11-26T00:00:00.000Z',
  summary: { verdict: 'no_vulnerability_detected', ...summary },
});

test('正常报告：Critical/High → 2，Medium/Low → 0', () => {
  assert.equal(scanExitCode(makeReport('Critical')), 2);
  assert.equal(scanExitCode(makeReport('High')), 2);
  assert.equal(scanExitCode(makeReport('Medium')), 0);
  assert.equal(scanExitCode(makeReport('Low')), 0);
  assert.equal(scanInconclusiveReason(makeReport('Low')), null);
});

test('无报告 → 1：没有报告 = 执行失败，不是「未检出」（D329 收紧）', () => {
  assert.equal(scanExitCode(null), 1);
  assert.equal(scanExitCode(undefined), 1);
  assert.match(String(scanInconclusiveReason(null)), /没有报告/);
});

test('缺陷注入复验：executionError 存在时优先判 1，即使 riskLevel 是 High', () => {
  const failed = makeReport('High', { executionError: { code: 'INVALID_PARAM', message: '--param-filter=path 没有匹配到任何注入点' } });
  assert.equal(scanExitCode(failed), 1);
  assert.match(scanExecutionError(failed), /没有匹配到任何注入点/);
  // 把缺陷注回去（移除错误标记）必须回到 2 —— 证明判据不是恒绿
  assert.equal(scanExitCode(makeReport('High')), 2);
});

test('executionError 形态兼容 + 无失败返回 null', () => {
  assert.equal(scanExecutionError(makeReport('Low')), null);
  assert.equal(scanExecutionError(makeReport('Low', { executionError: 'boom' })), 'boom');
  assert.equal(scanExecutionError(makeReport('Low', { executionError: { code: 'E42' } })), 'E42');
  assert.equal(scanExitCode(makeReport('Low', { executionError: 'boom' })), 1);
});

// —— [D329] P-1 三种实测形态（评价证据 logs/eval-2026-11-26 案例 03/04/05）——
test('verdict=inconclusive（目标不可达 / 全被拦截）→ 1，不再是 0', () => {
  const unreachable = makeReport('Low', {
    verdict: 'inconclusive',
    validity: { status: 'unreachable', reliable: false, reason: '连续 61 次请求无有效响应' },
  });
  assert.equal(scanExitCode(unreachable), 1);
  assert.match(String(scanInconclusiveReason(unreachable)), /inconclusive/);
  assert.match(String(scanInconclusiveReason(unreachable)), /unreachable/);
  // 缺陷注入：把它改成可信阴性 → 必须回到 0（否则判据是恒 1）
  const trusted = makeReport('Low', { validity: { status: 'ok', reliable: true } });
  assert.equal(scanExitCode(trusted), 0);
});

test('validity.reliable=false 但 verdict 仍是阴性 → 1', () => {
  const lowTrust = makeReport('Low', { validity: { status: 'session_expired', reliable: false } });
  assert.equal(scanExitCode(lowTrust), 1);
  assert.match(String(scanInconclusiveReason(lowTrust)), /reliable=false/);
});

test('报告未收尾（缺 finishedAt / 缺 verdict，被 --timeout 截断形态）→ 1', () => {
  const truncated = { riskLevel: 'Low', finishedAt: null, summary: { validity: undefined } };
  assert.equal(scanExitCode(truncated), 1);
  assert.match(String(scanIncompleteReason(truncated)), /finishedAt/);
  assert.match(String(scanInconclusiveReason(truncated)), /finishedAt/);
  const noVerdict = { riskLevel: 'Low', finishedAt: '2026-11-26T00:00:00.000Z', summary: {} };
  assert.equal(scanExitCode(noVerdict), 1);
  assert.match(String(scanIncompleteReason(noVerdict)), /verdict/);
  assert.match(String(scanInconclusiveReason(noVerdict)), /verdict/);
});

test('阳性命中优先：已确证 Critical/High 时结论不可信也判 2（不降级）', () => {
  const foundAndBlocked = makeReport('High', {
    verdict: 'vulnerability_detected',
    validity: { status: 'waf_blocked', reliable: false },
  });
  assert.equal(scanExitCode(foundAndBlocked), 2, '已确证的命中不能被「别的面没测完」降级成 1');
  assert.equal(scanInconclusiveReason(foundAndBlocked) !== null, true, '但披露理由仍要能取到');
});

test('显式 fail-severities 与 allow-inconclusive 同源判码，不互相绕过', () => {
  const untrusted = makeReport('Low', { verdict: 'inconclusive', validity: { reliable: false } });
  assert.equal(scanExitCode(untrusted, { failSeverities: ['critical'] }), 1);
  assert.equal(scanExitCode(untrusted, { failSeverities: ['critical'], allowInconclusive: true }), 0);
  const high = makeReport('High', { verdict: 'vulnerability_detected', validity: { reliable: false } });
  assert.equal(scanExitCode(high, { failSeverities: ['critical'] }), 0);
  assert.equal(scanExitCode(high, { failSeverities: ['high'] }), 2);
  assert.equal(scanExitCode(makeReport('Medium'), { failSeverities: ['medium'] }), 2);
  assert.equal(scanExitCode({ riskLevel: 'High', finishedAt: null, summary: {} }, { failSeverities: ['critical'], allowInconclusive: true }), 1);
});

test('--allow-inconclusive 只关 1 这一档：不可信 → 0/2，执行失败仍 1', () => {
  const unreachable = makeReport('Low', { verdict: 'inconclusive', validity: { status: 'unreachable', reliable: false } });
  assert.equal(scanExitCode(unreachable, { allowInconclusive: true }), 0);
  assert.equal(scanExitCode(makeReport('High', { verdict: 'inconclusive', validity: { reliable: false } }), { allowInconclusive: true }), 2);
  // 逃生阀不能把真正的执行失败或未完成报告也一起放行
  assert.equal(scanExitCode(makeReport('Low', { executionError: 'boom' }), { allowInconclusive: true }), 1);
  assert.equal(scanExitCode({ riskLevel: 'High', finishedAt: null, summary: {} }, { allowInconclusive: true }), 1);
  assert.equal(scanExitCode({ riskLevel: 'Low', finishedAt: '2026-11-26T00:00:00.000Z', summary: {} }, { allowInconclusive: true }), 1);
});

test('接线：两条 CLI 入口都必须走同一判据，且都要打印「结论不可信」原因（防只修一条入口）', () => {
  for (const rel of ['server/bin/cli.js', 'scripts/one-click-scan.mjs']) {
    const files = rel === 'server/bin/cli.js' ? [rel, 'server/bin/cli/scanOutcome.js'] : [rel];
    const src = files.map((file) => readFileSync(path.join(REPO, file), 'utf8')).join('\n');
    assert.match(src, /services\/scanExit\.js/, `${rel} 未引用 scanExit.js —— 该入口会继续假绿`);
    assert.match(src, /scanInconclusiveReason/, `${rel} 没有消费「结论不可信」原因 —— 入口不会提示，用户只看到 exit 1`);
  }
});
