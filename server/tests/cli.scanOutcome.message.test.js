// [D419] 已命中 Critical/High + validity 不可信时，CLI stderr 不得再打印
// 「结论不可信（未检出 ≠ 无漏洞）→ exit 1」——与真实退出码 2 矛盾（阳性结论优先）。
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { exitForSingleScan } from '../bin/cli/scanOutcome.js';

test('[D419] 已命中高危 + 目标健康告警：文案说明「判码仍为 2」，不再写「未检出 → exit 1」', () => {
  const errs = [];
  const origErr = console.error;
  const origExit = process.exit;
  let code = null;
  console.error = (...a) => errs.push(a.join(' '));
  process.exit = (c) => {
    code = c;
    throw new Error('EXIT');
  };
  try {
    const report = {
      riskLevel: 'High',
      finishedAt: '2026-12-20T00:00:00.000Z',
      vulns: [{ riskLevel: 'High' }],
      summary: { verdict: 'vulnerability_detected', validity: { status: 'target_error', reliable: false, reason: '5xx 过多' } },
    };
    assert.throws(() => exitForSingleScan(report, {}), /EXIT/);
    assert.equal(code, 2, '已命中 High 仍判 2（阳性优先）');
    const text = errs.join('\n');
    assert.ok(!/结论不可信（未检出 ≠ 无漏洞）/.test(text), `不得打印「未检出」文案：${text}`);
    assert.match(text, /判码仍为 2/);
  } finally {
    console.error = origErr;
    process.exit = origExit;
  }
});

test('[D419] 未检出 + 结论不可信：仍打印「结论不可信（未检出 ≠ 无漏洞）→ exit 1」并判 1', () => {
  const errs = [];
  const origErr = console.error;
  const origExit = process.exit;
  let code = null;
  console.error = (...a) => errs.push(a.join(' '));
  process.exit = (c) => {
    code = c;
    throw new Error('EXIT');
  };
  try {
    const report = {
      riskLevel: 'Low',
      finishedAt: '2026-12-20T00:00:00.000Z',
      vulns: [],
      summary: { verdict: 'inconclusive', validity: { status: 'session_expired', reliable: false, reason: '401' } },
    };
    assert.throws(() => exitForSingleScan(report, {}), /EXIT/);
    assert.equal(code, 1);
    assert.match(errs.join('\n'), /结论不可信（未检出 ≠ 无漏洞）/);
  } finally {
    console.error = origErr;
    process.exit = origExit;
  }
});
