// ============================================================================
// booleanBlind.sampleRetry.test.js —— 采样阶段「单次失败样本」必须补发一次
// ============================================================================
// 实测形态（2026-12-25 CI run 51824632695 attempt 1，纯文档提交）：
//   `真 PG 靶场（含二阶注入）` 的 `GET /s?q=` 场景 `检出=[error] mustMiss=[boolean]`；
//   本机 8/8 通过、加 CPU 压力后 1/3 复现（请求 134 → 363，说明还触发了 WAF 兜底重跑）。
// 链路假设：负载下单次请求超时 → sendConcurrent 返回 {__error} → `_bodyOf` 变空串
//   → 真/假一致率与 z 被污染 → 统计判据不成立；复核轮同口径再死一次 ⇒ 整个 boolean 丢。
// 修法：只对失败下标补发**一次**（健康路径零额外请求）。
//
// 为什么用 sendConcurrent 包一层而不是让 mock 抛错：抛错点在 egress 的 try/catch 里，
// 而 clause/边界探针走的是另一条单发路径（sendUsableClauseProbe），两边混在一起会让
// 「补发」与「边界探针失败」不可区分 —— 用「对某一次的返回打 __error 标记」才是精确模拟。
// ============================================================================
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { BooleanBlindDetector } from '../src/engine/detectors/BooleanBlindDetector.js';

function extractQuery(u) {
  const m = String(u || '').match(/[?&]q=([^&]*)/);
  return m ? decodeURIComponent(m[1]).replace(/\+/g, ' ') : '';
}

/** 确定性真假可区分：假条件页更短（'empty'） */
function makeClient() {
  return {
    async request(opts) {
      const q = extractQuery(opts.url);
      if (/1\s*=\s*2/i.test(q)) return { status: 200, headers: {}, data: '<p>empty</p>' };
      return { status: 200, headers: {}, data: '<p>row</p>' };
    },
  };
}

function buildCtx(client) {
  return {
    httpClient: client,
    target: { method: 'GET', baseUrl: 'http://mock/?q=1', headerParams: {}, cookieParams: {} },
    point: { id: 'like1', location: 'url', param: 'q', originalValue: '1', confirmed: false },
    dbms: 'MySQL',
    config: {
      timeoutMs: 5000,
      retry: 0,
      level: 2,
      risk: 1,
      blindRobust: { enabled: true, baselineSamples: 3, booleanSamples: 3, concurrency: 3 },
    },
  };
}

const SAMPLE_BATCH = 6; // 3 真 + 3 假（baselineSamples/booleanSamples 与上面一致）

/**
 * 包一层 sendConcurrent：对第一批「真假采样」的返回注入失败标记。
 * @param {BooleanBlindDetector} d 检测器
 * @param {number} failN 注入几个失败样本（0 → 不注入）
 * @returns {{batches:number[], failsInjected:number}} 批次大小序列与注入数
 */
function wrapSendConcurrent(d, failN) {
  const orig = d.sendConcurrent.bind(d);
  const stat = { batches: [], failsInjected: 0, done: false };
  d.sendConcurrent = async (client, ctx, reqs, opts, conc) => {
    const out = await orig(client, ctx, reqs, opts, conc);
    stat.batches.push(reqs.length);
    if (!stat.done && reqs.length === SAMPLE_BATCH && failN > 0) {
      for (let i = 0; i < Math.min(failN, out.length); i++) {
        out[i] = { __error: new Error('ETIMEDOUT(模拟负载下单次超时)') };
        stat.failsInjected++;
      }
      stat.done = true;
    }
    return out;
  };
  return stat;
}

test('★真假采样各坏一个样本 → 补发后仍确认 boolean（修复前这条红）', async () => {
  const d = new BooleanBlindDetector();
  const stat = wrapSendConcurrent(d, 2);
  const res = await d.detect(buildCtx(makeClient()));
  assert.equal(res.vulnerable, true, `应确认 boolean，实际 evidence=${res.evidence || '无'}`);
  assert.match(String(res.evidence), /布尔/, '证据应是布尔注入确认');
  assert.equal(stat.failsInjected, 2);
  // 主轮 6 之后应紧跟一个**只含失败下标**的补发批
  assert.ok(stat.batches.includes(2), `应有一个大小为 2 的补发批，实际批次 ${JSON.stringify(stat.batches)}`);
});

test('健康路径零额外请求：不注入失败时不存在补发批', async () => {
  const d = new BooleanBlindDetector();
  const stat = wrapSendConcurrent(d, 0);
  const res = await d.detect(buildCtx(makeClient()));
  assert.equal(res.vulnerable, true);
  // 基线批是 3 个请求（第一项），之后每个采样批都应是完整的 6 个；出现 <6 且非首项即补发
  const extra = stat.batches.slice(1).filter((n) => n < SAMPLE_BATCH);
  assert.equal(extra.length, 0, `无失败时不应出现补发批，实际批次 ${JSON.stringify(stat.batches)}`);
});

test('持续失败也不放大：补发总量不超过主轮的 2 倍', async () => {
  const d = new BooleanBlindDetector();
  const sizes = [];
  // 所有并发批次都返回失败：检验「只补发一次」，不是递归重试
  d.sendConcurrent = async (client, ctx, reqs) => {
    sizes.push(reqs.length);
    return reqs.map(() => ({ __error: new Error('ECONNRESET(模拟持续失败)') }));
  };
  await d.detect(buildCtx(makeClient()));
  const sample = sizes.slice(1); // 去掉基线批
  const mainBatches = sample.filter((n) => n === SAMPLE_BATCH).length;
  const retryBatches = sample.filter((n) => n < SAMPLE_BATCH).length;
  assert.ok(retryBatches <= mainBatches, `补发批数（${retryBatches}）不得多于主轮批数（${mainBatches}）`);
  for (let i = 2; i < sample.length; i++) {
    assert.ok(
      !(sample[i] < SAMPLE_BATCH && sample[i - 1] < SAMPLE_BATCH),
      `不允许连续两个补发批，实际 ${JSON.stringify(sizes)}`
    );
  }
});