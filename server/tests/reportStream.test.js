// ============================================================================
// reportStream.test.js —— [D355] 导出响应的分块写出
//
// 三条契约：
//   ① **等价**：分块写出的字节拼回来必须与原文逐字符相同（含中文、emoji、代理对不被劈开）；
//   ② **回压**：socket 说"先别写"（write 返回 false）时必须等 drain，不能把整份报告堆进内核缓冲；
//   ③ **不卡主线程**：10MB 真实 HTTP 导出期间，服务端最大连续间隔 ≤ 50ms。
//      同机对照（`res.send` 一次性写 16.6ms / 分块写 1.5ms）：阈值取宽松口径只为防 CI 抖动，
//      真正能区分两条通道的是 docs 里的对照基准（阈值定太紧会在慢机上假红）。
// ============================================================================
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import http, { createServer } from 'node:http';
import express from 'express';
import {
  streamText, createStreamMetrics, summarizeStreamMetrics,
} from '../src/api/reportStream.js';

/** 只实现 streamText 会碰的那几个成员（继承 EventEmitter：node:events 的 once 会校验实例）。 */
class FakeRes extends EventEmitter {
  constructor({ blockAt = -1 } = {}) {
    super();
    this.chunks = [];
    this.writes = 0;
    this.blockAt = blockAt;
    this.released = false;
    this.writableEnded = false;
    this.destroyed = false;
  }

  write(s) {
    this.chunks.push(s);
    this.writes += 1;
    if (this.writes === this.blockAt && !this.released) return false; // 模拟内核缓冲满
    return true;
  }

  end() { this.writableEnded = true; }

  destroy() { this.destroyed = true; }

  releaseDrain() { this.released = true; this.emit('drain'); }

  get text() { return this.chunks.join(''); }

  get chunkCount() { return this.chunks.length; }
}

test('[D355] 分块写出：拼回来与原文逐字符一致（中文 + emoji 不被劈开）', async () => {
  const text = '报告正文😀'.repeat(20000); // 含代理对，且长度跨多个分块
  const res = new FakeRes();
  const ok = await streamText(res, text, { chunkChars: 32 * 1024 });
  assert.equal(ok, true);
  assert.ok(res.chunkCount > 1, '必须真的分成多段写');
  assert.equal(res.text, text, '分块拼接必须与原文完全一致');
  assert.equal(res.writableEnded, true);
});

test('[D355] 回压：write 返回 false 时停下等 drain，不继续灌', async () => {
  const res = new FakeRes({ blockAt: 2 });
  const p = streamText(res, 'x'.repeat(32 * 1024 * 10), { chunkChars: 32 * 1024 });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(res.writes, 2, '回压后不得再写（实测继续写了说明没等 drain）');
  res.releaseDrain();
  assert.equal(await p, true);
  assert.ok(res.writes > 2, 'drain 之后应继续写完');
});

test('[D355] 对端提前断开：返回 false 且不抛', async () => {
  const res = new FakeRes();
  res.destroy(); // 头都没发就断了
  const ok = await streamText(res, 'y'.repeat(1024));
  assert.equal(ok, false);
});

/** 主线程长条探针（同 ledgerAsync 的口径）。 */
function lagProbe() {
  const gaps = [];
  let last = process.hrtime.bigint();
  let stopped = false;
  let ticks = 0;
  const tick = () => {
    const now = process.hrtime.bigint();
    gaps.push(Number(now - last) / 1e6);
    last = now;
    ticks += 1;
    if (!stopped) setImmediate(tick);
  };
  setImmediate(tick);
  return { stop() { stopped = true; gaps.sort((a, b) => b - a); return { max: gaps[0] ?? 0, ticks }; } };
}

test('[D358] 指标纯函数：p95 取排序后 95 位，空容器全零，RSS delta 非负', () => {
  assert.deepEqual(summarizeStreamMetrics(createStreamMetrics()), {
    chunks: 0, p95WriteMs: 0, maxWriteMs: 0, rssStartBytes: 0, rssPeakBytes: 0, rssDeltaBytes: 0,
  });
  const s = summarizeStreamMetrics({
    writeMs: [10, 1, 5, 3, 8, 2, 7, 4, 6, 9],
    rssSamples: [100, 120, 90],
  });
  assert.equal(s.chunks, 10);
  assert.equal(s.p95WriteMs, 10, 'ceil(10*0.95)-1 = 9 → 最大值 10');
  assert.equal(s.maxWriteMs, 10);
  assert.equal(s.rssStartBytes, 100);
  assert.equal(s.rssPeakBytes, 120);
  assert.equal(s.rssDeltaBytes, 20);
});

test('[D355] 10MB 导出走 HTTP：字节完整，服务端最大间隔 ≤ 50ms', async () => {
  const body = 'A'.repeat(10 * 1024 * 1024); // 10MB 纯 ASCII ⇒ 字符数=字节数
  const metrics = createStreamMetrics();
  const app = express();
  app.get('/export', async (req, res) => {
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    await streamText(res, body, { metrics });
  });
  const server = createServer(app);
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const port = server.address().port;
  const probe = lagProbe();
  try {
    await new Promise((r) => setTimeout(r, 30));
    const got = await new Promise((resolve, reject) => {
      const req = http.get({ host: '127.0.0.1', port, path: '/export' }, (resp) => {
        let bytes = 0;
        resp.on('data', (b) => { bytes += b.length; });
        resp.on('end', () => resolve({ bytes, status: resp.statusCode, headers: resp.headers }));
      });
      req.on('error', reject);
    });
    assert.equal(got.status, 200);
    assert.equal(got.bytes, Buffer.byteLength(body), '下载字节数必须与报告一致');
    assert.equal(got.headers['content-length'], undefined, '分块写出不得谎报 Content-Length');
  } finally {
    await new Promise((r) => server.close(r));
  }
  await new Promise((r) => setTimeout(r, 30));
  const { max, ticks } = probe.stop();
  assert.ok(max <= 50, `10MB 导出期间主线程最大间隔 ${max.toFixed(1)}ms 超过 50ms`);  assert.ok(ticks > 3, `导出期间事件循环应持续流动，实测 ${ticks} tick`);

  // [D358] 指标绑定真实 streamText 路径：分块数、p95/单段最大、RSS 峰值全来自本次导出
  const s = summarizeStreamMetrics(metrics);
  assert.ok(s.chunks > 1, `10MB 应分成多段写（实测 ${s.chunks} 段）`);
  assert.ok(s.p95WriteMs >= 0 && s.p95WriteMs <= s.maxWriteMs, `p95 不得大于 max：${JSON.stringify(s)}`);
  assert.ok(s.rssPeakBytes >= s.rssStartBytes && s.rssDeltaBytes >= 0, 'RSS 峰值/增量必须是合法计数');
});
