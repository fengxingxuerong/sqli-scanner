#!/usr/bin/env node
// ============================================================================
// exportStream.probe.mjs —— [D358] 报告导出 p95 与内存峰值探针
//
// 为什么需要：D355 把导出切成 32K 一段并钉住「10MB 导出主线程最大间隔 ≤ 50ms」，
// 但那是**单值**且只在测试里断言；运维想知道的是分布（p95）与内存代价（RSS 峰值），
// 并且指标要来自真实 streamText 写出路径，不是另造一份仿真计时。
//
// 口径（别误读）：
//   · 测的是**写出去**这一段（streamText），不是报告生成（渲染器仍整串）。
//   · writeMs = 单段从开始写到 drain 完成的墙钟时间，含 socket 背压等待；不是纯 socket 调用耗时。
//   · RSS 峰值是进程级采样，含 Node/测试进程自身基线；delta 只是本次导出的相对增量，
//     不做跨机器比较（不同 Node/GC/机器差异极大）。
//   · **判红靠结构不变量**（分块数/字节完整/p95≤max/RSS 合法/无 Content-Length），
//     不拿墙钟或内存绝对数值硬判——D316/D358-A 已实测 Windows 上幅值随上下文漂移。
//   · 指标落盘 docs/_perf-stream-metrics.json 供跨版本对照，不进 perf-budget 基线。
//
// 跑法：node e2e/perf/exportStream.probe.mjs [--check|--write|--selftest]
//   · 默认 / --write：打印并落盘 docs/_perf-stream-metrics.json
//   · --check：只跑判据，不写盘（门禁用，避免把工作树改脏）
//   · --selftest：判据自证（真样本 + 3 反例）
// ============================================================================
import { writeFileSync } from 'node:fs';
import http, { createServer } from 'node:http';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  streamText, createStreamMetrics, summarizeStreamMetrics,
} from '../../server/src/api/reportStream.js';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const METRICS_PATH = join(ROOT, 'docs', '_perf-stream-metrics.json');
const SIZE = 10 * 1024 * 1024;
const CHUNK_CHARS = 32 * 1024;

/**
 * 判据（纯函数，零 I/O 可测）：结构不变量与数值合法性。
 * @param {{ok:boolean, bytes:number, expectedBytes:number, contentLength?:string, chunks:number, p95WriteMs:number, maxWriteMs:number, rssStartBytes:number, rssPeakBytes:number, rssDeltaBytes:number}} m
 * @returns {string[]} 违规项；空数组 = 通过
 */
function checkStreamMetrics(m) {
  const bad = [];
  if (!m.ok) bad.push('streamText 未完整写出（对端被提前断开）');
  if (m.bytes !== m.expectedBytes) bad.push(`字节不完整：${m.bytes} != ${m.expectedBytes}`);
  if (m.contentLength !== undefined) bad.push(`分块写出不得回 Content-Length：${m.contentLength}`);
  if (!(m.chunks > 1)) bad.push(`10MB 必须分多段写（实测 ${m.chunks} 段）`);
  if (!(m.p95WriteMs >= 0 && m.p95WriteMs <= m.maxWriteMs)) {
    bad.push(`p95 越界或大于 max：p95=${m.p95WriteMs} max=${m.maxWriteMs}`);
  }
  if (!(m.rssPeakBytes >= m.rssStartBytes && m.rssDeltaBytes >= 0)) {
    bad.push(`RSS 计数非法：start=${m.rssStartBytes} peak=${m.rssPeakBytes} delta=${m.rssDeltaBytes}`);
  }
  return bad;
}

/** 真跑一次 10MB HTTP 导出（真实 streamText + 真实 socket 写路径）。 */
async function measure() {
  const text = 'A'.repeat(SIZE);
  const metrics = createStreamMetrics();
  const server = createServer(async (req, res) => {
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    await streamText(res, text, { metrics, chunkChars: CHUNK_CHARS });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const port = server.address().port;
  try {
    const got = await new Promise((resolve, reject) => {
      const req = http.get({ host: '127.0.0.1', port, path: '/export' }, (resp) => {
        let bytes = 0;
        resp.on('data', (b) => { bytes += b.length; });
        resp.on('end', () => resolve({ bytes, contentLength: resp.headers['content-length'] }));
      });
      req.on('error', reject);
    });
    const s = summarizeStreamMetrics(metrics);
    return {
      ok: true, bytes: got.bytes, expectedBytes: Buffer.byteLength(text),
      contentLength: got.contentLength,
      chunks: s.chunks, p95WriteMs: s.p95WriteMs, maxWriteMs: s.maxWriteMs,
      rssStartBytes: s.rssStartBytes, rssPeakBytes: s.rssPeakBytes, rssDeltaBytes: s.rssDeltaBytes,
    };
  } finally {
    await new Promise((r) => server.close(r));
  }
}

const args = new Set(process.argv.slice(2));

if (args.has('--selftest')) {
  const good = await measure();
  const bad = checkStreamMetrics(good);
  if (bad.length) { console.error('[export-probe] selftest 真样本应通过：' + bad.join('; ')); process.exit(1); }
  // 反例必须红：判据不能是恒绿（宽断言假绿的又一次预防）
  for (const [name, patch] of [
    ['字节缺失', { bytes: good.expectedBytes - 1 }],
    ['p95 倒挂', { p95WriteMs: good.maxWriteMs + 1 }],
    ['RSS 倒挂', { rssDeltaBytes: -1 }],
  ]) {
    if (checkStreamMetrics({ ...good, ...patch }).length === 0) {
      console.error(`[export-probe] selftest 反例未红：${name}`);
      process.exit(1);
    }
  }
  console.log(`[export-probe] selftest 4 向通过（真样本 + 3 反例）`);
  process.exit(0);
}

const m = await measure();
const bad = checkStreamMetrics(m);
if (bad.length) {
  for (const s of bad) console.error('[export-probe] ✗ ' + s);
  process.exit(1);
}
if (args.has('--check')) {
  console.log(`[export-probe] ✓ ${m.bytes} 字节 / ${m.chunks} 段 · p95 ${m.p95WriteMs}ms · max ${m.maxWriteMs}ms（--check 不写盘）`);
  process.exit(0);
}
const doc = {
  note: '[D358] 报告导出指标（真实 streamText 写出路径）。p95/max 为单段写+背压等待的墙钟毫秒，'
    + 'RSS 为进程级采样。只供跨版本对照，不作为硬性性能门禁；判据是结构不变量（见 checkStreamMetrics）。',
  generatedAt: new Date().toISOString(),
  input: { bytes: 10 * 1024 * 1024, chunkChars: CHUNK_CHARS },
  metrics: {
    chunks: m.chunks,
    p95WriteMs: m.p95WriteMs,
    maxWriteMs: m.maxWriteMs,
    rssStartBytes: m.rssStartBytes,
    rssPeakBytes: m.rssPeakBytes,
    rssDeltaBytes: m.rssDeltaBytes,
  },
};
writeFileSync(METRICS_PATH, JSON.stringify(doc, null, 2) + '\n');
console.log(`[export-probe] ✓ ${m.bytes} 字节 / ${m.chunks} 段 · p95 ${m.p95WriteMs}ms · max ${m.maxWriteMs}ms · RSS 峰值增量 ${(m.rssDeltaBytes / 1024 / 1024).toFixed(1)}MB`);
console.log(`[export-probe] 指标落盘 ${METRICS_PATH}`);
