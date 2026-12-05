// ============================================================================
// reportStream.js —— [D355] 导出响应的分块写出
//
// 为什么需要：导出端点原来是 `res.send(整份字符串)`。10MB 的 HTML/JSON 在 Node 里要
//   ① 整串 utf8 编码成一个 10MB Buffer（一次性分配 + 拷贝）
//   ② 一次性塞给 socket
// 两步都是与报告大小成正比的长条：期间事件循环停摆，同进程的 SSE 推送与 /status 轮询一起卡住。
//
// 本模块把「写」切成 32K 字符一段：每段单独编码、单独写，段与段之间让出一拍；socket 回压
// （write 返回 false）时等 drain 再继续，不会把 10MB 全堆进内核缓冲。
//
// 边界（必须说清，别把它当成"生成也流式了"）：
//   · **生成仍是整串**：toHTML/toJSON/... 返回的还是一整份字符串，本模块只优化"写出去"这一段。
//     要连生成也流式，需要把各渲染器改成生成器/迭代器 —— 属 D356（Worker 化）的范围。
//   · **不设 Content-Length**：算长度要把整串再编码一遍（10MB 一次全量 Buffer），与分块写出
//     的初衷相反。改用 chunked transfer，下载端按流读取即可。
//
// [D358] 每段的写出耗时与 RSS 采样是**可选**的（传 opts.metrics 才采集，默认零开销），
// 指标绑定真实 streamText 代码路径，不是另造一份仿真计时。口径：单段 writeMs 含背压
// drain 等待（即「这一段从开始写到可以继续写下一段」的墙钟时间，不是纯 socket 调用耗时）。
// p95/内存峰值用于观测与跨版本对照；判红仍靠已有的「10MB 导出主线程最大间隔 ≤ 50ms」
// 与结构不变量（分块数/字节数/无 Content-Length），不拿墙钟数值硬判。
// ============================================================================
import { once } from 'node:events';

/** 每段字符数（不是字节数；中文 1 字符 3 字节，实际每段约 32~96KB）。 */
const DEFAULT_CHUNK_CHARS = 32 * 1024;
/** 每写这么多段显式让出一拍，避免 sink 一直不背压时把事件循环独占。 */
const YIELD_EVERY = 8;

/**
 * 判断是否高位代理（emoji 等增补平面字符由两个 code unit 组成，劈开写会变成两个替换字符）。
 * @param {number} code
 * @returns {boolean}
 */
function isHighSurrogate(code) {
  return code >= 0xd800 && code <= 0xdbff;
}

/**
 * [D358] 创建一次导出的观测指标容器（可选；传入 streamText 的 opts.metrics 才采集）。
 * @returns {{writeMs:number[], rssSamples:number[]}}
 */
export function createStreamMetrics() {
  return { writeMs: [], rssSamples: [] };
}

/**
 * [D358] 把指标容器折算成对外统计量（纯函数，零 I/O 可测）。
 * p95 取排序后的 ceil(n*0.95)-1 位；RSS 峰值取采样最大值，delta 以首采样为基线。
 * 空容器返回全零，形状恒定。
 * @param {{writeMs:number[], rssSamples:number[]}} m
 * @returns {{chunks:number, p95WriteMs:number, maxWriteMs:number, rssStartBytes:number, rssPeakBytes:number, rssDeltaBytes:number}}
 */
export function summarizeStreamMetrics(m) {
  const ms = [...(m?.writeMs || [])].sort((a, b) => a - b);
  const rss = m?.rssSamples || [];
  const round1 = (n) => Math.round(n * 10) / 10;
  return {
    chunks: ms.length,
    p95WriteMs: ms.length ? round1(ms[Math.ceil(ms.length * 0.95) - 1]) : 0,
    maxWriteMs: ms.length ? round1(ms[ms.length - 1]) : 0,
    rssStartBytes: rss.length ? rss[0] : 0,
    rssPeakBytes: rss.length ? Math.max(...rss) : 0,
    rssDeltaBytes: rss.length ? Math.max(0, Math.max(...rss) - rss[0]) : 0,
  };
}

/**
 * 取下一段文本；若切点落在代理对中间，向前回退一个 code unit。
 * @param {string} text
 * @param {number} offset
 * @param {number} total
 * @param {number} chunkChars
 * @returns {{slice:string, end:number}}
 */
function takeNextChunk(text, offset, total, chunkChars) {
  let end = Math.min(total, offset + chunkChars);
  if (end < total && isHighSurrogate(text.charCodeAt(end - 1))) end -= 1;
  return { slice: text.slice(offset, end), end };
}

/**
 * 记录本段写出耗时与 RSS 采样；未启用 metrics 时直接返回。
 * @param {ReturnType<typeof createStreamMetrics>|null} metrics
 * @param {bigint|null} startedAt
 * @returns {void}
 */
function recordChunkMetrics(metrics, startedAt) {
  if (!metrics || startedAt === null) return;
  metrics.writeMs.push(Number(process.hrtime.bigint() - startedAt) / 1e6);
  metrics.rssSamples.push(process.memoryUsage().rss);
}

/**
 * 写一段并处理背压。write 返回 false 时等待 drain，避免把整份报告堆进内核缓冲。
 * @param {import('express').Response} res
 * @param {string} slice
 * @param {ReturnType<typeof createStreamMetrics>|null} metrics
 * @returns {Promise<void>}
 */
async function writeChunk(res, slice, metrics) {
  const startedAt = metrics ? process.hrtime.bigint() : null;
  if (!res.write(slice)) await once(res, 'drain');
  recordChunkMetrics(metrics, startedAt);
}

/**
 * 每 YIELD_EVERY 段让出一次事件循环；未到阈值时只增加计数。
 * @param {number} sinceYield
 * @returns {Promise<number>} 下一轮计数（让出后为 0）
 */
async function yieldAfterChunks(sinceYield) {
  if (sinceYield + 1 < YIELD_EVERY) return sinceYield + 1;
  await new Promise((resolve) => setImmediate(resolve));
  return 0;
}

/**
 * 把字符串分块写进响应，写完后 `end()`。
 *
 * 失败语义：对端断开（EPIPE/ERR_STREAM_DESTROYED）不抛给调用方 —— 下载被用户取消不是服务端错误，
 * 调用方拿到 `false` 即可（此时不要再去写 JSON 错误体，头已经发出去了）。
 * @param {import('express').Response} res
 * @param {string} text
 * @param {{chunkChars?: number, metrics?: ReturnType<typeof createStreamMetrics>}} [opts]
 * @returns {Promise<boolean>} true=完整写出；false=对端提前断开
 */
export async function streamText(res, text, opts = {}) {
  const chunkChars = opts.chunkChars && opts.chunkChars > 0 ? opts.chunkChars : DEFAULT_CHUNK_CHARS;
  const metrics = opts.metrics || null; // 未传即零开销：不读时钟、不采 RSS
  if (metrics) metrics.rssSamples.push(process.memoryUsage().rss);
  const total = typeof text === 'string' ? text.length : 0;
  let offset = 0;
  let sinceYield = 0;
  try {
    while (offset < total) {
      if (res.writableEnded || res.destroyed) return false;
      const chunk = takeNextChunk(text, offset, total, chunkChars);
      offset = chunk.end;
      await writeChunk(res, chunk.slice, metrics);
      sinceYield = await yieldAfterChunks(sinceYield);
    }
    res.end();
    return true;
  } catch (e) {
    // 只吞"对端没了"这类写失败；其他错误（编码/内部状态）照旧往上抛，避免掩盖真 bug。
    if (res.destroyed || res.writableEnded) return false;
    throw e;
  }
}

export default { streamText, createStreamMetrics, summarizeStreamMetrics };
