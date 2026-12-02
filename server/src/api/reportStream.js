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
 * 把字符串分块写进响应，写完后 `end()`。
 *
 * 失败语义：对端断开（EPIPE/ERR_STREAM_DESTROYED）不抛给调用方 —— 下载被用户取消不是服务端错误，
 * 调用方拿到 `false` 即可（此时不要再去写 JSON 错误体，头已经发出去了）。
 * @param {import('express').Response} res
 * @param {string} text
 * @param {{chunkChars?: number}} [opts]
 * @returns {Promise<boolean>} true=完整写出；false=对端提前断开
 */
export async function streamText(res, text, opts = {}) {
  const chunkChars = opts.chunkChars && opts.chunkChars > 0 ? opts.chunkChars : DEFAULT_CHUNK_CHARS;
  const total = typeof text === 'string' ? text.length : 0;
  let offset = 0;
  let sinceYield = 0;
  try {
    while (offset < total) {
      if (res.writableEnded || res.destroyed) return false;
      let end = Math.min(total, offset + chunkChars);
      if (end < total && isHighSurrogate(text.charCodeAt(end - 1))) end -= 1; // 别劈开代理对
      const slice = text.slice(offset, end);
      offset = end;
      if (!res.write(slice)) await once(res, 'drain');
      sinceYield += 1;
      if (sinceYield >= YIELD_EVERY) {
        sinceYield = 0;
        await new Promise((r) => setImmediate(r));
      }
    }
    res.end();
    return true;
  } catch (e) {
    // 只吞"对端没了"这类写失败；其他错误（编码/内部状态）照旧往上抛，避免掩盖真 bug。
    if (res.destroyed || res.writableEnded) return false;
    throw e;
  }
}

export default { streamText };
