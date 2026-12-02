// [D352] MCP 结构化错误、发现分页与报告内容窗口。
import { AppError, ErrorCode } from '../core/errors.js';

// [D352] AppError.code 是**数值**枚举（2001/6013…），MCP 消费方要的是稳定的符号名。
// 旧实现直接 String(error.code) 把 "2001" 抛给代理：代理既不知道该不该重试，也搜不到文档。
const CODE_NAMES = new Map(Object.entries(ErrorCode).map(([name, value]) => [value, name]));

/** @param {any} raw @returns {string} 符号化错误码（数值 → ErrorCode 名；未知 → TOOL_CALL_FAILED） */
function normalizeCode(raw) {
  if (typeof raw === 'string' && /^[A-Z][A-Z0-9_]*$/.test(raw)) return raw;
  return CODE_NAMES.get(raw) || 'TOOL_CALL_FAILED';
}

/** @param {any} error @returns {{code:string,message:string,retryable:boolean}} */
export function mcpError(error) {
  const code = normalizeCode(error?.code);
  return {
    code,
    message: String(error?.message ?? error ?? ''),
    // retryable 只对"同一目标换个时机/参数还有戏"的错误置真：SCAN_TIMEOUT 表示总算力没跑完，
    // 缩小范围或放宽 totalTimeoutMs 后可重试；其余（参数非法/目标不存在）重试只会重复失败。
    retryable: error?.retryable === true || code === 'SCAN_TIMEOUT',
  };
}

/** @param {string} source @returns {string} 能 minify 就 minify，非 JSON 原样返回 */
function minifyJson(source) {
  try { return JSON.stringify(JSON.parse(source)); } catch { return source; }
}

/** @param {any} value @param {number} min @param {number} max @param {number} fallback @param {string} name @returns {number} */
function integerOption(value, min, max, fallback, name) {
  if (value == null) return fallback;
  if (!Number.isInteger(value) || value < min || value > max) {
    throw new AppError(ErrorCode.INVALID_PARAM, `${name} 必须是 ${min}-${max} 的整数`);
  }
  return value;
}

/** @param {any} report @param {{offset?:number,limit?:number}} args */
export function findingsPage(report, args = {}) {
  const offset = integerOption(args.offset, 0, Number.MAX_SAFE_INTEGER, 0, 'offset');
  const limit = integerOption(args.limit, 1, 100, 50, 'limit');
  const total = (report.vulns || []).length;
  const nextOffset = Math.min(offset + limit, total);
  return {
    offset, limit, total,
    nextOffset: nextOffset < total ? nextOffset : null,
  };
}

/** 只供本模块 reportPayload 复用，不对外导出（deadcode 门禁要求导出必须有外部消费方）。 */
/** @param {any} report @param {string} section */
function reportSection(report, section) {
  if (!section) return report;
  if (!['summary', 'target', 'points', 'vulns', 'data', 'validity'].includes(section)) {
    throw new AppError(ErrorCode.INVALID_PARAM, 'section 仅支持 summary/target/points/vulns/data/validity');
  }
  return report[section] ?? null;
}

/** @param {string} content @param {number} offset @param {number} limit */
function contentWindow(content, offset, limit) {
  const end = Math.min(offset + limit, content.length);
  return {
    content: content.slice(offset, end), offset, limit,
    totalChars: content.length, nextOffset: end < content.length ? end : null,
    truncated: end < content.length,
  };
}

/**
 * 不传 section/offset/limit 时保留 D235 的裸文本兼容契约；显式分页或分节返回结构化窗口。
 * @param {unknown} out @param {string} format @param {any} report @param {any} args
 */
export function reportPayload(out, format, report, args = {}) {
  const source = args.section && format === 'json' ? JSON.stringify(reportSection(report, args.section)) : String(out);
  const minified = format === 'json' ? minifyJson(source) : source;
  if (args.section && format !== 'json') {
    throw new AppError(ErrorCode.INVALID_PARAM, 'section 只支持 format=json；其它格式请用 offset/limit');
  }
  const paginated = args.offset != null || args.limit != null || args.section != null;
  if (!paginated) return { raw: true, text: minified };
  const offset = integerOption(args.offset, 0, Number.MAX_SAFE_INTEGER, 0, 'offset');
  const limit = integerOption(args.limit, 1, 200000, 200000, 'limit');
  if (offset > minified.length) {
    throw new AppError(ErrorCode.INVALID_PARAM, `offset 超出内容长度 ${minified.length}`);
  }
  return { raw: false, payload: { scanId: report.scanId, format, section: args.section || null, ...contentWindow(minified, offset, limit) } };
}
