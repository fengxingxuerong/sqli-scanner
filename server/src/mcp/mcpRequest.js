// [D352] MCP 目标归一化与预检基线：run_scan / preflight 共用，杜绝两套 body/header 语义。
import { AppError, ErrorCode } from '../core/errors.js';
import { sanitizeStart } from '../api/scanRoutes.js';
import { httpClient } from '../core/httpClient.js';
import { parseHeaders } from '../../bin/cli/args.js';
import { declaredContentType, parseCookiePairs, resolveBodyChannel } from '../../bin/cli/config.js';
import { parseRequestFile } from '../core/requestFileParser.js';

const AUTH_PROFILE_TYPES = new Set(['basic', 'digest', 'bearer', 'header', 'cookie']);

/** @param {unknown} value @param {string} label @returns {string} */
function authText(value, label) {
  if (typeof value !== 'string') throw new AppError(ErrorCode.INVALID_PARAM, `${label} 必须是字符串`);
  if (/[\r\n]/.test(value)) throw new AppError(ErrorCode.INVALID_PARAM, `${label} 不得包含换行`);
  return value;
}

/** @param {string} base @param {string} name @param {string} value @returns {string} */
function appendHeader(base, name, value) {
  const line = `${name}: ${value}`;
  return base && base.trim() ? `${base}, ${line}` : line;
}

/** @param {any} profile @param {any} args @returns {any} */
function bearerPatch(profile, args) {
  const token = authText(profile.token, 'authProfile.token').trim();
  if (!token) throw new AppError(ErrorCode.INVALID_PARAM, 'authProfile.token 不能为空');
  return { ...args, headers: appendHeader(args.headers, 'Authorization', `Bearer ${token}`) };
}

/** @param {any} profile @param {any} args @returns {any} */
function headerPatch(profile, args) {
  const name = authText(profile.name, 'authProfile.name').trim();
  const value = authText(profile.value, 'authProfile.value');
  if (!name) throw new AppError(ErrorCode.INVALID_PARAM, 'authProfile.name 不能为空');
  if (!/^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/.test(name)) {
    throw new AppError(ErrorCode.INVALID_PARAM, 'authProfile.name 不是合法 HTTP 头名');
  }
  return { ...args, headers: appendHeader(args.headers, name, value) };
}

/** @param {any} profile @param {any} args @returns {any} */
function cookiePatch(profile, args) {
  const cookie = authText(profile.cookie, 'authProfile.cookie').trim();
  if (!cookie) throw new AppError(ErrorCode.INVALID_PARAM, 'authProfile.cookie 不能为空');
  return {
    ...args,
    cookie: args.cookie && String(args.cookie).trim()
      ? `${String(args.cookie).trim()}; ${cookie}`
      : cookie,
  };
}

/** @param {any} profile @param {any} args @param {'basic'|'digest'} type @returns {any} */
function credentialPatch(profile, args, type) {
  const username = authText(profile.username, 'authProfile.username');
  const password = profile.password == null ? '' : authText(profile.password, 'authProfile.password');
  if (!username) throw new AppError(ErrorCode.INVALID_PARAM, 'authProfile.username 不能为空');
  return {
    ...args,
    _auth: type === 'basic'
      ? { basic: { username, password } }
      : { digest: { username, password } },
  };
}

/**
 * [D357] authProfile → 现有 headers/cookie/auth 三通道，不新造发送旁路。
 *
 * - bearer/header/cookie 作为显式请求形态进入 target：预检与开打同形态，且 cookie/header 仍可被
 *   TargetParser 识别为注入点；
 * - basic/digest 走 config.auth（Basic 头由 mergeAuthHeaders 生成，Digest 走挑战-重放）；
 * - 返回 `_auth` 是内部字段，不暴露给 MCP schema，也不回显到工具输出。
 * @param {any} args
 * @returns {any}
 */
function applyAuthProfile(args) {
  const profile = args.authProfile;
  if (profile == null) return args;
  if (typeof profile !== 'object' || Array.isArray(profile)) {
    throw new AppError(ErrorCode.INVALID_PARAM, 'authProfile 必须是对象');
  }
  const type = String(profile.type || '').toLowerCase();
  if (!AUTH_PROFILE_TYPES.has(type)) {
    throw new AppError(ErrorCode.INVALID_PARAM, `authProfile.type 非法：${type || '(空)'}（支持 ${[...AUTH_PROFILE_TYPES].join('|')}）`);
  }
  if (type === 'bearer') return bearerPatch(profile, args);
  if (type === 'header') return headerPatch(profile, args);
  if (type === 'cookie') return cookiePatch(profile, args);
  return credentialPatch(profile, args, type === 'basic' ? 'basic' : 'digest');
}

/**
 * [D357] MCP 入参统一展开顺序：request 原始请求 → 认证配置 → url 必填校验。
 * 顺序固定，避免 request 里的 Cookie/Authorization 与 authProfile 谁覆盖谁靠碰运气。
 * @param {any} args
 * @returns {any}
 */
export function prepareMcpArgs(args) {
  const next = applyRequestFile(args);
  if (!String(next.url || '').trim()) {
    throw new AppError(ErrorCode.INVALID_PARAM, '必须提供目标 URL，或提供可解析出 Host/URL 的 request 原始请求');
  }
  return applyAuthProfile(next);
}

/**
 * [D357] 原始 HTTP 请求（Burp / curl 复制）→ 现有 target 字段。
 *
 * `request` 只填充调用方没显式给的字段：显式 url/method/body 优先；headers/cookie 以显式值为准，
 * 原始请求头作为底稿。Host/Cookie/Content-Length 不进 headerParams：Host 由 URL 携带，
 * Cookie 拆成 cookieParams，Content-Length 由传输层重算。原始 body 单独保留给 preflight 基线，
 * 避免把 multipart/表单 body 重新编码成另一种形态。
 * @param {any} args
 * @returns {any}
 */
export function applyRequestFile(args) {
  const raw = args.request;
  if (raw == null) return args;
  const parsed = parseRequestInput(raw);
  const next = { ...args };
  if (!next.url) next.url = parsed.url;
  if (!next.method) next.method = parsed.method;
  const headers = /** @type {Record<string,string>} */ (parsed.headers || {});
  next._requestHeaders = rawRequestHeaders(headers);
  applyRawRequestHeaders(next, headers);
  applyRawRequestBody(next, parsed, headerValue(headers, 'content-type'));
  return next;
}

/** @param {unknown} raw @returns {any} */
function parseRequestInput(raw) {
  if (typeof raw !== 'string' || !raw.trim()) {
    throw new AppError(ErrorCode.INVALID_PARAM, 'request 必须是非空 HTTP 原始请求字符串');
  }
  const parsed = parseRequestFile(raw);
  if (!parsed) {
    throw new AppError(ErrorCode.INVALID_PARAM, 'request 解析失败：需要 METHOD path HTTP/1.1 + Host 头 + 空行 + body');
  }
  return parsed;
}

/** @param {any} next @param {Record<string,string>} headers */
function applyRawRequestHeaders(next, headers) {
  const cookie = headerValue(headers, 'cookie');
  if (cookie) next._requestCookie = cookie;
  const contentType = headerValue(headers, 'content-type');
  if (contentType) next._contentType = contentType;
}

/** @param {any} next @param {any} parsed @param {string} contentType */
function applyRawRequestBody(next, parsed, contentType) {
  if (next.body || next._requestRawBody || !parsed.body) return;
  next._requestRawBody = parsed.body;
  if (/application\/json/i.test(contentType)) {
    next.body = parsed.body;
  } else if (/application\/graphql/i.test(contentType)) {
    // [D422] 原始请求是 GraphQL 裸查询（application/graphql）：此前不进任何 body 通道 ⇒ 0 注入点
    next._requestGraphqlBody = parsed.body;
  } else if (Object.keys(parsed.bodyFields || {}).length) {
    next._requestBodyParams = { ...parsed.bodyFields };
  }
}

/** @param {Record<string,string>} headers @param {string} name @returns {string} */
function headerValue(headers, name) {
  const key = Object.keys(headers || {}).find((k) => k.toLowerCase() === name);
  return key ? String(headers[key]) : '';
}

/** @param {Record<string,string>} headers @returns {Record<string,string>} */
function rawRequestHeaders(headers) {
  const out = /** @type {Record<string,string>} */ ({});
  for (const [name, value] of Object.entries(headers || {})) {
    const lower = name.toLowerCase();
    if (lower === 'host' || lower === 'cookie' || lower === 'content-length') continue;
    out[name] = String(value);
  }
  return out;
}


/**
 * 声明式注入面（headers / cookie）：解析结果为空时不落 target —— {} 会污染 sanitizeStart 的
 * "是否声明了 header/cookie 注入面"判定。
 * @param {any} args @param {Record<string, any>} target
 */
function attachHeaderCookie(args, target) {
  if (typeof args.headers === 'string' && args.headers.trim()) {
    const parsed = parseHeaders(args.headers) || {};
    if (Object.keys(parsed).length) target.headerParams = { ...(target.headerParams || {}), ...parsed };
  }
  if (typeof args.cookie === 'string' && args.cookie.trim()) {
    const parsed = parseCookiePairs(args.cookie, {}) || {};
    if (Object.keys(parsed).length) target.cookieParams = { ...(target.cookieParams || {}), ...parsed };
  }
}

/** @param {any} args @param {Record<string, any>} target */
function attachRawRequest(args, target) {
  if (args._requestHeaders && typeof args._requestHeaders === 'object') {
    target.headerParams = { ...(target.headerParams || {}), ...args._requestHeaders };
  }
  if (typeof args._requestCookie === 'string' && args._requestCookie.trim()) {
    const parsed = parseCookiePairs(args._requestCookie, {}) || {};
    if (Object.keys(parsed).length) target.cookieParams = { ...(target.cookieParams || {}), ...parsed };
  }
  if (args._requestBodyParams && typeof args._requestBodyParams === 'object') {
    target.bodyParams = { ...(target.bodyParams || {}), ...args._requestBodyParams };
  }
  // [D422] 原始抓包里的 GraphQL 裸查询 body
  if (typeof args._requestGraphqlBody === 'string' && args._requestGraphqlBody.trim()) {
    target.graphqlBody = args._requestGraphqlBody;
  }
}

/**
 * 请求体通道：JSON 走 jsonBody（嵌套对象由 resolveBodyChannel 拆叶子），表单走 bodyParams。
 * 非法 JSON 显式报 INVALID_PARAM，不静默当成"没有 body"。
 * @param {any} args @param {Record<string, any>} target
 */
function attachBody(args, target) {
  if (typeof args.body !== 'string' || !args.body.trim()) return;
  // [D422] GraphQL 裸查询 body（application/graphql）：整串是查询原文，不按 JSON 解析
  if (/application\/graphql/i.test(args._contentType || declaredContentType(args))) {
    target.graphqlBody = args.body;
    return;
  }
  let parsed;
  try { parsed = JSON.parse(args.body); }
  catch { throw new AppError(ErrorCode.INVALID_PARAM, 'body 必须是合法 JSON 字符串'); }
  const channel = resolveBodyChannel(parsed, args._contentType || declaredContentType(args));
  if (channel.jsonBody) target.jsonBody = channel.jsonBody;
  else if (Object.keys(channel.bodyParams).length) target.bodyParams = channel.bodyParams;
}

/** @param {any} args @returns {Record<string, any>} */
export function buildMcpTarget(args) {
  const target = { url: String(args.url || '') };
  if (args.method) target.method = String(args.method).toUpperCase();
  attachRawRequest(args, target);
  attachHeaderCookie(args, target);
  attachBody(args, target);
  return target;
}

/** @param {any} cfg @param {any} args */
export function applyMcpTimeouts(cfg, args) {
  if (args.requestTimeoutMs != null) cfg.timeoutMs = args.requestTimeoutMs;
  const legacy = args.timeoutMs;
  const explicit = args.totalTimeoutMs;
  if (legacy != null && explicit != null && legacy !== explicit) {
    throw new AppError(ErrorCode.INVALID_PARAM, 'timeoutMs 与 totalTimeoutMs 同义，不能传不同值；单请求超时请用 requestTimeoutMs');
  }
  if (explicit != null || legacy != null) cfg.totalTimeoutMs = explicit ?? legacy;
}

/** @param {any} args @param {any} target sanitizeStart 产物 @returns {any} */
function baselineBody(args, target) {
  if (typeof args._requestRawBody === 'string' && args._requestRawBody.trim()) return args._requestRawBody;
  if (typeof args.body !== 'string' || !args.body.trim()) return undefined;
  if (target.jsonBody) return args.body;
  if (!Object.keys(target.bodyParams || {}).length) return args.body;
  return new URLSearchParams(target.bodyParams).toString();
}

/** @param {any} args @param {any} target sanitizeStart 产物 @returns {any} */
function baselineHeaders(args, target) {
  const headers = { ...(target.headerParams || {}) };
  const hasCookie = Object.keys(headers).some((key) => key.toLowerCase() === 'cookie');
  if (!hasCookie && Object.keys(target.cookieParams || {}).length) {
    headers.Cookie = Object.entries(target.cookieParams).map(([key, value]) => `${key}=${value}`).join('; ');
  }
  if (target.jsonBody && !Object.keys(headers).some((key) => key.toLowerCase() === 'content-type')) {
    headers['Content-Type'] = 'application/json';
  }
  // [D422] GraphQL 裸查询 body 未声明 Content-Type 时兜底（已声明则原样保留）
  if (target.graphqlBody && !Object.keys(headers).some((key) => key.toLowerCase() === 'content-type')) {
    headers['Content-Type'] = 'application/graphql';
  }
  if (!target.jsonBody && (typeof args.body === 'string' && args.body.trim() || args._requestBodyParams) && Object.keys(target.bodyParams || {}).length) {
    headers['Content-Type'] ||= 'application/x-www-form-urlencoded';
  }
  return headers;
}

/** 预检只发一次调用方声明的原始形态基线；不投放 payload，不启动爬虫。 */
export async function runMcpPreflight(args) {
  const target = sanitizeStart({ target: buildMcpTarget(args), config: { level: Number(args.level) || 1 } });
  try {
    const response = await httpClient.request({
      url: target.url, method: target.method, data: baselineBody(args, target),
      headers: baselineHeaders(args, target), auth: args._auth || undefined,
      timeoutMs: 8000, retry: 1,
    });
    return {
      reachable: true,
      baseline: { status: response?.status ?? null, bytes: String(response?.data ?? '').length },
      target,
    };
  } catch (error) {
    error.mcpPreflight = true;
    throw error;
  }
}
