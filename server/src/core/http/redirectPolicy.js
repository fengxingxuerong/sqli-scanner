// ============================================================================
// redirectPolicy.js —— 重定向的**纯决策**逻辑（无 I/O、无 this、无状态）
//
// [大文件二期拆分 2026-09-20] 从 httpClient.js 的两条重定向跟随路径
// （_followRedirects / _followRedirectsH2）抽出其中**不含 I/O 的判定**。
//
// 为什么值得单独成模块：
//   · 这三条判定都是**安全语义**（凭据会不会泄露到第三方域、POST 会不会被重放成 GET），
//     但此前埋在两条各自 100+ 行的循环里，只能靠端到端测试间接覆盖；
//   · 抽成纯函数后可直接单测边界（同域 vs 跨域、端口变化、303 vs 301/302 vs 307/308）；
//   · 两条通道共用同一份判定 → 消除「H2 路径与 H1 路径行为漂移」这类历史隐患。
//
// 职责边界：只回答「这一跳该怎么发」，不负责「发出去」——DNS 钉死、SSRF 校验、
// 授权范围校验仍在调用方（它们需要 I/O 且顺序敏感）。
// ============================================================================

/** 跨主机/协议跳转时必须剥离的凭据头（防凭据泄露到第三方域）。统一小写，比对时对键名取小写。 */
export const CREDENTIAL_HEADERS = ['authorization', 'cookie', 'cookie2', 'proxy-authorization'];

/**
 * 判定 Authorization / Proxy-Authorization 是否不应继续转发。
 *
 * 按完整 origin 判定：protocol、hostname、显式/默认端口任一变化都剥离。
 * 端口代表不同应用/安全边界；同主机不同端口不能被当作同一个凭据接收方。
 * @param {string} fromUrl 当前 URL
 * @param {string} toUrl 跳转目标 URL
 * @returns {boolean} true=origin 变化（需剥离 Authorization）
 */
export function isCredentialOriginChange(fromUrl, toUrl) {
  const u1 = new URL(fromUrl);
  const u2 = new URL(toUrl);
  return u1.origin !== u2.origin;
}

/**
 * 判定 Cookie 是否不应继续转发。
 *
 * Cookie 的作用域由 domain/path 决定，不按端口隔离，因此这里沿用 hostname 或
 * protocol 变化的口径；但 Authorization 必须额外使用 isCredentialOriginChange。
 * @param {string} fromUrl 当前 URL
 * @param {string} toUrl 跳转目标 URL
 * @returns {boolean} true=跨主机或协议（需剥离 Cookie）
 */
export function isCrossOriginRedirect(fromUrl, toUrl) {
  const u1 = new URL(fromUrl);
  const u2 = new URL(toUrl);
  return u1.hostname !== u2.hostname || u1.protocol !== u2.protocol;
}

/**
 * 计算重定向后应当使用的方法。
 *
 * 与浏览器一致（RFC 7231 §6.4 的工程实践）：
 *   · 303 See Other → 无条件降级为 GET（语义就是「去 GET 那个资源」）；
 *   · 301/302 且原方法非 GET/HEAD → 也降级为 GET —— 这两个状态码在历史实现中
 *     被广泛用于 POST 后跳转（PRG 模式），若原样重放 POST 会造成：
 *     ① 重复提交（表单被提交两次）；② 请求体透传到意料外的端点。
 *   · 307/308 → **保持不变**（这两个码的语义就是「原样重发」，含方法与 body）。
 * @param {number} status 重定向响应状态码
 * @param {string} [originalMethod] 原请求方法（缺省 GET）
 * @returns {string} 本跳应使用的方法（大写）
 */
export function resolveRedirectMethod(status, originalMethod) {
  const method = String(originalMethod || 'GET').toUpperCase();
  if (status === 303) return 'GET';
  if ((status === 301 || status === 302) && method !== 'GET' && method !== 'HEAD') return 'GET';
  return method;
}

/**
 * 依据本跳的 origin 策略，产出实际使用的请求头。
 *
 * Authorization / Proxy-Authorization 在完整 origin（含端口）变化时剥离；
 * Cookie / Cookie2 仍只在主机或协议变化时剥离。无需剥离时返回原对象，
 * 需要剥离时才克隆，且不修改最初传入的 headers。
 *
 * @param {object} headers 当前生效的请求头
 * @param {object} originalHeaders 最初传入的请求头（用**引用相等**判断是否已克隆过）
 * @param {{crossOrigin: boolean, credentialOriginChange?: boolean}|boolean} policy
 *   本跳策略；boolean 兼容旧调用，true 表示剥离全部凭据头。
 * @returns {object} 本跳应使用的请求头（可能是同一引用，也可能是克隆副本）
 */
export function applyRedirectHeaders(headers, originalHeaders, policy) {
  const p = typeof policy === 'boolean'
    ? { crossOrigin: policy, credentialOriginChange: policy }
    : (policy || {});
  const removeAll = p.crossOrigin === true;
  const removeAuth = removeAll || p.credentialOriginChange === true;
  if (!removeAuth && !removeAll) return headers;
  const next = headers === originalHeaders ? { ...headers } : headers;
  for (const k of Object.keys(next)) {
    const lower = k.toLowerCase();
    if (removeAll && CREDENTIAL_HEADERS.includes(lower)) delete next[k];
    else if (!removeAll && removeAuth && (lower === 'authorization' || lower === 'proxy-authorization')) delete next[k];
  }
  return next;
}
