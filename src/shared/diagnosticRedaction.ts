// [D386] 诊断信息统一脱敏：日志、复制的诊断文本、导出的日志文件在离开页面前
// 全部经过这里，避免凭据/令牌/本机用户名随排障材料外泄。
// 服务端 logger.js 的 redact 是日志落盘侧的同口径规则；前端侧无法复用（两套运行时），
// 因此这里覆盖最常见的几类泄漏面，并由单测逐条锁定。

const RULES: Array<[RegExp, string]> = [
  // URL 内嵌凭据 https://user:pass@host
  [/(https?:\/\/)([^/@\s]+):([^/@\s]+)@/gi, '$1***:***@'],
  // 认证头（Authorization / Proxy-Authorization，含 Bearer/Basic 等 scheme）
  [/(authorization|proxy-authorization)\s*[:=]\s*((?:bearer|basic|digest|token|jwt|negotiate|apikey)\s+)?[^\s,;]+/gi, '$1=***'],
  // Cookie / Set-Cookie 整行
  [/(set-?cookie|cookie)\s*[:=]\s*[^\r\n]+/gi, '$1=***'],
  // JSON 键值形态（"token":"xxx"）
  [/("(?:[a-z0-9_-]*(?:password|passwd|pwd|secret|token|api[_-]?key|authorization|cookie|session(?:id)?))"\s*:\s*")[^"]*(")/gi, '$1***$2'],
  // 通用键值形态（password=xxx / api_key: xxx）
  [/((?:password|passwd|pwd|secret|token|api[_-]?key|apikey|private[_-]?key|access[_-]?key|client[_-]?secret|session(?:id)?)\s*[=:]\s*)[^\s&;,"]+/gi, '$1***'],
  // URL 查询参数里的凭据
  [/([?&](?:token|key|api_key|apikey|password|passwd|secret|session|sessionid|auth)=)[^&\s#"']+/gi, '$1***'],
  // 引擎一次性 token 行
  [/\bENGINE_TOKEN=\S+/gi, 'ENGINE_TOKEN=***'],
  // 引擎 API token 环境变量
  [/\b(SCAN_API_TOKEN(?:_FILE)?)\s*[=:]\s*[^\s;]+/gi, '$1=***'],
];

/**
 * 对任意文本做敏感信息脱敏（不截断；需要截断由调用方处理）。
 * 额外把 Windows/macOS/Linux 用户目录里的用户名替换为占位符，保留路径结构便于排障。
 */
export function redactDiagnosticText(input: unknown): string {
  let out = String(input ?? '');
  for (const [re, replacement] of RULES) out = out.replace(re, replacement);
  out = out.replace(/([A-Za-z]:\\Users\\)[^\\\s"'<>]+/gi, '$1<user>');
  out = out.replace(/(\/home\/)[^/\s"'<>]+/g, '$1<user>');
  return out;
}

/** 单行摘要脱敏 + 长度上限（用于页面上展示的简短错误原因）。 */
export function redactDiagnosticLine(input: unknown, maxLength = 240): string {
  const line = redactDiagnosticText(input).replace(/[\r\n]+/g, ' ').trim();
  if (line.length <= maxLength) return line;
  return `${line.slice(0, maxLength)}…`;
}
