/** Never echo a whole diagnostic containing credentials or local paths. */
export function displayDiagnostic(value: unknown, fallback: string): string {
  if (typeof value !== 'string' || !value.trim() || value.length > 512) return fallback;
  if (/authorization|cookie|bearer|token|password|passwd|secret|api[-_ ]?key|密码|密钥|令牌|:\/\/|[a-z]:[\\/]|[\r\n]/i.test(value)) {
    return fallback;
  }
  return value.trim();
}
