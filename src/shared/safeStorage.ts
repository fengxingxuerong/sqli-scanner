// safeStorage —— localStorage 的安全读写封装。
// 背景：桌面壳（WebView2）在少数场景下访问 localStorage 会抛异常（存储被策略禁用、
// 配置目录权限异常、磁盘满等）。旧代码在 App 初始化 / i18n 模块加载 / 主题切换处直接
// 调用 localStorage.getItem/setItem：一旦抛错发生在 React 渲染之前或 App 组件体里，
// ErrorBoundary 来不及接管，用户看到的是纯白屏且没有任何线索。
// 这里统一吞掉存储异常（降级为「本次会话不持久化」），业务逻辑照常运行。
export function storageGet(key: string): string | null {
  try {
    return typeof window !== 'undefined' ? window.localStorage.getItem(key) : null;
  } catch {
    return null;
  }
}

export function storageSet(key: string, value: string): void {
  try {
    if (typeof window !== 'undefined') window.localStorage.setItem(key, value);
  } catch {
    /* 存储不可用：仅本次会话生效，不影响功能 */
  }
}

export function storageRemove(key: string): void {
  try {
    if (typeof window !== 'undefined') window.localStorage.removeItem(key);
  } catch {
    /* 存储不可用：忽略 */
  }
}
