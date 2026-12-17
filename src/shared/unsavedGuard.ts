// [D387] 应用内未保存内容守卫：表单页登记 dirty 判据，离开动作先进入应用内确认弹窗。
// 注意：不能依赖 window.confirm —— Tauri WebView2 实测会直接返回 true 而不弹框，
// 因此这里把「待确认动作」排入模块级队列，由全局 UnsavedGuardDialog 渲染确认后再执行。
// 纯模块不依赖 React，便于单测。

type DirtyCheck = () => boolean;

export interface PendingLeave {
  message: string;
  action: () => void;
}

let activeGuard: DirtyCheck | null = null;
let pendingLeave: PendingLeave | null = null;
const listeners = new Set<() => void>();

function emit(): void {
  for (const listener of listeners) listener();
}

/** 注册当前页面的未保存判据；返回解绑函数（组件卸载时调用）。 */
export function setUnsavedGuard(guard: DirtyCheck): () => void {
  activeGuard = guard;
  return () => {
    if (activeGuard === guard) activeGuard = null;
  };
}

function hasUnsavedChanges(): boolean {
  if (!activeGuard) return false;
  try {
    return activeGuard();
  } catch {
    return false;
  }
}

/**
 * 尝试执行一个会离开当前页面的动作：
 * - 无未保存内容：立即执行 action；
 * - 有未保存内容：暂存 action 并唤起全局确认弹窗，用户确认后才执行。
 */
export function runGuardedLeave(message: string, action: () => void): void {
  if (!hasUnsavedChanges()) {
    action();
    return;
  }
  pendingLeave = { message, action };
  emit();
}

export function getPendingLeave(): PendingLeave | null {
  return pendingLeave;
}

export function subscribeUnsavedGuard(listener: () => void): () => void {
  listeners.add(listener);
  return () => { listeners.delete(listener); };
}

/** 关闭确认弹窗；allow=true 时执行被暂存的离开动作。 */
export function resolvePendingLeave(allow: boolean): void {
  const current = pendingLeave;
  pendingLeave = null;
  emit();
  if (allow && current) current.action();
}
