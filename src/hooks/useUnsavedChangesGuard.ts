// [D387] 未保存内容守卫 hook：dirty 时注册全局守卫并拦截关闭/刷新（beforeunload）。
import { useEffect } from 'react';
import { setUnsavedGuard } from '../shared/unsavedGuard';

export function useUnsavedChangesGuard(dirty: boolean): void {
  useEffect(() => {
    if (!dirty) return undefined;
    const release = setUnsavedGuard(() => true);
    const onBeforeUnload = (event: BeforeUnloadEvent) => {
      event.preventDefault();
      // 兼容旧 Chromium/WebView2：returnValue 需为真值才会弹原生离开确认
      event.returnValue = '';
    };
    window.addEventListener('beforeunload', onBeforeUnload);
    return () => {
      release();
      window.removeEventListener('beforeunload', onBeforeUnload);
    };
  }, [dirty]);
}

export default useUnsavedChangesGuard;
