// useEngineGate —— [DESKTOP-ROBUST] 桌面版引擎启动门禁状态（从 AppThemeProvider 拆出）
//
// 旧实现（D84）：App 挂载后调用 restartEngineAndApply()，无论成功失败都在 finally 里
// setEngineReady(true)——引擎启动失败时界面照常渲染，但 API base 仍是默认相对路径
// （http://tauri.localhost/api），用户看到的是能点但处处 404/Network Error 的界面，
// 且没有任何「引擎没起来」的可见提示（启动期 engine-exit 事件早于监听器注册，收不到）。
// 现在：失败时保持门禁关闭并暴露错误，由 EngineGate 渲染明确的失败提示 + 重试按钮。
import { useCallback, useEffect, useState } from 'react';
import { tauriBridge } from '../shared/tauriBridge';

export interface EngineGateState {
  /** 引擎实连信息已应用（或非 Tauri 环境）：可以渲染路由 */
  ready: boolean;
  /** null = 仍在连接；字符串（可为空串）= 启动失败，需展示错误 UI */
  error: string | null;
  /** 重新拉起引擎并再次等待就绪 */
  retry: () => void;
}

export function useEngineGate(): EngineGateState {
  const [ready, setReady] = useState(!tauriBridge.isTauri);
  const [error, setError] = useState<string | null>(null);
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    if (!tauriBridge.isTauri) return;
    let cancelled = false;
    setError(null);
    void tauriBridge.restartEngineAndApply()
      .then((info) => {
        if (cancelled) return;
        if (info) {
          setReady(true);
          setError(null);
          return;
        }
        // 启动失败：门禁保持关闭，把底层原因（若有）交给 UI 展示
        setError(tauriBridge.getEngineError() || '');
      })
      .catch((e: unknown) => {
        if (!cancelled) setError(e instanceof Error ? e.message : String(e ?? ''));
      });
    return () => { cancelled = true; };
  }, [attempt]);

  const retry = useCallback(() => {
    setError(null);
    setAttempt((n) => n + 1);
  }, []);

  return { ready, error, retry };
}

export default useEngineGate;
