// [D387] 单飞守卫：同一异步动作进行中时，重复调用直接返回，防止重复提交/重复弹窗。
import { useCallback, useRef } from 'react';

export function useSingleFlight() {
  const inFlightRef = useRef(false);
  const run = useCallback(async <T,>(task: () => Promise<T>): Promise<T | undefined> => {
    if (inFlightRef.current) return undefined;
    inFlightRef.current = true;
    try {
      return await task();
    } finally {
      inFlightRef.current = false;
    }
  }, []);
  return { run };
}

export default useSingleFlight;
