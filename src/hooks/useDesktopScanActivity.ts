// [D416] 桌面壳托盘联动：把「是否有扫描在跑」同步给 Rust。
// 关窗最小化到托盘后扫描照常进行；从托盘退出时，壳据此弹确认框避免误杀长扫描。
import { useEffect } from 'react';
import { tauriBridge } from '../shared/tauriBridge';
import { useScanStore } from '../store/scanStore';

export function useDesktopScanActivity(): void {
  useEffect(() => {
    if (!tauriBridge.isTauri) return;
    let last: string | null = null;
    const sync = (status: string) => {
      if (status === last) return;
      last = status;
      void tauriBridge.setScanActive(status === 'running' || status === 'paused');
    };
    sync(useScanStore.getState().status);
    return useScanStore.subscribe((s) => sync(s.status));
  }, []);
}

export default useDesktopScanActivity;