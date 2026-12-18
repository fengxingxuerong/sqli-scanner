// useScanStartRequest —— 扫描启动请求（D391）。
//
// 从 ScanPage 拆出：原页面函数体已超过复杂度基线（155 行），而启动链路自身包含
// 引擎就绪检查、无参数自动发现配置、错误归因与单飞守卫，是独立的职责簇。
import { useCallback, useState } from 'react';
import { ApiError } from '../shared/apiClient';
import { tauriBridge } from '../shared/tauriBridge';
import { planBareTargetDiscovery } from '../shared/scanAutoDiscovery';
import { DEFAULT_CONFIG } from '../shared/constants';
import { ErrorCode } from '../shared/types';
import type { EngineType, MethodType, ScanConfig, ScanStatus, SqlmapConfig } from '../shared/types';
import type { ScanPresetId } from '../shared/scanPresets';
import { useSingleFlight } from './useSingleFlight';

type Translate = (key: string) => string;

// [D402] 目标 URL 非法时补一句可操作提示：服务端只回「目标 URL 格式非法」，
// 用户不知道该改成什么样（真机实测：填 abc 直接报错，没有任何下一步指引）。
function withUrlFormatHint(message: string, t: Translate): string {
  return /URL/i.test(message) ? `${message}（${t('scan.errors.urlFormatHint')}）` : message;
}

function resolveStartError(e: unknown, t: Translate): string {
  if (e instanceof ApiError) {
    if (e.code === ErrorCode.ENGINE_BUSY) return t('scan.errors.engineBusy');
    if (e.code === ErrorCode.RATE_LIMITED) return t('scan.errors.rateLimited');
    const message = e.message || t('scan.errors.startFailed');
    return e.code === ErrorCode.INVALID_PARAM ? withUrlFormatHint(message, t) : message;
  }
  if (e instanceof Error) return e.message || t('scan.errors.startFailed');
  return t('scan.errors.startFailed');
}

interface StartRequestParams {
  engine: EngineType;
  url: string;
  method: MethodType;
  config: ScanConfig;
  sqlmapConfig: SqlmapConfig;
  activePreset: ScanPresetId | null;
  autoDiscover: boolean;
  setStatus: (status: ScanStatus) => void;
  setError: (message: string) => void;
  startScan: (payload: {
    engine: EngineType;
    url: string;
    method: MethodType;
    bodyParams?: Record<string, string>;
    cookieParams?: Record<string, string>;
    headerParams?: Record<string, string>;
    config: ScanConfig;
    sqlmapConfig?: SqlmapConfig;
  }) => Promise<string>;
  t: Translate;
}

export function useScanStartRequest(p: StartRequestParams) {
  const [starting, setStarting] = useState(false);
  const { run: runSingleFlight } = useSingleFlight();
  // 依赖逐项列出而非 [p]：props 对象每次渲染都是新引用，用 [p] 会让 ScanWizard 的 memo
  // 永远失效（H3 性能纪律）。
  const {
    engine, url, method, config, sqlmapConfig, activePreset, autoDiscover,
    setStatus, setError, startScan, t,
  } = p;

  const doStart = useCallback(async (
    bp: Record<string, string>, cp: Record<string, string>, hp: Record<string, string>
  ) => {
    await runSingleFlight(async () => {
      setStarting(true);
      try {
        // 无参数目标：启动链路与 UI 提示共用同一纯函数，避免两处判据漂移。
        const discovery = planBareTargetDiscovery({
          url, method, engine,
          bodyParams: bp, cookieParams: cp, headerParams: hp,
          config, activePreset, enabled: autoDiscover,
        });
        // 不能只 invoke start_engine：它会 kill 旧引擎再拉新的（端口/token 都变），
        // 必须用重启后重取的实连信息，否则后续请求全带旧 token（401 → Network Error）。
        await tauriBridge.ensureEngineReady(t('common.engineUnavailable'));
        await startScan({
          engine, url: url.trim(), method,
          bodyParams: bp, cookieParams: cp, headerParams: hp,
          config: {
            ...discovery.config,
            techniques: discovery.config.techniques ?? DEFAULT_CONFIG.techniques,
          },
          sqlmapConfig,
        });
      } catch (e: unknown) {
        setError(resolveStartError(e, t));
        setStatus('error');
      } finally {
        setStarting(false);
      }
    });
  }, [
    engine, url, method, config, sqlmapConfig, activePreset, autoDiscover,
    setStatus, setError, startScan, t, runSingleFlight,
  ]);

  return { starting, doStart };
}

export default useScanStartRequest;
