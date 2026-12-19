// 无参数目标的自动注入面发现（D391）。
//
// 背景：桌面/网页共用同一套扫描向导。默认配置 level=1 / crawlDepth=0 / crawlForms=false，
// 用户只填一个根 URL（如 http://host/）时 TargetParser 解析出 0 个注入点，扫描立刻结束并
// 得到 inconclusive —— 这不是「目标没洞」，而是「根本没测」。本模块把「无显式参数 ⇒ 自动爬
// 首页链接 + 表单」写成纯函数，界面与 doStart 共用同一份判据，避免两处漂移。
//
// 边界：
//   · 只在自带引擎生效；sqlmap 高级模式有自己的参数通道，不改它的配置。
//   · 用户显式给出 query / body / cookie / header 参数、精确标记 `*`、`onlyPoint`、
//     `testParameter`，或已经开了任意发现开关（crawlDepth / crawlForms / paramMine /
//     crawlBrowser / testPath）时，一律不覆盖 —— 显式意图优先。
//   · 只做深度 1 的同域链接 + 首页表单发现（LinkCrawler 自带 20 页/层、50 页总量上限），
//     不自动开 paramMine / testPath / testHeaders / level 提升，避免请求量失控。
//   · 快速扫描预设刻意不爬；深度审计预设自己已开启 crawlDepth，本函数也不再叠加。

import type { EngineType, MethodType, ScanConfig } from './types';
import type { ScanPresetId } from './scanPresets';

export const BARE_TARGET_CRAWL_DEPTH = 1;

export interface BareTargetDiscoveryInput {
  url: string;
  method: MethodType;
  engine: EngineType;
  bodyParams: Record<string, string>;
  cookieParams: Record<string, string>;
  headerParams: Record<string, string>;
  config: ScanConfig;
  activePreset?: ScanPresetId | null;
  enabled?: boolean;
}

export interface BareTargetDiscoveryResult {
  config: ScanConfig;
  applied: boolean;
  reason:
    | 'discovered'
    | 'disabled'
    | 'sqlmap-engine'
    | 'quick-preset'
    | 'invalid-url'
    | 'explicit-point'
    | 'explicit-discovery';
}

function hasQueryParams(url: string): boolean | null {
  try {
    const parsed = new URL(url.trim());
    return parsed.searchParams.keys().next().done === false || parsed.pathname.includes('*');
  } catch {
    return null;
  }
}

function hasExplicitDiscovery(config: ScanConfig): boolean {
  const extended = config as ScanConfig & {
    onlyPoint?: unknown;
    testParameter?: unknown;
  };
  return (
    (config.crawlDepth ?? 0) > 0 ||
    config.crawlForms === true ||
    config.paramMine === true ||
    config.crawlBrowser === true ||
    config.testPath === true ||
    config.testHeaders === true ||
    config.testParamNames === true ||
    extended.onlyPoint != null ||
    extended.testParameter != null
  );
}

/**
 * 计算无参数目标实际使用的扫描配置。纯函数：不改入参，方便 UI 提示与启动链路共用。
 */
export function planBareTargetDiscovery(input: BareTargetDiscoveryInput): BareTargetDiscoveryResult {
  const keep = (reason: BareTargetDiscoveryResult['reason']): BareTargetDiscoveryResult => ({
    config: input.config,
    applied: false,
    reason,
  });

  if (input.enabled === false) return keep('disabled');
  if (input.engine !== 'builtin') return keep('sqlmap-engine');
  if (input.activePreset === 'quick') return keep('quick-preset');

  const query = hasQueryParams(input.url);
  if (query === null) return keep('invalid-url');

  const hasParams = query
    || Object.keys(input.bodyParams).length > 0
    || Object.keys(input.cookieParams).length > 0
    || Object.keys(input.headerParams).length > 0;
  if (hasParams) return keep('explicit-point');
  if (hasExplicitDiscovery(input.config)) return keep('explicit-discovery');

  return {
    config: {
      ...input.config,
      crawlDepth: BARE_TARGET_CRAWL_DEPTH,
      crawlForms: true,
    },
    applied: true,
    reason: 'discovered',
  };
}
