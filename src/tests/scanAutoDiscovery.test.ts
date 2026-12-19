import { describe, expect, it } from 'vitest';
import { DEFAULT_CONFIG } from '../shared/constants';
import {
  BARE_TARGET_CRAWL_DEPTH,
  planBareTargetDiscovery,
  type BareTargetDiscoveryInput,
} from '../shared/scanAutoDiscovery';

function base(over: Partial<BareTargetDiscoveryInput> = {}): BareTargetDiscoveryInput {
  return {
    url: 'http://127.0.0.1:8140/',
    method: 'GET',
    engine: 'builtin',
    bodyParams: {},
    cookieParams: {},
    headerParams: {},
    config: { ...DEFAULT_CONFIG },
    activePreset: null,
    enabled: true,
    ...over,
  };
}

describe('planBareTargetDiscovery 无参数目标自动发现', () => {
  it('根 URL 无参数：开启深度 1 链接 + 首页表单发现，且不修改入参', () => {
    const input = base();
    const before = JSON.stringify(input.config);
    const result = planBareTargetDiscovery(input);
    expect(result.applied).toBe(true);
    expect(result.reason).toBe('discovered');
    expect(result.config.crawlDepth).toBe(BARE_TARGET_CRAWL_DEPTH);
    expect(result.config.crawlForms).toBe(true);
    expect(JSON.stringify(input.config)).toBe(before);
  });

  it('URL 带 query：不覆盖用户显式点位', () => {
    const result = planBareTargetDiscovery(base({ url: 'http://t/?id=1' }));
    expect(result.applied).toBe(false);
    expect(result.reason).toBe('explicit-point');
    expect(result.config).toEqual(DEFAULT_CONFIG);
  });

  it('URL path 带 * 精确标记：不覆盖', () => {
    const result = planBareTargetDiscovery(base({ url: 'http://t/api/item/1*/detail' }));
    expect(result.applied).toBe(false);
    expect(result.reason).toBe('explicit-point');
  });

  it('body / cookie / header 任一有参数：不覆盖', () => {
    for (const key of ['bodyParams', 'cookieParams', 'headerParams'] as const) {
      const result = planBareTargetDiscovery(base({ [key]: { id: '1' } }));
      expect(result.applied, key).toBe(false);
      expect(result.reason, key).toBe('explicit-point');
    }
  });

  it('用户已开任意发现开关：不叠加、不覆盖', () => {
    const cases = [
      { crawlDepth: 2 },
      { crawlForms: true },
      { paramMine: true },
      { crawlBrowser: true },
      { testPath: true },
      { testHeaders: true },
      { testParamNames: true },
    ];
    for (const patch of cases) {
      const result = planBareTargetDiscovery(base({ config: { ...DEFAULT_CONFIG, ...patch } }));
      expect(result.applied, JSON.stringify(patch)).toBe(false);
      expect(result.reason, JSON.stringify(patch)).toBe('explicit-discovery');
      expect(result.config).toEqual({ ...DEFAULT_CONFIG, ...patch });
    }
  });

  it('快速扫描预设 / sqlmap 引擎 / 关闭开关 / 非法 URL 都不生效', () => {
    expect(planBareTargetDiscovery(base({ activePreset: 'quick' })).reason).toBe('quick-preset');
    expect(planBareTargetDiscovery(base({ engine: 'sqlmap' })).reason).toBe('sqlmap-engine');
    expect(planBareTargetDiscovery(base({ enabled: false })).reason).toBe('disabled');
    expect(planBareTargetDiscovery(base({ url: 'not a url' })).reason).toBe('invalid-url');
  });

  it('深度审计预设自带 crawlDepth：不重复叠加', () => {
    const config = { ...DEFAULT_CONFIG, crawlDepth: 2, crawlForms: true };
    const result = planBareTargetDiscovery(base({ config, activePreset: 'deep' }));
    expect(result.applied).toBe(false);
    expect(result.reason).toBe('explicit-discovery');
  });
});
