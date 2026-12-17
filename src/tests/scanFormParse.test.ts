import { afterEach, describe, expect, it } from 'vitest';
import { renderHook } from '@testing-library/react';
import { parseScanFormInputs } from '../shared/scanFormParse';
import { useScanFormGuard, type ScanFormGuardInput } from '../hooks/useScanFormGuard';
import { getPendingLeave, resolvePendingLeave, runGuardedLeave } from '../shared/unsavedGuard';
import { DEFAULT_CONFIG, DEFAULT_SQLMAP_CONFIG } from '../shared/constants';

afterEach(() => {
  resolvePendingLeave(false);
});

/** 模拟点击导航：返回 true 表示被未保存守卫拦下进入待确认队列。 */
function isLeaveBlocked(): boolean {
  let ran = false;
  runGuardedLeave('leave?', () => { ran = true; });
  const blocked = getPendingLeave() !== null;
  resolvePendingLeave(false);
  if (!blocked) expect(ran).toBe(true);
  return blocked;
}

describe('scanFormParse 表单解析', () => {
  it('URL 为空返回 emptyUrl 错误键', () => {
    expect(parseScanFormInputs({ url: '   ', bodyText: '', cookieText: '', headerText: '' }))
      .toEqual({ errorKey: 'scan.errors.emptyUrl' });
  });

  it('非法 JSON 返回 invalidJson 错误键', () => {
    expect(parseScanFormInputs({ url: 'http://t/', bodyText: '{bad', cookieText: '', headerText: '' }))
      .toEqual({ errorKey: 'scan.errors.invalidJson' });
    expect(parseScanFormInputs({ url: 'http://t/', bodyText: '', cookieText: '{bad', headerText: '' }))
      .toEqual({ errorKey: 'scan.errors.invalidJson' });
    expect(parseScanFormInputs({ url: 'http://t/', bodyText: '', cookieText: '', headerText: '{bad' }))
      .toEqual({ errorKey: 'scan.errors.invalidJson' });
  });

  it('合法输入解析为参数对象，空文本视为空对象', () => {
    expect(parseScanFormInputs({
      url: 'http://t/', bodyText: '{"id":"1"}', cookieText: '', headerText: '{"X-Test":"1"}',
    })).toEqual({
      bodyParams: { id: '1' }, cookieParams: {}, headerParams: { 'X-Test': '1' },
    });
  });
});

describe('useScanFormGuard 未保存判定', () => {
  const base: ScanFormGuardInput = {
    status: 'pending', running: false, starting: false,
    url: '', bodyText: '', cookieText: '', headerText: '',
    activePreset: null, engine: 'builtin',
    config: { ...DEFAULT_CONFIG }, sqlmapConfig: { ...DEFAULT_SQLMAP_CONFIG },
  };

  it('空表单不拦截；填入 URL 后拦截；开扫后不拦截', () => {
    const { rerender, unmount } = renderHook(({ input }: { input: ScanFormGuardInput }) => useScanFormGuard(input), {
      initialProps: { input: base },
    });
    expect(isLeaveBlocked()).toBe(false);

    rerender({ input: { ...base, url: 'http://target.test/?id=1' } });
    expect(isLeaveBlocked()).toBe(true);

    rerender({ input: { ...base, url: 'http://target.test/?id=1', status: 'completed' } });
    expect(isLeaveBlocked()).toBe(false);
    unmount();
  });

  it('修改配置或选择预设同样视为未保存', () => {
    const modified: ScanFormGuardInput = { ...base, config: { ...DEFAULT_CONFIG, level: 4 } };
    const { rerender, unmount } = renderHook(({ input }: { input: ScanFormGuardInput }) => useScanFormGuard(input), {
      initialProps: { input: modified },
    });
    expect(isLeaveBlocked()).toBe(true);
    rerender({ input: { ...base, activePreset: 'quick' } });
    expect(isLeaveBlocked()).toBe(true);
    unmount();
  });
});
