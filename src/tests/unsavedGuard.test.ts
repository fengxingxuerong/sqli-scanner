import { afterEach, describe, expect, it, vi } from 'vitest';
import { renderHook } from '@testing-library/react';
import {
  getPendingLeave, resolvePendingLeave, runGuardedLeave, setUnsavedGuard, subscribeUnsavedGuard,
} from '../shared/unsavedGuard';
import { useUnsavedChangesGuard } from '../hooks/useUnsavedChangesGuard';

afterEach(() => {
  resolvePendingLeave(false);
  vi.restoreAllMocks();
});

describe('unsavedGuard 未保存内容守卫', () => {
  it('未注册守卫时直接执行离开动作，不入队', () => {
    let ran = 0;
    runGuardedLeave('leave?', () => { ran += 1; });
    expect(ran).toBe(1);
    expect(getPendingLeave()).toBeNull();
  });

  it('有未保存内容时进入待确认队列：取消不执行，确认后才执行', () => {
    const release = setUnsavedGuard(() => true);
    let ran = 0;
    runGuardedLeave('有未保存内容', () => { ran += 1; });
    expect(ran).toBe(0);
    expect(getPendingLeave()?.message).toBe('有未保存内容');
    resolvePendingLeave(false);
    expect(ran).toBe(0);
    expect(getPendingLeave()).toBeNull();

    runGuardedLeave('有未保存内容', () => { ran += 1; });
    resolvePendingLeave(true);
    expect(ran).toBe(1);
    expect(getPendingLeave()).toBeNull();
    release();
  });

  it('守卫判据抛错时按无未保存处理，不永久拦截导航', () => {
    const release = setUnsavedGuard(() => { throw new Error('boom'); });
    let ran = 0;
    runGuardedLeave('x', () => { ran += 1; });
    expect(ran).toBe(1);
    release();
  });

  it('解绑旧守卫不影响新守卫（后注册者生效）', () => {
    const releaseA = setUnsavedGuard(() => true);
    const releaseB = setUnsavedGuard(() => false);
    releaseA();
    let ran = 0;
    runGuardedLeave('x', () => { ran += 1; });
    expect(ran).toBe(1);
    releaseB();
  });

  it('订阅者在入队与确认时收到通知', () => {
    const listener = vi.fn();
    const unsubscribe = subscribeUnsavedGuard(listener);
    const release = setUnsavedGuard(() => true);
    runGuardedLeave('x', () => {});
    expect(listener).toHaveBeenCalledTimes(1);
    resolvePendingLeave(false);
    expect(listener).toHaveBeenCalledTimes(2);
    unsubscribe();
    runGuardedLeave('y', () => {});
    expect(listener).toHaveBeenCalledTimes(2);
    resolvePendingLeave(false);
    release();
  });

  it('useUnsavedChangesGuard：dirty 时登记站内守卫并拦截 beforeunload，dirty=false 时解除', () => {
    const { rerender, unmount } = renderHook(({ dirty }: { dirty: boolean }) => useUnsavedChangesGuard(dirty), {
      initialProps: { dirty: false },
    });
    let ran = 0;
    runGuardedLeave('x', () => { ran += 1; });
    expect(ran).toBe(1);

    rerender({ dirty: true });
    const event = new Event('beforeunload', { cancelable: true });
    window.dispatchEvent(event);
    expect(event.defaultPrevented).toBe(true);
    runGuardedLeave('unsaved', () => { ran += 1; });
    expect(ran).toBe(1);
    expect(getPendingLeave()?.message).toBe('unsaved');
    resolvePendingLeave(false);

    rerender({ dirty: false });
    const event2 = new Event('beforeunload', { cancelable: true });
    window.dispatchEvent(event2);
    expect(event2.defaultPrevented).toBe(false);
    runGuardedLeave('x', () => { ran += 1; });
    expect(ran).toBe(2);
    unmount();
  });
});
