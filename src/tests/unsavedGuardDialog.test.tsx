import { afterEach, describe, expect, it } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import UnsavedGuardDialog from '../components/UnsavedGuardDialog';
import { resolvePendingLeave, runGuardedLeave, setUnsavedGuard } from '../shared/unsavedGuard';

afterEach(() => {
  resolvePendingLeave(false);
});

describe('UnsavedGuardDialog 未保存离开确认框', () => {
  it('有未保存内容时弹出应用内确认框：取消不执行动作，确认后才离开', async () => {
    const release = setUnsavedGuard(() => true);
    let left = 0;
    render(<UnsavedGuardDialog />);
    expect(screen.queryByRole('dialog')).toBeNull();

    runGuardedLeave('当前页面有未保存的内容，离开后将丢失。确定要离开吗？', () => { left += 1; });
    expect(await screen.findByRole('dialog')).toBeTruthy();
    expect(screen.getByText('未保存的内容')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: '取消' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(left).toBe(0);

    runGuardedLeave('当前页面有未保存的内容，离开后将丢失。确定要离开吗？', () => { left += 1; });
    fireEvent.click(await screen.findByRole('button', { name: '离开页面' }));
    expect(left).toBe(1);
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    release();
  });
});
