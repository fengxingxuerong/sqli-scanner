import { act, render, screen } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import WaitingStatus from '../components/WaitingStatus';

afterEach(() => { vi.useRealTimers(); });

it.each([true, false])('shows delayed guidance and stops timer, startup=%s', startup => {
  vi.useFakeTimers({ toFake: ['performance', 'setInterval', 'clearInterval'] });
  const baseline = vi.getTimerCount();
  const view = render(<WaitingStatus startup={startup} />);
  expect(screen.getByRole('status').textContent).toBeTruthy();
  expect(screen.queryByRole('timer')).toBeNull();
  act(() => { vi.advanceTimersByTime(9000); });
  expect(screen.getByRole('timer').textContent).toContain('9');
  expect(view.container.querySelector('[aria-live]')?.textContent).toBe('');
  act(() => { vi.advanceTimersByTime(1000); });
  expect(view.container.querySelector('[aria-live]')?.textContent).toMatch(
    startup ? /retry|重试/i : /top bar|顶部导航/i
  );
  view.unmount();
  expect(vi.getTimerCount()).toBe(baseline);
});
