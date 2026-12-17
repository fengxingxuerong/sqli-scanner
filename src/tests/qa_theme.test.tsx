// QA 独立验证（严过关）：F-18 暗色主题。
// 通过真实渲染 <App/>（含 AppThemeProvider + TopBar 三态切换）验证：
//  - localStorage['sqli_theme'] 缺失时回退默认 light 并持久化
//  - 写入后能读回（dark 被选中），点击可切回 light（写回）
//  - system 模式调用 matchMedia 且跟随系统暗色
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { render, screen, fireEvent, act } from '@testing-library/react';
import App from '../App';

// jsdom 无 matchMedia，提供可控桩
function mockMatchMedia(matches: boolean) {
  const mql = {
    matches,
    media: '(prefers-color-scheme: dark)',
    onchange: null,
    addEventListener: () => {},
    removeEventListener: () => {},
    addListener: () => {},
    removeListener: () => {},
    dispatchEvent: () => true,
  };
  const spy = vi.fn((query: string) => ({ ...mql, media: query, matches: query === '(prefers-color-scheme: dark)' && matches }));
  vi.stubGlobal('matchMedia', spy);
  return spy;
}

beforeEach(() => {
  localStorage.clear();
  // 已接受过首启免责声明（S19）：主题测试关注主题逻辑，应用需正常进入
  localStorage.setItem('sqli_disclaimer', '1');
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('F-18 暗色主题', () => {
  it('缺失 sqli_theme 时回退默认 dark 并持久化到 localStorage（D80 起默认暗色）', () => {
    mockMatchMedia(false);
    render(<App />);
    // 挂载后持久化默认 dark
    expect(localStorage.getItem('sqli_theme')).toBe('dark');
    // 暗色按钮被选中
    expect(screen.getByRole('button', { name: 'Dark theme' }).getAttribute('aria-pressed')).toBe('true');
    // 暗色 background.default=#0a0e16 → rgb(10, 14, 22)（MUI emotion 全局样式的 body 计算样式）
    expect(getComputedStyle(document.body).backgroundColor).toBe('rgb(10, 14, 22)');
  });

  it('写入 dark 后能读回，点击可切回 light（写回 localStorage）', () => {
    localStorage.setItem('sqli_theme', 'dark');
    mockMatchMedia(false);
    render(<App />);
    // 读回：dark 按钮被选中
    expect(screen.getByRole('button', { name: 'Dark theme' }).getAttribute('aria-pressed')).toBe('true');
    // [audit-FIX 2026-09-13] 暗色主题应用到站点：改用 body 计算样式断言（MUI v6 emotion
    // 在 jsdom 下 style 标签内容为空，head.innerHTML 无色值可查；getComputedStyle 可靠）。
    // 暗色 background.default=#0a0e16 → rgb(10, 14, 22)。
    expect(getComputedStyle(document.body).backgroundColor).toBe('rgb(10, 14, 22)');
    // 点击浅色 → 切回 light 并写回
    act(() => {
      fireEvent.click(screen.getByRole('button', { name: 'Light theme' }));
    });
    expect(localStorage.getItem('sqli_theme')).toBe('light');
    expect(screen.getByRole('button', { name: 'Light theme' }).getAttribute('aria-pressed')).toBe('true');
  });

  it('system 模式调用 matchMedia 且跟随系统暗色', () => {
    localStorage.setItem('sqli_theme', 'system');
    const spy = mockMatchMedia(true); // 模拟系统为暗色
    render(<App />);
    // system 模式确实查询了系统配色
    expect(spy).toHaveBeenCalledWith('(prefers-color-scheme: dark)');
    expect(screen.getByRole('button', { name: 'System theme' }).getAttribute('aria-pressed')).toBe('true');
    // 系统暗色 → 实际渲染暗色主题（[audit-FIX] body 计算样式断言，同上）
    expect(getComputedStyle(document.body).backgroundColor).toBe('rgb(10, 14, 22)');
  });
});

it('supports legacy media listeners and releases them on unmount', () => {
  localStorage.setItem('sqli_theme', 'system');
  const mq = { matches: true, addListener: vi.fn(), removeListener: vi.fn() };
  vi.stubGlobal('matchMedia', () => mq);
  const view = render(<App />);
  expect(document.documentElement.dataset.theme).toBe('dark');
  mq.matches = false;
  act(() => mq.addListener.mock.calls[0][0]());
  expect(document.documentElement.dataset.theme).toBe('light');
  view.unmount();
  expect(mq.removeListener).toHaveBeenCalledWith(mq.addListener.mock.calls[0][0]);
});
