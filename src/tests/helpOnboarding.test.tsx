import { beforeEach, afterEach, describe, expect, it, vi } from 'vitest';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import HelpCenter from '../components/HelpCenter';
import OnboardingTour from '../components/OnboardingTour';
import i18n from '../i18n';

vi.mock('../shared/tauriBridge', () => ({
  tauriBridge: { isTauri: true },
}));

beforeEach(async () => {
  localStorage.clear();
  await i18n.changeLanguage('zh');
});

afterEach(() => {
  vi.useRealTimers();
});

describe('帮助中心与新手引导', () => {
  it('三个页签可切换，术语可搜索，回看与关闭入口可用', () => {
    const onClose = vi.fn();
    const onReplay = vi.fn();
    window.addEventListener('sqli:onboarding:replay', onReplay);
    render(<HelpCenter open onClose={onClose} />);

    expect(screen.getByRole('dialog', { name: '帮助中心' })).toBeTruthy();
    expect(screen.getByText('① 取得授权')).toBeTruthy();

    fireEvent.click(screen.getByRole('tab', { name: '术语表' }));
    const search = screen.getByPlaceholderText('术语表');
    fireEvent.change(search, { target: { value: 'SQL' } });
    expect(screen.getByText('SQL 注入')).toBeTruthy();
    expect(screen.queryByText('OOB 带外注入')).toBeNull();
    fireEvent.change(search, { target: { value: '__no_such_term__' } });
    expect(screen.getByText('—')).toBeTruthy();

    fireEvent.click(screen.getByRole('tab', { name: '结果判读' }));
    expect(screen.getByText('退出码（CI 门禁用）')).toBeTruthy();
    expect(screen.getByText('扫描结论（verdict）怎么读')).toBeTruthy();
    expect(screen.getByText(/「未检出」≠「没有洞」/)).toBeTruthy();

    fireEvent.click(screen.getByRole('tab', { name: '快速上手' }));
    fireEvent.click(screen.getByRole('button', { name: '重新查看新手引导' }));
    expect(onReplay).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByRole('button', { name: '关闭帮助' }));
    expect(onClose).toHaveBeenCalledTimes(1);
    window.removeEventListener('sqli:onboarding:replay', onReplay);
  });

  it('桌面端首次进入延迟显示引导，跳过后写入完成状态', async () => {
    render(<OnboardingTour />);
    expect(screen.queryByText('欢迎使用 SQL 注入检测工具')).toBeNull();

    expect(await screen.findByText('欢迎使用 SQL 注入检测工具', {}, { timeout: 3000 })).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: '跳过' }));
    expect(localStorage.getItem('sqli_onboarded')).toBe('1');
    await waitFor(() => expect(screen.queryByText('欢迎使用 SQL 注入检测工具')).toBeNull());
  });

  it('主动回看可前后切换四步，完成后不再显示且保存状态', async () => {
    render(<OnboardingTour />);
    act(() => window.dispatchEvent(new CustomEvent('sqli:onboarding:replay')));
    expect(screen.getByRole('heading', { name: '只测已授权目标' })).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: '下一步' }));
    expect(screen.getByRole('heading', { name: '粘贴目标地址' })).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: '上一步' }));
    expect(screen.getByRole('heading', { name: '只测已授权目标' })).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: '下一步' }));
    fireEvent.click(screen.getByRole('button', { name: '下一步' }));
    fireEvent.click(screen.getByRole('button', { name: '下一步' }));
    expect(screen.getByRole('heading', { name: '读懂检测报告' })).toBeTruthy();
    expect(screen.getByText('第 4 / 4 步')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: '开始使用' }));
    expect(localStorage.getItem('sqli_onboarded')).toBe('1');
    await waitFor(() => expect(screen.queryByText('欢迎使用 SQL 注入检测工具')).toBeNull());
  });
});
