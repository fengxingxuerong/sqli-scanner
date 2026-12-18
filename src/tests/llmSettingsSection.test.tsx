import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import LlmSettingsSection from '../components/LlmSettingsSection';

const { getMock, saveMock } = vi.hoisted(() => ({ getMock: vi.fn(), saveMock: vi.fn() }));

vi.mock('../shared/apiClient', () => ({
  apiClient: { llmSettings: { get: getMock, save: saveMock } },
}));

const LOADED = {
  apiBase: 'https://gw.example.com/v1/chat/completions',
  hasKey: true,
  keyMasked: '****1234',
  models: { analyst: 'gw-a', writer: 'gw-w', reviewer: 'gw-r' },
  enabled: true,
};

beforeEach(() => {
  vi.clearAllMocks();
  getMock.mockResolvedValue(LOADED);
  saveMock.mockResolvedValue(LOADED);
});

describe('LlmSettingsSection（扫描页高级设置里的 LLM API）', () => {
  it('加载后回显地址/模型，Key 只显示掩码；保存时带上新 Key', async () => {
    render(<LlmSettingsSection />);
    const baseInput = await screen.findByDisplayValue(LOADED.apiBase);
    expect(baseInput).toBeInTheDocument();
    expect(screen.getByDisplayValue('gw-a')).toBeInTheDocument();
    expect(screen.getByDisplayValue('gw-w')).toBeInTheDocument();
    expect(screen.getByDisplayValue('gw-r')).toBeInTheDocument();
    expect(screen.queryByDisplayValue('sk-new-key')).toBeNull();

    const keyInput = screen.getByLabelText(/API Key/);
    expect(keyInput).toHaveAttribute('placeholder', expect.stringContaining('****1234'));
    fireEvent.change(keyInput, { target: { value: 'sk-new-key' } });
    fireEvent.click(screen.getByRole('button', { name: '保存 LLM 设置' }));

    await waitFor(() => expect(saveMock).toHaveBeenCalledTimes(1));
    expect(saveMock).toHaveBeenCalledWith({
      apiBase: LOADED.apiBase,
      models: LOADED.models,
      apiKey: 'sk-new-key',
    });
  });

  it('清除已保存的 Key：调用 save 并传 clearKey', async () => {
    saveMock.mockResolvedValue({ ...LOADED, hasKey: false, keyMasked: '', enabled: false });
    render(<LlmSettingsSection />);
    await screen.findByDisplayValue(LOADED.apiBase);
    fireEvent.click(screen.getByRole('button', { name: '清除已保存的 Key' }));
    await waitFor(() => expect(saveMock).toHaveBeenCalledWith({
      apiBase: LOADED.apiBase,
      models: LOADED.models,
      clearKey: true,
    }));
  });

  it('读取失败时显示错误信息', async () => {
    getMock.mockRejectedValue(new Error('boom'));
    render(<LlmSettingsSection />);
    expect(await screen.findByText('boom')).toBeInTheDocument();
  });
});