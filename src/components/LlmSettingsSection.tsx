// LlmSettingsSection —— [D395] 扫描页「高级设置」里的 LLM API 配置
// 配置 OpenAI 兼容的 LLM 网关（地址 / Key / 三角色模型），保存即写入服务端设置文件并热重载 AI 报告。
// Key 只存本机、服务端只回掩码；输入框留空表示保持不变。
import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Alert, Box, Button, Chip, CircularProgress, Stack, TextField, Typography } from '@mui/material';
import { apiClient } from '../shared/apiClient';
import type { LlmSettingsPublic } from '../shared/apiClient';

type Models = LlmSettingsPublic['models'];
type Notice = { severity: 'success' | 'error'; text: string } | null;
const EMPTY_MODELS: Models = { analyst: '', writer: '', reviewer: '' };
const errorText = (e: unknown) => (e instanceof Error ? e.message : String(e));

function useLlmSettings() {
  const [apiBase, setApiBase] = useState('');
  const [apiKey, setApiKey] = useState('');
  const [models, setModels] = useState<Models>(EMPTY_MODELS);
  const [hasKey, setHasKey] = useState(false);
  const [keyMasked, setKeyMasked] = useState('');
  const [enabled, setEnabled] = useState(false);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [notice, setNotice] = useState<Notice>(null);

  const applyLoaded = (d: LlmSettingsPublic) => {
    setApiBase(d.apiBase || '');
    setModels(d.models || EMPTY_MODELS);
    setHasKey(Boolean(d.hasKey));
    setKeyMasked(d.keyMasked || '');
    setEnabled(Boolean(d.enabled));
  };

  useEffect(() => {
    let alive = true;
    // 测试/精简环境可能只 mock 部分 apiClient 方法，缺少 llmSettings 时静默跳过，不阻断扫描页渲染
    if (!apiClient.llmSettings?.get) { setLoading(false); return; }
    apiClient.llmSettings.get()
      .then((d) => { if (alive) applyLoaded(d); })
      .catch((e: unknown) => {
        if (alive) setNotice({ severity: 'error', text: errorText(e) });
      })
      .finally(() => { if (alive) setLoading(false); });
    return () => { alive = false; };
  }, []);

  const persist = async (payload: { apiBase: string; models: Models; apiKey?: string; clearKey?: boolean }) => {
    setSaving(true);
    setNotice(null);
    try {
      if (!apiClient.llmSettings?.save) throw new Error('LLM settings API unavailable');
      applyLoaded(await apiClient.llmSettings.save(payload));
      setApiKey('');
      setNotice({ severity: 'success', text: 'saved' });
    } catch (e: unknown) {
      setNotice({ severity: 'error', text: errorText(e) });
    } finally {
      setSaving(false);
    }
  };

  const save = () => persist({
    apiBase: apiBase.trim(),
    models,
    ...(apiKey.trim() ? { apiKey: apiKey.trim() } : {}),
  });
  const clearKey = () => persist({ apiBase: apiBase.trim(), models, clearKey: true });
  const setModel = (role: keyof Models, value: string) => setModels((m) => ({ ...m, [role]: value }));

  return {
    apiBase, setApiBase, apiKey, setApiKey, models, setModel,
    hasKey, keyMasked, enabled, loading, saving, notice, save, clearKey,
  };
}

function ModelFields({ models, onChange }: { models: Models; onChange: (role: keyof Models, value: string) => void }) {
  const { t } = useTranslation();
  return (
    <Box className="grid grid-cols-1 md:grid-cols-3 gap-2">
      <TextField size="small" label={t('scanConfig.llmModelAnalyst')} value={models.analyst}
        onChange={(e) => onChange('analyst', e.target.value)} />
      <TextField size="small" label={t('scanConfig.llmModelWriter')} value={models.writer}
        onChange={(e) => onChange('writer', e.target.value)} />
      <TextField size="small" label={t('scanConfig.llmModelReviewer')} value={models.reviewer}
        onChange={(e) => onChange('reviewer', e.target.value)} />
    </Box>
  );
}

export default function LlmSettingsSection() {
  const { t } = useTranslation();
  const s = useLlmSettings();
  return (
    <Box>
      <Stack direction="row" spacing={1} sx={{ alignItems: 'center', flexWrap: 'wrap' }}>
        <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>{t('scanConfig.llmTitle')}</Typography>
        <Chip size="small" variant="outlined" color={s.enabled ? 'success' : 'default'}
          label={s.enabled ? t('scanConfig.llmStatusOn') : t('scanConfig.llmStatusOff')} />
      </Stack>
      <Typography variant="caption" sx={{ color: 'text.secondary', display: 'block', mt: 0.5, mb: 1.5 }}>
        {t('scanConfig.llmHint')}
      </Typography>
      {s.loading ? (
        <CircularProgress size={18} aria-label={t('scanConfig.llmLoading')} />
      ) : (
        <Stack spacing={1.5}>
          <TextField size="small" fullWidth label={t('scanConfig.llmApiBase')}
            placeholder={t('scanConfig.llmApiBasePlaceholder')}
            value={s.apiBase} onChange={(e) => s.setApiBase(e.target.value)} />
          <TextField size="small" fullWidth type="password" autoComplete="off" label={t('scanConfig.llmApiKey')}
            placeholder={s.hasKey ? t('scanConfig.llmKeySaved', { masked: s.keyMasked }) : t('scanConfig.llmApiKeyPlaceholder')}
            value={s.apiKey} onChange={(e) => s.setApiKey(e.target.value)} />
          <Typography variant="caption" sx={{ color: 'text.disabled' }}>{t('scanConfig.llmModelsHint')}</Typography>
          <ModelFields models={s.models} onChange={s.setModel} />
          {s.notice && (
            <Alert severity={s.notice.severity} variant="outlined">
              {s.notice.text === 'saved' ? t('scanConfig.llmSaved') : s.notice.text}
            </Alert>
          )}
          <Stack direction="row" spacing={1} sx={{ flexWrap: 'wrap' }}>
            <Button variant="contained" size="small" disabled={s.saving} onClick={() => void s.save()}>
              {s.saving ? t('scanConfig.llmSaving') : t('scanConfig.llmSave')}
            </Button>
            {s.hasKey && (
              <Button variant="outlined" size="small" color="warning" disabled={s.saving} onClick={() => void s.clearKey()}>
                {t('scanConfig.llmClearKey')}
              </Button>
            )}
          </Stack>
        </Stack>
      )}
    </Box>
  );
}