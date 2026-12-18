// ScanWizard 的控制块：标题、扫描强度档位、主操作按钮。
// [D109] 从 ScanWizard.tsx 拆出：ScanWizardInner 曾达 228 行 / 43 圈复杂度，
// 超过存量基线（182 / 37）。这里只做展示与回调，状态仍由 ScanPage / ScanWizard 持有。

import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { useNavigate } from 'react-router-dom';
import {
  Box, Button, IconButton, Stack, ToggleButton, ToggleButtonGroup, Typography,
} from '@mui/material';
import {
  FlashOn, History, PauseCircleOutlined, PlayArrow, PlayCircleOutlined, Stop, TravelExplore, Tune,
} from '@mui/icons-material';
import InfoHint from './InfoHint';
import PageHeader from './cyber/PageHeader';
import { SCAN_PRESETS, getScanPreset, type ScanPresetId } from '../shared/scanPresets';
import { runGuardedLeave } from '../shared/unsavedGuard';

// 三档预设的图标与短标签：解决原三枚纯文字 ToggleButton「不知道选哪个」的问题
const PRESET_META: Record<ScanPresetId, { icon: ReactNode; tagKey: string }> = {
  quick: { icon: <FlashOn sx={{ fontSize: 16 }} />, tagKey: 'scan.presetTagQuick' },
  standard: { icon: <Tune sx={{ fontSize: 16 }} />, tagKey: 'scan.presetTagStandard' },
  deep: { icon: <TravelExplore sx={{ fontSize: 16 }} />, tagKey: 'scan.presetTagDeep' },
};

export function ScanWizardHeader() {
  const { t } = useTranslation();
  const navigate = useNavigate();
  return (
    <PageHeader
      icon={<TravelExplore />}
      title={t('scan.title')}
      titleEnd={<InfoHint text={t('configHints.wizard')} />}
      desc={t('scan.subtitle')}
      actions={(
        <IconButton title={t('history.title')} aria-label={t('history.title')}
          onClick={() => runGuardedLeave(t('common.unsavedConfirm'), () => navigate('/history'))}>
          <History />
        </IconButton>
      )}
    />
  );
}

interface ScanIntensitySelectorProps {
  activePreset?: ScanPresetId | null;
  running: boolean;
  onApplyPreset?: (id: ScanPresetId) => void;
}

export function ScanIntensitySelector({ activePreset, running, onApplyPreset }: ScanIntensitySelectorProps) {
  const { t } = useTranslation();
  const activeHintKey = activePreset ? getScanPreset(activePreset)?.hintKey : undefined;
  return (
    <Box className="mt-3">
      <Stack direction="row" spacing={0.5} className="mb-1" sx={{ alignItems: "center" }}>
        <Typography variant="caption" className="cyber-tag" sx={{ color: "text.secondary" }}>
          {t('scan.intensity')}
        </Typography>
        <InfoHint text={t('configHints.intensity')} />
      </Stack>
      <ToggleButtonGroup
        exclusive
        fullWidth
        size="small"
        value={activePreset ?? 'standard'}
        disabled={running}
        onChange={(_, v) => { if (v && onApplyPreset) onApplyPreset(v as ScanPresetId); }}
        aria-label={t('scan.intensity')}
        sx={{
          display: 'grid',
          gridTemplateColumns: 'repeat(3, minmax(0, 1fr))',
          gap: 1,
          '& .MuiToggleButtonGroup-grouped': {
            mx: 0,
            px: 1.25,
            py: 1,
            border: '1px solid var(--cy-line)',
            borderRadius: '10px !important',
            justifyContent: 'flex-start',
            textAlign: 'left',
            color: 'text.secondary',
            bgcolor: 'transparent',
            transition: 'border-color 0.18s ease, background-color 0.18s ease, box-shadow 0.18s ease',
            '&:hover': { borderColor: 'var(--cy-line-strong)', bgcolor: 'var(--cy-cyan-faint)' },
            '&.Mui-selected': {
              color: 'var(--cy-cyan)',
              borderColor: 'var(--cy-cyan-soft)',
              bgcolor: 'var(--cy-cyan-faint)',
              boxShadow: 'inset 0 0 0 1px var(--cy-cyan-soft)',
              '&:hover': { bgcolor: 'var(--cy-cyan-faint)' },
            },
          },
        }}
      >
        {SCAN_PRESETS.map((preset) => (
          <ToggleButton key={preset.id} value={preset.id}>
            <Stack spacing={0.35} sx={{ alignItems: 'flex-start', width: '100%' }}>
              <Stack direction="row" spacing={0.75} sx={{ alignItems: 'center' }}>
                <Box component="span" sx={{ display: 'inline-flex', color: 'inherit' }}>
                  {PRESET_META[preset.id].icon}
                </Box>
                <Typography component="span" variant="body2" sx={{ fontWeight: 700, fontSize: '0.84rem' }}>
                  {t(preset.labelKey)}
                </Typography>
              </Stack>
              <Typography component="span" variant="caption" sx={{ color: 'text.secondary', fontSize: '0.68rem', lineHeight: 1.35 }}>
                {t(PRESET_META[preset.id].tagKey)}
              </Typography>
            </Stack>
          </ToggleButton>
        ))}
      </ToggleButtonGroup>
      <Typography
        variant="caption"
        sx={{ color: "text.secondary", display: 'block', mt: 0.75 }}>
        {activeHintKey ? t(activeHintKey) : t('scan.intensityHint')}
      </Typography>
    </Box>
  );
}

interface ScanActionButtonsProps {
  running: boolean;
  starting?: boolean;
  status: string;
  onStart: () => void;
  onStop: () => void;
  onPause: () => void;
  onResume: () => void;
}

export function ScanActionButtons({
  running, starting, status, onStart, onStop, onPause, onResume,
}: ScanActionButtonsProps) {
  const { t } = useTranslation();
  return (
    <>
      <Button
        fullWidth size="large" variant="contained"
        disabled={starting && !running}
        startIcon={running ? <Stop /> : <PlayArrow />}
        onClick={running ? onStop : onStart}
        sx={{
          mt: 2.5, py: 1.8, borderRadius: 2.5, fontSize: '1.1rem', fontWeight: 700, letterSpacing: '0.02em',
          color: '#fff',
          background: running
            ? 'linear-gradient(135deg, #dc2626 0%, #b91c1c 100%)'
            : 'linear-gradient(135deg, #4f46e5 0%, #7c3aed 100%)',
          boxShadow: running
            ? '0 12px 28px -10px rgba(220, 38, 38, 0.55)'
            : '0 12px 28px -10px rgba(124, 58, 237, 0.55)',
          transition: 'transform 0.18s ease, box-shadow 0.18s ease',
          '&:hover': {
            transform: 'translateY(-2px)',
            boxShadow: running
              ? '0 16px 32px -10px rgba(220, 38, 38, 0.65)'
              : '0 16px 32px -10px rgba(124, 58, 237, 0.7)',
          },
        }}
      >
        {running ? t('scan.stopBtn') : starting ? t('scan.starting') : t('scan.startBtn')}
      </Button>

      {/* [P0-FIX] 暂停/续跑：运行中显示「暂停」，暂停中显示「恢复」（对标 sqlmap Ctrl+C 暂停语义） */}
      {running && onPause && (
        <Button
          fullWidth size="large" variant="outlined" color="warning"
          startIcon={<PauseCircleOutlined />}
          onClick={onPause}
          sx={{ mt: 1.2, py: 1.4, borderRadius: 2.5, fontSize: '1rem', fontWeight: 600 }}
        >
          {t('scan.pauseBtn')}
        </Button>
      )}
      {status === 'paused' && onResume && (
        <Button
          fullWidth size="large" variant="outlined" color="success"
          startIcon={<PlayCircleOutlined />}
          onClick={onResume}
          sx={{ mt: 1.2, py: 1.4, borderRadius: 2.5, fontSize: '1rem', fontWeight: 600 }}
        >
          {t('scan.resumeBtn')}
        </Button>
      )}
    </>
  );
}
