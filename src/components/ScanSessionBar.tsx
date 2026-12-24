// ScanSessionBar —— [D418] 扫描开始后的紧凑任务条（替代整块配置向导）
// 背景：真实桌面走查发现扫描中/完成后仍把 600px 高的配置表单留在页面顶部，
// 自动滚动只露出被拦腰截断的「扫描强度」+ 两个超大停止/暂停按钮，真正的进度被挤到屏底；
// 右栏还常驻「开始前核对参数」的过期文案。现在开始后只保留：目标地址 + 状态 + 引擎/强度 +
// 一排查操作按钮，进度/结果/报告成为首屏主角；点「修改配置」回到完整向导（URL 等表单保留）。
import { useTranslation } from 'react-i18next';
import { Box, Button, Card, CardContent, Chip, Stack, Typography } from '@mui/material';
import { PauseCircleOutlined, PlayCircleOutlined, RestartAlt, Stop } from '@mui/icons-material';
import { ScanWizardHeader } from './ScanWizardControls';
import BatchDoneBanner from './BatchDoneBanner';
import { getScanPreset, type ScanPresetId } from '../shared/scanPresets';
import type { EngineType, SqlmapConfig } from '../shared/types';

interface ScanSessionBarProps {
  url: string;
  engine: EngineType;
  status: string;
  activePreset?: ScanPresetId | null;
  sqlmapConfig?: SqlmapConfig;
  onStop: () => void;
  onPause: () => void;
  onResume: () => void;
  onRestart: () => void;
}

const STATUS_COLOR: Record<string, 'default' | 'info' | 'success' | 'warning' | 'error'> = {
  running: 'info', paused: 'warning', completed: 'success', stopped: 'warning', error: 'error',
};

function sessionStrength(
  engine: EngineType, activePreset: ScanPresetId | null | undefined, sqlmapConfig: SqlmapConfig | undefined,
  t: (key: string, opts?: Record<string, unknown>) => string,
) {
  if (engine === 'sqlmap') {
    return t('scan.sqlmapIntensityValue', {
      level: sqlmapConfig?.level ?? 1, risk: sqlmapConfig?.risk ?? 1, threads: sqlmapConfig?.threads ?? 1,
    });
  }
  const preset = getScanPreset(activePreset ?? 'standard');
  return preset ? t(preset.labelKey) : t('scanConfig.presetStandard');
}

function SessionActions({ status, engine, onStop, onPause, onResume, onRestart }: {
  status: string; engine: EngineType; onStop: () => void; onPause: () => void; onResume: () => void; onRestart: () => void;
}) {
  const { t } = useTranslation();
  const running = status === 'running';
  const paused = status === 'paused';
  const canPause = engine !== 'sqlmap';
  return (
    <Stack direction="row" spacing={1} useFlexGap sx={{ alignItems: 'center', flexWrap: 'wrap' }}>
      {running && (
        <Button size="small" variant="contained" color="error" startIcon={<Stop />} onClick={onStop} sx={{ borderRadius: 2 }}>
          {t('scan.stopBtn')}
        </Button>
      )}
      {running && canPause && (
        <Button size="small" variant="outlined" color="warning" startIcon={<PauseCircleOutlined />} onClick={onPause} sx={{ borderRadius: 2 }}>
          {t('scan.pauseBtn')}
        </Button>
      )}
      {paused && (
        <Button size="small" variant="contained" color="success" startIcon={<PlayCircleOutlined />} onClick={onResume} sx={{ borderRadius: 2 }}>
          {t('scan.resumeBtn')}
        </Button>
      )}
      {paused && (
        <Button size="small" variant="outlined" color="error" startIcon={<Stop />} onClick={onStop} sx={{ borderRadius: 2 }}>
          {t('scan.stopBtn')}
        </Button>
      )}
      {(paused || status === 'completed' || status === 'stopped') && (
        <Button size="small" variant="text" startIcon={<RestartAlt />} onClick={onRestart} sx={{ borderRadius: 2 }}>
          {t('scan.session.rerun')}
        </Button>
      )}
    </Stack>
  );
}

export default function ScanSessionBar({
  url, engine, status, activePreset, sqlmapConfig, onStop, onPause, onResume, onRestart,
}: ScanSessionBarProps) {
  const { t } = useTranslation();
  const engineLabel = engine === 'sqlmap' ? t('scan.engineSqlmap') : t('scan.engineBuiltin');
  const strength = sessionStrength(engine, activePreset, sqlmapConfig, t);

  return (
    <>
      <ScanWizardHeader />
      {/* 整批结束提示：会话视图里右栏不可见，批量跑完只能靠这条收口 */}
      <Box sx={{ mb: 2 }}><BatchDoneBanner /></Box>
      <Card variant="outlined" className="cyber-panel cyber-clip" sx={{ borderRadius: 0 }}>
        <CardContent sx={{ p: { xs: 2, md: 2.5 }, '&:last-child': { pb: { xs: 2, md: 2.5 } } }}>
          <Stack
            direction={{ xs: 'column', md: 'row' }}
            spacing={1.5}
            sx={{ alignItems: { xs: 'flex-start', md: 'center' }, justifyContent: 'space-between' }}
          >
            <Box sx={{ minWidth: 0, flex: 1 }}>
              <Stack direction="row" spacing={1} useFlexGap sx={{ alignItems: 'center', flexWrap: 'wrap' }}>
                <Chip
                  label={t(`status.${status}`, { defaultValue: status })}
                  color={STATUS_COLOR[status] || 'default'}
                  size="small"
                />
                <Typography variant="body2" className="mono" noWrap title={url} sx={{ fontWeight: 600, maxWidth: '100%' }}>
                  {url}
                </Typography>
              </Stack>
              <Typography variant="caption" sx={{ color: 'text.secondary', display: 'block', mt: 0.75 }}>
                {engineLabel} · {strength}
              </Typography>
            </Box>
            <SessionActions
              status={status} engine={engine}
              onStop={onStop} onPause={onPause} onResume={onResume} onRestart={onRestart}
            />
          </Stack>
          {status === 'running' && (
            <Typography variant="caption" sx={{ color: 'text.secondary', display: 'block', mt: 1.25 }}>
              {t('scan.session.runningHint')}
            </Typography>
          )}
        </CardContent>
      </Card>
    </>
  );
}

