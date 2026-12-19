// ============================================================================
// ScanSummaryPanel —— 扫描页右侧「本次扫描摘要」面板
//
// 对标 jSQL/ZAP：正式开始前用一块常驻摘要把当前生效的引擎、强度、自动发现
// 和目标地址摊开，降低「勾了什么/会跑什么」的认知成本；数据全部来自页面状态。
// ============================================================================
import { Box, Stack, Typography } from '@mui/material';
import FactCheckOutlinedIcon from '@mui/icons-material/FactCheckOutlined';
import { useTranslation } from 'react-i18next';
import CyberPanel from './cyber/CyberPanel';
import { getScanPreset, type ScanPresetId } from '../shared/scanPresets';
import type { EngineType, SqlmapConfig } from '../shared/types';

interface ScanSummaryPanelProps {
  url: string;
  engine: EngineType;
  activePreset: ScanPresetId | null;
  autoDiscover: boolean;
  /** sqlmap 模式展示实际生效的 level / risk / threads（与内置三档预设区分开） */
  sqlmapConfig?: SqlmapConfig;
}

type TFunc = ReturnType<typeof useTranslation>['t'];

function buildSummaryRows(
  t: TFunc, engine: EngineType, activePreset: ScanPresetId | null, autoDiscover: boolean, sqlmapConfig?: SqlmapConfig,
) {
  const preset = getScanPreset(activePreset ?? 'standard');
  const engineRow = {
    label: t('scan.sidebar.summaryEngine'),
    value: engine === 'sqlmap' ? t('scan.engineSqlmap') : t('scan.engineBuiltin'),
  };
  // [D409] sqlmap 不消费 autoDiscover（桥里没有自动发现逻辑），不展示这一行避免误导
  if (engine === 'sqlmap') {
    return [
      engineRow,
      { label: t('scan.sidebar.summarySqlmapLevel'), value: String(sqlmapConfig?.level ?? 1) },
      { label: t('scan.sidebar.summarySqlmapRisk'), value: String(sqlmapConfig?.risk ?? 1) },
      { label: t('scan.sidebar.summarySqlmapThreads'), value: String(sqlmapConfig?.threads ?? 1) },
    ];
  }
  return [
    engineRow,
    {
      label: t('scan.sidebar.summaryIntensity'),
      value: preset ? t(preset.labelKey) : t('scanConfig.presetStandard'),
    },
    {
      label: t('scan.sidebar.summaryAutoDiscover'),
      value: autoDiscover ? t('scan.sidebar.summaryOn') : t('scan.sidebar.summaryOff'),
    },
  ];
}

export default function ScanSummaryPanel({
  url, engine, activePreset, autoDiscover, sqlmapConfig,
}: ScanSummaryPanelProps) {
  const { t } = useTranslation();
  const hasTarget = url.trim().length > 0;
  const rows = buildSummaryRows(t, engine, activePreset, autoDiscover, sqlmapConfig);

  return (
    <CyberPanel
      title={t('scan.sidebar.summaryTitle')}
      desc={t('scan.sidebar.summaryDesc')}
      icon={<FactCheckOutlinedIcon />}
      dense
    >
      <Typography variant="caption" className="cyber-tag" sx={{ color: 'text.secondary', display: 'block', mb: 0.5 }}>
        {t('scan.sidebar.summaryTarget')}
      </Typography>
      <Box
        sx={{
          px: 1.25,
          py: 0.9,
          mb: 1.25,
          border: '1px solid var(--cy-line)',
          borderRadius: 1.5,
          bgcolor: 'var(--cy-surface-raised)',
          display: 'flex',
          alignItems: 'center',
          gap: 1,
        }}
      >
        <Box
          className={hasTarget ? 'cyber-led cyber-led--online' : 'cyber-led'}
          sx={!hasTarget ? { bgcolor: 'var(--cy-text-faint)' } : undefined}
        />
        <Typography
          variant="body2"
          className="mono"
          noWrap
          title={url}
          sx={{ color: hasTarget ? 'text.primary' : 'text.secondary', fontSize: '0.78rem' }}
        >
          {hasTarget ? url.trim() : t('scan.sidebar.summaryEmpty')}
        </Typography>
      </Box>
      <Stack spacing={0.75}>
        {rows.map((row) => (
          <Stack key={row.label} direction="row" spacing={1} sx={{ justifyContent: 'space-between', alignItems: 'baseline' }}>
            <Typography variant="caption" sx={{ color: 'text.secondary', flexShrink: 0 }}>{row.label}</Typography>
            <Typography variant="caption" sx={{ fontWeight: 600, textAlign: 'right' }}>{row.value}</Typography>
          </Stack>
        ))}
      </Stack>
      <Typography variant="caption" sx={{ display: 'block', mt: 1.25, color: 'text.secondary' }}>
        {t('scan.sidebar.summaryHint')}
      </Typography>
    </CyberPanel>
  );
}