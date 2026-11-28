// 数据提取分段（enableExtract）—— 2026-09-27 自 ScanConfigPanel 拆出，JSX 逐字迁移
import { useTranslation } from 'react-i18next';
import { Box, Alert, Divider, Typography } from '@mui/material';
import { createScanConfigActions } from './scanConfigActions';
import type { ScanConfigSectionProps } from './sectionProps';
import SectionTitle from './SectionTitle';
import { ConfigNumberField, ConfigToggle } from './ConfigControls';

export default function DataExtractionSection({ config, onChange }: ScanConfigSectionProps) {
  const { t } = useTranslation();
  const { handleToggle, handleIntInput } = createScanConfigActions(config, onChange);

  return (
    <Box>
      <SectionTitle hintKey="dataExtraction">{t('scanConfig.dataExtraction')}</SectionTitle>
      <ConfigToggle
        checked={config.enableExtract}
        onChange={handleToggle('enableExtract')}
        label={t('scanConfig.enableExtract')}
      />
      {config.enableExtract && (
        <Alert severity="warning" variant="outlined" className="mt-2">
          {t('scanConfig.extractWarning')}
        </Alert>
      )}
      {/* [2026-10-03 UI-REACH] 拖库/提取治理 8 键（此前 CLI/REST 可设、面板无入口）。
          全部是「覆盖型」旋钮：留空 = 引擎内部兜底（defaults），请求体省键零行为变化。
          只在 enableExtract=true 时渲染 —— 提取没开时这些旋钮没有消费方，摆出来只会
          让人误以为「填了就会拖库」。 */}
      {config.enableExtract && (
        <Box className="mt-3">
          <Divider className="mb-2" />
          <Typography variant="caption" sx={{ color: 'text.secondary' }}>{t('scanConfig.dumpTuning')}</Typography>
          <Box className="grid grid-cols-2 gap-2 mt-1">
            <ConfigNumberField label={t('scanConfig.dumpRowLimitLabel')} value={config.dumpRowLimit ?? ''} min={1} max={1000} placeholder="100" onChange={handleIntInput('dumpRowLimit')} />
            <ConfigNumberField label={t('scanConfig.dumpMaxRowsLabel')} value={config.dumpMaxRows ?? ''} min={1} max={50000} placeholder="50000" onChange={handleIntInput('dumpMaxRows')} />
            <ConfigNumberField label={t('scanConfig.dumpStartLabel')} value={config.dumpStart ?? ''} min={0} max={1000000} placeholder="0" onChange={handleIntInput('dumpStart')} />
            <ConfigNumberField label={t('scanConfig.dumpStopLabel')} value={config.dumpStop ?? ''} min={0} max={1000000} placeholder={t('scanConfig.dumpStopPh')} onChange={handleIntInput('dumpStop')} />
            <ConfigNumberField label={t('scanConfig.extractConcurrencyLabel')} value={config.extractConcurrency ?? ''} min={1} max={16} placeholder="4" onChange={handleIntInput('extractConcurrency')} />
            <ConfigNumberField label={t('scanConfig.dumpConcurrencyLabel')} value={config.dumpConcurrency ?? ''} min={1} max={16} placeholder="4" onChange={handleIntInput('dumpConcurrency')} />
            <ConfigNumberField label={t('scanConfig.dumpDatabaseConcurrencyLabel')} value={config.dumpDatabaseConcurrency ?? ''} min={1} max={16} placeholder="2" onChange={handleIntInput('dumpDatabaseConcurrency')} />
            <ConfigNumberField label={t('scanConfig.maxColumnsGuessLabel')} value={config.maxColumnsGuess ?? ''} min={1} max={100} placeholder="30" onChange={handleIntInput('maxColumnsGuess')} />
          </Box>
          <Typography variant="caption" sx={{ color: 'text.disabled' }}>
            {t('scanConfig.dumpTuningHint')}
          </Typography>
        </Box>
      )}
    </Box>
  );
}
