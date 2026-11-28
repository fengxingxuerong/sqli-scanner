// 高级注入面分段（noCast / hex / flushSession / unionFrom / unionCols / paramDel / dumpWhere）
// —— 2026-10-01 UI-REACH §1.3：CLI 能用、引擎真读、REST 白名单已收的 7 键接进内置引擎面板。
// 此前这批键只有 SqlmapOptions（/sqlmap/start 桥接模式）有控件，内置引擎用户拿不到。
// 关闭态语义：布尔关 = 发 false（引擎 `=== true` 严格判定，false 即关）；
// 字符串留空 = 整个省键（与 handleText 既有口径一致，引擎走 falsy 兜底）。
import { useTranslation } from 'react-i18next';
import { Box, Stack } from '@mui/material';
import { createScanConfigActions } from './scanConfigActions';
import type { ScanConfigSectionProps } from './sectionProps';
import SectionTitle from './SectionTitle';
import { ConfigTextField, ConfigToggle } from './ConfigControls';

export default function AdvancedInjectionSection({ config, onChange }: ScanConfigSectionProps) {
  const { t } = useTranslation();
  const { handleToggle, handleText } = createScanConfigActions(config, onChange);

  return (
    <Box>
      <SectionTitle hintKey="advancedInjection">{t('scanConfig.advancedInjection')}</SectionTitle>
      <Stack spacing={2}>
        <ConfigToggle
          checked={config.noCast ?? false}
          onChange={handleToggle('noCast')}
          label={t('scanConfig.noCastLabel')}
          hint={t('scanConfig.noCastHint')}
        />
        <ConfigToggle
          checked={config.hex ?? false}
          onChange={handleToggle('hex')}
          label={t('scanConfig.hexLabel')}
          hint={t('scanConfig.hexHint')}
        />
        <ConfigToggle
          checked={config.flushSession ?? false}
          onChange={handleToggle('flushSession')}
          label={t('scanConfig.flushSessionLabel')}
          hint={t('scanConfig.flushSessionHint')}
        />
        <ConfigTextField
          label={t('scanConfig.unionFromLabel')}
          value={config.unionFrom ?? ''}
          onChange={handleText('unionFrom')}
          hint={t('scanConfig.unionFromHint')}
        />
        <ConfigTextField
          label={t('scanConfig.unionColsLabel')}
          value={config.unionCols ?? ''}
          onChange={handleText('unionCols')}
          hint={t('scanConfig.unionColsHint')}
        />
        <ConfigTextField
          label={t('scanConfig.paramDelLabel')}
          value={config.paramDel ?? ''}
          onChange={handleText('paramDel')}
          hint={t('scanConfig.paramDelHint')}
        />
        <ConfigTextField
          label={t('scanConfig.dumpWhereLabel')}
          value={config.dumpWhere ?? ''}
          onChange={handleText('dumpWhere')}
          hint={t('scanConfig.dumpWhereHint')}
        />
      </Stack>
    </Box>
  );
}
