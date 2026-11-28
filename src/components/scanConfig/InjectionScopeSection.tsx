// 注入点范围分段（testPath / testHeaders）—— 2026-09-27 自 ScanConfigPanel 拆出，JSX 逐字迁移
import { useTranslation } from 'react-i18next';
import { Box, Stack } from '@mui/material';
import { createScanConfigActions } from './scanConfigActions';
import type { ScanConfigSectionProps } from './sectionProps';
import SectionTitle from './SectionTitle';
import { ConfigToggle } from './ConfigControls';

export default function InjectionScopeSection({ config, onChange }: ScanConfigSectionProps) {
  const { t } = useTranslation();
  const { handleToggle } = createScanConfigActions(config, onChange);

  return (
    <Box>
      <SectionTitle hintKey="injectionScope">{t('scanConfig.injectionScope')}</SectionTitle>
      {/* [2026-09-23] 这三键此前「引擎已消费 / REST 白名单已收 / UI 无入口」：
          能力在，用户拿不到。默认关（与 TargetParser 默认一致）。 */}
      <Stack spacing={2}>
        <ConfigToggle
          checked={config.testPath ?? false}
          onChange={handleToggle('testPath')}
          label={t('scanConfig.testPathLabel')}
          hint={t('scanConfig.testPathHint')}
        />
        <ConfigToggle
          checked={config.testHeaders ?? false}
          onChange={handleToggle('testHeaders')}
          label={t('scanConfig.testHeadersLabel')}
          hint={t('scanConfig.testHeadersHint')}
        />
        <ConfigToggle
          checked={config.testParamNames ?? false}
          onChange={handleToggle('testParamNames')}
          label={t('scanConfig.testParamNamesLabel')}
          hint={t('scanConfig.testParamNamesHint')}
        />
      </Stack>
    </Box>
  );
}
