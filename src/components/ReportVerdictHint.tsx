// ReportVerdictHint —— 报告判读速览（D85 小白引导体系）
// 常驻报告摘要区上方：标题旁的「?」点开是「未检出 ≠ 没洞」等判读要点
// （完整三张判读表在帮助中心「结果判读」Tab，此处只做入口级提醒）。

import { useTranslation } from 'react-i18next';
import { Stack, Typography } from '@mui/material';
import InfoHint from './InfoHint';

export default function ReportVerdictHint() {
  const { t } = useTranslation();
  return (
    <Stack direction="row" className="mb-2" sx={{ alignItems: "center" }}>
      // [D399] 标签改「报告概览」：页头已占用「检测报告」，原样重复会在同一屏出现两个同名标题
      <Typography variant="subtitle2" sx={{ color: "text.secondary" }}>{t('report.overview')}</Typography>
      <InfoHint rich title={t('help.tabVerdict')} text={t('help.verdictCaveat')} />
    </Stack>
  );
}
