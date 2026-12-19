// ============================================================================
// HeroPreview —— 首页 Hero 右侧「本地扫描工作流」终端预览卡
//
// 对标竞品（sqlmap 纯 CLI 黑盒参数、ZAP 重配置面板）：首页第一屏用一张
// 终端风摘要卡把「引擎 / 技术 / 报告 / 自动化」四件事讲清楚，填补 Hero
// 右侧大面积留白，同时保持纯展示、无副作用、无假数据。
// ============================================================================
import { Box, Stack, Typography } from '@mui/material';
import { useTranslation } from 'react-i18next';

export default function HeroPreview() {
  const { t } = useTranslation();
  const rows = [
    { label: t('home.preview.engineLabel'), value: t('home.preview.engineValue'), accent: true },
    { label: t('home.preview.techLabel'), value: t('home.preview.techValue'), accent: false },
    { label: t('home.preview.reportLabel'), value: t('home.preview.reportValue'), accent: false },
    { label: t('home.preview.autoLabel'), value: t('home.preview.autoValue'), accent: false },
  ];

  return (
    <Box
      className="hero-term cyber-terminal cyber-terminal--chrome"
      sx={{
        display: { xs: 'none', md: 'block' },
        position: 'relative',
        zIndex: 1,
        width: '100%',
        maxWidth: 480,
        justifySelf: 'end',
        px: 2.25,
        pb: 2,
        boxShadow: 'var(--cy-panel-shadow)',
      }}
    >
      <Stack direction="row" spacing={1} sx={{ alignItems: 'center', mb: 1.25 }}>
        <Box className="cyber-led cyber-led--online" />
        <Typography variant="caption" className="cyber-tag" sx={{ color: 'var(--cy-cyan)', fontWeight: 700 }}>
          {t('home.preview.title')}
        </Typography>
      </Stack>
      <Stack spacing={0}>
        {rows.map((row, index) => (
          <Box
            key={row.label}
            sx={{
              display: 'grid',
              gridTemplateColumns: '68px minmax(0, 1fr)',
              gap: 1.25,
              alignItems: 'baseline',
              py: 0.9,
              borderBottom: index < rows.length - 1 ? '1px dashed var(--cy-line)' : 'none',
            }}
          >
            <Typography
              variant="caption"
              className="cyber-tag"
              sx={{ color: row.accent ? 'var(--cy-cyan)' : 'text.secondary', fontWeight: 700 }}
            >
              {row.label}
            </Typography>
            <Typography variant="caption" className="mono" sx={{ color: 'text.primary', lineHeight: 1.55 }}>
              {row.value}
            </Typography>
          </Box>
        ))}
      </Stack>
      <Typography variant="caption" sx={{ display: 'block', mt: 1.25, color: 'text.secondary' }}>
        {t('home.preview.footnote')}
      </Typography>
    </Box>
  );
}