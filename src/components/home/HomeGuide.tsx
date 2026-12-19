// ============================================================================
// HomeGuide —— 首页「三步上手」引导条（D107 桌面端 UI 全面优化）
//
// 原实现只在「历史为空」时才显示三步卡片 ⇒ 一旦有记录，新手就再也看不到用法说明。
// 现改为常驻：工具的核心用法（填 URL → 点扫描 → 看报告）任何时候都在首页可见，
// 空态只承担「还没有数据 + 去扫描」的职责。
// ============================================================================
import { useTranslation } from 'react-i18next';
import { Box, Stack, Typography } from '@mui/material';
import AutoAwesomeRoundedIcon from '@mui/icons-material/AutoAwesomeRounded';
import CyberPanel from '../cyber/CyberPanel';

export default function HomeGuide() {
  const { t } = useTranslation();
  const steps = [
    { n: '01', title: t('home.guide.step1'), desc: t('home.guide.step1Desc') },
    { n: '02', title: t('home.guide.step2'), desc: t('home.guide.step2Desc') },
    { n: '03', title: t('home.guide.step3'), desc: t('home.guide.step3Desc') },
  ];

  return (
    <CyberPanel
      title={t('home.guide.title')}
      desc={t('home.guide.desc')}
      icon={<AutoAwesomeRoundedIcon />}
      dense
      className="mb-4"
    >
      <Stack
        direction={{ xs: 'column', md: 'row' }}
        spacing={{ xs: 1.5, md: 2 }}
        sx={{ alignItems: "stretch" }}
      >
        {steps.map((s) => (
          <Stack
            key={s.n}
            direction="row"
            spacing={1.5}
            sx={{
              alignItems: 'flex-start',
              flex: 1,
              minWidth: 0,
              p: 1.5,
              borderRadius: '12px',
              border: '1px solid var(--cy-line)',
              background: 'linear-gradient(135deg, var(--cy-cyan-faint) 0%, transparent 72%)',
              transition: 'border-color 0.2s ease, transform 0.2s ease, box-shadow 0.2s ease',
              '&:hover': {
                borderColor: 'var(--cy-line-strong)',
                transform: 'translateY(-2px)',
                boxShadow: 'var(--cy-panel-shadow)',
              },
            }}>
            <Box
              className="mono"
              sx={{
                width: 32,
                height: 32,
                flexShrink: 0,
                borderRadius: '10px',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                fontWeight: 800,
                fontSize: '0.74rem',
                color: 'var(--cy-bg)',
                background: 'linear-gradient(135deg, var(--cy-cyan) 0%, var(--cy-violet) 100%)',
                boxShadow: '0 8px 18px -8px var(--cy-cyan-soft)',
              }}
            >
              {s.n}
            </Box>
            <Box sx={{ minWidth: 0 }}>
              <Typography variant="subtitle2" sx={{ fontWeight: 700 }}>{s.title}</Typography>
              <Typography
                variant="caption"
                sx={{ color: 'text.secondary', display: 'block', mt: 0.25, lineHeight: 1.6 }}>
                {s.desc}
              </Typography>
            </Box>
          </Stack>
        ))}
      </Stack>
    </CyberPanel>
  );
}
