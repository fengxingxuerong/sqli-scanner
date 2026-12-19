// HomeHero —— 首页 Hero 区（赛博玻璃风）+ 主题感知取色
// [D79 2026-10-14] 从 HomePage 拆出：原首页组件体超复杂度基线（259 > 253 行、
// 圈复杂度 29 > 24）。Hero 是自成一体的展示区块（只读 theme/i18n + 一个跳转回调）。
// 取色口径：强调色原为暗底假定的硬编码（cyan #00d4ff / slate-400），默认浅色主题下
// 对比度不达 WCAG AA ⇒ 按 effectiveMode 分流：暗色保留赛博原色，浅色换同色相深变体。
import { keyframes } from '@emotion/react';
import { useNavigate } from 'react-router-dom';
import { Box, Button, Chip, Stack, Typography } from '@mui/material';
import ArrowForwardIcon from '@mui/icons-material/ArrowForward';
import SecurityIcon from '@mui/icons-material/Security';
import { useTranslation } from 'react-i18next';
import { useThemeMode } from '../shared/themeMode';
import HeroPreview from './home/HeroPreview';

const fadeInUp = keyframes`
  from { opacity: 0; transform: translateY(18px); }
  to   { opacity: 1; transform: translateY(0); }
`;

function heroRootSx(dark: boolean) {
  return {
    borderRadius: 4,
    p: { xs: 3.5, md: 6 },
    position: 'relative',
    overflow: 'hidden',
    animation: `${fadeInUp} 0.55s ease-out both`,
    boxShadow: dark
      ? '0 30px 80px -40px rgba(0, 0, 0, 0.9), 0 0 80px rgba(0, 212, 255, 0.07)'
      : '0 30px 70px -40px rgba(15, 23, 42, 0.35), 0 1px 2px rgba(15, 23, 42, 0.04)',
    '&::before': {
      content: '""', position: 'absolute', top: 0, left: 0, right: 0, height: '2px',
      background: 'linear-gradient(90deg, transparent 10%, #00d4ff 40%, #8b5cf6 60%, transparent 90%)',
      boxShadow: '0 0 8px rgba(0, 212, 255, 0.3)',
    },
    '&::after': {
      content: '""', position: 'absolute', inset: 0, pointerEvents: 'none',
      background: dark
        ? 'radial-gradient(520px 280px at 86% 12%, rgba(0, 212, 255, 0.16), transparent 66%), radial-gradient(460px 260px at 68% 105%, rgba(139, 92, 246, 0.16), transparent 70%)'
        : 'radial-gradient(520px 280px at 86% 12%, rgba(3, 105, 161, 0.12), transparent 66%), radial-gradient(460px 260px at 68% 105%, rgba(109, 40, 217, 0.10), transparent 70%)',
    },
  };
}

function ctaSx(dark: boolean) {
  return {
    mt: 2,
    px: { xs: 4, md: 5 },
    py: 1.4,
    borderRadius: 2,
    fontSize: '1rem',
    fontWeight: 700,
    color: dark ? '#0a0e16' : '#ffffff',
    background: dark
      ? 'linear-gradient(135deg, #00d4ff 0%, #8b5cf6 100%)'
      : 'linear-gradient(135deg, #0369a1 0%, #6d28d9 100%)',
    boxShadow: dark
      ? '0 12px 30px -10px rgba(0, 212, 255, 0.45)'
      : '0 14px 30px -12px rgba(3, 105, 161, 0.55)',
    transition: 'transform 0.2s, box-shadow 0.2s',
    '&:hover': {
      transform: 'translateY(-2px)',
      background: dark
        ? 'linear-gradient(135deg, #33dfff 0%, #a78bfa 100%)'
        : 'linear-gradient(135deg, #0284c7 0%, #7c3aed 100%)',
      boxShadow: dark
        ? '0 16px 36px -10px rgba(0, 212, 255, 0.6)'
        : '0 18px 36px -12px rgba(109, 40, 217, 0.55)',
    },
  };
}

export default function HomeHero() {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const { effectiveMode } = useThemeMode();
  const dark = effectiveMode === 'dark';
  const heroGradient = dark
    ? 'linear-gradient(135deg, #00d4ff 0%, #8b5cf6 100%)'
    : 'linear-gradient(135deg, #0284c7 0%, #6d28d9 100%)';
  const accent = dark ? '#00d4ff' : '#0369a1';

  return (
    <Box
      className="glass hud-frame"
      sx={heroRootSx(dark)}
    >
      <Box
        sx={{
          position: 'relative',
          zIndex: 1,
          display: 'grid',
          gridTemplateColumns: { xs: '1fr', md: 'minmax(0, 1.15fr) minmax(0, 0.85fr)' },
          gap: { xs: 3, md: 4 },
          alignItems: 'center',
        }}
      >
      <Stack
        spacing={1.5}
        sx={{ alignItems: "flex-start" }}>
        <Chip
          icon={<SecurityIcon />}
          label={t('app.title')}
          size="small"
          sx={{
            color: accent,
            borderColor: dark ? 'rgba(0, 212, 255, 0.3)' : 'rgba(3, 105, 161, 0.35)',
            bgcolor: dark ? 'rgba(0, 212, 255, 0.08)' : 'rgba(3, 105, 161, 0.06)',
            '& .MuiChip-icon': { color: accent },
            fontFamily: '"JetBrains Mono", monospace',
          }}
          variant="outlined"
        />
        <Typography
          component="h1"
          sx={{
            fontWeight: 800,
            fontSize: { xs: 28, md: 44 },
            letterSpacing: '-0.03em',
            lineHeight: 1.1,
            background: heroGradient,
            WebkitBackgroundClip: 'text',
            WebkitTextFillColor: 'transparent',
            backgroundClip: 'text'
          }}>
          {t('home.hero')}
        </Typography>
        {/* [D85] 终端风副标题：等宽字体 + 行首提示符 + 结尾闪烁光标 */}
        <Typography
          variant="body1"
          className="mono caret-blink"
          sx={{ color: dark ? 'rgba(148, 163, 184, 0.9)' : 'text.secondary', maxWidth: 560 }}
        >
          {t('app.tagline')}
        </Typography>
        <Button
          variant="contained"
          size="large"
          endIcon={<ArrowForwardIcon />}
          onClick={() => navigate('/scan')}
          sx={ctaSx(dark)}
        >
          {t('home.startScan')}
        </Button>
      </Stack>
        <HeroPreview />
      </Box>

      {/* [D85] 背景装饰拆为独立组件：Hero 主体保持在复杂度软上限内 */}
      <HeroDecor />
    </Box>
  );
}

// Hero 背景装饰：右下角盾牌光晕 + 底部透视网格地面（纯展示，无交互）
function HeroDecor() {
  return (
    <>
      <Box sx={{
        position: 'absolute', right: { xs: -40, md: 20 }, bottom: -20,
        opacity: 0.06, fontSize: { xs: 120, md: 200 }, pointerEvents: 'none',
      }}>
        <SecurityIcon sx={{ fontSize: 'inherit', color: '#00d4ff' }} />
      </Box>
      <div className="grid-floor" />
    </>
  );
}
