// TopNav —— 顶栏导航簇（含「扫描中」呼吸灯）
// [D80 2026-10-14] 从 TopBar 拆出：① 导航 + 激活态霓虹样式 + 运行指示灯自成一体；
// ② 原 TopBar 四项导航各写一份条件样式三元表达式（复杂度 9→14），改数据驱动后
// 全组件回到基线内。组件名/挂载点不变（TopBar 引用）。
// [D107] 每项补图标 + 一句话说明（hover 可见）——「功能一眼看懂」：导航不再
// 只是一组中文词，鼠标悬停即告知该页用途；运行指示改共用 CyberLed（状态语义单一真源）。

import { Box, Button, Tooltip, Typography } from '@mui/material';
import { Link as RouterLink, useLocation, useNavigate } from 'react-router-dom';
import HomeIcon from '@mui/icons-material/Home';
import TravelExploreIcon from '@mui/icons-material/TravelExplore';
import HistoryIcon from '@mui/icons-material/History';
import MonitorHeartIcon from '@mui/icons-material/MonitorHeart';
import { useTranslation } from 'react-i18next';
import { useScanStore } from '../store/scanStore';
import CyberLed from './cyber/CyberLed';
import { runGuardedLeave } from '../shared/unsavedGuard';

// [D394] 激活态走 CSS 变量：白天模式用深青（白底可读），暗色保留霓虹青
const ACTIVE_SX = {
  borderColor: 'var(--cy-cyan-soft)',
  color: 'var(--cy-cyan)',
  background: 'linear-gradient(135deg, var(--cy-cyan-faint) 0%, transparent 85%)',
  boxShadow: '0 0 0 1px var(--cy-cyan-faint), 0 8px 20px -12px var(--cy-cyan-soft)',
};

export default function TopNav({ vertical = false, onNavigate }: { vertical?: boolean; onNavigate?: () => void }) {
  const { t } = useTranslation();
  const location = useLocation();
  const navigate = useNavigate();
  // 扫描进行中：呼吸灯常驻顶栏——用户滚到任何页面都知道"还在扫"（D80）
  // [D403] 批量队列在跑时也算：两条扫描交接的间隙 status 会短暂离开 running，灯不能灭
  const scanning = useScanStore((s) => s.status === 'running' || s.batchRunning);

  const items = [
    { to: '/', key: 'nav.home', icon: <HomeIcon fontSize="small" /> },
    { to: '/scan', key: 'nav.scan', icon: <TravelExploreIcon fontSize="small" /> },
    { to: '/history', key: 'nav.history', icon: <HistoryIcon fontSize="small" /> },
    { to: '/diagnostics', key: 'nav.diagnostics', icon: <MonitorHeartIcon fontSize="small" /> },
  ];

  return (
    <Box component="nav" aria-label={t('topbar.navigation')}
      sx={{ display: 'flex', gap: 0.5, alignItems: vertical ? 'stretch' : 'center', flexDirection: vertical ? 'column' : 'row' }}>
      {scanning && (
        <CyberLed state="busy" label={t('topbar.scanning')} />
      )}
      {items.map((it) => {
        const active = it.to === '/' ? location.pathname === '/' : location.pathname.startsWith(it.to);
        return (
          <Tooltip key={it.to} title={t(`${it.key}Desc`)} describeChild placement="bottom" arrow>
            <Button
              component={RouterLink}
              to={it.to}
              onClick={(e) => {
                // [D387] 表单页有未保存内容时先走应用内确认弹窗，避免点导航直接丢失输入
                if (active) { onNavigate?.(); return; }
                e.preventDefault();
                runGuardedLeave(t('common.unsavedConfirm'), () => {
                  onNavigate?.();
                  navigate(it.to);
                });
              }}
              aria-current={active ? 'page' : undefined}
              color="inherit"
              variant={active ? 'outlined' : 'text'}
              size="small"
              startIcon={it.icon}
              sx={{ ...(active ? ACTIVE_SX : { opacity: 0.8, transition: 'opacity 0.18s ease, background-color 0.18s ease', '&:hover': { opacity: 1, bgcolor: 'var(--cy-cyan-faint)' } }),
                ...(vertical ? { justifyContent: 'flex-start', minHeight: 44, px: 2, color: 'text.primary', opacity: 1, boxShadow: 'none' } : {}) }}
            >
              <Typography component="span" variant="body2" sx={{ fontWeight: active ? 700 : 500 }}>
                {t(it.key)}
              </Typography>
            </Button>
          </Tooltip>
        );
      })}
    </Box>
  );
}
