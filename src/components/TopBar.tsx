import { AppBar, Toolbar, Tooltip, Typography, Box, useMediaQuery } from '@mui/material';
import BugReportIcon from '@mui/icons-material/BugReport';
import { Link as RouterLink, useLocation, useNavigate } from 'react-router-dom';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useThemeMode } from '../shared/themeMode';
import TopNav from './TopNav';
import HelpCenter from './HelpCenter';
import TopBarControls from './TopBarControls';
import MobileNavigation from './MobileNavigation';
import { APP_BUILD_TIME, APP_SOURCE_REV, APP_VERSION, formatBuildTime } from '../shared/appMeta';
import { runGuardedLeave } from '../shared/unsavedGuard';
const PAGE_KEYS: Record<string, string> = { scan: 'nav.scan', history: 'nav.history', report: 'report.title' };

function TopBarBrand({ compact }: { compact: boolean }) {
  const { t } = useTranslation();
  const { pathname } = useLocation();
  const navigate = useNavigate();
  const pageKey = PAGE_KEYS[pathname.split('/')[1]] || 'nav.home';
  return (
    <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, mr: compact ? 0 : 3, minWidth: 0 }}>
      <Box component={RouterLink} to="/" aria-label={t('app.title')}
        onClick={(e) => {
          e.preventDefault();
          runGuardedLeave(t('common.unsavedConfirm'), () => navigate('/'));
        }}
        sx={{
          width: 44, height: 44, flexShrink: 0, display: 'flex', alignItems: 'center', justifyContent: 'center',
        }}>
        <Box sx={{ width: 32, height: 32, borderRadius: 8,
          background: 'linear-gradient(135deg, #00d4ff 0%, #8b5cf6 100%)',
          display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
          <BugReportIcon sx={{ fontSize: 18, color: '#0a0e16' }} />
        </Box>
      </Box>
      {compact ? (
        <Typography variant="h6" noWrap sx={{ color: 'text.primary', minWidth: 0 }}>{t(pageKey)}</Typography>
      ) : (
        <>
          <Typography variant="h6" component={RouterLink} to="/"
            onClick={(e) => {
              e.preventDefault();
              runGuardedLeave(t('common.unsavedConfirm'), () => navigate('/'));
            }}
            sx={{ fontWeight: 700, textDecoration: 'none',
            color: 'text.primary', letterSpacing: '-0.01em', whiteSpace: 'nowrap' }}>{t('app.title')}</Typography>
          <Tooltip
            arrow
            placement="bottom"
            title={`${t('common.buildInfoShort')}: ${formatBuildTime(APP_BUILD_TIME) || '—'} · ${APP_SOURCE_REV}`}
          >
            <Typography variant="caption" className="mono" sx={{ color: 'var(--cy-cyan)', fontWeight: 600, cursor: 'default' }}>
              v{APP_VERSION}
            </Typography>
          </Tooltip>
        </>
      )}
    </Box>
  );
}

export default function TopBar() {
  const { effectiveMode } = useThemeMode();
  const dark = effectiveMode === 'dark';
  // The full title, navigation and settings need more room than the tablet viewport provides.
  const compact = useMediaQuery('(max-width:1199.95px)');
  const [helpOpen, setHelpOpen] = useState(false);
  const openHelp = () => setHelpOpen(true);

  return (
    <AppBar position="sticky" elevation={0} sx={{
      // [D394] 顶栏按「实际生效主题」取色：旧实现按 mode 判断且两支都是暗底，
      // 白天模式下黑底配深色文字，导航与右上角按钮几乎看不见。浅色改为白底深字。
      zIndex: (t) => t.zIndex.appBar,
      background: dark
        ? 'linear-gradient(90deg, rgba(10, 14, 22, 0.88) 0%, rgba(17, 24, 39, 0.82) 100%)'
        : 'linear-gradient(90deg, rgba(255, 255, 255, 0.88) 0%, rgba(241, 245, 249, 0.84) 100%)',
      color: dark ? '#e2e8f0' : '#0f172a',
      borderBottom: dark ? '1px solid rgba(0, 212, 255, 0.16)' : '1px solid rgba(3, 105, 161, 0.16)',
      backdropFilter: 'blur(18px) saturate(160%)',
      WebkitBackdropFilter: 'blur(18px) saturate(160%)',
      boxShadow: dark
        ? '0 12px 32px -24px rgba(0, 212, 255, 0.35)'
        : '0 12px 28px -24px rgba(15, 23, 42, 0.35)',
    }}>
      <Toolbar sx={{ minHeight: '56px !important', gap: 1 }}>
        <TopBarBrand compact={compact} />
        {compact ? <MobileNavigation onHelp={openHelp} /> : (
          <>
            <TopNav />
            <Box sx={{ ml: 'auto' }}><TopBarControls onHelp={openHelp} /></Box>
          </>
        )}
      </Toolbar>
      <HelpCenter open={helpOpen} onClose={() => setHelpOpen(false)} />
    </AppBar>
  );
}
