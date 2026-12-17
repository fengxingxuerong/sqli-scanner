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
const PAGE_KEYS: Record<string, string> = { scan: 'nav.scan', history: 'nav.history', report: 'report.title', exploit: 'nav.exploit' };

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
        <Typography variant="h6" noWrap sx={{ color: '#e2e8f0', minWidth: 0 }}>{t(pageKey)}</Typography>
      ) : (
        <>
          <Typography variant="h6" component={RouterLink} to="/"
            onClick={(e) => {
              e.preventDefault();
              runGuardedLeave(t('common.unsavedConfirm'), () => navigate('/'));
            }}
            sx={{ fontWeight: 700, textDecoration: 'none',
            color: '#e2e8f0', letterSpacing: '-0.01em', whiteSpace: 'nowrap' }}>{t('app.title')}</Typography>
          <Tooltip
            arrow
            placement="bottom"
            title={`${t('common.buildInfoShort')}: ${formatBuildTime(APP_BUILD_TIME) || '—'} · ${APP_SOURCE_REV}`}
          >
            <Typography variant="caption" className="mono" sx={{ color: 'rgba(0, 212, 255, 0.55)', fontWeight: 600, cursor: 'default' }}>
              v{APP_VERSION}
            </Typography>
          </Tooltip>
        </>
      )}
    </Box>
  );
}

export default function TopBar() {
  const { mode } = useThemeMode();
  // The full title, navigation and settings need more room than the tablet viewport provides.
  const compact = useMediaQuery('(max-width:1199.95px)');
  const [helpOpen, setHelpOpen] = useState(false);
  const openHelp = () => setHelpOpen(true);

  return (
    <AppBar position="static" elevation={0} sx={{
      background: mode === 'dark'
        ? 'linear-gradient(90deg, #0a0e16 0%, #111827 100%)'
        : 'linear-gradient(90deg, #0a0e16 0%, #1a1a2e 100%)',
      borderBottom: '1px solid rgba(0, 212, 255, 0.15)', backdropFilter: 'blur(8px)',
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
