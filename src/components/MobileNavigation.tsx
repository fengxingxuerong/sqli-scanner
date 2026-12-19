import { useState } from 'react';
import { Box, Divider, Drawer, IconButton, Typography } from '@mui/material';
import MenuIcon from '@mui/icons-material/Menu';
import CloseIcon from '@mui/icons-material/Close';
import { useTranslation } from 'react-i18next';
import TopNav from './TopNav';
import TopBarControls from './TopBarControls';

export default function MobileNavigation({ onHelp }: { onHelp: () => void }) {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  const close = () => setOpen(false);
  return (
    <>
      <IconButton aria-label={t('topbar.openMenu')} aria-expanded={open} aria-controls={open ? 'mobile-navigation' : undefined}
        aria-haspopup="dialog" onClick={() => setOpen(true)} sx={{ width: 44, height: 44, color: 'text.primary', ml: 'auto' }}>
        <MenuIcon />
      </IconButton>
      <Drawer anchor="right" open={open} onClose={close}
        slotProps={{ paper: { id: 'mobile-navigation', role: 'dialog', 'aria-modal': true, 'aria-label': t('topbar.menuTitle'),
          sx: { width: 320, maxWidth: '100%', p: 2, borderRadius: 0 } } }}>
        <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', mb: 2 }}>
          <Typography variant="h6">{t('topbar.menuTitle')}</Typography>
          <IconButton aria-label={t('topbar.closeMenu')} onClick={close} sx={{ width: 44, height: 44 }}><CloseIcon /></IconButton>
        </Box>
        <TopNav vertical onNavigate={close} />
        <Divider sx={{ my: 3 }} />
        <TopBarControls compact onHelp={() => { close(); onHelp(); }} />
      </Drawer>
    </>
  );
}
