import { Box, IconButton, ToggleButton, ToggleButtonGroup, Tooltip } from '@mui/material';
import HelpOutlineIcon from '@mui/icons-material/HelpOutlineOutlined';
import WbSunnyIcon from '@mui/icons-material/WbSunny';
import DarkModeIcon from '@mui/icons-material/DarkMode';
import SettingsBrightnessIcon from '@mui/icons-material/SettingsBrightness';
import { useTranslation } from 'react-i18next';
import { useThemeMode } from '../shared/themeMode';
import { storageSet } from '../shared/safeStorage';

export default function TopBarControls({ onHelp, compact = false }: { onHelp: () => void; compact?: boolean }) {
  const { mode, setMode } = useThemeMode();
  const { t, i18n } = useTranslation();
  const controlSx = { px: 1, minWidth: compact ? 44 : 36, minHeight: compact ? 44 : undefined };
  return (
    <Box sx={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 1 }}>
      <Tooltip title={t('topbar.helpTip')} placement="bottom" arrow>
        <IconButton size="small" aria-label={t('topbar.help')} onClick={onHelp}
          sx={{ ...controlSx, color: compact ? 'text.primary' : 'var(--cy-cyan)', border: '1px solid var(--cy-line-strong)' }}>
          <HelpOutlineIcon fontSize="small" />
        </IconButton>
      </Tooltip>
      <ToggleButtonGroup value={i18n.language} exclusive size="small" aria-label="Language switch"
        onChange={(_, value) => { if (value) { void i18n.changeLanguage(value); storageSet('sqli_lang', value); } }}>
        <ToggleButton value="zh" aria-label="Chinese" sx={controlSx}>中</ToggleButton>
        <ToggleButton value="en" aria-label="English" sx={controlSx}>EN</ToggleButton>
      </ToggleButtonGroup>
      <ToggleButtonGroup value={mode} exclusive size="small" aria-label="Theme switch"
        onChange={(_, value) => { if (value) setMode(value); }}>
        <ToggleButton value="light" aria-label="Light theme" sx={controlSx}><WbSunnyIcon fontSize="small" /></ToggleButton>
        <ToggleButton value="system" aria-label="System theme" sx={controlSx}><SettingsBrightnessIcon fontSize="small" /></ToggleButton>
        <ToggleButton value="dark" aria-label="Dark theme" sx={controlSx}><DarkModeIcon fontSize="small" /></ToggleButton>
      </ToggleButtonGroup>
    </Box>
  );
}
