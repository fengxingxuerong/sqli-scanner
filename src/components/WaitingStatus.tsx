import { useEffect, useState } from 'react';
import { Box, LinearProgress, Typography } from '@mui/material';
import { useTranslation } from 'react-i18next';
import { APP_VERSION } from '../shared/appMeta';

export default function WaitingStatus({ startup = false }: { startup?: boolean }) {
  const { t } = useTranslation();
  const [seconds, setSeconds] = useState(0);
  useEffect(() => {
    const start = performance.now();
    const timer = window.setInterval(() => {
      setSeconds(Math.floor((performance.now() - start) / 1000));
    }, 1000);
    return () => window.clearInterval(timer);
  }, []);

  const label = t(startup ? 'common.engineConnecting' : 'common.pageLoading');
  return (
    <Box sx={{ minHeight: startup ? '100dvh' : 260, display: 'grid', placeItems: 'center', px: 2 }}>
      <Box sx={{ width: '100%', maxWidth: 360 }}>
        <Box sx={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', gap: 1 }}>
          <Typography variant="body2" role="status" aria-label={label}>{label}</Typography>
          {seconds > 0 && (
            <Typography variant="caption" color="text.secondary" role="timer" sx={{ fontVariantNumeric: 'tabular-nums' }}>
              {t('common.waitElapsed', { seconds })}
            </Typography>
          )}
        </Box>
        <LinearProgress aria-label={label} sx={{ my: 1.5, borderRadius: 2 }} />
        <Typography component="div" variant="body2" color="text.secondary" aria-live="polite" sx={{ minHeight: '3em' }}>
          {seconds >= 10 && t(startup ? 'common.startupDelayed' : 'common.pageDelayed')}
        </Typography>
        {startup && (
          <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mt: 1, textAlign: 'center', fontVariantNumeric: 'tabular-nums' }}>
            {t('common.startupStage')} · v{APP_VERSION}
          </Typography>
        )}
      </Box>
    </Box>
  );
}
