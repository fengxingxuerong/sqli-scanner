import { useEffect } from 'react';
import { Alert, Button, Snackbar } from '@mui/material';
import { useTranslation } from 'react-i18next';
import { useScanStore } from '../store/scanStore';

/** Migrate legacy local history as soon as the app starts, without blocking the first screen. */
export default function HistoryPersistenceBootstrap() {
  const { t } = useTranslation();
  const initializeHistory = useScanStore((state) => state.initializeHistory);
  const retry = useScanStore((state) => state.flushHistory);
  const status = useScanStore((state) => state.historyStorageStatus);
  const message = useScanStore((state) => state.historyStorageError);
  useEffect(() => { void initializeHistory(); }, [initializeHistory]);
  return (
    <Snackbar open={status === 'error'} anchorOrigin={{ vertical: 'bottom', horizontal: 'center' }}>
      <Alert severity="error" action={<Button color="inherit" size="small" onClick={() => void retry()}>{t('history.retryStorage')}</Button>}>
        {t('history.storageFailed', { message })}
      </Alert>
    </Snackbar>
  );
}
