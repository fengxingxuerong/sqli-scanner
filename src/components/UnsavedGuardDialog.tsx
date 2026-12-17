// [D387] 全局未保存内容确认框：替代在 Tauri WebView2 中静默放行的 window.confirm。
import { useSyncExternalStore } from 'react';
import {
  Button, Dialog, DialogActions, DialogContent, DialogContentText, DialogTitle,
} from '@mui/material';
import { useTranslation } from 'react-i18next';
import { getPendingLeave, resolvePendingLeave, subscribeUnsavedGuard } from '../shared/unsavedGuard';

export default function UnsavedGuardDialog() {
  const { t } = useTranslation();
  const pending = useSyncExternalStore(subscribeUnsavedGuard, getPendingLeave, () => null);
  const open = pending !== null;
  return (
    <Dialog
      open={open}
      onClose={() => resolvePendingLeave(false)}
      maxWidth="xs"
      fullWidth
      aria-labelledby="unsaved-guard-title"
    >
      <DialogTitle id="unsaved-guard-title">{t('common.unsavedTitle')}</DialogTitle>
      <DialogContent>
        <DialogContentText sx={{ wordBreak: 'break-word' }}>{pending?.message ?? ''}</DialogContentText>
      </DialogContent>
      <DialogActions>
        <Button onClick={() => resolvePendingLeave(false)}>{t('common.cancel')}</Button>
        <Button color="warning" variant="contained" onClick={() => resolvePendingLeave(true)}>
          {t('common.leaveConfirm')}
        </Button>
      </DialogActions>
    </Dialog>
  );
}
