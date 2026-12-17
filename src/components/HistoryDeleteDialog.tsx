// [D387] 历史记录删除二次确认：防止误删本机历史/报告快照（服务端台账不受影响）。
import {
  Button, Dialog, DialogActions, DialogContent, DialogContentText, DialogTitle,
} from '@mui/material';
import { useTranslation } from 'react-i18next';

interface HistoryDeleteDialogProps {
  open: boolean;
  target: string;
  scanId: string;
  onCancel: () => void;
  onConfirm: () => void;
}

export default function HistoryDeleteDialog({ open, target, scanId, onCancel, onConfirm }: HistoryDeleteDialogProps) {
  const { t } = useTranslation();
  const shown = target || scanId.slice(0, 8);
  return (
    <Dialog open={open} onClose={onCancel} aria-labelledby="history-delete-title" maxWidth="xs" fullWidth>
      <DialogTitle id="history-delete-title">{t('history.deleteConfirmTitle')}</DialogTitle>
      <DialogContent>
        <DialogContentText sx={{ wordBreak: 'break-word' }}>
          {t('history.deleteConfirmBody', { target: shown })}
        </DialogContentText>
        <DialogContentText variant="caption" sx={{ mt: 1, display: 'block' }}>
          {t('history.deleteConfirmHint')}
        </DialogContentText>
      </DialogContent>
      <DialogActions>
        <Button onClick={onCancel}>{t('common.cancel')}</Button>
        <Button color="error" variant="contained" onClick={onConfirm}>{t('history.deleteConfirmAction')}</Button>
      </DialogActions>
    </Dialog>
  );
}
