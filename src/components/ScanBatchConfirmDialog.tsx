// [D404] 批量破坏性操作整批二次确认弹窗（自带「拖库」/ sqlmap 拖库·OS Shell·读文件）。
// 与单条启动的 ScanConfirmDialogs 同一口径，只是文案点明「本批 N 个目标都会执行」。
import { useRef } from 'react';
import {
  Dialog, DialogTitle, DialogContent, DialogContentText, DialogActions, Button,
} from '@mui/material';
import { useTranslation } from 'react-i18next';
import type { DestructiveKind } from '../shared/scanDestructive';

interface Props {
  /** null = 不显示；'extract' = 自带引擎拖库；'sqlmap' = sqlmap 破坏性选项。 */
  kind: DestructiveKind | null;
  count: number;
  onCancel: () => void;
  onConfirm: () => void;
}

export default function ScanBatchConfirmDialog({ kind, count, onCancel, onConfirm }: Props) {
  const { t } = useTranslation();
  // 关闭动画期间 kind 已变回 null：沿用上一次的非空类型，否则退场那一帧会闪成另一套文案（真机实测）。
  const lastKind = useRef<DestructiveKind>('extract');
  if (kind !== null) lastKind.current = kind;
  const sqlmap = (kind ?? lastKind.current) === 'sqlmap';

  return (
    <Dialog open={kind !== null} onClose={onCancel} fullWidth maxWidth="xs">
      <DialogTitle>{sqlmap ? t('batch.confirm.sqlmapTitle') : t('batch.confirm.extractTitle')}</DialogTitle>
      <DialogContent>
        <DialogContentText>
          {sqlmap ? t('batch.confirm.sqlmapBody', { count }) : t('batch.confirm.extractBody', { count })}
        </DialogContentText>
      </DialogContent>
      <DialogActions>
        <Button onClick={onCancel}>{t('batch.confirm.cancel')}</Button>
        <Button variant="contained" color={sqlmap ? 'error' : 'warning'} onClick={onConfirm}>
          {t('batch.confirm.confirm')}
        </Button>
      </DialogActions>
    </Dialog>
  );
}