import { useState } from 'react';
import { Pagination, Stack } from '@mui/material';
import { useTranslation } from 'react-i18next';
import HistoryRowCard from './HistoryRowCard';
import { canResumeHistory } from '../store/historyRecords';
import type { MergedHistoryRow } from '../shared/historyMerge';
import type { MouseEvent } from 'react';

interface HistoryListProps {
  rows: MergedHistoryRow[];
  onResume: (row: MergedHistoryRow) => void;
  onDelete: (event: MouseEvent, scanId: string) => void;
  onGoto: (scanId: string) => void;
}

const PAGE_SIZE = 20;

export default function HistoryList({ rows, onResume, onDelete, onGoto }: HistoryListProps) {
  const { t } = useTranslation();
  const [page, setPage] = useState(1);
  const pages = Math.max(1, Math.ceil(rows.length / PAGE_SIZE));
  const current = Math.min(page, pages);
  const visible = rows.slice((current - 1) * PAGE_SIZE, current * PAGE_SIZE);
  return (
    <Stack spacing={2}>
      {visible.map((row) => (
        <HistoryRowCard key={row.scanId} row={row} canResume={canResumeHistory} onResume={onResume} onDelete={onDelete} onGoto={onGoto} />
      ))}
      {pages > 1 && (
        <Pagination count={pages} page={current} onChange={(_, value) => setPage(value)} aria-label={t('history.pagination')}
          sx={{ alignSelf: 'center' }} />
      )}
    </Stack>
  );
}
