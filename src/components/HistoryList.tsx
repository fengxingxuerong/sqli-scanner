import { useEffect, useState } from 'react';
import { Pagination, Stack } from '@mui/material';
import { useTranslation } from 'react-i18next';
import HistoryRowCard from './HistoryRowCard';
import { canResumeHistory } from '../store/historyRecords';
import type { MergedHistoryRow } from '../shared/historyMerge';
import { paginateRows } from '../shared/historyQuery';
import type { MouseEvent } from 'react';

interface HistoryListProps {
  rows: MergedHistoryRow[];
  onResume: (row: MergedHistoryRow) => void;
  onDelete: (event: MouseEvent, scanId: string) => void;
  onGoto: (scanId: string) => void;
  /** 当前正在续跑的 scanId（防止重复点击） */
  resumingId?: string | null;
  /** 筛选条件签名：变化时页码归 1，避免停留在旧页看到空白 */
  filterKey?: string;
}

const PAGE_SIZE = 20;

export default function HistoryList({ rows, onResume, onDelete, onGoto, resumingId = null, filterKey = '' }: HistoryListProps) {
  const { t } = useTranslation();
  const [page, setPage] = useState(1);

  useEffect(() => {
    setPage(1);
  }, [filterKey]);

  const paged = paginateRows(rows, page, PAGE_SIZE);

  return (
    <Stack spacing={2}>
      {paged.rows.map((row) => (
        <HistoryRowCard
          key={row.scanId}
          row={row}
          canResume={canResumeHistory}
          onResume={onResume}
          onDelete={onDelete}
          onGoto={onGoto}
          resuming={resumingId === row.scanId}
          resumeDisabled={resumingId !== null}
        />
      ))}
      {paged.pages > 1 && (
        <Pagination
          count={paged.pages}
          page={paged.page}
          onChange={(_, value) => setPage(value)}
          aria-label={t('history.pagination')}
          sx={{ alignSelf: 'center' }}
        />
      )}
    </Stack>
  );
}
