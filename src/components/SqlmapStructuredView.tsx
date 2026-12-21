// [D426] sqlmap 报告「提取数据」Tab：结构化展示 --dbs/--tables/--columns/--dump 结果与 SQLite 产物下载
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import {
  Alert, Box, Button, Chip, Paper, Stack, Table, TableBody, TableCell, TableContainer, TableHead, TableRow,
  Typography,
} from '@mui/material';
import type { SqlmapArtifactEntry, SqlmapStructuredResult } from '../shared/types';
import { downloadSqlmapArtifact, formatByteSize } from '../shared/sqlmapArtifacts';

const VISIBLE_TABLES = 200;
const VISIBLE_COLUMNS = 300;

interface Props {
  scanId: string;
  result: SqlmapStructuredResult | null;
  artifacts: SqlmapArtifactEntry[];
}

export default function SqlmapStructuredView({ scanId, result, artifacts }: Props) {
  const { t } = useTranslation();
  const [busyId, setBusyId] = useState('');
  const [error, setError] = useState('');
  const info = result?.info;
  const hasInfo = Boolean(info && (info.dbms || info.currentDb || info.currentUser || info.hostname || info.isDba !== null));
  const hasAnything = Boolean(
    hasInfo || result?.databases?.length || result?.tables?.length || result?.columns?.length || result?.dumps?.length || artifacts.length
  );
  if (!hasAnything) {
    return <Alert severity="info" variant="outlined">{t('report.sqlmapStructured.empty')}</Alert>;
  }

  const handleDownload = async (a: SqlmapArtifactEntry) => {
    setBusyId(a.id);
    setError('');
    try {
      await downloadSqlmapArtifact(scanId, a);
    } catch (e) {
      setError(t('report.sqlmapStructured.downloadFailed', { detail: e instanceof Error ? e.message : String(e) }));
    } finally {
      setBusyId('');
    }
  };

  const tables = result?.tables ?? [];
  const columns = result?.columns ?? [];
  const dumps = result?.dumps ?? [];
  const databases = result?.databases ?? [];
  return (
    <Stack spacing={2}>
      {error && <Alert severity="error" variant="outlined">{error}</Alert>}
      {hasInfo && (
        <Box>
          <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>{t('report.sqlmapStructured.infoTitle')}</Typography>
          <Stack direction="row" spacing={1} useFlexGap sx={{ mt: 1, flexWrap: 'wrap' }}>
            {info?.dbms && <Chip size="small" label={t('report.sqlmapStructured.dbms', { value: info.dbms })} />}
            {info?.currentDb && <Chip size="small" label={t('report.sqlmapStructured.currentDb', { value: info.currentDb })} />}
            {info?.currentUser && <Chip size="small" label={t('report.sqlmapStructured.currentUser', { value: info.currentUser })} />}
            {info?.hostname && <Chip size="small" label={t('report.sqlmapStructured.hostname', { value: info.hostname })} />}
            {info?.isDba !== null && info?.isDba !== undefined && (
              <Chip size="small" label={t('report.sqlmapStructured.isDba', { value: info.isDba ? t('report.sqlmapStructured.yes') : t('report.sqlmapStructured.no') })} />
            )}
          </Stack>
        </Box>
      )}

      {databases.length > 0 && (
        <Box>
          <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
            {t('report.sqlmapStructured.databases', { count: databases.length })}
          </Typography>
          <Stack direction="row" spacing={1} useFlexGap sx={{ mt: 1, flexWrap: 'wrap' }}>
            {databases.map((d) => <Chip key={d} size="small" variant="outlined" label={d} />)}
          </Stack>
        </Box>
      )}

      {tables.length > 0 && (
        <Box>
          <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
            {t('report.sqlmapStructured.tables', { count: tables.length })}
          </Typography>
          <Stack direction="row" spacing={1} useFlexGap sx={{ mt: 1, flexWrap: 'wrap' }}>
            {tables.slice(0, VISIBLE_TABLES).map((tb) => (
              <Chip key={`${tb.database}.${tb.name}`} size="small" variant="outlined" label={`${tb.database}.${tb.name}`} />
            ))}
          </Stack>
          {tables.length > VISIBLE_TABLES && (
            <Typography variant="caption" sx={{ color: 'text.secondary', display: 'block', mt: 1 }}>
              {t('report.sqlmapStructured.moreTables', { count: tables.length - VISIBLE_TABLES })}
            </Typography>
          )}
        </Box>
      )}

      {columns.length > 0 && (
        <Box>
          <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
            {t('report.sqlmapStructured.columns', { count: columns.length })}
          </Typography>
          <TableContainer component={Paper} variant="outlined" sx={{ mt: 1, maxHeight: 320 }}>
            <Table size="small" stickyHeader>
              <TableHead>
                <TableRow>
                  <TableCell>{t('report.sqlmapStructured.colDatabase')}</TableCell>
                  <TableCell>{t('report.sqlmapStructured.colTable')}</TableCell>
                  <TableCell>{t('report.sqlmapStructured.colName')}</TableCell>
                  <TableCell>{t('report.sqlmapStructured.colType')}</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {columns.slice(0, VISIBLE_COLUMNS).map((c) => (
                  <TableRow key={`${c.database}.${c.table}.${c.name}`}>
                    <TableCell>{c.database}</TableCell>
                    <TableCell>{c.table}</TableCell>
                    <TableCell sx={{ fontFamily: 'monospace' }}>{c.name}</TableCell>
                    <TableCell>{c.type || '-'}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </TableContainer>
          {columns.length > VISIBLE_COLUMNS && (
            <Typography variant="caption" sx={{ color: 'text.secondary', display: 'block', mt: 1 }}>
              {t('report.sqlmapStructured.moreColumns', { count: columns.length - VISIBLE_COLUMNS })}
            </Typography>
          )}
        </Box>
      )}

      {dumps.length > 0 && (
        <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>{t('report.sqlmapStructured.dumps')}</Typography>
      )}
      {dumps.map((d) => (
        <Box key={`${d.database}.${d.table}`}>
          <Typography variant="subtitle1" sx={{ fontWeight: 600 }}>{`${d.database}.${d.table}`}</Typography>
          <Typography variant="caption" sx={{ color: 'text.secondary', display: 'block', mb: 1 }}>
            {t('report.sqlmapStructured.dumpMeta', { total: d.rowCount, shown: d.rows.length })}
          </Typography>
          {d.truncated && <Alert severity="info" variant="outlined" sx={{ mb: 1, py: 0 }}>{t('report.sqlmapStructured.truncated')}</Alert>}
          {d.columns.length > 0 && (
            <TableContainer component={Paper} variant="outlined" sx={{ maxHeight: 360 }}>
              <Table size="small" stickyHeader>
                <TableHead>
                  <TableRow>{d.columns.map((c) => <TableCell key={c}>{c}</TableCell>)}</TableRow>
                </TableHead>
                <TableBody>
                  {d.rows.map((row, i) => (
                    <TableRow key={i}>
                      {d.columns.map((c) => <TableCell key={c} sx={{ wordBreak: 'break-all' }}>{row[c] ?? ''}</TableCell>)}
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </TableContainer>
          )}
        </Box>
      ))}

      {artifacts.length > 0 && (
        <Box>
          <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>{t('report.sqlmapStructured.artifacts')}</Typography>
          <Stack spacing={1} sx={{ mt: 1 }}>
            {artifacts.map((a) => (
              <Stack key={a.id} direction="row" spacing={1.5} sx={{ alignItems: 'center', flexWrap: 'wrap' }}>
                <Typography variant="body2" sx={{ fontFamily: 'monospace', wordBreak: 'break-all' }}>{a.name}</Typography>
                <Typography variant="caption" sx={{ color: 'text.secondary' }}>{formatByteSize(a.size)}</Typography>
                <Button
                  size="small"
                  variant="outlined"
                  disabled={busyId === a.id}
                  onClick={() => void handleDownload(a)}
                >
                  {busyId === a.id ? t('report.sqlmapStructured.downloading') : t('report.sqlmapStructured.download')}
                </Button>
              </Stack>
            ))}
          </Stack>
        </Box>
      )}
    </Stack>
  );
}