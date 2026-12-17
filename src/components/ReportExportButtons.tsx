// [D387] 报告导出按钮组：从 ReportExport 拆出以守住组件行数/复杂度基线，
// 导出进行中（busy 非空）所有按钮统一禁用，避免并发弹多个保存对话框。
import { Box, Button, Typography } from '@mui/material';
import { useTranslation } from 'react-i18next';
import type { ExportFormat } from '../shared/reportExportFormat';

interface ReportExportButtonsProps {
  scanId: string | null;
  canExportDump: boolean;
  busy: string | null;
  onExport: (format: ExportFormat) => void;
  onDumpExport: (format: 'csv' | 'json') => void;
}

export default function ReportExportButtons({
  scanId, canExportDump, busy, onExport, onDumpExport,
}: ReportExportButtonsProps) {
  const { t } = useTranslation();
  const disabled = busy !== null;
  return (
    <>
      <Box className="flex gap-2 flex-wrap">
        <Button variant="contained" size="small" disabled={!scanId || disabled} loading={busy === 'json'} onClick={() => onExport('json')}>
          JSON
        </Button>
        <Button variant="outlined" size="small" disabled={!scanId || disabled} loading={busy === 'html'} onClick={() => onExport('html')}>
          HTML
        </Button>
        <Button variant="outlined" size="small" disabled={!scanId || disabled} loading={busy === 'csv'} onClick={() => onExport('csv')}>
          CSV
        </Button>
        <Button variant="outlined" size="small" disabled={!scanId || disabled} loading={busy === 'markdown'} onClick={() => onExport('markdown')}>
          Markdown
        </Button>
        <Button
          variant="outlined"
          size="small"
          disabled={!scanId || disabled}
          loading={busy === 'sarif'}
          title={t('reportExport.sarifHint')}
          onClick={() => onExport('sarif')}
        >
          SARIF
        </Button>
      </Box>

      <Typography variant="subtitle2" sx={{ fontWeight: 600, mt: 1 }}>
        {t('reportExport.dumpTitle')}
      </Typography>
      <Box className="flex gap-2 flex-wrap">
        <Button
          variant="outlined"
          size="small"
          disabled={!canExportDump || disabled}
          loading={busy === 'dump-csv'}
          onClick={() => onDumpExport('csv')}
        >
          {t('reportExport.dumpCsv')}
        </Button>
        <Button
          variant="outlined"
          size="small"
          disabled={!canExportDump || disabled}
          loading={busy === 'dump-json'}
          onClick={() => onDumpExport('json')}
        >
          {t('reportExport.dumpJson')}
        </Button>
        {/* 后端 db-json（完整拖库快照，含分页续拉数据；客户端版无需后端会话但结构近似） */}
        <Button
          variant="outlined"
          size="small"
          disabled={!scanId || disabled}
          loading={busy === 'db-json'}
          onClick={() => onExport('db-json')}
        >
          {t('reportExport.dumpDbJson')}
        </Button>
      </Box>
    </>
  );
}
