// [D387] 报告导出按钮组：从 ReportExport 拆出以守住组件行数/复杂度基线，
// 导出进行中（busy 非空）所有按钮统一禁用，避免并发弹多个保存对话框。
import { Box, Button, Divider, Typography } from '@mui/material';
import { useTranslation } from 'react-i18next';
import type { ExportFormat } from '../shared/reportExportFormat';

interface ReportExportButtonsProps {
  scanId: string | null;
  canExportDump: boolean;
  busy: string | null;
  /** [D409] sqlmap 报告只支持 JSON / HTML / Markdown，且没有内置引擎的拖库/提取数据概念 */
  sqlmap?: boolean;
  onExport: (format: ExportFormat) => void;
  /** [D433] 整套报告（ZIP）：HTML/JSON/Markdown(+CSV/SARIF) + manifest 一次打齐 */
  onBundle: () => void;
  onDumpExport: (format: 'csv' | 'json') => void;
}

export default function ReportExportButtons({
  scanId, canExportDump, busy, sqlmap = false, onExport, onBundle, onDumpExport,
}: ReportExportButtonsProps) {
  const { t } = useTranslation();
  const disabled = busy !== null;
  return (
    <Box className="flex gap-2 flex-wrap" sx={{ alignItems: 'center' }}>
      <Button
        variant="contained"
        size="small"
        disabled={!scanId || disabled}
        loading={busy === 'bundle'}
        title={t('reportExport.bundleHint')}
        onClick={onBundle}
      >
        {t('reportExport.bundle')}
      </Button>
      <Button variant="outlined" size="small" disabled={!scanId || disabled} loading={busy === 'json'} onClick={() => onExport('json')}>
        JSON
      </Button>
      <Button variant="outlined" size="small" disabled={!scanId || disabled} loading={busy === 'html'} onClick={() => onExport('html')}>
        HTML
      </Button>
      {!sqlmap && (
        <Button variant="outlined" size="small" disabled={!scanId || disabled} loading={busy === 'csv'} onClick={() => onExport('csv')}>
          CSV
        </Button>
      )}
      <Button variant="outlined" size="small" disabled={!scanId || disabled} loading={busy === 'markdown'} onClick={() => onExport('markdown')}>
        Markdown
      </Button>
      {!sqlmap && (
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
      )}

      {/* [D418] 没有拖库数据时整组隐藏：旧实现留一排禁用按钮 + 灰提示，占满首屏且像调试界面 */}
      {!sqlmap && canExportDump && (
        <>
          <Divider orientation="vertical" flexItem sx={{ mx: 0.5, my: 0.5 }} />
          <Typography variant="caption" sx={{ color: 'text.secondary', whiteSpace: 'nowrap' }}>
            {t('reportExport.dumpTitle')}
          </Typography>
          <Button
            variant="outlined"
            size="small"
            disabled={disabled}
            loading={busy === 'dump-csv'}
            onClick={() => onDumpExport('csv')}
          >
            {t('reportExport.dumpCsv')}
          </Button>
          <Button
            variant="outlined"
            size="small"
            disabled={disabled}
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
        </>
      )}
    </Box>
  );
}
