// [D386] 系统诊断中心：一屏查看版本一致性、桌面壳、引擎、WebView2、数据目录、磁盘、
// 本地配置、历史数据、台账完整性、MCP 工具接口与日志状态；支持重新检测 / 复制诊断信息 /
// 导出日志。所有可复制的文本与导出的日志都经统一脱敏管道（diagnosticRedaction）。
import {
  Box, Button, Chip, CircularProgress, Container, Divider, Paper, Stack, Typography,
} from '@mui/material';
import MonitorHeartIcon from '@mui/icons-material/MonitorHeart';
import RefreshIcon from '@mui/icons-material/Refresh';
import ContentCopyIcon from '@mui/icons-material/ContentCopy';
import DownloadIcon from '@mui/icons-material/Download';
import { useTranslation } from 'react-i18next';
import PageHeader from '../components/cyber/PageHeader';
import OperationFeedback from '../components/OperationFeedback';
import type { DiagnosticStatus } from '../shared/diagnostics';
import type { CheckRow, Translate } from '../shared/diagnosticRows';
import { useDiagnosticsCenter } from '../hooks/useDiagnosticsCenter';

const STATUS_KEY: Record<DiagnosticStatus, string> = {
  ok: 'diagnostics.statusOk',
  warn: 'diagnostics.statusWarn',
  error: 'diagnostics.statusError',
  na: 'diagnostics.statusNa',
};
const STATUS_COLOR: Record<DiagnosticStatus, 'success' | 'warning' | 'error' | 'default'> = {
  ok: 'success',
  warn: 'warning',
  error: 'error',
  na: 'default',
};

function DiagnosticRow({ row, t }: { row: CheckRow; t: Translate }) {
  return (
    <Box data-testid={`diag-${row.key}`}>
      <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 1, flexWrap: 'wrap' }}>
        <Typography variant="body2" sx={{ fontWeight: 600, minWidth: 0 }}>{row.label}</Typography>
        <Chip size="small" variant="outlined" color={STATUS_COLOR[row.status]} label={t(STATUS_KEY[row.status])} />
      </Box>
      <Typography variant="body2" color="text.secondary" sx={{ mt: 0.5, wordBreak: 'break-word' }}>{row.value}</Typography>
      {row.advice && (
        <Typography variant="caption" color="warning.main" sx={{ display: 'block', mt: 0.5, wordBreak: 'break-word' }}>
          {row.advice}
        </Typography>
      )}
    </Box>
  );
}

function DiagnosticList({ rows, running, t }: { rows: CheckRow[]; running: boolean; t: Translate }) {
  const okCount = rows.filter((row) => row.status === 'ok').length;
  const issueCount = rows.filter((row) => row.status === 'error' || row.status === 'warn').length;
  return (
    <Paper variant="outlined" sx={{ p: { xs: 2, sm: 3 }, borderRadius: 3, mb: 2 }}>
      <Stack direction="row" spacing={1} sx={{ mb: 2, flexWrap: 'wrap', alignItems: 'center' }}>
        <Typography variant="subtitle1" sx={{ fontWeight: 700 }}>{t('diagnostics.overviewTitle')}</Typography>
        {running && <CircularProgress size={16} aria-label={t('diagnostics.checking')} />}
        {!running && rows.length > 0 && (
          <Typography variant="caption" color="text.secondary">
            {t('diagnostics.overviewSummary', { ok: okCount, total: rows.length, issues: issueCount })}
          </Typography>
        )}
      </Stack>
      {rows.length === 0 && running ? (
        <Typography variant="body2" color="text.secondary">{t('diagnostics.checking')}</Typography>
      ) : (
        <Stack divider={<Divider flexItem />} spacing={1.5}>
          {rows.map((row) => <DiagnosticRow key={row.key} row={row} t={t} />)}
        </Stack>
      )}
    </Paper>
  );
}

export default function DiagnosticsPage() {
  const { t } = useTranslation();
  const translate: Translate = (key, options) => String(t(key, options));
  const center = useDiagnosticsCenter();
  const { rows, running, feedback } = center;
  return (
    <Container maxWidth="md" className="py-6">
      <PageHeader icon={<MonitorHeartIcon />} title={t('diagnostics.title')} desc={t('diagnostics.subtitle')} />
      <DiagnosticList rows={rows} running={running} t={translate} />
      <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1}>
        <Button variant="contained" startIcon={<RefreshIcon />} loading={running} onClick={() => void center.runChecks()} disabled={running}>
          {t('diagnostics.rerun')}
        </Button>
        <Button variant="outlined" startIcon={<ContentCopyIcon />} onClick={() => void center.copyReport()} disabled={running || rows.length === 0}>
          {t('diagnostics.copy')}
        </Button>
        <Button variant="outlined" startIcon={<DownloadIcon />} onClick={() => void center.exportLogs()}>
          {t('diagnostics.exportLogs')}
        </Button>
      </Stack>
      <OperationFeedback feedback={feedback} onClose={center.clearFeedback} />
    </Container>
  );
}
