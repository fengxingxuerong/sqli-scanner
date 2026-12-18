// ============================================================================
// HomeRecentRow —— 首页「最近扫描」单行（D408 从 HomeRecent 拆出）
//
// 拆出原因：HomeRecent 函数体 113 行超过复杂度门禁软上限 100；单行渲染是自含单元
// （自己的取色、风险/摘要判读、键盘可达与点击跳转），与 HistoryRowCard 同一分工方式。
// 判读口径与历史页 HistoryRowCard 保持一致：
//   · inconclusive 且无命中不展示兜底风险等级 → 「风险未知」+「结论不可信」；
//   · 目标 URL 取合并行的 target（服务端行胜出，本地行退回本地 target）。
// ============================================================================
import { useNavigate } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { Box, Button, Chip, Stack, Typography } from '@mui/material';
import ArrowForwardIcon from '@mui/icons-material/ArrowForward';
import i18n from '../../i18n';
import { historyEngine } from '../../store/historyRecords';
import type { MergedHistoryRow } from '../../shared/historyMerge';
import type { RiskLevel } from '../../shared/types';

/** 风险等级 → Chip 语义色（与 HistoryPage 保持同一映射口径） */
const RISK_CHIP_COLOR: Record<RiskLevel, 'error' | 'warning' | 'info' | 'success'> = {
  Critical: 'error',
  High: 'warning',
  Medium: 'info',
  Low: 'success',
};

/** 风险等级 → 条目左侧色条取色 */
const RISK_BAR: Record<RiskLevel, string> = {
  Critical: 'var(--cy-magenta)',
  High: 'var(--cy-amber)',
  Medium: 'var(--cy-cyan)',
  Low: 'var(--cy-lime)',
};

/** inconclusive 且无命中时不展示兜底风险等级（与 HistoryRowCard 同口径，避免「低危 + 结论不可信」） */
function rowRisk(row: MergedHistoryRow): RiskLevel | null {
  return row.verdict === 'inconclusive' && row.vulns === 0 ? null : row.riskLevel;
}

/** 行摘要：inconclusive 且无命中时不得显示「未发现漏洞」 */
function summaryOf(row: MergedHistoryRow, t: (key: string, opts?: Record<string, unknown>) => string): { text: string; warn: boolean } {
  if (row.vulns > 0) return { text: t('history.vulns', { count: row.vulns }), warn: false };
  if (row.verdict === 'inconclusive') return { text: t('history.inconclusive'), warn: true };
  return { text: t('history.noVulns'), warn: false };
}

function formatTime(iso: string | null): string {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  const locale = i18n.language.startsWith('zh') ? 'zh-CN' : 'en-US';
  return d.toLocaleString(locale, { month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' });
}

export default function HomeRecentRow({ row }: { row: MergedHistoryRow }) {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const goto = () => navigate(`/report/${row.scanId}`);
  const risk = rowRisk(row);
  const summary = summaryOf(row, t);
  const targetUrl = row.target || t('home.unknownTarget');
  const isSqlmap = row.local ? historyEngine(row.local) === 'sqlmap' : false;

  return (
    <Box
      onClick={goto}
      role="button"
      tabIndex={0}
      aria-label={`${t('home.viewAll')} ${targetUrl}`}
      onKeyDown={(e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          goto();
        }
      }}
      sx={{
        px: 1.5,
        py: 1.5,
        cursor: 'pointer',
        display: 'flex',
        alignItems: 'center',
        gap: 2,
        flexWrap: 'wrap',
        borderLeft: `2px solid ${risk ? RISK_BAR[risk] : 'var(--cy-line)'}`,
        pl: 1.5,
        transition: 'background-color 0.15s ease, transform 0.15s ease',
        '&:hover': {
          bgcolor: 'action.hover',
          transform: 'translateX(2px)',
        },
      }}
    >
      <Box sx={{ minWidth: 0, flex: 1 }}>
        <Typography variant="body1" noWrap sx={{ fontWeight: 600 }}>
          {targetUrl}
        </Typography>
        <Typography variant="caption" className="mono" sx={{ color: "text.secondary" }}>
          {row.scanId} · {formatTime(row.finishedAt)}
          {' · '}
          <Box component="span" sx={{ color: summary.warn ? 'warning.main' : 'inherit' }}>
            {summary.text}
          </Box>
        </Typography>
      </Box>
      <Stack
        direction="row"
        spacing={1}
        sx={{ alignItems: "center", flexShrink: 0 }}>
        {isSqlmap && (
          <Chip label="sqlmap" size="small" color="secondary" variant="outlined" />
        )}
        {risk ? (
          <Chip
            label={t('history.risk', { level: t(`risk.${risk.toLowerCase()}`) })}
            size="small"
            color={RISK_CHIP_COLOR[risk]}
            variant="outlined"
          />
        ) : (
          <Chip label={t('history.riskUnknown')} size="small" variant="outlined" />
        )}
        <Button size="small" endIcon={<ArrowForwardIcon />} onClick={(e) => { e.stopPropagation(); goto(); }}>
          {t('history.view')}
        </Button>
      </Stack>
    </Box>
  );
}