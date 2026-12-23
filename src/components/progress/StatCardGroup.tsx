// StatCardGroup -- summary stat cards (points / tested / vulns / waf / elapsed)

import { Paper, Typography, Stack } from '@mui/material';
import { useTranslation } from 'react-i18next';

export interface StatCardGroupProps {
  total: number;
  pointsTested: number;
  vulnFound: number;
  wafDetected: number;
  elapsed: string;
  /** [2026-12-24] 首个命中耗时（来自 first_finding.elapsedMs）；空串不渲染 */
  firstHit?: string;
  running: boolean;
  /** sqlmap 不回传 point_* 事件：隐藏「检测点 / 已测试」两张空卡，避免整屏占位符 '-' */
  hidePointStats?: boolean;
}

export default function StatCardGroup({ total, pointsTested, vulnFound, wafDetected, elapsed, firstHit = '', running, hidePointStats = false }: StatCardGroupProps) {
  const { t } = useTranslation();
  return (
    <Stack direction="row" spacing={2} useFlexGap sx={{ flexWrap: "wrap" }}>
      {!hidePointStats && (
        <Paper variant="outlined" sx={{ px: 1.5, py: 0.8, borderRadius: 2 }}>
          <Typography variant="caption" sx={{ color: "text.secondary" }}>{t('progress.points')}</Typography>
          <Typography variant="body2" sx={{ fontWeight: 700 }}>{total || '-'}</Typography>
        </Paper>
      )}
      {!hidePointStats && (
        <Paper variant="outlined" sx={{ px: 1.5, py: 0.8, borderRadius: 2 }}>
          <Typography variant="caption" sx={{ color: "text.secondary" }}>{t('progress.tested')}</Typography>
          <Typography variant="body2" sx={{ fontWeight: 700 }}>{pointsTested || '-'}</Typography>
        </Paper>
      )}
      <Paper variant="outlined" sx={{ px: 1.5, py: 0.8, borderRadius: 2 }}>
        <Typography variant="caption" sx={{ color: "text.secondary" }}>{t('progress.vulns')}</Typography>
        <Typography variant="body2" color={vulnFound > 0 ? 'error.main' : 'inherit'} sx={{ fontWeight: 700 }}>
          {vulnFound > 0 ? `${vulnFound} !` : (vulnFound === 0 && !running ? t('progress.safe') : '-')}
        </Typography>
      </Paper>
      {wafDetected > 0 && (
        <Paper variant="outlined" sx={{ px: 1.5, py: 0.8, borderRadius: 2, borderColor: 'warning.main' }}>
          <Typography variant="caption" sx={{ color: "text.secondary" }}>{t('progress.waf')}</Typography>
          <Typography
            variant="body2"
            sx={{ fontWeight: 700, color: "warning.main" }}>{t('progress.detected')}</Typography>
        </Paper>
      )}
      {firstHit && (
        <Paper variant="outlined" sx={{ px: 1.5, py: 0.8, borderRadius: 2 }}>
          <Typography variant="caption" sx={{ color: "text.secondary" }}>{t('progress.firstHit')}</Typography>
          <Typography variant="body2" sx={{ fontWeight: 700 }}>{firstHit}</Typography>
        </Paper>
      )}
      {elapsed && (
        <Paper variant="outlined" sx={{ px: 1.5, py: 0.8, borderRadius: 2 }}>
          <Typography variant="caption" sx={{ color: "text.secondary" }}>{t('progress.elapsed')}</Typography>
          <Typography variant="body2" sx={{ fontWeight: 700 }}>{elapsed}</Typography>
        </Paper>
      )}
    </Stack>
  );
}
