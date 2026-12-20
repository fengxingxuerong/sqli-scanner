// SqlmapVulnCard —— sqlmap 确认注入的漏洞卡片（D409 自 ReportPage 拆出）
// 小白视角：不只看原始命中行，先用人话讲清「这是什么」+「怎么修」，原始行收进折叠区。
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Box, Button, Card, CardContent, Chip, Stack, Typography } from '@mui/material';
import type { SqlmapVulnEntry } from '../shared/types';
import { techniqueLabel } from '../shared/sqlmapTechnique';

export default function SqlmapVulnCard({ v }: { v: SqlmapVulnEntry }) {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  const what = v.param
    ? t('report.sqlmapVuln.what', { param: v.param })
    : t('report.sqlmapVuln.whatUnknown');
  return (
    <Card variant="outlined" sx={{ borderLeft: '4px solid #d32f2f' }}>
      <CardContent className="py-3">
        <Stack
          direction="row"
          spacing={1}
          useFlexGap
          sx={{ justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap' }}>
          <Box>
            <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
              {v.param ? t('report.sqlmapVuln.param', { param: v.param }) : t('report.sqlmapVuln.unknownParam')}
            </Typography>
            <Typography variant="caption" sx={{ color: 'text.secondary' }}>{t('report.sqlmapVuln.confirmedInjection')}</Typography>
          </Box>
          <Stack direction="row" spacing={1} sx={{ alignItems: 'center' }}>
            {/* [D421] 参数位置（GET/POST/COOKIE/(custom) HEADER…）：取自 sqlmap 摘要块 `Parameter: id (GET)` */}
            {v.location && (
              <Chip
                label={t('report.sqlmapVuln.locationChip', { location: v.location })}
                size="small"
                variant="outlined"
              />
            )}
            <Chip label={techniqueLabel(v.technique || '', t)} size="small" sx={{ backgroundColor: '#1565c0', color: '#fff' }} />
            {/* [D366 F-4] 不伪造风险等级：sqlmap 桥只输出 param/technique/raw，没有风险字段 */}
            <Chip label={t('report.sqlmapVuln.confirmedBadge')} size="small" sx={{ backgroundColor: '#1565c0', color: '#fff' }} />
          </Stack>
        </Stack>

        {/* [D421] sqlmap 细分类型（每条 Type 的 Title）：小白能看懂「布尔盲注里的哪一类」 */}
        {Array.isArray(v.titles) && v.titles.length > 0 && (
          <Typography variant="caption" sx={{ color: 'text.secondary', display: 'block' }} className="mt-1">
            {t('report.sqlmapVuln.titles', { titles: v.titles.join(' / ') })}
          </Typography>
        )}

        <Typography variant="body2" className="mt-2">{what}</Typography>

        <Box
          className="mt-2"
          sx={{ p: 1.5, borderRadius: 1.5, border: '1px solid var(--cy-line)', bgcolor: 'var(--cy-cyan-faint)' }}>
          <Typography variant="caption" sx={{ fontWeight: 700, color: 'text.secondary' }}>
            {t('report.sqlmapVuln.fixTitle')}
          </Typography>
          <Typography variant="body2" sx={{ mt: 0.25 }}>{t('report.sqlmapVuln.fix')}</Typography>
        </Box>

        <Button
          size="small"
          className="mt-2"
          aria-expanded={open}
          onClick={() => setOpen(!open)}>
          {t(open ? 'report.sqlmapVuln.hideRaw' : 'report.sqlmapVuln.showRaw')}
        </Button>
        {open && (
          <Box
            component="pre"
            className="cyber-terminal mt-1 p-2"
            sx={{ fontSize: '0.75rem', whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>
            {v.raw}
          </Box>
        )}
      </CardContent>
    </Card>
  );
}