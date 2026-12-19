// SqlmapTechChart —— sqlmap 报告的技术分布图（D409）
// sqlmap 不输出分级风险（无 Critical/High/…），因此不渲染风险环形图，只按确认的注入技术
// 统计条形图；旧实现把 sqlmap 报告当「无漏洞数据」直接显示空态，与「命中 1」自相矛盾。
import { useMemo } from 'react';
import { useTranslation } from 'react-i18next';
import { Box, Stack, Typography } from '@mui/material';
import CyberPanel from './cyber/CyberPanel';
import type { SqlmapVulnEntry } from '../shared/types';
import { techniqueKey, translateTechnique } from '../shared/sqlmapTechnique';

const TECH_COLORS: Record<string, string> = {
  boolean: '#1565c0', error: '#d32f2f', union: '#7c3aed', time: '#ed6c02',
  stacked: '#2e7d32', inline: '#00838f', oob: '#6a1b9a',
};

interface Row { label: string; key: string | null; count: number }

export default function SqlmapTechChart({ vulns }: { vulns: SqlmapVulnEntry[] }) {
  const { t } = useTranslation();
  const entries = useMemo<Row[]>(() => {
    const map = new Map<string, Row>();
    for (const v of vulns) {
      for (const raw of String(v.technique || 'unknown').split(' / ')) {
        const part = raw.trim() || 'unknown';
        const label = translateTechnique(part, t);
        const cur = map.get(label);
        if (cur) cur.count += 1;
        else map.set(label, { label, key: techniqueKey(part), count: 1 });
      }
    }
    return [...map.values()].sort((a, b) => b.count - a.count);
  }, [vulns, t]);
  const max = entries.length ? entries[0].count : 0;

  return (
    <CyberPanel className="mb-4" title={t('report.charts.title')} desc={t('report.charts.sqlmapDesc')}>
      <Stack spacing={1.5}>
        {entries.map((e) => (
          <Box key={e.label} className="flex items-center" sx={{ gap: 1.5 }}>
            <Typography
              variant="caption"
              sx={{ width: 150, flexShrink: 0, textAlign: 'right', color: 'text.secondary', lineHeight: '18px' }}>
              {e.label}
            </Typography>
            <Box sx={{ flex: 1, height: 18, borderRadius: 1, backgroundColor: 'var(--cy-line)', overflow: 'hidden' }}>
              <Box
                sx={{
                  width: `${max > 0 ? (e.count / max) * 100 : 0}%`,
                  height: '100%',
                  backgroundColor: (e.key && TECH_COLORS[e.key]) || '#888',
                  transition: 'width 0.4s ease',
                }}
              />
            </Box>
            <Typography variant="caption" sx={{ width: 36, flexShrink: 0, textAlign: 'right', fontWeight: 600 }}>
              {e.count}
            </Typography>
          </Box>
        ))}
      </Stack>
    </CyberPanel>
  );
}