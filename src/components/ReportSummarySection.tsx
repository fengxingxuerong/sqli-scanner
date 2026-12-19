// ReportSummarySection —— 报告头部摘要区（风险等级卡片 + 风险统计卡片 + 可视化图表）
// [P0-FIX] 从 ReportPage.tsx 拆分：ReportPage 仅保留编排/标签页，此组件负责纯展示逻辑
// （图表计算 + 渲染），使主页面文件瘦身、职责清晰。

import { useMemo } from 'react';
import { useTranslation } from 'react-i18next';
import {
  Box, Typography, Card, CardContent, Grid, Stack, Chip, Alert, Button,
} from '@mui/material';
import type { ReportModel, SqlmapVulnEntry, Vulnerability } from '../shared/types';
import ValidityBanner from './ValidityBanner';
import CyberPanel from './cyber/CyberPanel';
import CyberStat from './cyber/CyberStat';
import RiskRing from './RiskRing';
import SqlmapTechChart from './SqlmapTechChart';

// 风险等级 → 颜色（与 ReportPage 原 RISK_COLORS 一致，导出供 ReportPage 复用防漂移）
// 注：为保证漏洞列表卡片与摘要卡片的 WCAG 对比度一致，采用 ReportPage 原值（AA 达标）。
export const RISK_COLORS: Record<string, string> = {
  Critical: '#d32f2f',
  High: '#bf360c', // WCAG AA 5.60:1
  Medium: '#9e6b00',
  Low: '#2e7d32',
};

// 风险等级在暗色卡片上的文字色由 cyber.css 的 --risk-text-* 提供（亮色为浅主题原色）。

// 检测技术 → 颜色（与 ReportPage 原 TECHNIQUE_COLORS 一致，导出供复用）
export const TECHNIQUE_COLORS: Record<string, string> = {
  union: '#7c3aed',
  error: '#d32f2f',
  boolean: '#1565c0',
  time: '#ed6c02',
  stacked: '#2e7d32',
  oob: '#6a1b9a',
  inline: '#00838f',
  second_order: '#ad1457',
  nosql: '#00695c',
};

interface Props {
  report: ReportModel;
  isSqlmap: boolean;
  effectiveVulnCount: number;
  chartCollapsed: boolean;
  onToggleCharts: () => void;
}

// [D409] 单条技术分布条（自 ReportSummarySection 抽出的展示子组件：给 sqlmap 图表分支
// 腾出函数体/圈复杂度预算，避免主函数突破存量基线）。
function TechniqueBar({ tech, count, max }: { tech: string; count: number; max: number }) {
  const { t } = useTranslation();
  return (
    <Box className="flex items-center" sx={{ gap: 1.5 }}>
      <Typography
        variant="caption"
        sx={{ width: 130, flexShrink: 0, textAlign: 'right', color: 'text.secondary', lineHeight: '18px' }}
      >
        {t(`technique.${tech}`, { defaultValue: tech })}
      </Typography>
      <Box sx={{ flex: 1, height: 18, borderRadius: 1, backgroundColor: 'var(--cy-line)', overflow: 'hidden' }}>
        <Box
          sx={{
            width: `${max > 0 ? (count / max) * 100 : 0}%`,
            height: '100%',
            backgroundColor: TECHNIQUE_COLORS[tech] || '#888',
            transition: 'width 0.4s ease',
          }}
        />
      </Box>
      <Typography variant="caption" sx={{ width: 36, flexShrink: 0, textAlign: 'right', fontWeight: 600 }}>
        {count}
      </Typography>
    </Box>
  );
}

// [D418] 有效 DBMS 展示：优先 report.dbms；旧报告 report.dbms 为空时从漏洞条目回填，
// 最后才用 summary.dbmsEvidence（避免「未知数据库」与漏洞卡 MySQL 打架）。
function effectiveDbms(report: ReportModel): string | null {
  if (report.dbms) return report.dbms;
  const fromVuln = (report.vulns || []).find((v) => v.dbms);
  if (fromVuln?.dbms) return fromVuln.dbms;
  return report.summary?.dbmsEvidence?.dbms || null;
}

// [D409] 风险卡下方元信息 chips（漏洞数/DBMS/注入点/时间）抽成子组件，压主函数圈复杂度
function SummaryMetaChips({ report, isSqlmap, effectiveVulnCount }: {
  report: ReportModel; isSqlmap: boolean; effectiveVulnCount: number;
}) {
  const { t, i18n } = useTranslation();
  const fmt = (iso: string | undefined) =>
    iso ? new Date(iso).toLocaleString(i18n.language.startsWith('zh') ? 'zh-CN' : 'en-US') : '';
  return (
    <Stack direction="row" spacing={2} sx={{ flexWrap: "wrap" }}>
      <Chip
        label={isSqlmap
          ? t('report.vulnCountSqlmap', { count: effectiveVulnCount })
          : t('report.vulnCount', { count: effectiveVulnCount })}
        color={effectiveVulnCount > 0 ? 'error' : 'success'}
        size="small"
      />
      <Chip label={effectiveDbms(report) || t('report.unknownDbms')} variant="outlined" size="small" />
      <Chip label={t('report.injectionPointCount', { count: report.points?.length || 0 })} variant="outlined" size="small" />
      <Chip label={fmt(report.startedAt)} variant="outlined" size="small" />
    </Stack>
  );
}

export default function ReportSummarySection({
  report,
  isSqlmap,
  effectiveVulnCount,
  chartCollapsed,
  onToggleCharts,
}: Props) {
  const { t } = useTranslation();
  const vulns: Vulnerability[] = useMemo(() => report.vulns || [], [report.vulns]);
  const sqlmapVulns: SqlmapVulnEntry[] = (report.sqlmap?.vulns || []).filter((v) => !!v && !!v.raw);
  const riskLevel = report.riskLevel || 'Low';
  const riskColor = RISK_COLORS[riskLevel] || '#388e3c';

  // 可视化数据：技术分布 + 风险等级环形图（useMemo 避免每次渲染重复计算）
  const { techniqueEntries, maxTechCount, riskRing, ringSegments, totalVulns, ringCirc, ringRadius, riskCounts } = useMemo(() => {
    const techniqueCounts = vulns.reduce<Record<string, number>>((acc, v) => {
      const tk = v.technique || 'unknown';
      acc[tk] = (acc[tk] || 0) + 1;
      return acc;
    }, {});
    const techniqueEntries = Object.entries(techniqueCounts).sort((a, b) => b[1] - a[1]);
    const maxTechCount = techniqueEntries.length ? techniqueEntries[0][1] : 0;
    const riskRing = [
      { key: 'Critical', color: RISK_COLORS.Critical },
      { key: 'High', color: RISK_COLORS.High },
      { key: 'Medium', color: RISK_COLORS.Medium },
      { key: 'Low', color: RISK_COLORS.Low },
    ].map((seg) => ({ ...seg, count: vulns.filter((v) => v.riskLevel === seg.key).length }));
    const totalVulns = vulns.length;
    const ringRadius = 60;
    const ringCirc = 2 * Math.PI * ringRadius;
    const ringSegments = riskRing.reduce<Array<typeof riskRing[number] & { len: number; offset: number }>>(
      (arr, seg) => {
        const len = totalVulns > 0 ? (seg.count / totalVulns) * ringCirc : 0;
        const offset = arr.length ? arr[arr.length - 1].offset + arr[arr.length - 1].len : 0;
        return [...arr, { ...seg, len, offset }];
      },
      [],
    );
    const riskCounts = {
      critical: vulns.filter(v => v.riskLevel === 'Critical').length,
      high: vulns.filter(v => v.riskLevel === 'High').length,
      medium: vulns.filter(v => v.riskLevel === 'Medium').length,
      low: vulns.filter(v => v.riskLevel === 'Low').length,
    };
    return { techniqueEntries, maxTechCount, riskRing, ringSegments, totalVulns, ringCirc, ringRadius, riskCounts };
  }, [vulns]);

  return (
    <>
      {/* 结论可信度 Banner（[P0-FIX] A 项）：inconclusive=warning / 阴性可信=info / 命中且可信=info；
          旧报告（无 verdict/validity）不渲染，保持向后兼容 */}
      <ValidityBanner report={report} className="mb-4" />

      {/* 风险等级卡片 */}
      <Card className="mb-4" sx={{ borderLeft: `6px solid ${riskColor}` }}>
        <CardContent>
          <Grid container spacing={3} sx={{ alignItems: "center" }}>
            <Grid size={{ xs: 12, md: 3 }} className="text-center">
              <Typography
                variant="h3"
                sx={{ fontWeight: 700, color: `var(--risk-text-${riskLevel.toLowerCase()}, ${riskColor})` }}>
                {t(`risk.${riskLevel.toLowerCase()}`, { defaultValue: riskLevel })}
              </Typography>
              <Typography variant="caption" sx={{ color: "text.secondary" }}>{t('report.riskLevel')}</Typography>
            </Grid>
            <Grid size={{ xs: 12, md: 9 }}>
              <Stack spacing={1}>
                <Typography variant="h6" sx={{ fontWeight: 600 }}>
                  {report.target?.baseUrl || t('report.unknownTarget')}
                </Typography>
                <SummaryMetaChips report={report} isSqlmap={isSqlmap} effectiveVulnCount={effectiveVulnCount} />
              </Stack>
            </Grid>
          </Grid>
        </CardContent>
      </Card>

      {/* 统计卡片 —— [D107] 换 CyberStat：数字等宽对齐，每级附一句话「意味着什么」，
          避免只给个 Critical/High 让非安全岗的人看不懂严重性差别 */}
      <Grid container spacing={2} className="mb-4">
        <Grid size={{ xs: 6, md: 3 }}>
          <CyberStat
            value={isSqlmap ? sqlmapVulns.length : riskCounts.critical}
            label={isSqlmap ? t('report.stat.hit') : t('risk.critical')}
            hint={isSqlmap ? t('report.stat.hitHint') : t('report.stat.criticalHint')}
            tone="danger"
          />
        </Grid>
        <Grid size={{ xs: 6, md: 3 }}>
          <CyberStat
            // sqlmap 确认的注入点按「高危」计入（与 wrapSqlmapReport 的 riskLevel=High 同口径），
            // 避免总览写 High 而「高危」卡显示 0 的自相矛盾
            value={isSqlmap ? sqlmapVulns.length : riskCounts.high}
            label={t('risk.high')}
            hint={t('report.stat.highHint')}
            tone="warn"
          />
        </Grid>
        <Grid size={{ xs: 6, md: 3 }}>
          <CyberStat
            value={isSqlmap ? 0 : riskCounts.medium}
            label={t('risk.medium')}
            hint={t('report.stat.mediumHint')}
            tone="cyan"
          />
        </Grid>
        <Grid size={{ xs: 6, md: 3 }}>
          <CyberStat
            value={isSqlmap ? 0 : riskCounts.low}
            label={t('risk.low')}
            hint={t('report.stat.lowHint')}
            tone="success"
          />
        </Grid>
      </Grid>

      {/* 可视化图表：sqlmap 报告走技术分布专用图（无分级风险）；内置引擎走原有双图 */}
      {isSqlmap ? (
        sqlmapVulns.length === 0 ? (
          <Alert severity="info" variant="outlined" className="mb-4">
            {t('report.charts.noData')}
          </Alert>
        ) : (
          <SqlmapTechChart vulns={sqlmapVulns} />
        )
      ) : vulns.length === 0 ? (
        <Alert severity="info" variant="outlined" className="mb-4">
          {t('report.charts.noData')}
        </Alert>
      ) : (
        <CyberPanel
          className="mb-4"
          title={t('report.charts.title')}
          desc={t('report.charts.desc')}
          actions={
            <Button size="small" onClick={onToggleCharts}>
              {chartCollapsed ? t('report.charts.expand') : t('report.charts.collapse')}
            </Button>
          }
        >
            {!chartCollapsed && (
            <Grid container spacing={3}>
              {/* 漏洞技术分布条形图 */}
              <Grid size={{ xs: 12, md: 7 }}>
                <Typography variant="subtitle2" className="mb-2" sx={{ fontWeight: 600 }}>
                  {t('report.charts.techniqueDistribution')}
                </Typography>
                <Stack spacing={1.5}>
                  {techniqueEntries.map(([tech, count]) => (
                    <TechniqueBar key={tech} tech={tech} count={count} max={maxTechCount} />
                  ))}
                </Stack>
              </Grid>

              {/* 风险等级环形图 */}
              <Grid size={{ xs: 12, md: 5 }}>
                <Typography variant="subtitle2" align="center" className="mb-1" sx={{ fontWeight: 600 }}>
                  {t('report.charts.riskDistribution')}
                </Typography>
                <RiskRing
                  ringSegments={ringSegments}
                  ringRadius={ringRadius}
                  ringCirc={ringCirc}
                  totalVulns={totalVulns}
                  riskRing={riskRing}
                />
              </Grid>
            </Grid>
            )}
        </CyberPanel>
      )}
    </>
  );
}
