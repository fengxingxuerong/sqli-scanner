// 可视化报告页：风险仪表盘风格
// 大号风险等级卡片 + 漏洞列表 + 提取数据 + 一键操作
// P1-U1 增强：sqlmap 模式（report.engine==='sqlmap'）时，漏洞列表改用 report.sqlmap.vulns 渲染，
// 并新增「sqlmap 日志」Tab 回放原始输出——修复 sqlmap 命中即显示「未发现漏洞」的语义缺陷。

import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useParams, useNavigate } from 'react-router-dom';
import {
  Box, Container, Paper, Button, Stack, Typography, Chip,
  Alert, Divider, LinearProgress, Tab, Tabs
} from '@mui/material';
import { ArrowBack } from '@mui/icons-material';
import AssessmentOutlinedIcon from '@mui/icons-material/AssessmentOutlined';
import PageHeader from '../components/cyber/PageHeader';
import { useScan } from '../hooks/useScan';
import { useScanStore } from '../store/scanStore';
import i18n from '../i18n';
import ReportExportBar from '../components/ReportExportBar';
import ReportLoadError from '../components/ReportLoadError';
import ReportHeaderActions from '../components/ReportHeaderActions';
import VulnCard from '../components/VulnCard';
import SqlmapVulnCard from '../components/SqlmapVulnCard';
import SqlmapStructuredView from '../components/SqlmapStructuredView';
import DbTree, { extractedDbModel } from '../components/DbTree';
import ReportSummarySection from '../components/ReportSummarySection';
import ReportVerdictHint from '../components/ReportVerdictHint';
import { resolveValidityMode } from '../components/ValidityBanner';
import type {
  ExtractedData, ReportModel, SqlmapArtifactEntry, SqlmapStructuredResult, SqlmapVulnEntry,
} from '../shared/types';

// [P1-FIX] sqlmap 日志无界渲染：超大日志（数千行）全量挂 DOM 会冻结页面，仅渲染最近 500 行
const VISIBLE_LOG_TAIL = 500;

// sqlmap 日志级别 → 颜色（与 ProgressView 同源，避免重复定义漂移）
// [D393] 改走 CSS 变量（--cy-*）：旧色板在暗色日志底上发黑看不清，变量随主题自适应。
const SQLMAP_LOG_COLOR: Record<string, string> = {
  error: 'var(--cy-magenta)',
  success: 'var(--cy-lime)',
  info: 'var(--cy-cyan)',
  debug: 'var(--cy-text-dim)',
  warn: 'var(--cy-amber)',
  output: 'var(--cy-text)',
};

// [P1-FIX] 日期格式化兜底：缺失/非法时间戳渲染 '-'（原实现直接 new Date(undefined) → "Invalid Date"）
function fmtDate(iso?: string | null): string {
  if (!iso) return '-';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '-';
  return d.toLocaleString(i18n.language.startsWith('zh') ? 'zh-CN' : 'en-US');
}

// sqlmap 命中行 → 漏洞卡片：见 components/SqlmapVulnCard（D409 拆出，含白话说明 + 修复建议）

// TECHNIQUE_COLORS 已由 ReportSummarySection 导出（单一事实源），此处不再重复定义（防漂移）。

function TabPanel({ children, value, index }: { children: React.ReactNode; value: number; index: number }) {
  return value === index ? (
    <Box
      className="py-4"
      role="tabpanel"
      id={`report-tabpanel-${index}`}
      aria-labelledby={`report-tab-${index}`}
    >
      {children}
    </Box>
  ) : null;
}

// [DESKTOP-ROBUST] 只渲染与路由 id 匹配的报告：store.report 是「上一次查看的报告」，
// 旧实现在 SPA 内跳到不存在/已回收的 /report/:id 时 getReport 返回 null 但 store 仍留着
// 旧报告，页面会把上一份报告当成当前报告展示（真机复现：先看 A 再 pushState 到不存在 id）。
function reportForId(report: ReportModel | null, id?: string): ReportModel | null {
  if (!report) return null;
  // 无路由参数（测试直挂页面/未匹配路由）时保持旧行为：直接展示 store 当前报告
  return !id || report.scanId === id ? report : null;
}

/** 强制重取报告：失败时把原因写进页面错误态（旧实现不接 catch，失败静默且产生未处理拒绝） */
function forceRefreshReport(
  id: string | undefined,
  getReport: (scanId: string, opts?: { force?: boolean }) => Promise<ReportModel | null>,
  setError: (msg: string) => void,
  fallback: string,
): void {
  if (!id) return;
  setError('');
  getReport(id, { force: true }).catch((e: unknown) => {
    setError(e instanceof Error ? e.message : fallback);
  });
}

/** [D426] sqlmap 报告的结构化字段可能缺省（旧快照/未枚举），统一在 helper 里兜底。 */
function sqlmapResultOf(report: ReportModel): SqlmapStructuredResult | null {
  return report.sqlmap?.result ?? null;
}

function sqlmapArtifactsOf(report: ReportModel): SqlmapArtifactEntry[] {
  const list = report.sqlmap?.artifacts;
  return Array.isArray(list) ? list : [];
}

function sqlmapExtractCount(result: SqlmapStructuredResult | null, artifacts: SqlmapArtifactEntry[]): number {
  const c = result?.counts;
  if (!c) return artifacts.length;
  return c.dumpRows || c.tables || c.columns || c.databases || artifacts.length;
}

function resolveExtractedTabCount(
  isSqlmap: boolean, result: SqlmapStructuredResult | null, artifacts: SqlmapArtifactEntry[], dbCount: number,
): number {
  return isSqlmap ? sqlmapExtractCount(result, artifacts) : dbCount;
}

function sqlmapReportExtras(report: ReportModel, isSqlmap: boolean, dbCount: number) {
  const sqlmapResult = sqlmapResultOf(report);
  const sqlmapArtifacts = sqlmapArtifactsOf(report);
  return { sqlmapResult, sqlmapArtifacts, extractedTabCount: resolveExtractedTabCount(isSqlmap, sqlmapResult, sqlmapArtifacts, dbCount) };
}

/** [D426] 提取数据 Tab：sqlmap 走结构化视图，内置引擎走 DbTree，空态给提示。 */
function ExtractedDataPanel({ isSqlmap, scanId, result, artifacts, dbCount, data }: {
  isSqlmap: boolean;
  scanId: string;
  result: SqlmapStructuredResult | null;
  artifacts: SqlmapArtifactEntry[];
  dbCount: number;
  data: ExtractedData | null | undefined;
}) {
  const { t } = useTranslation();
  if (isSqlmap) return <SqlmapStructuredView scanId={scanId} result={result} artifacts={artifacts} />;
  if (dbCount > 0) return <DbTree data={data ?? null} />;
  return <Alert severity="info" variant="outlined">{t('report.noExtractedData')}</Alert>;
}

export default function ReportPage() {
  const { t } = useTranslation();
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const { getReport } = useScan();
  const report = reportForId(useScanStore((s) => s.report), id);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  // [D125] 选中态只存 id：裁决保存后刷新报告，详情必须跟着最新 vuln 对象走（不能拿旧快照）
  const [selectedVulnId, setSelectedVulnId] = useState<string | null>(null);
  const [tab, setTab] = useState(0);
  // [D418] 图表默认收起：首屏优先露出「漏洞列表」，想看分布再点展开
  const [chartCollapsed, setChartCollapsed] = useState(true);

  useEffect(() => {
    if (!id) {
      setLoading(false);
      return;
    }
    let cancelled = false;
    setLoading(true);
    setError('');
    getReport(id)
      .then(() => { if (!cancelled) setLoading(false); })
      .catch((e) => { if (!cancelled) { setError(e.message || t('report.loadError')); setLoading(false); } });
    return () => { cancelled = true; };
  }, [id, getReport, t]);

  if (loading) {
    return (
      <Container maxWidth="md" className="py-6">
        <Box className="text-center py-10">
          <LinearProgress className="mb-4" />
          <Typography sx={{ color: "text.secondary" }}>{t('report.loading')}</Typography>
        </Box>
      </Container>
    );
  }

  if (error) {
    // [D399] 失败页给「人话 + 下一步」：旧实现只甩一行英文 axios 报错，
    // 中文用户看不出是本地引擎没起来，也没有重试入口（拆分见 ReportLoadError）。
    return <ReportLoadError detail={error} />;
  }

  if (!report) {
    return (
      <Container maxWidth="md" className="py-6">
        <Alert severity="warning">{t('report.notFound')}</Alert>
        <Button startIcon={<ArrowBack />} onClick={() => navigate('/')} className="mt-4">{t('report.backToHome')}</Button>
      </Container>
    );
  }

  const vulns = report.vulns || [];
  const data = report.data;
  // [E2-FIX 2026-09-29] 提取数据计数不再只认 data.databases：直拖模式（显式 dbs/tables）
  // 下 databases 为空数组而 tables/rows 有完整结果 —— 旧口径把真数据显示成「0 库」
  const extractedDbCount = extractedDbModel(data).length;
  // sqlmap 模式：漏洞来自 sqlmap.vulns（内置引擎报告无此字段）
  const isSqlmap = report.engine === 'sqlmap';
  const sqlmapVulns: SqlmapVulnEntry[] = (report.sqlmap?.vulns || []).filter((v) => !!v && !!v.raw);
  const sqlmapLogs = report.sqlmap?.logs || [];
  // [D426] sqlmap 枚举/拖库结构化结果 + SQLite 产物（旧报告/未做枚举时为空）
  const { sqlmapResult, sqlmapArtifacts, extractedTabCount } = sqlmapReportExtras(report, isSqlmap, extractedDbCount);
  const visibleSqlmapLogs = sqlmapLogs.length > VISIBLE_LOG_TAIL
    ? sqlmapLogs.slice(-VISIBLE_LOG_TAIL)
    : sqlmapLogs;
  const effectiveVulnCount = isSqlmap ? sqlmapVulns.length : vulns.length;

  // 可视化数据计算已下沉至 ReportSummarySection（单一事实源，本页仅透传折叠态）
  // 续跑按钮拆至 ../ReportResumeButton（D85：自包含 state + handler， ReportPage 回归基线）

  return (
    <Container maxWidth="lg" className="py-6">
      {/* [D399] 页头与操作分区：旧实现把「返回/刷新/续跑」和竖排的导出区块塞进同一个
          flex 行，Stack 的间距样式压过了 ml-auto ⇒ 导出块贴在左半边、右侧一大片空白。
          现在标题行只放导航动作，导出收成下方一条紧凑工具条。 */}
      <PageHeader
        icon={<AssessmentOutlinedIcon />}
        title={t('report.title')}
        actions={(
          <ReportHeaderActions
            report={report}
            onRefresh={() => forceRefreshReport(id, getReport, setError, t('report.loadError'))}
          />
        )}
      />

      {/* [D399] 导出 / AI 分析：一条横向工具条，替代原先竖排占掉半屏的按钮块 */}
      <ReportExportBar />

      {/* [D85] 小白引导：报告判读速览（未检出≠没洞），常驻摘要区上方 */}
      <ReportVerdictHint />

      {/* 报告摘要区：风险卡片 + 统计卡片 + 可视化图表（独立组件，本页仅透传折叠态） */}
      <ReportSummarySection
        report={report}
        isSqlmap={isSqlmap}
        effectiveVulnCount={effectiveVulnCount}
        chartCollapsed={chartCollapsed}
        onToggleCharts={() => setChartCollapsed((c) => !c)}
      />

      {/* 标签页 */}
      <Paper variant="outlined" className="mb-4">
        <Tabs value={tab} onChange={(_, v) => setTab(v)} aria-label={t('report.title')}>
          <Tab label={t('report.vulnListTab', { count: effectiveVulnCount })} id="report-tab-0" aria-controls="report-tabpanel-0" />
          <Tab label={t('report.extractedDataTab', { count: extractedTabCount })} id="report-tab-1" aria-controls="report-tabpanel-1" />
          <Tab label={t('report.summary')} id="report-tab-2" aria-controls="report-tabpanel-2" />
          {isSqlmap && <Tab label={t('report.sqlmapLogsTab', { count: sqlmapLogs.length })} id="report-tab-3" aria-controls="report-tabpanel-3" />}
        </Tabs>

        {/* 漏洞列表：sqlmap 模式从 sqlmap.vulns 渲染，内置引擎走 vulns */}
        <TabPanel value={tab} index={0}>
          {isSqlmap ? (
            sqlmapVulns.length === 0 ? (
              <Alert severity="success" variant="outlined">{t('report.sqlmapNoInjection')}</Alert>
            ) : (
              <Stack spacing={2}>
                {sqlmapVulns.map((v, i) => <SqlmapVulnCard key={i} v={v} />)}
              </Stack>
            )
          ) : vulns.length === 0 ? (
            /* [P0-FIX 2026-09-09] 按 verdict 分支：旧实现无条件渲染绿色「未发现漏洞」，
               会把「目标挂了/被封/会话失效」误读成「安全」。旧报告（无 verdict）保留原文案。 */
            resolveValidityMode(report) === 'inconclusive' ? (
              <Alert severity="warning" variant="outlined">{t('report.noVulnsInconclusive')}</Alert>
            ) : resolveValidityMode(report) === 'negative' ? (
              <Alert severity="info" variant="outlined">{t('report.noVulnsReliable')}</Alert>
            ) : (
              <Alert severity="success" variant="outlined">{t('report.noVulns')}</Alert>
            )
          ) : (
            <Stack spacing={2}>
              {vulns.map((vuln) => (
                <VulnCard
                  key={vuln.id}
                  vuln={vuln}
                  expanded={selectedVulnId === vuln.id}
                  onToggle={() => setSelectedVulnId(selectedVulnId === vuln.id ? null : vuln.id)}
                  scanId={report.scanId}
                  onTriageChanged={() => forceRefreshReport(id, getReport, setError, t('report.loadError'))}
                />
              ))}
            </Stack>
          )}
        </TabPanel>

        {/* 提取数据 */}
        <TabPanel value={tab} index={1}>
          <ExtractedDataPanel isSqlmap={isSqlmap} scanId={report.scanId} result={sqlmapResult}
            artifacts={sqlmapArtifacts} dbCount={extractedDbCount} data={data} />
        </TabPanel>

        {/* 检测摘要 */}
        <TabPanel value={tab} index={2}>
          <Stack spacing={2}>
            <Box>
              <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>{t('report.scanTarget')}</Typography>
              <Typography variant="body2" sx={{ color: "text.secondary" }}>
                {report.target?.baseUrl || '-'}
              </Typography>
            </Box>
            <Divider />
            <Box>
              <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>{t('report.scanDbms')}</Typography>
              <Typography variant="body2" sx={{ color: "text.secondary" }}>
                {report.dbms || t('report.dbmsUnidentified')}
              </Typography>
            </Box>
            <Divider />
            <Box>
              <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>{t('report.injectionPointCountLabel')}</Typography>
              <Typography variant="body2" sx={{ color: "text.secondary" }}>
                {t('report.itemCount', { count: report.points?.length || 0 })}
              </Typography>
            </Box>
            {/* [P0-FIX] C 项：注入点明细——带 skipReason 的点显式标注「为什么没测」，
                避免「预筛/校验/静态跳过」被误读成「测了且无漏洞」；title 挂引擎给的 skipNote */}
            {(report.points?.length ?? 0) > 0 && (
              <>
                <Divider />
                <Box>
                  <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>{t('report.pointList')}</Typography>
                  <Stack spacing={0.5} className="mt-1">
                    {(report.points ?? []).map((p) => (
                      <Stack key={p.id} direction="row" spacing={1} useFlexGap sx={{ alignItems: "center", flexWrap: "wrap" }}>
                        <Typography variant="body2" sx={{ fontFamily: 'monospace', wordBreak: 'break-all' }}>
                          {p.location}.{p.param}
                        </Typography>
                        {p.skipReason && (
                          <Chip
                            size="small"
                            variant="outlined"
                            color="warning"
                            title={p.skipNote || undefined}
                            label={t(`pointSkip.${p.skipReason}`)}
                          />
                        )}
                      </Stack>
                    ))}
                  </Stack>
                </Box>
              </>
            )}
            <Divider />
            <Box>
              <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>{t('report.scanTime')}</Typography>
              <Typography variant="body2" sx={{ color: "text.secondary" }}>
                {fmtDate(report.startedAt)}
                {report.finishedAt ? ` → ${fmtDate(report.finishedAt)}` : ''}
              </Typography>
            </Box>
            {report.summary?.wafDetected && report.summary.wafDetected.length > 0 && (
              <>
                <Divider />
                <Box>
                  <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>{t('report.wafDetection')}</Typography>
                  <Stack direction="row" spacing={1} className="mt-1">
                    {report.summary.wafDetected.map((w, i) => (
                      <Chip key={i} label={`${w.vendor} (${Math.round(w.confidence * 100)}%)`} size="small" color="warning" variant="outlined" />
                    ))}
                  </Stack>
                </Box>
              </>
            )}
          </Stack>
        </TabPanel>

        {/* sqlmap 日志 Tab（仅 sqlmap 模式渲染） */}
        {isSqlmap && (
          <TabPanel value={tab} index={3}>
            {sqlmapLogs.length === 0 ? (
              <Alert severity="info" variant="outlined">{t('report.noSqlmapLogs')}</Alert>
            ) : (
              <>
                {sqlmapLogs.length > VISIBLE_LOG_TAIL && (
                  <Alert severity="info" variant="outlined" className="mb-2" sx={{ py: 0.5 }}>
                    {t('report.logTruncated', { total: sqlmapLogs.length, shown: VISIBLE_LOG_TAIL })}
                  </Alert>
                )}
                {/* [D107] 原为硬编码黑底 #1e1e1e，浅色模式下是一大块黑砖 */}
                <Box
                  component="pre"
                  className="cyber-terminal cyber-terminal--chrome p-3"
                  sx={{ color: 'var(--cy-text)', fontSize: '0.72rem', lineHeight: 1.5, maxHeight: 480 }}
                >
                  {visibleSqlmapLogs.map((l, i) => (
                    <Box key={i} component="span" sx={{ display: 'block', color: SQLMAP_LOG_COLOR[l.level] || '#e0e0e0' }}>
                      [{typeof l.ts === 'string' ? l.ts.slice(11, 19) : ''}] {l.text}
                    </Box>
                  ))}
                </Box>
              </>
            )}
          </TabPanel>
        )}
      </Paper>
    </Container>
  );
}
