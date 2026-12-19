// VulnCard —— [D125] 报告页单条漏洞卡片（从 ReportPage 抽出守复杂度/函数体基线）
// [D418] 小白可读性：标题用中文漏洞类型而非内部 pointId；折叠态展示受影响参数+白话结论；
// 技术/风险徽标中文化；统计参数串与原 evidence 留在展开详情（VulnDetail）给工程师看。

import { Box, Card, CardContent, Chip, Stack, Typography } from '@mui/material';
import { useTranslation } from 'react-i18next';
import type { TFunction } from 'i18next';
import VulnDetail from './VulnDetail';
import TriageControls from './TriageControls';
import { RISK_COLORS, TECHNIQUE_COLORS } from './ReportSummarySection';
import type { Vulnerability } from '../shared/types';

// 人工裁决色标：确认=绿、误报=灰、接受风险=黄、待确认=默认
const TRIAGE_COLORS: Record<string, 'default' | 'success' | 'warning'> = {
  open: 'default',
  confirmed: 'success',
  false_positive: 'default',
  accepted_risk: 'warning',
};

function vulnTitle(vuln: Vulnerability, zh: boolean, techLabel: string): string {
  if (!vuln.vulnType) return techLabel || vuln.pointId;
  return zh ? vuln.vulnType.nameZh : (vuln.vulnType.nameEn || techLabel);
}

function vulnAffected(vuln: Vulnerability): string {
  return vuln.affectedParam || [vuln.param, vuln.locationText].filter(Boolean).join(' · ');
}

function vulnPlainSummary(vuln: Vulnerability, t: TFunction): string {
  return t(`report.plainSummary.${vuln.technique}`, { defaultValue: '' }) || vuln.description || '';
}

function VulnSummary({ vuln, techLabel, zh, t }: {
  vuln: Vulnerability; techLabel: string; zh: boolean; t: TFunction;
}) {
  const affected = vulnAffected(vuln);
  const plain = vulnPlainSummary(vuln, t);
  return (
    <Box sx={{ minWidth: 0 }}>
      <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
        {vulnTitle(vuln, zh, techLabel)}
      </Typography>
      <Typography variant="caption" sx={{ color: 'text.secondary', display: 'block' }}>
        {affected ? `${t('report.affectedParam')}${affected}` : vuln.pointId}
      </Typography>
      {plain && (
        <Typography variant="body2" sx={{ mt: 0.75 }}>{plain}</Typography>
      )}
    </Box>
  );
}

function VulnBadges({ vuln, techLabel, t }: { vuln: Vulnerability; techLabel: string; t: TFunction }) {
  return (
    <Stack direction="row" spacing={1} sx={{ alignItems: 'center', flexShrink: 0 }}>
      <Chip label={techLabel} size="small" sx={{ backgroundColor: TECHNIQUE_COLORS[vuln.technique] || '#888', color: '#fff' }} />
      <Chip
        label={t(`risk.${vuln.riskLevel.toLowerCase()}`, { defaultValue: vuln.riskLevel })}
        size="small"
        sx={{ backgroundColor: RISK_COLORS[vuln.riskLevel] || '#888', color: '#fff' }}
      />
      {vuln.dbms && <Chip label={vuln.dbms} size="small" variant="outlined" />}
      {vuln.triage && vuln.triage.status !== 'open' && (
        <Chip
          label={t(`triage.status.${vuln.triage.status}`)}
          size="small"
          color={TRIAGE_COLORS[vuln.triage.status] || 'default'}
        />
      )}
    </Stack>
  );
}

export default function VulnCard({
  vuln,
  expanded,
  onToggle,
  scanId,
  onTriageChanged,
}: {
  vuln: Vulnerability;
  expanded: boolean;
  onToggle: () => void;
  scanId: string;
  onTriageChanged?: () => void;
}) {
  const { t, i18n } = useTranslation();
  const zh = i18n.language.startsWith('zh');
  const techLabel = t(`technique.${vuln.technique}`, { defaultValue: vuln.technique });

  return (
    <Card
      variant="outlined"
      className="cursor-pointer"
      sx={{ borderLeft: `4px solid ${RISK_COLORS[vuln.riskLevel] || '#888'}` }}
      onClick={onToggle}
      aria-expanded={expanded}
      role="button"
      tabIndex={0}
      onKeyDown={(e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          onToggle();
        }
      }}
    >
      <CardContent className="py-3">
        <Stack direction="row" sx={{ justifyContent: 'space-between', alignItems: 'center' }}>
          <VulnSummary vuln={vuln} techLabel={techLabel} zh={zh} t={t} />
          <VulnBadges vuln={vuln} techLabel={techLabel} t={t} />
        </Stack>
        {expanded && (
          <Box className="mt-3 pt-3 border-t border-gray-200">
            <VulnDetail vuln={vuln} />
            <TriageControls scanId={scanId} vuln={vuln} onChanged={onTriageChanged} />
          </Box>
        )}
      </CardContent>
    </Card>
  );
}