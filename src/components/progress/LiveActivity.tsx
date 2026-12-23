// LiveActivity —— [D381] 扫描过程「当前具体在干嘛」实时活动卡
// 数据只来自既有 SSE 事件（point_stage / point_testing / http_request / detection_found）：
//   · 当前动作：注入点参数 + 位置 + 阶段（闭合前缀 / 定库 / 快速层 / 慢速层 / WAF 重跑 / 完成）
//   · 并行技术：来自 point_stage.techniques 或最近一次 point_testing.technique
//   · 最近请求：http_request（引擎侧已节流 250ms + URL 去 query，这里不额外回显敏感参数）
//   · 最近命中：detection_found（技术 / 参数 / 风险）
// 不引入新的网络请求，不展示 payload 与响应正文（完整证据留给报告）。

import { useMemo } from 'react';
import { useTranslation } from 'react-i18next';
import type { TFunction } from 'i18next';
import { Box, Stack, Typography, Chip } from '@mui/material';
import type { ScanEvent } from '../../shared/types';
import { translateLocation, translateStage } from './pointActivityUtils';

export interface LiveActivityProps {
  events: ScanEvent[];
  running?: boolean;
}

type Activity =
  | { kind: 'stage'; stage: string; param?: string; location?: string; techniques?: string[]; found?: number }
  | { kind: 'testing'; param?: string; pointId?: string; technique?: string; location?: string; tamperRetry?: boolean };

type LatestReq = { method?: string; url?: string; status?: number; ms?: number } | null;
type LatestHit = { technique?: string; param?: string; pointId?: string; riskLevel?: string; elapsedMs?: number | null } | null;

function pickLatest(events: ScanEvent[], type: string): unknown | null {
  for (let i = events.length - 1; i >= 0; i--) {
    if (events[i].type === type) return events[i].payload;
  }
  return null;
}

function pickActivity(events: ScanEvent[]): Activity | null {
  for (let i = events.length - 1; i >= 0; i--) {
    const e = events[i];
    if (e.type === 'point_stage') {
      const p = e.payload as { stage?: string; param?: string; location?: string; techniques?: string[]; found?: number };
      return { kind: 'stage', stage: p.stage || '', param: p.param, location: p.location, techniques: p.techniques, found: p.found };
    }
    if (e.type === 'point_testing') {
      const p = e.payload as { param?: string; pointId?: string; technique?: string; location?: string; tamperRetry?: boolean };
      return { kind: 'testing', param: p.param, pointId: p.pointId, technique: p.technique, location: p.location, tamperRetry: p.tamperRetry };
    }
  }
  return null;
}

function describeStageActivity(a: Extract<Activity, { kind: 'stage' }>, t: TFunction): { actionLine: string; techText: string } {
  const param = a.param || '-';
  const location = translateLocation(t, a.location);
  const actionLine = a.stage === 'done'
    ? t('progress.pointStageDone', { param, count: a.found ?? 0 })
    : t('progress.pointStageDoing', { param, location, stage: translateStage(t, a.stage) });
  return { actionLine, techText: (a.techniques || []).join(' / ') };
}

function describeTestingActivity(a: Extract<Activity, { kind: 'testing' }>, t: TFunction, running: boolean): { actionLine: string; techText: string } {
  const param = a.param || a.pointId || '-';
  const location = a.location ? `（${translateLocation(t, a.location)}）` : '';
  const retry = a.tamperRetry ? t('progress.pointTestingRetrySuffix') : '';
  // [D417] 非运行态不再写「检测中」：扫描结束后显示最后动作，避免与「扫描完成」自相矛盾
  const lineKey = running ? 'progress.pointTestingLine' : 'progress.pointTestingLineIdle';
  const actionLine = `${t(lineKey, { param, technique: a.technique || '-' })}${location}${retry}`;
  return { actionLine, techText: a.technique || '' };
}

function buildRequestLine(req: LatestReq, t: TFunction): string {
  if (!req) return t('progress.liveWaitingRequest');
  return t('progress.liveRequestLine', {
    method: req.method || '-',
    url: req.url || '-',
    status: req.status ?? '-',
    ms: req.ms != null ? ` (${req.ms}ms)` : '',
  });
}

function buildHitLine(hit: LatestHit, t: TFunction): string {
  if (!hit) return t('progress.liveWaitingHit');
  // [2026-12-24] first_finding 先到、detection_found 后到：前者没有风险等级，改显示「首个命中 + 耗时」；
  // 一旦确认事件到达，pickLatest 优先 detection_found，行内容自动回到「技术 · 参数 · 风险」。
  if (hit.elapsedMs != null) {
    return t('progress.liveFirstHitLine', {
      technique: hit.technique || '-',
      param: hit.param || hit.pointId || '-',
      seconds: (Number(hit.elapsedMs) / 1000).toFixed(1),
    });
  }
  return t('progress.liveHitLine', {
    technique: hit.technique || '-',
    param: hit.param || hit.pointId || '-',
    risk: hit.riskLevel || '-',
  });
}

interface LiveModel {
  actionLine: string;
  showTestingTech: boolean;
  techText: string;
  stageTechs: string;
  requestLine: string;
  hitLine: string;
}

function buildLiveModel(events: ScanEvent[], t: TFunction, running: boolean): LiveModel | null {
  const activity = pickActivity(events);
  const req = pickLatest(events, 'http_request') as LatestReq;
  const hit = (pickLatest(events, 'detection_found') || pickLatest(events, 'first_finding')) as LatestHit;
  if (!activity && !req && !hit) return null;
  let actionLine = t('progress.liveNoActivity');
  let techText = '';
  if (activity) {
    const desc = activity.kind === 'stage' ? describeStageActivity(activity, t) : describeTestingActivity(activity, t, running);
    actionLine = desc.actionLine;
    techText = desc.techText;
  }
  return {
    actionLine,
    showTestingTech: !!activity && activity.kind === 'testing' && !!techText,
    techText,
    stageTechs: activity && activity.kind === 'stage' ? techText : '',
    requestLine: buildRequestLine(req, t),
    hitLine: buildHitLine(hit, t),
  };
}

export default function LiveActivity({ events, running = false }: LiveActivityProps) {
  const { t } = useTranslation();
  const model = useMemo(() => buildLiveModel(events, t, running), [events, t, running]);
  if (!model) return null;

  return (
    <Box data-testid="live-activity" className="terminal-block" sx={{ borderRadius: 2, px: 1.5, py: 1 }}>
      <Stack direction="row" spacing={1} sx={{ alignItems: 'center', mb: 0.5 }}>
        {running && (
          <Box className="pulse-dot" sx={{ width: 8, height: 8, borderRadius: '50%', bgcolor: '#22c55e', flexShrink: 0 }} />
        )}
        <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
          {t(running ? 'progress.liveActivityTitle' : 'progress.liveActivityTitleIdle')}
        </Typography>
        {model.stageTechs && <Chip size="small" label={model.stageTechs} sx={{ ml: 'auto' }} />}
      </Stack>
      <Stack spacing={0.25}>
        <Typography variant="caption" sx={{ color: 'text.secondary' }}>
          <b>{t(running ? 'progress.liveStageLabel' : 'progress.liveStageLabelIdle')}</b>：{model.actionLine}
        </Typography>
        {model.showTestingTech && (
          <Typography variant="caption" sx={{ color: 'text.secondary' }}>
            <b>{t('progress.liveTechniquesLabel')}</b>：{model.techText}
          </Typography>
        )}
        <Typography variant="caption" sx={{ color: 'text.secondary' }} className="mono">
          <b>{t('progress.liveRequestLabel')}</b>：{model.requestLine}
        </Typography>
        <Typography variant="caption" sx={{ color: 'text.secondary' }}>
          <b>{t('progress.liveHitLabel')}</b>：{model.hitLine}
        </Typography>
      </Stack>
    </Box>
  );
}
