// pointActivityUtils —— [D381] 注入点级活动事件的人类可读渲染（point_stage / point_testing）
// 单独成模块的原因：progressUtils.renderSecondary 已有守卫基线（59 行 / 圈复杂度 26），
// 不允许再向它加分支或行数；点级活动的渲染由 EventTimeline 先查本模块，未命中再回退旧渲染。

import type { ReactNode } from 'react';
import type { TFunction } from 'i18next';
import type { ScanEvent } from '../../shared/types';

// 注入点内阶段名 → i18n 标签（与 server emitPointStage 的 stage 值一一对应）
const POINT_STAGE_KEY: Record<string, string> = {
  boundary: 'progress.stageBoundary',
  fingerprint: 'progress.stageFingerprint',
  fast: 'progress.stageFast',
  slow: 'progress.stageSlow',
  'adaptive-retry': 'progress.stageAdaptiveRetry',
  done: 'progress.stageDone',
};

// 注入位置 token → 可读标签；未知位置回退原 token（不吞信息）
const LOCATION_KEY: Record<string, string> = {
  url: 'progress.locUrl',
  body: 'progress.locBody',
  path: 'progress.locPath',
  header: 'progress.locHeader',
  cookie: 'progress.locCookie',
  paramName: 'progress.locParamName',
};

export function translateStage(t: TFunction, stage?: string): string {
  const key = POINT_STAGE_KEY[stage || ''];
  return key ? t(key) : (stage || '-');
}

export function translateLocation(t: TFunction, loc?: string): string {
  if (!loc) return '-';
  const key = LOCATION_KEY[loc];
  return key ? t(key) : loc;
}

function renderPointStageLine(payload: unknown, t: TFunction): ReactNode {
  const p = (payload || {}) as { param?: string; location?: string; stage?: string; techniques?: string[]; found?: number };
  const param = p.param || '-';
  const location = translateLocation(t, p.location);
  const techs = Array.isArray(p.techniques) && p.techniques.length ? p.techniques.join(' / ') : '';
  if (p.stage === 'done') {
    return (
      <span>
        {t('progress.pointStageDone', { param, count: p.found ?? 0 })}
        {techs ? ` · ${techs}` : ''}
      </span>
    );
  }
  return (
    <span>
      {t('progress.pointStageDoing', { param, location, stage: translateStage(t, p.stage) })}
      {techs ? `（${techs}）` : ''}
    </span>
  );
}

function renderPointTestingLine(payload: unknown, t: TFunction): ReactNode {
  const p = (payload || {}) as { pointId?: string; technique?: string; tamperRetry?: boolean; param?: string; location?: string };
  const param = p.param || p.pointId || '-';
  const location = p.location ? translateLocation(t, p.location) : '';
  return (
    <span>
      {t('progress.pointTestingLine', { param, technique: p.technique || '-' })}
      {location ? `（${location}）` : ''}
      {p.tamperRetry ? t('progress.pointTestingRetrySuffix') : ''}
    </span>
  );
}

/** 只处理 D381 新接入的注入点活动事件；返回 null 表示交回 renderSecondary 的既有渲染链。 */
export function renderPointActivityLine(e: ScanEvent, t: TFunction): ReactNode | null {
  if (e.type === 'point_stage') return renderPointStageLine(e.payload, t);
  if (e.type === 'point_testing') return renderPointTestingLine(e.payload, t);
  return null;
}
