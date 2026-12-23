// liveActivity.test.tsx —— [D381] 实时活动卡 + 点内阶段/检测人类可读事件行
import { describe, it, expect, afterEach } from 'vitest';
import { render, screen, within } from '@testing-library/react';
import LiveActivity from '../components/progress/LiveActivity';
import ProgressView from '../components/ProgressView';
import { getEventStyle, computeBadges } from '../components/progress/progressUtils';
import { renderPointActivityLine } from '../components/progress/pointActivityUtils';
import { useScanStore } from '../store/scanStore';
import i18n from '../i18n';
import type { ScanEvent } from '../shared/types';

const t = i18n.t.bind(i18n);

function ev(type: string, ts: string, payload?: unknown): ScanEvent {
  return { type, ts, payload } as ScanEvent;
}

afterEach(() => {
  useScanStore.getState().reset();
});

describe('LiveActivity（实时活动卡）', () => {
  it('无活动类事件时返回 null（scan_started 不应撑出空卡）', () => {
    const { container } = render(
      <LiveActivity events={[ev('scan_started', 't0', { scanId: 's1' })]} running />
    );
    expect(container.firstChild).toBeNull();
  });

  it('point_stage(fast) 渲染当前动作/并行技术/最近请求', () => {
    const events = [
      ev('point_stage', 't1', { pointId: 'p1', param: 'id', location: 'url', stage: 'fast', techniques: ['union', 'error', 'boolean'] }),
      ev('http_request', 't2', { method: 'GET', url: 'http://127.0.0.1:8099/vulnerabilities/sqli/', status: 200, ms: 12 }),
    ];
    render(<LiveActivity events={events} running />);
    expect(screen.getByTestId('live-activity')).toBeInTheDocument();
    expect(screen.getByText('实时活动')).toBeInTheDocument();
    expect(screen.getByText(/id（URL 查询参数）· 快速层检测/)).toBeInTheDocument();
    expect(screen.getByText(/union \/ error \/ boolean/)).toBeInTheDocument();
    expect(screen.getByText(/GET http:\/\/127\.0\.0\.1:8099\/vulnerabilities\/sqli\/ → 200 \(12ms\)/)).toBeInTheDocument();
  });

  it('最新活动是该点的 point_testing 时显示检测中技术；detection_found 显示最近命中', () => {
    const events = [
      ev('point_stage', 't1', { pointId: 'p1', param: 'id', location: 'url', stage: 'fingerprint' }),
      ev('point_testing', 't2', { pointId: 'p1', param: 'id', location: 'url', technique: 'union' }),
      ev('detection_found', 't3', { pointId: 'p1', param: 'id', technique: 'union', vulnerable: true, riskLevel: 'High', evidence: 'x' }),
    ];
    render(<LiveActivity events={events} running />);
    expect(screen.getByText(/id · union 检测中（URL 查询参数）/)).toBeInTheDocument();
    expect(screen.getByText(/union · id · High/)).toBeInTheDocument();
  });

  it('★[2026-12-24] first_finding 先于 detection_found 显示「首个命中 + 耗时」', () => {
    const events = [
      ev('point_stage', 't1', { pointId: 'p1', param: 'q', location: 'url', stage: 'fast' }),
      ev('first_finding', 't2', { pointId: 'p1', param: 'q', technique: 'boolean', elapsedMs: 2840 }),
    ];
    render(<LiveActivity events={events} running />);
    expect(screen.getByText(/boolean · q · 首个命中 2.8s/)).toBeInTheDocument();
  });

  it('★[2026-12-24] detection_found 到达后覆盖 first_finding（回到风险口径）', () => {
    const events = [
      ev('first_finding', 't2', { pointId: 'p1', param: 'q', technique: 'boolean', elapsedMs: 2840 }),
      ev('detection_found', 't3', { pointId: 'p1', param: 'q', technique: 'boolean', vulnerable: true, riskLevel: 'Medium', evidence: 'x' }),
    ];
    render(<LiveActivity events={events} running />);
    expect(screen.getByText(/boolean · q · Medium/)).toBeInTheDocument();
    expect(screen.queryByText(/首个命中/)).toBeNull();
  });

  it('★[2026-12-24] first_finding 有专属样式，但不计入命中徽章', () => {
    expect(getEventStyle('first_finding').color).toBe('var(--cy-lime)');
    const events = [
      ev('detection_found', 't1', { pointId: 'p1', param: 'q', technique: 'boolean' }),
      ev('first_finding', 't2', { pointId: 'p1', param: 'q', technique: 'boolean', elapsedMs: 1000 }),
    ];
    const hits = computeBadges(events).find((b) => b.label === 'progress.badgeHits');
    expect(hits?.count).toBe(1);
  });

  it('★[D417] 非运行态 point_testing 不再显示「检测中」与「当前动作」', () => {
    const events = [
      ev('point_testing', 't2', { pointId: 'p1', param: 'Submit', location: 'url', technique: 'error' }),
    ];
    render(<LiveActivity events={events} running={false} />);
    expect(screen.queryByText(/检测中/)).toBeNull();
    expect(screen.getByText(/Submit · error（URL 查询参数）/)).toBeInTheDocument();
    expect(screen.getByText(/最后动作/)).toBeInTheDocument();
  });

  it('done 阶段显示本点完成与命中数；非运行态标题变成「最近活动」', () => {
    const events = [
      ev('point_stage', 't1', { pointId: 'p1', param: 'q', location: 'body', stage: 'done', found: 2, techniques: ['union', 'error'] }),
    ];
    render(<LiveActivity events={events} running={false} />);
    expect(screen.getByText('最近活动')).toBeInTheDocument();
    expect(screen.getByText(/q · 本点检测完成（命中 2 条）/)).toBeInTheDocument();
    expect(screen.getByText('union / error')).toBeInTheDocument();
    expect(screen.getByText(/暂无命中/)).toBeInTheDocument();
  });
});

describe('progressUtils：point_stage / point_testing 人类可读行', () => {
  it('point_stage 渲染阶段 + 位置 + 技术；未知位置/阶段回退原 token', () => {
    render(<>{renderPointActivityLine(ev('point_stage', 't', { param: 'id', location: 'url', stage: 'adaptive-retry', techniques: ['union'] }), t)}</>);
    expect(screen.getByText(/id（URL 查询参数）· WAF 自适应重跑（union）/)).toBeInTheDocument();

    render(<>{renderPointActivityLine(ev('point_stage', 't', { param: 'q', location: 'weirdLoc', stage: 'weirdStage' }), t)}</>);
    expect(screen.getByText(/q（weirdLoc）· weirdStage/)).toBeInTheDocument();
  });

  it('point_testing 渲染参数/技术/位置/重跑标记；旧形态只有 pointId 时不崩', () => {
    render(<>{renderPointActivityLine(ev('point_testing', 't', { pointId: 'p1', param: 'id', location: 'path', technique: 'boolean', tamperRetry: true }), t)}</>);
    expect(screen.getByText(/id · boolean 检测中（URL 路径段）（WAF 自适应重跑）/)).toBeInTheDocument();

    render(<>{renderPointActivityLine(ev('point_testing', 't', { pointId: 'p9' }), t)}</>);
    expect(screen.getByText(/p9 · - 检测中/)).toBeInTheDocument();
  });

  it('非点级活动事件返回 null（交回 renderSecondary 既有渲染）', () => {
    expect(renderPointActivityLine(ev('scan_started', 't', { scanId: 's1' }), t)).toBeNull();
  });

  it('point_stage 有专属样式（不回退灰色默认）', () => {
    expect(getEventStyle('point_stage').color).toBe('var(--cy-cyan)');
  });
});

describe('ProgressView 集成', () => {
  it('渲染事件流时同时挂出实时活动卡', () => {
    const s1 = { scanId: 's1', target: { url: 'http://x', method: 'GET' as const } };
    useScanStore.getState().addEvent({
      type: 'scan_started', scanId: 's1', ts: 't0', payload: s1,
    });
    useScanStore.getState().addEvent({
      type: 'point_stage', scanId: 's1', ts: 't1',
      payload: { pointId: 'p1', param: 'id', location: 'url', stage: 'boundary' },
    });
    render(<ProgressView />);
    const card = screen.getByTestId('live-activity');
    expect(card).toBeInTheDocument();
    expect(within(card).getByText(/id（URL 查询参数）· 探测闭合前缀/)).toBeInTheDocument();
  });

  it('★[2026-12-24] 完成后统计卡保留首个命中耗时（单点快扫不丢证据）', () => {
    const st = useScanStore.getState();
    st.addEvent({ type: 'scan_started', scanId: 's1', ts: 't0', payload: { scanId: 's1', target: { url: 'http://x', method: 'GET' } } });
    st.addEvent({ type: 'point_discovered', scanId: 's1', ts: 't1', payload: { points: [{ id: 'p1', param: 'q', location: 'url' }] as never } });
    st.addEvent({ type: 'first_finding', scanId: 's1', ts: 't2', payload: { pointId: 'p1', param: 'q', technique: 'boolean', elapsedMs: 2840 } });
    st.addEvent({ type: 'scan_completed', scanId: 's1', ts: 't3', payload: { scanId: 's1', engine: 'builtin', status: 'completed', finishedAt: 't3', riskLevel: 'Medium', vulnCount: 1 } });
    render(<ProgressView />);
    expect(screen.getByText('首个命中')).toBeInTheDocument();
    expect(screen.getByText('2.8s')).toBeInTheDocument();
  });
});
