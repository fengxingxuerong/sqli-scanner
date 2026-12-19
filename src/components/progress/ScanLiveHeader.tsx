// ScanLiveHeader —— [D381] 扫描页顶部「现在在干嘛」组合块
// 把 PhaseAlert（阶段提示/重连横幅）与 LiveActivity（当前注入点阶段/技术/最近请求/命中）
// 收敛成一个组件，避免 ProgressView 主组件继续加行（复杂度守卫基线 124 行不许增长）。

import PhaseAlert from './PhaseAlert';
import LiveActivity from './LiveActivity';
import type { ScanEvent } from '../../shared/types';

export interface ScanLiveHeaderProps {
  running: boolean;
  currentPhase: string | null;
  pct: number | null;
  events: ScanEvent[];
  /** [D418] 完成后只保留结果卡+进度统计，不再展示「最近活动」里的内部 id/技术名 */
  status?: string;
}

export default function ScanLiveHeader({ running, currentPhase, pct, events, status }: ScanLiveHeaderProps) {
  const finished = status === 'completed' || status === 'stopped';
  return (
    <>
      <PhaseAlert running={running} currentPhase={currentPhase} pct={pct} />
      {!finished && <LiveActivity events={events} running={running} />}
    </>
  );
}
