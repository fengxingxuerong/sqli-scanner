// [D403] 扫描页右栏：信息面板（ScanSidebar）+ 批量扫描面板（ScanBatchPanel）。
// 抽成独立组件是为了让 ScanPage 不再长高（ScanPage 已在复杂度基线里，只许持平或变浅）。
import { Stack } from '@mui/material';
import ScanSidebar from './ScanSidebar';
import ScanBatchPanel from './ScanBatchPanel';
import type { EngineType, ScanConfig, SqlmapConfig } from '../shared/types';
import type { ScanPresetId } from '../shared/scanPresets';

interface ScanSideColumnProps {
  url: string;
  engine: EngineType;
  activePreset: ScanPresetId | null;
  autoDiscover: boolean;
  config: ScanConfig;
  // [D404] 批量队列现在也能走 sqlmap 引擎：把 sqlmap 配置（拖库 / OS Shell / 读文件等）
  // 一并交给批量面板，开始前才能判断要不要整批二次确认、执行器才知道按哪套配置发起。
  sqlmapConfig: SqlmapConfig;
}

export default function ScanSideColumn({ url, engine, activePreset, autoDiscover, config, sqlmapConfig }: ScanSideColumnProps) {
  // 外层是 ScanPage 里定高的滚动容器（maxHeight + overflowY:auto）。面板直接做它的 flex 子项时
  // 会被压缩而不是溢出：批量清单一展开，「开始批量扫描」就被裁掉且右栏滚不到（真机实测）。
  // 包一层不收缩的 Stack 让内容保持自然高度，超出部分交给右栏滚动。
  return (
    <Stack spacing={2} sx={{ flexShrink: 0 }}>
      <ScanSidebar
        url={url}
        engine={engine}
        activePreset={activePreset}
        autoDiscover={autoDiscover}
        sqlmapConfig={sqlmapConfig}
      />
      <ScanBatchPanel
        engine={engine}
        config={config}
        sqlmapConfig={sqlmapConfig}
        activePreset={activePreset}
        autoDiscover={autoDiscover}
      />
    </Stack>
  );
}