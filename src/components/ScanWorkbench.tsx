// ScanWorkbench —— [D418] 扫描页双栏骨架（从 ScanPage 抽出，守住其复杂度/行数基线）
// 空闲态：左向导 + 右侧「本次扫描摘要/授权边界/批量扫描」；
// 扫描中/完成后：隐藏过期右栏并让结果与进度占满整行，避免 1/3 宽度被静态说明挤占。
import type { ReactNode } from 'react';
import { Box, Stack } from '@mui/material';
import ScanSideColumn from './ScanSideColumn';
import type { EngineType, ScanConfig, SqlmapConfig } from '../shared/types';
import type { ScanPresetId } from '../shared/scanPresets';

interface ScanWorkbenchProps {
  sidebarHidden: boolean;
  url: string;
  engine: EngineType;
  activePreset: ScanPresetId | null;
  autoDiscover: boolean;
  config: ScanConfig;
  sqlmapConfig: SqlmapConfig;
  children: ReactNode;
}

export default function ScanWorkbench({
  sidebarHidden, url, engine, activePreset, autoDiscover, config, sqlmapConfig, children,
}: ScanWorkbenchProps) {
  return (
    <Box
      sx={{
        display: 'grid',
        gridTemplateColumns: sidebarHidden ? '1fr' : { xs: '1fr', md: '1.9fr 1fr' },
        gap: 3,
        alignItems: 'start',
      }}
    >
      <Stack spacing={2} sx={{ minWidth: 0 }}>{children}</Stack>
      {!sidebarHidden && (
        <Stack
          spacing={2}
          sx={{
            position: { md: 'sticky' }, top: { md: 88 },
            maxHeight: { md: 'calc(100vh - 104px)' }, overflowY: { md: 'auto' },
          }}
        >
          <ScanSideColumn
            url={url} engine={engine} activePreset={activePreset}
            autoDiscover={autoDiscover} config={config} sqlmapConfig={sqlmapConfig}
          />
        </Stack>
      )}
    </Box>
  );
}