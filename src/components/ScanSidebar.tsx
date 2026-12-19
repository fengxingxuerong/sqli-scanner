// ScanSidebar —— 扫描页右侧信息栏（本次扫描摘要 + 授权边界 + CI 门禁退出码）
// [D79 2026-10-14] 从 ScanPage 拆出：原页面组件体已超复杂度基线（227 > 187 行），
// 且这块信息栏是自成一体的「静态提示面板」——只读 i18n 文案、无状态、无副作用，
// 拆开后 ScanPage 回到基线内，侧栏本身也可独立测试/复用。
// [D401] 两块说明面板改可折叠且默认收起：空闲态右栏原本比左侧向导高一大截，
// 左侧下方空出约 300px 白（真机实测），看着像页面没渲染完；收起后右栏只留
// 「标题 + 一句话说明」，需要细节时点右侧箭头展开（手风琴：一次只开一块）。
import { useState } from 'react';
import { Box, IconButton, Stack, Typography } from '@mui/material';
import { useTranslation } from 'react-i18next';
import ShieldIcon from '@mui/icons-material/Shield';
import ExitToAppIcon from '@mui/icons-material/ExitToApp';
import ExpandMoreIcon from '@mui/icons-material/ExpandMore';
import CyberPanel from './cyber/CyberPanel';
import ScanSummaryPanel from './ScanSummaryPanel';
import type { ScanPresetId } from '../shared/scanPresets';
import type { EngineType, SqlmapConfig } from '../shared/types';

interface ScanSidebarProps {
  url?: string;
  engine?: EngineType;
  activePreset?: ScanPresetId | null;
  autoDiscover?: boolean;
  sqlmapConfig?: SqlmapConfig;
}

type SidebarPanelKey = 'scope' | 'exit';

export default function ScanSidebar({
  url = '', engine = 'builtin', activePreset = null, autoDiscover = true, sqlmapConfig,
}: ScanSidebarProps) {
  const { t } = useTranslation();
  // 手风琴：null = 两块都收起，避免右栏重新长高
  const [openPanel, setOpenPanel] = useState<SidebarPanelKey | null>(null);
  const toggle = (key: SidebarPanelKey) => {
    const open = openPanel === key;
    return (
      <IconButton
        size="small"
        aria-label={open ? t('scan.sidebar.collapse') : t('scan.sidebar.expand')}
        aria-expanded={open}
        onClick={() => setOpenPanel(open ? null : key)}
        sx={{ transform: open ? 'rotate(180deg)' : 'none', transition: 'transform 0.2s ease' }}
      >
        <ExpandMoreIcon fontSize="small" />
      </IconButton>
    );
  };

  return (
    <Stack spacing={2}>
      {/* [D398] 本次扫描摘要：开始前一眼核对引擎/强度/自动发现/目标 */}
      <ScanSummaryPanel
        url={url}
        engine={engine}
        activePreset={activePreset}
        autoDiscover={autoDiscover}
        sqlmapConfig={sqlmapConfig}
      />

      {/* [D107] 授权边界：统一赛博面板外形，条目改「霓虹小方块 + 一句话」 */}
      <CyberPanel
        title={t('scan.sidebar.scopeTitle')}
        desc={t('scan.sidebar.scopeDesc')}
        icon={<ShieldIcon />}
        dense
        actions={toggle('scope')}
        collapsed={openPanel !== 'scope'}
      >
        <Stack spacing={1.25}>
          {[t('scan.sidebar.scopeSameOrigin'), t('scan.sidebar.scopeRedirect'), t('scan.sidebar.scopeSsrf')].map((line) => (
            <Stack key={line} direction="row" spacing={1.25} sx={{ alignItems: "flex-start" }}>
              <Box
                sx={{ width: 6, height: 6, borderRadius: '1px', bgcolor: 'var(--cy-cyan)', mt: 0.9, flexShrink: 0, boxShadow: '0 0 6px rgba(0, 212, 255, 0.6)', }}
              />
              <Typography variant="body2" sx={{ color: "text.secondary" }}>{line}</Typography>
            </Stack>
          ))}
        </Stack>
      </CyberPanel>

      <CyberPanel
        title={t('scan.sidebar.exitTitle')}
        desc={t('scan.sidebar.exitDesc')}
        icon={<ExitToAppIcon />}
        dense
        actions={toggle('exit')}
        collapsed={openPanel !== 'exit'}
      >
        <Stack spacing={0.75}>
          <Typography
            variant="body2"
            sx={{ color: "success.main", fontWeight: 600 }}>{t('scan.sidebar.exit0')}</Typography>
          <Typography
            variant="body2"
            sx={{ color: "error.main", fontWeight: 600 }}>{t('scan.sidebar.exit2')}</Typography>
          <Typography
            variant="body2"
            sx={{ color: "text.secondary", fontWeight: 600 }}>{t('scan.sidebar.exit1')}</Typography>
        </Stack>
        <Typography
          variant="caption"
          sx={{ color: "text.secondary", display: 'block', mt: 1.25 }}>
          {t('scan.sidebar.exitDiff')}
        </Typography>
      </CyberPanel>
    </Stack>
  );
}
