// ============================================================================
// HomeRecent —— 首页「最近扫描」列表（D107 桌面端 UI 全面优化）
//
// 有记录时是快捷回溯入口（点整行进报告），无记录时是空态引导。
// 列表项补「查看报告」按钮与风险色条：整行可点这件事不写出来没人知道。
//
// [D408] 数据源改为 MergedHistoryRow（服务端台账 ∪ 本地历史），与历史页同口径：
//   · 仅服务端有的行没有 local 快照 —— 目标、时间、风险、漏洞数都直接从合并行取；
//   · 首次加载中显示读取态，避免先闪一下「还没有扫描记录」再跳成有记录；
//   · 服务端读不到且本机也没记录时，在空态下补一句降级说明（与历史页同一句人话）。
//   · 单行渲染拆到 HomeRecentRow（函数体超复杂度门禁软上限 100）。
// ============================================================================
import { useNavigate } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { Box, Button, CircularProgress, Divider, Typography } from '@mui/material';
import HistoryIcon from '@mui/icons-material/History';
import ArrowForwardIcon from '@mui/icons-material/ArrowForward';
import CyberPanel from '../cyber/CyberPanel';
import HomeRecentRow from './HomeRecentRow';
import type { MergedHistoryRow } from '../../shared/historyMerge';

interface HomeRecentProps {
  /** 已裁剪好的最近记录（调用方决定条数上限） */
  rows: MergedHistoryRow[];
  /** 是否存在历史记录（决定空态渲染） */
  hasHistory: boolean;
  /** 服务端清单首次加载中（无本地记录时显示读取态，不闪空态） */
  loading?: boolean;
  /** 服务端清单读取失败（空态下补一句降级说明） */
  serverUnavailable?: boolean;
}

export default function HomeRecent({ rows, hasHistory, loading = false, serverUnavailable = false }: HomeRecentProps) {
  const { t } = useTranslation();
  const navigate = useNavigate();

  return (
    <CyberPanel
      title={t('home.recentScans')}
      desc={t('home.recentScansDesc')}
      icon={<HistoryIcon />}
      dense
      actions={
        hasHistory ? (
          <Button size="small" endIcon={<ArrowForwardIcon />} onClick={() => navigate('/history')}>
            {t('home.viewAll')}
          </Button>
        ) : undefined
      }
    >
      {loading && !hasHistory ? (
        <Box sx={{ p: 3, textAlign: 'center' }} role="status">
          <CircularProgress size={24} />
          <Typography variant="body2" sx={{ color: 'text.secondary', mt: 1 }}>{t('home.loadingRecent')}</Typography>
        </Box>
      ) : !hasHistory ? (
        <Box sx={{ p: 3, textAlign: 'center' }}>
          <HistoryIcon sx={{ fontSize: 40, color: 'text.disabled', mb: 1 }} />
          <Typography sx={{ color: "text.secondary" }}>{t('home.empty')}</Typography>
          {serverUnavailable && (
            <Typography variant="caption" sx={{ color: 'text.secondary', display: 'block', mt: 0.5 }}>
              {t('history.serverUnavailable')}
            </Typography>
          )}
        </Box>
      ) : (
        <Box>
          {rows.map((row, idx) => (
            <Box key={row.scanId}>
              {idx > 0 && <Divider sx={{ borderColor: 'var(--cy-line)' }} />}
              <HomeRecentRow row={row} />
            </Box>
          ))}
        </Box>
      )}
    </CyberPanel>
  );
}