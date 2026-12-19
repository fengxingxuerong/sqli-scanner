// 历史页 — 清新卡片式设计，统一新视觉风格
//
// [2026-09-29] 数据源改造：由「只读浏览器 localStorage」改为「服务端清单为主 + 本地兜底」。
//   此前服务端早就有 `GET /api/scans`（台账 + 在途合并），但本页没接 ⇒ 换机器/换浏览器/
//   清缓存/引擎重启，历史就空了 —— 而同一批扫描在 CLI 那边一直看得到。
//   降级纪律：服务端拿不到时**退回本地列表并如实提示**，不允许出现"比改造前更差"的白屏。
// [D387] 新增搜索 / 风险·结果·来源筛选（useHistoryFilters + HistoryToolbar）、筛选空态、
//   删除二次确认、续跑防重复点击与统一操作反馈。动作逻辑抽在 useHistoryActions 控制组件行数。

import { useMemo } from 'react';
import { useNavigate } from 'react-router-dom';
import { Container, Button, Alert, Box, CircularProgress, Typography } from '@mui/material';
import HistoryIcon from '@mui/icons-material/History';
import TravelExploreIcon from '@mui/icons-material/TravelExplore';
import { useTranslation } from 'react-i18next';
import { useScanStore } from '../store/scanStore';
import { useServerHistory } from '../hooks/useServerHistory';
import { mergeHistory } from '../shared/historyMerge';
import HistoryEmpty from '../components/HistoryEmpty';
import HistoryList from '../components/HistoryList';
import HistoryLoadMore from '../components/HistoryLoadMore';
import HistoryToolbar from '../components/HistoryToolbar';
import HistoryDeleteDialog from '../components/HistoryDeleteDialog';
import OperationFeedback from '../components/OperationFeedback';
import PageHeader from '../components/cyber/PageHeader';
import { useHistoryFilters } from '../hooks/useHistoryFilters';
import { useHistoryActions } from '../hooks/useHistoryActions';
import { useOperationFeedback } from '../hooks/useOperationFeedback';

/** [D413] 「共 N 条」口径：已加载行（含本地兜底）与服务端全量去重条数取较大值（hook mock 无 total 时退回已加载行数） */
function historyTotalCount(loaded: number, serverTotal: number | undefined): number {
  return Math.max(loaded, serverTotal || 0);
}

export default function HistoryPage() {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const history = useScanStore((s) => s.history);
  const server = useServerHistory();
  const { feedback, notify, clear } = useOperationFeedback();

  // 服务端清单 ∪ 本地历史（去重规则见 historyMerge.ts）
  const rows = useMemo(() => mergeHistory(server.rows, history), [server.rows, history]);
  const { filter, patch, reset, filtered, active, filterKey } = useHistoryFilters(rows);
  const actions = useHistoryActions(rows, notify);
  const goto = (scanId: string) => navigate(`/report/${scanId}`);
  // [D413] 服务端 total 是全量去重条数（可能大于已加载的 rows）；本地兜底行可能不在服务端，
  // 取两者较大值作为「共 N 条」的真实口径。分支细节挪进 helpers，避免顶高页面圈复杂度。
  const totalCount = historyTotalCount(rows.length, server.total);
  const loadingFirst = server.loading && rows.length === 0;
  const subtitle = loadingFirst
    ? t('history.loading')
    : active
      ? t('history.subtitleFiltered', { matched: filtered.length, total: totalCount })
      : t('history.subtitle', { count: totalCount });

  return (
    <Container maxWidth="md" className="py-6">
      <PageHeader
        icon={<HistoryIcon />}
        title={t('history.title')}
        desc={subtitle}
        actions={
          // 没有任何记录时页头不放 CTA（空态卡片里已有一个「开始第一次扫描」）；有记录时才显示「新建扫描」
          rows.length > 0 ? (
            <Button size="small" variant="contained" startIcon={<TravelExploreIcon />} onClick={() => navigate('/scan')}>
              {t('history.newScan')}
            </Button>
          ) : undefined
        }
      />

      {/* 服务端拿不到清单：不是错误，是降级 —— 必须说清楚"现在显示的是什么"；
          [D408] 结论用人话（本地引擎未响应），原始错误降为弱化 caption，不再把 axios 原文拼进句子 */}
      {server.error && (
        <Alert severity="warning" className="mb-4">
          {t('history.serverUnavailable')}
          <Typography variant="caption" component="div" sx={{ mt: 0.5, opacity: 0.8 }}>
            {t('history.serverUnavailableHint')}
          </Typography>
          <Typography variant="caption" component="div" sx={{ mt: 0.25, opacity: 0.65 }}>
            {server.error}
          </Typography>
        </Alert>
      )}

      {rows.length > 0 && (
        <HistoryToolbar
          filter={filter} active={active} matched={filtered.length} total={rows.length}
          onPatch={patch} onReset={reset}
        />
      )}

      {loadingFirst ? (
        // 首次读取服务端清单时不再先闪「还没有扫描记录」再跳成列表
        // （读取态文案已在页头副标题，这里只放进度环，避免同一句话出现两遍）
        <Box className="p-6 text-center" role="status" aria-label={t('history.loading')}>
          <CircularProgress size={28} />
        </Box>
      ) : rows.length === 0 ? (
        <HistoryEmpty />
      ) : filtered.length === 0 ? (
        <HistoryEmpty filtered onClear={reset} />
      ) : (
        <HistoryList
          rows={filtered}
          onResume={actions.handleResume}
          onDelete={actions.handleDelete}
          onGoto={goto}
          resumingId={actions.resumingId}
          filterKey={filterKey}
        />
      )}

      {/* [D413] 台账超过首页 limit 条时给「加载更多」续拉下一页（服务端 total > 已加载行数） */}
      <HistoryLoadMore
        hasMore={Boolean(server.hasMore)}
        loadingFirst={loadingFirst}
        loadingMore={Boolean(server.loadingMore)}
        error={server.loadMoreError}
        shown={rows.length}
        total={totalCount}
        onLoadMore={server.loadMore}
      />

      <HistoryDeleteDialog
        target={actions.pendingDelete?.target ?? ''}
        scanId={actions.pendingDelete?.scanId ?? ''}
        open={actions.pendingDelete !== null}
        onCancel={actions.cancelDelete}
        onConfirm={actions.confirmDelete}
      />
      <OperationFeedback feedback={feedback} onClose={clear} />
    </Container>
  );
}
