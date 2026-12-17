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
import { Container, Button, Alert } from '@mui/material';
import HistoryIcon from '@mui/icons-material/History';
import TravelExploreIcon from '@mui/icons-material/TravelExplore';
import { useTranslation } from 'react-i18next';
import { useScanStore } from '../store/scanStore';
import { useServerHistory } from '../hooks/useServerHistory';
import { mergeHistory } from '../shared/historyMerge';
import HistoryEmpty from '../components/HistoryEmpty';
import HistoryList from '../components/HistoryList';
import HistoryToolbar from '../components/HistoryToolbar';
import HistoryDeleteDialog from '../components/HistoryDeleteDialog';
import OperationFeedback from '../components/OperationFeedback';
import PageHeader from '../components/cyber/PageHeader';
import { useHistoryFilters } from '../hooks/useHistoryFilters';
import { useHistoryActions } from '../hooks/useHistoryActions';
import { useOperationFeedback } from '../hooks/useOperationFeedback';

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
  const subtitle = active
    ? t('history.subtitleFiltered', { matched: filtered.length, total: rows.length })
    : t('history.subtitle', { count: rows.length });

  return (
    <Container maxWidth="md" className="py-6">
      <PageHeader
        icon={<HistoryIcon />}
        title={t('history.title')}
        desc={subtitle}
        actions={
          <Button size="small" variant="contained" startIcon={<TravelExploreIcon />} onClick={() => navigate('/scan')}>
            {t('history.firstScan')}
          </Button>
        }
      />

      {/* 服务端拿不到清单：不是错误，是降级 —— 必须说清楚"现在显示的是什么" */}
      {server.error && (
        <Alert severity="warning" className="mb-4">
          {t('history.serverUnavailable', { message: server.error })}
        </Alert>
      )}

      {rows.length > 0 && (
        <HistoryToolbar
          filter={filter} active={active} matched={filtered.length} total={rows.length}
          onPatch={patch} onReset={reset}
        />
      )}

      {rows.length === 0 ? (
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
