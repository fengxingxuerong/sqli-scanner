// HistoryLoadMore.tsx —— [D413] 历史页「加载更多」条（台账超过首页 limit 条时续拉下一页）
//
// 从 HistoryPage 拆出：HistoryPage 的圈复杂度已贴软上限（15），加载更多按钮的三处分支
// 全塞在页面里会把它顶到 19。这里只关心「有没有更多 / 正在拉 / 上次失败」三种呈现。
import { Box, Button, Typography } from '@mui/material';
import { useTranslation } from 'react-i18next';

export interface HistoryLoadMoreProps {
  /** 服务端是否还有下一页（已加载行数 < total） */
  hasMore: boolean;
  /** 首次加载中：此时行数还可能变，不显示按钮 */
  loadingFirst: boolean;
  /** 正在拉下一页：按钮置灰 + 换文案 */
  loadingMore: boolean;
  /** 上次拉下一页失败的原因（空串 = 正常） */
  error: string;
  /** 已显示条数（含本地兜底行） */
  shown: number;
  /** 服务端全量去重条数 */
  total: number;
  /** 点击「加载更多」 */
  onLoadMore: () => void;
}

export default function HistoryLoadMore({
  hasMore, loadingFirst, loadingMore, error, shown, total, onLoadMore,
}: HistoryLoadMoreProps) {
  const { t } = useTranslation();
  if (!hasMore || loadingFirst) return null;
  return (
    <Box className="mt-4 text-center">
      <Button size="small" variant="outlined" onClick={onLoadMore} disabled={Boolean(loadingMore)}>
        {loadingMore ? t('history.loadingMore') : t('history.loadMore', { shown, total })}
      </Button>
      {error ? (
        <Typography variant="caption" component="div" color="error" className="mt-2">
          {t('history.loadMoreFailed', { message: error })}
        </Typography>
      ) : null}
    </Box>
  );
}