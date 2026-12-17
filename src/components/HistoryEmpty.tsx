// HistoryEmpty —— 扫描历史页空状态（图标 + 引导 CTA + 台账说明）
// [D79 2026-10-14] 从 HistoryPage 拆出：原页面组件体超复杂度基线（175 > 169 行）。
// 空态是自含区块；p-6 + maxWidth 640 收紧（原 p-10 全宽盒在 900px 容器下显得空荡）。
// [D387] 区分「还没有任何记录」与「筛选后无匹配」两种空态：后者给清除筛选入口，不误导演成首次使用。
import { Box, Button, Typography } from '@mui/material';
import { useNavigate } from 'react-router-dom';
import HistoryIcon from '@mui/icons-material/History';
import FilterAltOffIcon from '@mui/icons-material/FilterAltOff';
import { useTranslation } from 'react-i18next';

interface HistoryEmptyProps {
  /** 是否为筛选后无匹配（true 时显示清除筛选而不是首次扫描引导） */
  filtered?: boolean;
  onClear?: () => void;
}

export default function HistoryEmpty({ filtered = false, onClear }: HistoryEmptyProps) {
  const { t } = useTranslation();
  const navigate = useNavigate();

  if (filtered) {
    return (
      <Box
        className="p-6 text-center"
        sx={{ border: 1, borderColor: 'divider', borderRadius: 2, maxWidth: 640, mx: 'auto' }}
      >
        <FilterAltOffIcon sx={{ fontSize: 44, color: 'text.disabled', mb: 1.5 }} />
        <Typography gutterBottom sx={{ color: 'text.secondary' }}>
          {t('history.noMatchTitle')}
        </Typography>
        <Typography variant="caption" sx={{ color: 'text.secondary', display: 'block', mb: 2 }}>
          {t('history.noMatchDesc')}
        </Typography>
        <Button variant="outlined" onClick={onClear} className="mt-1">
          {t('history.clearFilters')}
        </Button>
      </Box>
    );
  }

  return (
    <Box
      className="p-6 text-center"
      sx={{ border: 1, borderColor: 'divider', borderRadius: 2, maxWidth: 640, mx: 'auto' }}
    >
      <HistoryIcon sx={{ fontSize: 44, color: 'text.disabled', mb: 1.5 }} />
      <Typography gutterBottom sx={{ color: "text.secondary" }}>
        {t('history.empty')}
      </Typography>
      <Button variant="contained" onClick={() => navigate('/scan')} className="mt-1">
        {t('history.firstScan')}
      </Button>
      <Typography
        variant="caption"
        sx={{ color: "text.secondary", display: 'block', mt: 2 }}>
        {t('history.emptyHint')}
      </Typography>
    </Box>
  );
}
