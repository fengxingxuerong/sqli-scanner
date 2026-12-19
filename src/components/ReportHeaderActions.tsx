// ReportHeaderActions —— 报告页页头动作（D399）
// 返回 / 刷新 / 续跑从 ReportPage 主体拆出：页头改用 PageHeader 后主体行数贴到
// 复杂度基线，这里只做「导航动作」一件事，页面本体保持可读。
import { Button, Stack } from '@mui/material';
import { ArrowBack, Refresh } from '@mui/icons-material';
import { useTranslation } from 'react-i18next';
import { useNavigate } from 'react-router-dom';
import type { ReportModel } from '../shared/types';
import ReportResumeButton from './ReportResumeButton';

interface Props {
  report: ReportModel;
  onRefresh: () => void;
}

export default function ReportHeaderActions({ report, onRefresh }: Props) {
  const { t } = useTranslation();
  const navigate = useNavigate();
  return (
    <Stack direction="row" spacing={1} sx={{ alignItems: 'center', flexWrap: 'wrap' }}>
      <Button startIcon={<ArrowBack />} onClick={() => navigate('/')} size="small">{t('report.back')}</Button>
      <Button startIcon={<Refresh />} onClick={onRefresh} size="small">{t('report.refresh')}</Button>
      {/* [D85] 续跑按钮：自包含会话续跑逻辑 */}
      <ReportResumeButton report={report} onStarted={() => navigate('/scan')} />
    </Stack>
  );
}