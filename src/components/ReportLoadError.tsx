// ReportLoadError —— 报告加载失败页（D399）
// 旧实现直接把 axios 原文（Request failed with status code 502）甩给用户：
// 中文界面里看不出是本地引擎没起来，也没有重试入口。这里给「人话结论 +
// 下一步动作 + 原始错误（弱化展示）」。
import { Alert, Button, Container, Stack, Typography } from '@mui/material';
import { ArrowBack, Refresh } from '@mui/icons-material';
import { useTranslation } from 'react-i18next';
import { useNavigate } from 'react-router-dom';

export default function ReportLoadError({ detail }: { detail: string }) {
  const { t } = useTranslation();
  const navigate = useNavigate();
  return (
    <Container maxWidth="md" className="py-6">
      <Alert severity="error" className="mb-2">
        {t('report.loadError')}
        <Typography component="div" variant="caption" sx={{ mt: 0.5, opacity: 0.8 }}>
          {detail}
        </Typography>
      </Alert>
      <Typography variant="body2" sx={{ color: 'text.secondary', mb: 2 }}>
        {t('report.loadErrorHint')}
      </Typography>
      <Stack direction="row" spacing={1}>
        <Button startIcon={<Refresh />} variant="contained" onClick={() => window.location.reload()}>
          {t('report.retry')}
        </Button>
        <Button startIcon={<ArrowBack />} onClick={() => navigate('/')}>{t('report.backToHome')}</Button>
      </Stack>
    </Container>
  );
}