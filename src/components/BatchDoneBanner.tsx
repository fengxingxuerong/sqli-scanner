// [D411-UI] 批量扫描整批结束后的收口提示。
// 背景：整批跑完时页面停在「最后一个目标」的会话视图，而「已结束 N / N」只在右栏批量面板里；
// 右栏在会话态是隐藏的，用户不看右栏就不知道整批已经结束（2026-12-24 真机走查发现）。
// 这里在会话视图顶部补一条 Alert：整批完成才出现，点击回到向导查看清单。
import { Alert, Button } from '@mui/material';
import { useTranslation } from 'react-i18next';
import { useScanStore } from '../store/scanStore';

const FINISHED_STATUS: ReadonlySet<string> = new Set(['completed', 'failed', 'stopped', 'skipped']);

export default function BatchDoneBanner() {
  const { t } = useTranslation();
  const items = useScanStore((s) => s.batchItems);
  const running = useScanStore((s) => s.batchRunning);
  const status = useScanStore((s) => s.status);
  const resetSession = useScanStore((s) => s.resetSession);

  const selected = items.filter((i) => i.selected);
  const done = selected.filter((i) => FINISHED_STATUS.has(i.status)).length;
  const finished = selected.length > 0 && !running && done === selected.length;
  // 只在会话态提示：回到向导后清单本身就在右栏，不需要重复。
  if (!finished || status === 'pending') return null;

  const vulns = selected.reduce((n, i) => n + (i.vulnCount ?? 0), 0);
  return (
    <Alert
      severity={vulns > 0 ? 'warning' : 'success'}
      sx={{ mb: 2 }}
      action={
        <Button color="inherit" size="small" onClick={resetSession}>
          {t('batch.viewList')}
        </Button>
      }
    >
      {t('batch.doneBanner', { done, total: selected.length, vulns })}
    </Alert>
  );
}