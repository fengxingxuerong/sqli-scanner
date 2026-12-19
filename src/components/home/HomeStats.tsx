// ============================================================================
// HomeStats —— 首页统计卡组（D107 桌面端 UI 全面优化）
//
// 四个数回答四个问题：扫过多少次 / 一共挖出多少洞 / 其中多少是高危 / 覆盖多少目标。
// 每张卡附一句「怎么算的」——统计口径不写出来的话，用户看到数字只会猜。
// [D408] 数据源由「仅本地历史」改为「服务端台账 ∪ 本地历史」（MergedHistoryRow）：
//   此前引擎在跑、历史页有 50 条记录，首页四张卡却全是 0 —— 两个页面各说各话。
// ============================================================================
import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { Grid } from '@mui/material';
import HistoryIcon from '@mui/icons-material/History';
import BugReportIcon from '@mui/icons-material/BugReport';
import WarningAmberIcon from '@mui/icons-material/WarningAmber';
import TravelExploreIcon from '@mui/icons-material/TravelExplore';
import CyberStat from '../cyber/CyberStat';
import type { CyberStatTone } from '../cyber/CyberStat';
import type { MergedHistoryRow } from '../../shared/historyMerge';

interface StatDef {
  label: string;
  hint: string;
  icon: ReactNode;
  tone: CyberStatTone;
}

export default function HomeStats({ rows, totalScans: totalScansProp }: { rows: MergedHistoryRow[]; totalScans?: number }) {
  const { t } = useTranslation();

  // [D413] 总扫描次数取服务端全量去重条数（rows 只是已加载的前 50 条），没传时退回已加载行数；
  // 其余三张卡仍按已加载行计算（口径见 TODO D413 边界）。
  const totalScans = Math.max(rows.length, totalScansProp || 0);
  const totalVulns = rows.reduce((acc, r) => acc + (r.vulns ?? 0), 0);
  const highRiskScans = rows.filter((r) => r.riskLevel === 'Critical' || r.riskLevel === 'High').length;
  const targetCount = new Set(rows.map((r) => r.target).filter(Boolean)).size;

  const defs: StatDef[] = [
    {
      label: t('home.stats.totalScans'),
      hint: t('home.stats.totalScansHint'),
      icon: <HistoryIcon />,
      tone: 'cyan',
    },
    {
      label: t('home.stats.vulnsFound'),
      hint: t('home.stats.vulnsFoundHint'),
      icon: <BugReportIcon />,
      tone: 'danger',
    },
    {
      label: t('home.stats.highRisk'),
      hint: t('home.stats.highRiskHint'),
      icon: <WarningAmberIcon />,
      tone: 'warn',
    },
    {
      label: t('home.stats.targets'),
      hint: t('home.stats.targetsHint'),
      icon: <TravelExploreIcon />,
      tone: 'success',
    },
  ];
  const values = [totalScans, totalVulns, highRiskScans, targetCount];

  return (
    <Grid container spacing={2} className="mb-4">
      {defs.map((d, i) => (
        <Grid size={{ xs: 12, sm: 6, md: 3 }} key={d.label}>
          <CyberStat value={values[i]} label={d.label} hint={d.hint} icon={d.icon} tone={d.tone} />
        </Grid>
      ))}
    </Grid>
  );
}
