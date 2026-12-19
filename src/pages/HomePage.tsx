// 首页：总览仪表盘 —— 一眼看清「能做什么 / 做过什么 / 现在多危险」
//
// 版式（自上而下）：
//   Hero     —— 一句话定位 + 主 CTA（开始扫描），赛博玻璃风（D79 拆至 ../components/HomeHero）
//   Guide    —— 「三步上手」常驻引导：填 URL → 点扫描 → 看报告
//   Stats    —— 四个数：扫过多少次 / 挖出多少洞 / 多少高危 / 覆盖多少目标
//   Recent   —— 最近 5 次扫描，整行可点回溯报告
//
// [D107] 变更要点：
//   · 三步引导由「仅空历史时显示」改为常驻 —— 有记录后新手就看不到用法，是引导失效；
//   · 统计卡换 CyberStat（数字等宽 + 口径注解），外形与报告页统一；
//   · 最近记录补「查看报告」按钮 —— 整行可点这件事不写出来没人知道；
//   · 移除本页重复的 .dot-grid（Layout 已全局挂载，重复会叠两层点阵）。
//
// [D408] 数据源与历史页统一为「服务端台账 ∪ 本地历史」（mergeHistory）：
//   此前首页只读 zustand 本地历史 —— 引擎在跑、历史页列着 50 条记录，
//   首页四张统计卡却全是 0、最近扫描说「还没有扫描记录」，两个页面各说各话。
//   降级纪律不变：服务端拿不到时退回本地历史，并在空态补一句说明。

import { useMemo } from 'react';
import { Container, Stack } from '@mui/material';
import { useScanStore } from '../store/scanStore';
import { useServerHistory } from '../hooks/useServerHistory';
import { mergeHistory } from '../shared/historyMerge';
import HomeHero from '../components/HomeHero';
import HomeGuide from '../components/home/HomeGuide';
import HomeStats from '../components/home/HomeStats';
import HomeRecent from '../components/home/HomeRecent';

// 首页默认导出组件
export default function HomePage() {
  const history = useScanStore((s) => s.history);
  const server = useServerHistory();

  // 服务端清单 ∪ 本地历史（去重规则见 historyMerge.ts，与 HistoryPage 同一入口）
  const rows = useMemo(() => mergeHistory(server.rows, history), [server.rows, history]);
  const recent = useMemo(() => rows.slice(0, 5), [rows]); // 最近 5 次
  // [D413] 「总扫描次数」用服务端全量去重条数（已加载行 + 仅本地记录取较大值）
  const totalScans = Math.max(rows.length, server.total || 0);

  return (
    <Container maxWidth="lg" className="py-6">
      <Stack className="animate-in" spacing={0}>
        {/* ── Hero：赛博玻璃风 ── */}
        <HomeHero />

        {/* ── 三步上手（常驻）── */}
        <HomeGuide />

        {/* ── 快速统计 ── */}
        <HomeStats rows={rows} totalScans={totalScans} />

        {/* ── 最近扫描（5 条）── */}
        <HomeRecent
          rows={recent}
          hasHistory={rows.length > 0}
          loading={server.loading}
          serverUnavailable={Boolean(server.error)}
        />
      </Stack>
    </Container>
  );
}