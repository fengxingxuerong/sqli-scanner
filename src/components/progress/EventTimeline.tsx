// EventTimeline —— 扫描事件直播控制台
// [D80 2026-10-14] 从"最近 50 条倒序列表"改为终端式直播：
//   · 全量事件按时间序渲染（倒序 50 条会藏掉过程，用户要求"扫描过程全部可见"）；
//   · 自动跟随最新（用户上翻即暂停跟随，提供「跳到最新」）；
//   · 终端配色（.terminal-block + 等宽字体 + 事件类型着色），运行中有呼吸指示灯。
// 组件名/路径保持不变（ProgressView 及其测试的引用面不变）。

import { useEffect, useRef, useState } from 'react';
import { Box, Typography, Button, Stack } from '@mui/material';
import { useTranslation } from 'react-i18next';
import VerticalAlignBottomIcon from '@mui/icons-material/VerticalAlignBottom';
import type { ScanEvent } from '../../shared/types';
import { getEventStyle, renderSecondary } from './progressUtils';
import { renderPointActivityLine } from './pointActivityUtils';

export interface EventTimelineProps {
  events: ScanEvent[];
  /** 扫描进行中：显示呼吸指示灯与跟随态 */
  running?: boolean;
}

// [D399] 单行预览截断：引擎原始事件会夹带整段 HTML/JSON（常见 3000+ 字符），
// 原样铺进终端会把控制台撑成横向滚动的乱码墙 —— 普通用户根本读不下去。
// 截断靠 CSS 行数限制（maxLines）而不是把 ReactNode 转字符串：
//   真机验收发现 `String(renderPointActivityLine(...))` 会把 <span> 节点变成
//   "[object Object]"，整屏 http_request 行全部失去 method/url/status —— 比原来的乱码更糟。
// 完整原文放 title 悬停可见，复制/下载日志仍走 formatEvents 拿全量。
const MAX_TITLE_CHARS = 2000;
const MAX_LINES = 2;

function eventTitle(e: ScanEvent): string | undefined {
  const raw = typeof e.payload === 'string' ? e.payload : (() => {
    try { return JSON.stringify(e.payload) ?? ''; } catch { return ''; }
  })();
  return raw.length > MAX_LINES * 160 ? raw.slice(0, MAX_TITLE_CHARS) : undefined;
}

/** 单条事件行（拆出以压 EventTimeline 主组件行数） */
function EventRow({ e }: { e: ScanEvent }) {
  const { t } = useTranslation();
  const style = getEventStyle(e.type);
  const line = renderPointActivityLine(e, t) ?? renderSecondary(e, t) ?? '';
  return (
    <Box className="evt-row" sx={{ display: 'flex', gap: 1.5, alignItems: 'baseline' }}>
      <Typography component="span" variant="caption" sx={{ color: 'var(--cy-text-dim)', flexShrink: 0 }}>
        {e.ts}
      </Typography>
      <Typography component="span" variant="caption" sx={{ color: style.color, fontWeight: 700, flexShrink: 0, minWidth: 132 }}>
        {e.type}
      </Typography>
      <Typography
        component="span"
        variant="caption"
        title={eventTitle(e)}
        sx={{
          color: 'var(--cy-text)',
          minWidth: 0,
          wordBreak: 'break-word',
          display: '-webkit-box',
          WebkitBoxOrient: 'vertical',
          WebkitLineClamp: MAX_LINES,
          overflow: 'hidden',
        }}
      >
        {line}
      </Typography>
    </Box>
  );
}

export default function EventTimeline({ events, running = false }: EventTimelineProps) {
  const { t } = useTranslation();
  const scrollRef = useRef<HTMLDivElement>(null);
  const [autoFollow, setAutoFollow] = useState(true);
  // sqlmap 原始输出（ASCII banner / legal disclaimer / payload 墙）默认收起：
  // 小白先看「开始 → 发现注入点 → 完成」的人话事件，需要排障时再一键展开。
  const [showTechLogs, setShowTechLogs] = useState(false);
  const sqlmapLogCount = events.filter((e) => e.type === 'sqlmap_log').length;
  const visibleEvents = sqlmapLogCount > 0 && !showTechLogs
    ? events.filter((e) => e.type !== 'sqlmap_log')
    : events;

  // 自动跟随：事件数变化且仍处于跟随态时贴底
  useEffect(() => {
    if (!autoFollow) return;
    const el = scrollRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [visibleEvents.length, autoFollow]);

  // 用户上翻 => 暂停跟随；回到底部 => 恢复
  const handleScroll = () => {
    const el = scrollRef.current;
    if (!el) return;
    const atBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 24;
    setAutoFollow(atBottom);
  };

  const jumpToLatest = () => {
    const el = scrollRef.current;
    if (el) el.scrollTop = el.scrollHeight;
    setAutoFollow(true);
  };

  return (
    <>
      <Stack direction="row" spacing={1} className="mb-1" sx={{ alignItems: "center" }}>
        {running && (
          <Box
            aria-label="live"
            className="pulse-dot"
            sx={{ width: 8, height: 8, borderRadius: '50%', bgcolor: '#22c55e', flexShrink: 0 }}
          />
        )}
        <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
          {t('scan.events')}
        </Typography>
        <Typography variant="caption" className="mono" sx={{ color: "text.secondary" }}>
          {events.length}
        </Typography>
        <Stack direction="row" spacing={1} sx={{ ml: 'auto' }}>
          {sqlmapLogCount > 0 && (
            <Button size="small" onClick={() => setShowTechLogs((v) => !v)}>
              {showTechLogs
                ? t('scan.hideTechLogs')
                : t('scan.showTechLogs', { count: sqlmapLogCount })}
            </Button>
          )}
          {!autoFollow && (
            <Button size="small" startIcon={<VerticalAlignBottomIcon />} onClick={jumpToLatest}>
              {t('scan.jumpToLatest')}
            </Button>
          )}
        </Stack>
      </Stack>
      <Box
        ref={scrollRef}
        onScroll={handleScroll}
        className="terminal-block mono"
        data-testid="event-console"
        sx={{
          maxHeight: 420,
          overflowY: 'auto',
          py: 1,
          '& .evt-row': { py: 0.25 },
          '& .evt-row:hover': { bgcolor: 'rgba(0, 212, 255, 0.04)' },
        }}
      >
        {visibleEvents.length === 0 && (
          <Typography variant="caption" className="mono" sx={{ color: "text.secondary" }}>
            {t('scan.noEvents')}
          </Typography>
        )}
        {visibleEvents.map((e) => {
          const stableKey = typeof e.seq === 'number' ? e.seq : `${e.ts}-${e.type}-${e.scanId ?? ''}`;
          return <EventRow key={stableKey} e={e} />;
        })}
      </Box>
    </>
  );
}
