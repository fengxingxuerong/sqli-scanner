// 变更点：
//  P1-6：导出失败不再仅 console.error —— 新增 exportError 状态渲染错误 Alert，
//        整份报告导出与拖库数据导出共用提示位，让用户感知失败原因。
//  P1-4（顺带）：store 订阅改为按需选择器（scanId / report 各自订阅），
//        避免本组件随 SSE 事件（events 数组变化）无谓重渲染。
//  [P0-FIX] 移除误导性 3×3 AI 模型选择器：后端 generateAiReport 始终使用固定 3 角色流水线
//  (analyst→writer→reviewer)，忽略请求中的 keyIndex/modelIndex。改为简单按钮+流水线说明。
//  [D387] 按钮组拆至 ReportExportButtons、动作逻辑拆至 useReportExportActions；
//        导出进行中禁用全部导出按钮，防重复点击/多保存框。

import { useTranslation } from 'react-i18next';
import { Box, Stack, Typography, Alert } from '@mui/material';
import { useScan } from '../hooks/useScan';
import { useScanStore } from '../store/scanStore';
import type { ReportModel } from '../shared/types';
import { useReportExportActions } from '../hooks/useReportExportActions';
import AiReportSection from './AiReportSection';
import ReportExportButtons from './ReportExportButtons';

// 契约测试 reportFormat.parity 以字面量形式读取本行；修改成员需同步 useScan.mimeMap 与后端白名单。
export type ExportFormat = 'json' | 'html' | 'csv' | 'markdown' | 'db-json' | 'sarif';

// [D384-FIX] 深链 / 刷新 / 从历史页直接打开报告时，store.scanId 为空（本次 SPA 生命周期
// 里没有「扫描会话」），但 ReportPage 已按路由 id 把报告加载进 store。旧实现只看 sessionScanId
// ⇒ 这些入口下所有导出/AI 按钮静默失效。抽成纯函数以免主组件顶到复杂度/行数基线。
function currentScanId(report: ReportModel | null, sessionScanId: string | null): string | null {
  return report?.scanId || sessionScanId;
}

export default function ReportExport() {
  const { t } = useTranslation();
  const { exportReport } = useScan();
  const report = useScanStore((s) => s.report);
  const scanId = currentScanId(report, useScanStore((s) => s.scanId));
  const { exportError, busy, canExportDump, handleExport, handleDumpExport } =
    useReportExportActions(scanId, report, exportReport);

  return (
    <Box>
      {/* [D399] 竖排三块（导出/拖库/AI）压成一条横向工具条：报告页首屏留给结论，不给按钮 */}
      <Stack direction="row" spacing={1.5} useFlexGap sx={{ alignItems: 'center', flexWrap: 'wrap' }}>
        <Typography variant="subtitle2" sx={{ fontWeight: 700, color: "text.secondary" }}>
          {t('reportExport.title')}
        </Typography>
        <ReportExportButtons
          scanId={scanId}
          canExportDump={canExportDump}
          busy={busy}
          onExport={(format) => void handleExport(format)}
          onDumpExport={(format) => void handleDumpExport(format)}
        />
      </Stack>
      {!canExportDump && (
        <Typography variant="caption" sx={{ color: "text.secondary", display: 'block', mt: 0.75 }}>
          {t('reportExport.noDumpData')}
        </Typography>
      )}
      {exportError && (
        <Alert severity="error" variant="outlined" sx={{ mt: 1 }}>
          {exportError}
        </Alert>
      )}
      <AiReportSection scanId={scanId} />
    </Box>
  );
}
