// ReportExportBar —— 报告页导出工具条外壳（D399）
// 报告页首屏曾被竖排的「导出 / 拖库 / AI」三块按钮吃掉半屏；这里只留一层横向
// 容器，按钮本身仍由 ReportExport 负责（行为、测试面不变）。
import { Box } from '@mui/material';
import ReportExport from './ReportExport';

export default function ReportExportBar() {
  return (
    <Box
      sx={{
        mt: 2,
        mb: 3,
        px: 2,
        py: 1.5,
        border: '1px solid var(--cy-line)',
        borderRadius: 2,
        bgcolor: 'var(--cy-surface-raised)',
      }}
    >
      <ReportExport />
    </Box>
  );
}