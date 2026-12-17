// [D387] 报告导出格式联合类型（供导出按钮组与导出动作 hook 共用；
// ReportExport.tsx 仍保留同字面量声明以维持 reportFormat.parity 源码级契约测试）。
export type ExportFormat = 'json' | 'html' | 'csv' | 'markdown' | 'db-json' | 'sarif';
