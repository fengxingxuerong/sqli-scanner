// [D404] 把 sqlmap 桥的原始报告 {logs, vulns, status} 包成与内置引擎同构的 ReportModel。
// 从 hooks/useScan.ts 搬来（纯函数留在这里，store/batchRunner 也能用 —— 批量队列跑 sqlmap
// 引擎时同样要把 /sqlmap/:id/report 包装后落历史）。useScan.ts 仍原样 re-export，旧引用不动。
import { DEFAULT_CONFIG } from './constants';
import type {
  MethodType,
  ReportModel,
  RiskLevel,
  SqlmapReportData,
  SqlmapVulnEntry,
  Target,
} from './types';

// 包装 sqlmap 桥原始报告 {logs,vulns} 为前端可渲染的 ReportModel（与内置引擎报告同构）
export function wrapSqlmapReport(
  scanId: string,
  raw: Partial<SqlmapReportData>,
  meta?: { targetUrl?: string; method?: MethodType; riskLevel?: RiskLevel }
): ReportModel {
  const logs = Array.isArray(raw.logs) ? raw.logs : [];
  const vulns: SqlmapVulnEntry[] = Array.isArray(raw.vulns) ? raw.vulns : [];
  // 无明确风险标注时：命中注入点视为高危，否则低危
  const riskLevel: RiskLevel = meta?.riskLevel ?? (vulns.length ? 'High' : 'Low');
  const target: Target = {
    id: scanId,
    baseUrl: meta?.targetUrl ?? '',
    method: meta?.method ?? 'GET',
    bodyParams: {},
    cookieParams: {},
    headerParams: {},
    config: { ...DEFAULT_CONFIG },
  };
  return {
    scanId,
    engine: 'sqlmap',
    target,
    startedAt: logs[0]?.ts ?? new Date().toISOString(),
    finishedAt: new Date().toISOString(),
    dbms: null,
    points: [],
    vulns: [],
    data: null,
    riskLevel,
    summary: {},
    sqlmap: { status: raw.status ?? 'completed', logs, vulns },
  } as ReportModel;
}