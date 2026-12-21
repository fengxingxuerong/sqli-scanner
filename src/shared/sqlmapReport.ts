// [D404] 把 sqlmap 桥的原始报告 {logs, vulns, status} 包成与内置引擎同构的 ReportModel。
// 从 hooks/useScan.ts 搬来（纯函数留在这里，store/batchRunner 也能用 —— 批量队列跑 sqlmap
// 引擎时同样要把 /sqlmap/:id/report 包装后落历史）。useScan.ts 仍原样 re-export，旧引用不动。
import { DEFAULT_CONFIG } from './constants';
import { techniqueKey } from './sqlmapTechnique';
import type {
  DbmsType,
  InjectionPoint,
  MethodType,
  ReportModel,
  RiskLevel,
  SqlmapLogEntry,
  SqlmapReportData,
  SqlmapVulnEntry,
  Target,
  TechniqueType,
} from './types';

// [D409] sqlmap 日志里的 "back-end DBMS: MySQL >= 5.6" → 报告 DBMS 分类（小白在报告摘要里
// 不再看到「未知数据库」）。只认 sqlmap 官方那行，识别不出保持 null。
const DBMS_RULES: Array<[RegExp, DbmsType]> = [
  [/microsoft sql server|mssql/i, 'SQL Server'],
  [/postgresql/i, 'PostgreSQL'],
  [/sqlite/i, 'SQLite'],
  [/oracle/i, 'Oracle'],
  [/mysql|mariadb/i, 'MySQL'],
  [/tidb/i, 'TiDB'],
  [/dm8|dameng/i, 'DM8'],
  [/clickhouse/i, 'ClickHouse'],
  [/\bdb2\b/i, 'DB2'],
  [/sybase/i, 'Sybase'],
  [/firebird/i, 'Firebird'],
  [/informix/i, 'Informix'],
  [/\bh2\b/i, 'H2'],
];

function inferDbms(logs: SqlmapLogEntry[]): DbmsType | null {
  for (const l of logs) {
    const m = String(l?.text || '').match(/back-end DBMS:\s*(.+)/i);
    if (!m) continue;
    for (const [re, name] of DBMS_RULES) if (re.test(m[1])) return name;
  }
  return null;
}

function firstTechnique(raw: string): TechniqueType | null {
  const key = techniqueKey(String(raw || '').split(' / ')[0] || '');
  return key as TechniqueType | null;
}

// [D421] sqlmap 摘要块的位置词（GET / POST / COOKIE / (custom) HEADER / URI…）→ 报告注入点位置；
// 缺失/未知回退 'url'（与 D412 旧口径一致，旧报告行为不变）。服务端 mapSqlmapLocation 同口径。
function sqlmapPointLocation(raw: string | null | undefined): InjectionPoint['location'] {
  const s = String(raw || '').toLowerCase();
  if (s.includes('cookie')) return 'cookie';
  if (s.includes('header')) return 'header';
  if (s.includes('post') || s.includes('put') || s.includes('patch')) return 'body';
  return 'url';
}

// 把 sqlmap 确认的注入参数映射成 InjectionPoint（报告摘要的「注入点」计数与检测摘要
// 列表不再显示 0 个注入点；同一参数多种技术只算一个注入点）。
function buildPoints(vulns: SqlmapVulnEntry[], dbms: DbmsType | null): InjectionPoint[] {
  const seen = new Set<string>();
  const points: InjectionPoint[] = [];
  for (const v of vulns) {
    const param = v?.param;
    if (!param || seen.has(param)) continue;
    seen.add(param);
    points.push({
      id: `sqlmap-${points.length + 1}`,
      location: sqlmapPointLocation(v.location),
      param,
      originalValue: '',
      confirmed: true,
      technique: firstTechnique(v.technique),
      dbms,
    });
  }
  return points;
}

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
  const dbms = inferDbms(logs);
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
    dbms,
    points: buildPoints(vulns, dbms),
    vulns: [],
    data: null,
    riskLevel,
    summary: {},
    sqlmap: {
      status: raw.status ?? 'completed', logs, vulns,
      result: raw.result ?? null,
      artifacts: Array.isArray(raw.artifacts) ? raw.artifacts : [],
    },
  } as ReportModel;
}