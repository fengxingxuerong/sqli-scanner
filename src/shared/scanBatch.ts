// [D403] 批量扫描的目标清单：把「服务端解析出的集合条目」或「每行一个 URL 的文本」
// 归一成可勾选、可排队的目标条目。纯函数，不依赖 store / 网络，便于单测。
//
// 为什么条目里存的是表单文本（bodyText / cookieText / headerText）而不是参数对象：
// 批量执行器必须与「单请求文件导入」走同一套语义 —— 服务端只负责把集合归一成原始报文，
// 报文怎么拆成 body / cookie / header 由前端 requestParser 说了算（两端各有一份已对齐的解析器）。
import { parseRequestFile } from './requestParser';
import type { MethodType, RiskLevel } from './types';

/** 单个目标在队列里的状态 */
export type BatchItemStatus = 'pending' | 'running' | 'completed' | 'failed' | 'stopped' | 'skipped';

export interface BatchItem {
  id: string;
  method: MethodType;
  url: string;
  label: string;
  bodyText: string;
  cookieText: string;
  headerText: string;
  paramCount: number;
  selected: boolean;
  status: BatchItemStatus;
  scanId?: string;
  error?: string;
  riskLevel?: RiskLevel;
  vulnCount?: number;
}

/** POST /api/collection/parse 返回的单条（服务端已按原始 URL 过滤过 http(s) 与方法） */
export interface CollectionParseItem {
  method: string;
  url: string;
  label: string;
  raw: string;
}

export interface CollectionParseResult {
  format: string | null;
  total: number;
  truncated: boolean;
  items: CollectionParseItem[];
  warnings: string[];
}

export interface BatchImportOutcome {
  items: BatchItem[];
  skipped: number;
  warnings: string[];
}

/** 一次导入最多保留的目标数（清单渲染与内存上限） */
export const BATCH_LIST_MAX = 200;
/** 单批最多排队扫描的目标数（一次扫几十个已经要跑很久） */
export const BATCH_RUN_MAX = 50;

const SUPPORTED_METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE']);

function isHttpUrl(url: string): boolean {
  if (!/^https?:\/\//i.test(url)) return false;
  try {
    return new URL(url).hostname.length > 0;
  } catch {
    return false;
  }
}

function makeItem(
  index: number,
  method: MethodType,
  url: string,
  label: string,
  form: { bodyText: string; cookieText: string; headerText: string },
  paramCount: number,
): BatchItem {
  return {
    id: `b${index}`,
    method,
    url,
    label: label || `${method} ${url}`,
    bodyText: form.bodyText,
    cookieText: form.cookieText,
    headerText: form.headerText,
    paramCount,
    selected: false,
    status: 'pending',
  };
}

/** 默认勾选：按 eligible 过滤后取前 BATCH_RUN_MAX 个（其余留给用户自己勾）。 */
function selectDefaults(items: BatchItem[], eligible: (item: BatchItem) => boolean): void {
  let count = 0;
  for (const item of items) {
    if (count >= BATCH_RUN_MAX) break;
    if (!eligible(item)) continue;
    item.selected = true;
    count += 1;
  }
}

function overflowWarning(items: BatchItem[], skipped: number): string[] {
  return items.length >= BATCH_LIST_MAX && skipped > 0
    ? [`清单上限 ${BATCH_LIST_MAX} 个，其余 ${skipped} 个未导入`]
    : [];
}

/**
 * 集合解析结果 → 目标清单。
 * 跳过条件（都计入 skipped，不静默丢）：方法越界、URL 非 http(s)、报文前端解析失败、重复条目。
 */
export function buildBatchItemsFromCollection(result: CollectionParseResult): BatchImportOutcome {
  const items: BatchItem[] = [];
  const seen = new Set<string>();
  let skipped = 0;
  for (const src of result.items) {
    const method = String(src.method || '').toUpperCase();
    if (items.length >= BATCH_LIST_MAX || !SUPPORTED_METHODS.has(method) || !isHttpUrl(src.url)) {
      skipped += 1;
      continue;
    }
    const parsed = parseRequestFile(src.raw);
    if (!parsed) {
      skipped += 1;
      continue;
    }
    const key = `${method} ${src.url} ${parsed.bodyText}`;
    if (seen.has(key)) {
      skipped += 1;
      continue;
    }
    seen.add(key);
    items.push(
      makeItem(items.length, method as MethodType, src.url, src.label, parsed, Object.keys(parsed.params).length)
    );
  }
  const hasParams = items.some((item) => item.paramCount > 0);
  selectDefaults(items, hasParams ? (item) => item.paramCount > 0 : () => true);
  return { items, skipped, warnings: [...result.warnings, ...overflowWarning(items, skipped)] };
}

/** 每行一个 URL 的纯文本 → 目标清单（GET、无 body）；空行与 # 注释行不算目标。 */
export function buildBatchItemsFromUrlList(text: string): BatchImportOutcome {
  const items: BatchItem[] = [];
  const seen = new Set<string>();
  let skipped = 0;
  for (const line of String(text || '').split(/\r?\n/)) {
    const url = line.trim();
    if (!url || url.startsWith('#')) continue;
    if (items.length >= BATCH_LIST_MAX || !isHttpUrl(url) || seen.has(url)) {
      skipped += 1;
      continue;
    }
    seen.add(url);
    const query = url.split('?')[1] || '';
    const empty = { bodyText: '', cookieText: '', headerText: '' };
    items.push(makeItem(items.length, 'GET', url, `GET ${url}`, empty, query ? query.split('&').length : 0));
  }
  selectDefaults(items, () => true);
  return { items, skipped, warnings: overflowWarning(items, skipped) };
}
