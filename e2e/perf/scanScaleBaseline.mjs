// scanScaleBaseline.mjs —— 规模扫描基线的纯判据（与探针分离，便于单测与复用）。
export const SCAN_TIMEOUT_MS = 60000;

/**
 * 基线比对（纯函数）。
 * @param {{baseline?: {maxRequests:number,maxMedianMs:number,maxVulns:number}}} base
 * @param {{requests:number,medianMs:number,vulns:number,timedOut:boolean}} cur
 * @returns {{ok:boolean, regressions:string[], missing:string[]}}
 */
export function judgeScale(base, cur) {
  const b = base && base.baseline;
  const missing = [];
  if (!b || typeof b.maxRequests !== 'number' || typeof b.maxMedianMs !== 'number' || typeof b.maxVulns !== 'number') {
    missing.push('baseline 缺 maxRequests/maxMedianMs/maxVulns');
    return { ok: false, regressions: [], missing };
  }
  if (!cur || typeof cur.requests !== 'number' || typeof cur.medianMs !== 'number') {
    missing.push('当前测量缺 requests/medianMs');
    return { ok: false, regressions: [], missing };
  }
  const regressions = [];
  if (cur.timedOut) regressions.push(`扫描超时（>${SCAN_TIMEOUT_MS}ms）`);
  if (cur.requests > b.maxRequests) regressions.push(`请求数 ${cur.requests} > 基线上限 ${b.maxRequests}`);
  if (cur.medianMs > b.maxMedianMs) regressions.push(`中位耗时 ${cur.medianMs}ms > 基线上限 ${b.maxMedianMs}ms`);
  if (cur.vulns > b.maxVulns) regressions.push(`安全页误报 ${cur.vulns} > 基线上限 ${b.maxVulns}`);
  return { ok: regressions.length === 0 && missing.length === 0, regressions, missing };
}