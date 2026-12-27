// ============================================================================
// manifestFields.mjs —— manifest.json 中跨引擎共用的字段（[D431]）
//
// 内置引擎与 sqlmap 的 manifest 都带 diff 门禁结果；字段必须逐字一致，
// 否则下游 CI 解析「同一份 manifest」会因引擎不同而拿到不同形状。
// 提取成纯函数，两个入口共用同一份口径。
// ============================================================================

/**
 * diff 门禁结果 → manifest.diff。
 * @param {{baseScanId:string, diff:object, decision:{code:number, reason:string}}|null} diffInfo
 * @returns {object|null} 未启用 --diff-base 时为 null
 */
export function diffManifest(diffInfo) {
  if (!diffInfo) return null;
  return {
    baseScanId: diffInfo.baseScanId,
    baselineVulns: diffInfo.diff.base.vulnCount,
    added: diffInfo.diff.new.length,
    fixed: diffInfo.diff.fixed.length,
    remaining: diffInfo.diff.remaining.length,
    summary: diffInfo.diff.summary,
    decision: { code: diffInfo.decision.code, reason: diffInfo.decision.reason },
  };
}