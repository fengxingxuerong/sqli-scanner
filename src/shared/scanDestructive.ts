// [D404] 破坏性扫描开关的单一判据（纯函数）。
// 单条启动（ScanPage 的二次确认弹窗）与批量面板（整批二次确认）共用同一份判据，
// 避免「单条会弹确认、批量悄悄就跑了」或两处漏判其一。
//
//   · builtin 引擎：config.enableExtract（拖库）＝ 破坏性；
//   · sqlmap 引擎：sqlmapConfig.dump（拖库）/ osShell（命令执行）/ fileRead（读文件），
//     或 [D425] extraArgs 里含拖库/利用/代码执行类原始参数。
import type { EngineType, ScanConfig, SqlmapConfig } from './types';

export type DestructiveKind = 'extract' | 'sqlmap';

// [D425] 与后端 sqlmapArgsPassthrough 的受控分级对齐：利用/代码执行/拖库类旗标。
const DESTRUCTIVE_SQLMAP_ARG =
  /(^|\s)--(?:os(?:-shell|-cmd|-pwn|-smbrelay|-bof)|file-(?:read|write|dest)|sql-(?:shell|file|query)|reg-(?:read|add|del|key|value|data|type)|udf-inject|shared-lib|priv-esc|cleanup|eval|preprocess|postprocess|dump|dump-all)(?=[\s=]|$)/;

/** extraArgs 是否含需要二次确认的 sqlmap 原始参数。 */
export function hasDestructiveSqlmapExtraArgs(extraArgs?: string | null): boolean {
  return Boolean(extraArgs && DESTRUCTIVE_SQLMAP_ARG.test(extraArgs));
}

/** 返回当前配置下的破坏性操作类型；没有则返回 null。 */
export function destructiveKind(
  engine: EngineType,
  config: ScanConfig,
  sqlmapConfig?: SqlmapConfig | null,
): DestructiveKind | null {
  if (engine === 'sqlmap') {
    if (sqlmapConfig && (sqlmapConfig.dump || sqlmapConfig.osShell || !!sqlmapConfig.fileRead
      || hasDestructiveSqlmapExtraArgs(sqlmapConfig.extraArgs))) {
      return 'sqlmap';
    }
    return null;
  }
  return config.enableExtract ? 'extract' : null;
}