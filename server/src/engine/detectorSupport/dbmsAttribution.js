// dbmsAttribution.js —— [D418] 注入点/命中结果的 DBMS 归因单一助手
//
// 背景：一阶检测里多个检测器在同一注入点并发/先后运行（union/error/boolean 并行在 fast 层，
// time/stacked/oob 在 slow 层）。ctx.dbms 只在点检测开始前按指纹/已有点归因算一次，未知时为空。
// 旧实现：报错检测器根据回显归因 MySQL 后，布尔检测器用 ctx.dbms=null 的命中路径把
// point.dbms 覆盖回 null，随后时间盲注在未知库路径试出 ClickHouse 又把 point.dbms 覆盖成
// ClickHouse —— 同一注入点出现「MySQL / ClickHouse / 未知数据库」三套说法。
// 规则：point.dbms 只允许从「空」写为「有」，不允许被 null 或更弱的候选覆盖；
// result.dbms 始终跟随最终 point.dbms（若点尚无归因才用本次候选）。
export function attributeHitDbms(point, result, candidate) {
  const chosen = (point && point.dbms) || candidate || null;
  if (point && !point.dbms && chosen) point.dbms = chosen;
  if (result) result.dbms = chosen;
}