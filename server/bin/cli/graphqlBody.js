// ============================================================================
// cli/graphqlBody.js —— [D422] GraphQL 裸查询 body 的 CLI 侧解析与播报
//
// 为什么独立成件：cli.js 已贴近 1200 行硬上限（arch-guard），且 runSingleScanInner 在
// 复杂度基线在册（只许持平）—— 解析/播报逻辑抽到这里，cli.js 只留一行调用。
//
// 三种来源（按优先级）：
//   1) --graphql-body '<query>'            显式原文（--body 默认 JSON.parse，裸查询不是 JSON）
//   2) -r 抓包 Content-Type: application/graphql（applyRequestFile 写 args.graphqlBody）
//   3) --body '<query>' + --header 'Content-Type: application/graphql'
// 与 --xml-body 同因：GraphQL 裸查询串不是合法 JSON，走 --body 会在解析阶段直接炸。
// ============================================================================
import { declaredContentType } from './config.js';
import { looksLikeGraphQLQuery, findGraphQLInlineLiterals } from '../../src/engine/graphqlInline.js';

const GRAPHQL_CT_RE = /application\/graphql/i;

/**
 * 取本次扫描的 GraphQL 裸查询原文；没有则 null。纯读取（不读盘、不打印）。
 * @param {any} args 解析后的 CLI 参数
 * @returns {string|null}
 */
export function pickGraphqlBody(args) {
  if (!args) return null;
  if (typeof args.graphqlBody === 'string' && args.graphqlBody.trim()) return args.graphqlBody;
  if (typeof args.body === 'string' && args.body.trim() && GRAPHQL_CT_RE.test(declaredContentType(args))) {
    return args.body;
  }
  return null;
}

/**
 * CLI --body 的解析入口：GraphQL 裸查询 body 不按 JSON 解析（返回 {}），其余保持 JSON.parse。
 * @param {any} args
 * @returns {any}
 */
export function parseCliBody(args) {
  if (!args || !args.body) return {};
  if (pickGraphqlBody(args)) return {};
  return JSON.parse(args.body);
}

/**
 * 扫描启动前播报 GraphQL 通道识别结果：识别成功报注入点数量，不像查询串时明确告警。
 * 静默降级是本仓最反对的失败形态 —— 不像 GraphQL 就直说不会产生注入点。
 * @param {string|null} body
 * @returns {void}
 */
export function announceGraphqlBody(body) {
  if (!body) return;
  if (!looksLikeGraphQLQuery(body)) {
    console.warn('  [graphql-body] 不像 GraphQL 查询串（需以 query/mutation/subscription/fragment 或 { 字段 开头）—— 不会产生注入点。');
    return;
  }
  const n = findGraphQLInlineLiterals(body).length;
  console.log(
    `  [graphql-body] 识别为 GraphQL 裸查询（application/graphql）：内联字面量注入点 ${n} 个`
    + (n
      ? '（只替换字面量，查询骨架原样保留）。'
      : ' —— 没有双引号字面量就不会产生注入点（变量传参请走 JSON body 的 query + variables）。')
  );
}