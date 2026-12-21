// ============================================================================
// bin/cli/openapiInput.js —— --openapi 输入加载（本地文件 / http(s) URL）
//
// [D428 对标 sqlmap --openapi] 与 -m 的差别：
//   · --openapi <file|url> 是**专用 OpenAPI 目标源**，不把普通 URL 列表/JSON 当规范；
//   · 传 URL 时通过统一 httpClient 拉取（继承 SSRF / 代理 / TLS / 超时策略），
//     并把规格自身的 origin 交给解析器解析相对 servers；
//   · --openapi-base / --openapi-tags 对 --openapi 与 -m（OpenAPI 文件）都生效；
//   · 任何“传了但没生效/识别错”的情况都抛错，不静默降级成空批量。
// ============================================================================
import { existsSync, readFileSync } from 'node:fs';
import { httpClient } from '../../src/core/httpClient.js';
import { buildAuth } from './args.js';
import { expandBatchTargets } from './batchTargets.js';

const OPENAPI_FORMATS = new Set(['openapi', 'openapi-yaml']);
const isHttpUrl = (s) => /^https?:\/\//i.test(String(s || ''));

/** [D428] OpenAPI 目标源互斥与基址校验：宁可入口拒启，也不静默忽略用户给的旗标。 */
export function validateOpenApiCliArgs(args) {
  const fail = (msg) => { console.error(msg); process.exit(1); };
  if (args.openapi && args.batch) fail('[cli] --openapi 与 -m/--batch 只能给一个目标源');
  if (args.openapi && (args.url || args.requestFile || args.logFile || args.direct)) {
    fail('[cli] --openapi 是独立目标源，不能与 -u/-r/-l/-d 同时使用');
  }
  if ((args.openapiBase || args.openapiTags) && !args.openapi && !args.batch) {
    fail('[cli] --openapi-base / --openapi-tags 需要配合 --openapi 或 -m（OpenAPI 规范）使用');
  }
  if (args.openapiBase && !/^https?:\/\//i.test(args.openapiBase)) {
    fail('[cli] --openapi-base 必须是 http(s):// 绝对地址');
  }
}

function readSpecFile(filePath) {
  if (!existsSync(filePath)) throw new Error(`OpenAPI 规范文件不存在: ${filePath}`);
  return readFileSync(filePath, 'utf-8');
}

async function fetchSpecText(specUrl, args) {
  const res = await httpClient.request({
    method: 'GET',
    url: specUrl,
    headers: { Accept: 'application/json, application/yaml, text/yaml, */*' },
    auth: buildAuth(args),
    timeoutMs: args.timeoutMs || 30000,
    proxy: args.proxy,
    insecureTls: args.insecureTls,
    forceSsl: args.forceSsl,
  });
  if (res.status < 200 || res.status >= 300) {
    throw new Error(`拉取 OpenAPI 规范失败 HTTP ${res.status}: ${specUrl}`);
  }
  return Buffer.isBuffer(res.data) ? res.data.toString('utf8') : String(res.data ?? '');
}

function specOrigin(source) {
  if (!isHttpUrl(source)) return undefined;
  try { return new URL(source).origin; } catch { return undefined; }
}

function requireOpenApiFormat(expanded, source) {
  if (!OPENAPI_FORMATS.has(expanded.format)) {
    const why = (expanded.warnings || []).join('；') || '内容不是可识别的 OpenAPI/Swagger 规范';
    throw new Error(`--openapi 无法解析为 OpenAPI/Swagger 规范（${source}，识别为 ${expanded.format || 'unknown'}）：${why}`);
  }
  return expanded;
}

/**
 * 加载 --openapi 或 -m 的目标来源并展开为批量目标。
 * @param {any} args parseArgs 后的 CLI 参数
 * @returns {Promise<ReturnType<typeof expandBatchTargets>>}
 */
export async function loadBatchInput(args) {
  const baseOpts = { baseUrl: args.openapiBase, tags: args.openapiTags };
  if (!args.openapi) {
    const expanded = expandBatchTargets(readSpecFile(args.batch), baseOpts);
    if ((args.openapiBase || args.openapiTags) && (!expanded.format || !OPENAPI_FORMATS.has(expanded.format))) {
      throw new Error('--openapi-base / --openapi-tags 仅适用于 OpenAPI/Swagger 规范（-m 文件不是规范）');
    }
    return expanded;
  }
  const source = String(args.openapi);
  const text = isHttpUrl(source) ? await fetchSpecText(source, args) : readSpecFile(source);
  const expanded = expandBatchTargets(text, { ...baseOpts, origin: specOrigin(source) });
  return requireOpenApiFormat(expanded, source);
}