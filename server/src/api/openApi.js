// ============================================================================
// openApi.js —— [D357] REST API 的 OpenAPI 3.1 清单
//
// 为什么从 Express 路由表里抽：手写一份 YAML 必然与真实路由漂移（新增端点忘补、
// 改路径忘改），而 agent/代码生成器最需要的恰恰是“清单 = 可调用的真实端点”。
// 这里只抽取方法、路径、路径参数与安全要求；请求/响应字段仍以 docs/api.md 为准，
// 不假装拥有比路由层更细的 schema（宁可少说，不编造）。
//
// 双前缀口径：路由同时挂在 /api 与 /（Tauri），清单只保留 /api 一份路径，
// 用两个 servers 表达前缀，避免同一操作出现两份 operationId。
// ============================================================================
import { ENGINE_VERSION } from '../core/version.js';

const HTTP_METHODS = new Set(['get', 'post', 'put', 'patch', 'delete']);
const MUTATING_METHODS = new Set(['post', 'put', 'patch']);
const ALWAYS_PUBLIC = new Set(['/openapi.json']);
const SUMMARY = new Map([
  ['get /health', '健康检查'],
  ['get /mcp/tools', 'MCP 工具清单与 inputSchema'],
  ['get /openapi.json', 'OpenAPI 3.1 清单'],
  ['post /scan/start', '启动扫描'],
  ['get /scans', '列出扫描'],
  ['get /jobs', '列出任务'],
  ['get /jobs/{id}', '读取任务'],
  ['get /scan/{id}', '读取扫描报告（兼容入口）'],
  ['get /scan/{id}/status', '轻量扫描状态'],
  ['get /scan/{id}/events', 'SSE 实时事件流'],
  ['get /scan/{id}/report', '按节读取报告'],
  ['get /scan/{id}/report/export', '导出报告'],
  ['get /scan/{id}/report/bundle', '整套报告 ZIP'],
  ['get /scan/{id}/diff', '对比两次扫描'],
  ['patch /scan/{id}/findings/{findingId}/triage', '更新漏洞裁决'],
  ['post /scan/{id}/stop', '停止扫描'],
  ['post /scan/{id}/pause', '暂停扫描'],
  ['post /scan/{id}/resume', '恢复扫描'],
  ['post /scan/{id}/point/{pointId}/retest', '重测注入点'],
  ['post /scan/{id}/report/ai', '生成 AI 报告'],
  ['get /scan/{id}/report/ai/configs', 'AI 报告配置'],
  ['get /scan/{id}/report/ai/limits', 'AI 报告预算'],
  ['post /sqlmap/start', '启动 sqlmap'],
  ['post /sqlmap/{id}/stop', '停止 sqlmap'],
  ['get /sqlmap/status', 'sqlmap 可用性'],
  ['get /sqlmap/{id}/status', 'sqlmap 轻量运行态'],
  ['get /sqlmap/{id}/events', 'sqlmap SSE 事件流'],
  ['get /sqlmap/{id}/report', 'sqlmap 报告'],
  ['get /sqlmap/{id}/report/export', '导出 sqlmap 报告'],
    ['get /sqlmap/{id}/report/bundle', 'sqlmap 整套报告 ZIP'],
    ['get /sqlmap/{id}/artifacts/{name}', '下载 sqlmap SQLite 拖库产物'],
  ['get /sqlmap/{id}/diff', '对比 sqlmap 扫描'],
  ['get /settings/llm', '读取 LLM API 设置（Key 只回掩码）'],
  ['put /settings/llm', '保存 LLM API 设置并热重载'],
  ['post /collection/parse', '解析集合文件（Burp XML / HAR / Postman / OpenAPI）为批量目标清单'],
]);

const TAG_OF = new Map([
  ['scan', 'scan'],
  ['scans', 'scan'],
  ['jobs', 'jobs'],
  ['mcp', 'mcp'],
  ['sqlmap', 'sqlmap'],
  ['exploit', 'exploit'],
  ['collection', 'collection'],
  ['payloads', 'meta'],
  ['tampers', 'meta'],
  ['health', 'meta'],
  ['openapi.json', 'meta'],
]);

/**
 * 生成 OpenAPI 文档。`publicPaths` 接收 index.js 的 PUBLIC_READONLY 原始集合
 * （含 /api 与根前缀两种写法），用于把公开只读端点标成 security: []。
 * @param {import('express').Express} app
 * @param {{publicPaths?: Set<string>, version?: string}} [opts]
 * @returns {object}
 */
export function buildOpenApiDocument(app, opts = {}) {
  const publicPaths = opts.publicPaths || new Set();
  const routes = canonicalRoutes(app);
  const paths = {};
  const operationIds = new Set();
  for (const route of routes) {
    const path = toOpenApiPath(route.path);
    if (!paths[path]) paths[path] = {};
    paths[path][route.method] = operation(path, route.method, publicPaths, operationIds);
  }
  return {
    openapi: '3.1.0',
    info: {
      title: 'sqli-scanner REST API',
      version: opts.version || ENGINE_VERSION,
      description:
        '授权 SQL 注入检测器的本机 REST API。统一响应包为 {code,data,message}；' +
        '业务错误通常仍走 HTTP 200 + code，鉴权失败为 401。字段细节见 docs/api.md。',
    },
    servers: [
      { url: '/api', description: 'Web / Vite 代理前缀' },
      { url: '/', description: 'Tauri / 根前缀（与 /api 契约相同）' },
    ],
    tags: [...new Set(routes.map((r) => tagOf(r.path)))].sort().map((name) => ({ name })),
    paths,
    components: {
      securitySchemes: {
        ApiToken: { type: 'apiKey', in: 'header', name: 'x-api-token' },
        BearerAuth: { type: 'http', scheme: 'bearer' },
      },
      schemas: {
        Envelope: {
          type: 'object',
          required: ['code', 'data', 'message'],
          properties: {
            code: { type: 'integer', description: '0 = 成功；非 0 = 业务错误' },
            data: {},
            message: { type: 'string' },
          },
        },
      },
    },
  };
}

/**
 * 把 Express 5 的嵌套路由拍平成 `{method,path}`；只保留 /api 规范前缀。
 * @param {import('express').Express} app
 * @returns {Array<{method: string, path: string}>}
 */
function canonicalRoutes(app) {
  const seen = new Set();
  const out = [];
  for (const route of collectRoutes(app)) {
    if (!route.path.startsWith('/api/')) continue;
    const path = route.path.slice(4) || '/';
    const key = `${route.method} ${path}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ method: route.method, path });
  }
  return out.sort((a, b) => a.path.localeCompare(b.path) || a.method.localeCompare(b.method));
}

/**
 * @param {import('express').Express} app
 * @returns {Array<{method: string, path: string}>}
 */
function collectRoutes(app) {
  const out = [];
  walk(app.router?.stack || app._router?.stack || [], '', out);
  return out;
}

/**
 * @param {any[]} stack
 * @param {string} prefix
 * @param {Array<{method: string, path: string}>} out
 */
function walk(stack, prefix, out) {
  for (const layer of stack || []) {
    if (layer.route) {
      addRouteLayer(layer, prefix, out);
      continue;
    }
    if (layer.name !== 'router' || !layer.handle?.stack) continue;
    const mount = typeof layer.rawPath === 'string' ? layer.rawPath : '';
    if (!mount) continue;
    walk(layer.handle.stack, joinPath(prefix, mount), out);
  }
}

/**
 * @param {any} layer
 * @param {string} prefix
 * @param {Array<{method: string, path: string}>} out
 */
function addRouteLayer(layer, prefix, out) {
  const paths = Array.isArray(layer.route.path) ? layer.route.path : [layer.route.path];
  for (const routePath of paths) {
    const full = joinPath(prefix, String(routePath || ''));
    for (const method of Object.keys(layer.route.methods || {})) {
      if (!HTTP_METHODS.has(method)) continue;
      out.push({ method, path: full });
    }
  }
}

/** @param {string} a @param {string} b @returns {string} */
function joinPath(a, b) {
  const joined = `${a || ''}/${b || ''}`.replace(/\/+/g, '/');
  return joined.length > 1 ? joined.replace(/\/$/, '') : joined;
}

/** @param {string} path @returns {string} */
function toOpenApiPath(path) {
  return path.replace(/:([A-Za-z0-9_]+)/g, '{$1}');
}

/**
 * @param {string} path
 * @param {string} method
 * @param {Set<string>} publicPaths
 * @param {Set<string>} operationIds
 * @returns {object}
 */
function operation(path, method, publicPaths, operationIds) {
  const op = {
    operationId: uniqueOperationId(method, path, operationIds),
    summary: SUMMARY.get(`${method} ${path}`) || `${method.toUpperCase()} ${path}`,
    tags: [tagOf(path)],
    security: isPublic(path, publicPaths) ? [] : [{ ApiToken: [] }, { BearerAuth: [] }],
    responses: responses(path),
  };
  const params = pathParams(path);
  if (params.length) op.parameters = params;
  if (MUTATING_METHODS.has(method)) {
    op.requestBody = {
      required: false,
      content: { 'application/json': { schema: { type: 'object', additionalProperties: true } } },
    };
  }
  return op;
}

/** @param {string} path @param {Set<string>} publicPaths @returns {boolean} */
function isPublic(path, publicPaths) {
  return ALWAYS_PUBLIC.has(path) || publicPaths.has(path) || publicPaths.has(`/api${path}`);
}

/**
 * @param {string} method
 * @param {string} path
 * @param {Set<string>} operationIds
 * @returns {string}
 */
function uniqueOperationId(method, path, operationIds) {
  const base = `${method}_${path.replace(/[{}]/g, '').replace(/[^A-Za-z0-9]+/g, '_').replace(/^_+|_+$/g, '')}`;
  let id = base || method;
  let n = 2;
  while (operationIds.has(id)) id = `${base}_${n++}`;
  operationIds.add(id);
  return id;
}

/** @param {string} path @returns {string} */
function tagOf(path) {
  const first = String(path || '').split('/')[1] || 'meta';
  return TAG_OF.get(first) || first;
}

/** @param {string} path @returns {Array<object>} */
function pathParams(path) {
  return [...String(path).matchAll(/\{([A-Za-z0-9_]+)\}/g)].map((m) => ({
    name: m[1],
    in: 'path',
    required: true,
    schema: { type: 'string' },
  }));
}

/** @param {string} path @returns {object} */
function responses(path) {
  if (path.endsWith('/events')) {
    return {
      '200': { description: 'SSE 事件流', content: { 'text/event-stream': { schema: { type: 'string' } } } },
      '401': errorResponse('需要 API Token'),
      '500': errorResponse('服务端错误'),
    };
  }
  if (path.endsWith('/report/bundle')) {
    return {
      '200': {
        description: '整套报告 ZIP（含 report.html/json/md + manifest.json）',
        content: { 'application/zip': { schema: { type: 'string', format: 'binary' } } },
      },
      '401': errorResponse('需要 API Token'),
      '404': errorResponse('扫描不存在'),
      '500': errorResponse('服务端错误'),
    };
  }
  if (path.endsWith('/report/export')) {
    return {
      '200': {
        description: '导出文件（JSON / Markdown / HTML 等）',
        content: {
          'text/plain': { schema: { type: 'string' } },
          'application/octet-stream': { schema: { type: 'string', format: 'binary' } },
        },
      },
      '401': errorResponse('需要 API Token'),
      '404': errorResponse('扫描不存在'),
      '500': errorResponse('服务端错误'),
    };
  }
  return {
    '200': {
      description: '统一响应包 { code, data, message }',
      content: { 'application/json': { schema: { $ref: '#/components/schemas/Envelope' } } },
    },
    '401': errorResponse('需要 API Token'),
    '429': errorResponse('触发限速'),
    '500': errorResponse('服务端错误'),
  };
}

/** @param {string} description @returns {object} */
function errorResponse(description) {
  return { description, content: { 'application/json': { schema: { $ref: '#/components/schemas/Envelope' } } } };
}
