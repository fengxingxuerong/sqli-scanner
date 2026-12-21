// ============================================================================
// requestCollectionParser.js —— 抓包/导出**集合**格式 → 原始 HTTP 报文
// ============================================================================
// 为什么需要它：`-r` 原先只认「单个 Burp/curl 文本请求」（requestFileParser）。
// 而实战交付的起点常常是**集合**：Burp 的 XML 导出、浏览器 F12 / Charles 的 HAR。
// 直接抛「需为 Burp/curl 文本 HTTP 请求格式」会让人第一步就卡住。
//
// ★核心设计：**不重写解析逻辑**。
//   本模块只做「集合格式 → 原始 HTTP 报文文本」这一层归一化，随后**一律交给
//   requestFileParser.parseRequestFile** 解析。收益：
//     · 返回契约与单请求路径**完全一致**（method/url/headers/body/params/bodyFields）；
//     · multipart「整份 body 塌成一个垃圾键」、JSON 点路径叶子、urlencoded bodyFields
//       这些**已经踩过坑才修好**的逻辑自动继承，不会在新格式上二次犯错。
//
// 已支持：Burp Suite XML（<items><item>，request 可 base64）、HAR 1.2、
//         Postman Collection v2.x（item 可嵌套）、OpenAPI 3.x / Swagger 2.0（JSON）。
// 不支持：OpenAPI 的 YAML 形式（本模块不引 YAML 依赖，会给出转换指引）、非 Burp 的 XML。
//
// 诚实口径：解析失败**不抛异常**，返回 { format, requests: [], warnings: [] }，
//   由调用方决定如何提示 —— 不给"静默返回空"留机会。
// ============================================================================
import { parseRequestFile } from './requestFileParser.js';
import { parseYamlLite } from './yamlLite.js';

/** 集合格式识别。返回 'har' | 'burp-xml' | 'postman' | 'openapi' | 'openapi-yaml' | 'unsupported' | 'raw' */
export function detectRequestFormat(text) {
  if (!text || typeof text !== 'string') return null;
  const head = text.replace(/^\uFEFF/, '').trimStart();

  // OpenAPI 常以 YAML 形式流通（`openapi: 3.0.0`）。本模块**不引 YAML 依赖**（server 侧未装 yaml，
  // 装了也会把依赖面扩大），故只给出可操作提示，而不是让它落到 raw 分支报"不是合法请求文本"。
  if (/^[\s#-]*(openapi|swagger)\s*:/im.test(head) && !head.startsWith('{')) return 'openapi-yaml';

  // XML 家族：<items> 是 Burp 导出；其它 XML 明确报 unsupported，不猜
  if (head.startsWith('<')) {
    if (/<items[\s>]/i.test(text) && /<item[\s>]/i.test(text)) return 'burp-xml';
    return 'unsupported';
  }

  if (head.startsWith('{') || head.startsWith('[')) {
    let obj;
    try {
      obj = JSON.parse(text);
    } catch {
      return 'raw'; // 不是合法 JSON：交给单请求解析器处理（它自己会判非法）
    }
    if (obj && typeof obj === 'object') {
      if (obj.log && Array.isArray(obj.log.entries)) return 'har';
      // Postman Collection v2.x：顶层 { info, item[] }；item 可嵌套（folder）→ 解析时递归展开
      if (Array.isArray(obj.item)) return 'postman';
      // OpenAPI 3.x / Swagger 2.0（JSON 形式）
      if (obj.openapi || obj.swagger) return 'openapi';
    }
    return 'raw';
  }

  return 'raw';
}

/**
 * 极简原始报文重建（请求行 + Host + 空行 + body）。
 * 不复用 `engine/pocBuilder.js#toRawRequest`：core → engine 是反向层次依赖，
 * 会破坏 arch-guard 的分层约定。两者职责相同、都很短，此处本地实现并显式记录取舍；
 * 若将来 core 层允许依赖 engine，应当合并为一处。
 */
function buildRawRequest({ method, url, headers, body }) {
  const m = String(method || 'GET').toUpperCase();
  let path = '/';
  let host = '';
  try {
    const u = new URL(url);
    path = `${u.pathname || '/'}${u.search || ''}`;
    host = u.host;
  } catch {
    path = String(url || '/');
  }
  path = path.replace(/ /g, '%20'); // 请求行里不得出现裸空格（会截断整份报文）
  const lines = [`${m} ${path} HTTP/1.1`];
  const hdrs = { ...(headers || {}) };
  const hostKey = Object.keys(hdrs).find((k) => k.toLowerCase() === 'host');
  if (hostKey) delete hdrs[hostKey];
  if (host) lines.push(`Host: ${host}`);
  for (const [k, v] of Object.entries(hdrs)) {
    if (!k) continue;
    lines.push(`${k}: ${v == null ? '' : String(v)}`);
  }
  const b = body == null ? '' : String(body);
  return `${lines.join('\r\n')}\r\n\r\n${b}`;
}

/** 把「原始报文」解析成标准契约；失败返回 null（调用方计入 warnings）。@param {string} rawText 原始 HTTP 报文 @param {boolean} [includeRaw] 为 true 时随契约附带原始报文（桌面端批量导入用，CLI 不需要） @returns {object|null} */
function toRequest(rawText, includeRaw = false) {
  const parsed = parseRequestFile(rawText);
  return parsed && includeRaw ? { ...parsed, raw: rawText } : parsed;
}

/**
 * 集合里声明的 URL 是**权威值**（带 scheme）：用它校正报文重建的结果。
 * 重建的报文只有请求行 + Host，parseRequestFile 靠「Host 是否以 :443 结尾」判协议，
 * 裸域名的 https 目标会被降级成 http；与 Burp / Postman / OpenAPI 三条路径同口径校正。
 * 非 http(s) 保持原语义不动（由调用方按 label 里的原始 URL 过滤）。
 * @param {object} parsed parseRequestFile 的结果
 * @param {string} url 集合里声明的 URL
 * @returns {object} url 为 http(s) 时返回校正过 url 的副本，否则原样返回
 */
function withAuthoritativeUrl(parsed, url) {
  return /^https?:\/\//i.test(url) ? { ...parsed, url } : parsed;
}

/** HAR 1.2：log.entries[].request。@param {object} obj HAR 根对象 @param {boolean} [includeRaw] 是否附带原始报文 @returns {{requests: Array<object>, warnings: string[]}} */
function parseHar(obj, includeRaw = false) {
  const requests = [];
  const warnings = [];
  const entries = obj?.log?.entries;
  if (!Array.isArray(entries)) return { requests, warnings: ['HAR 缺少 log.entries 数组'] };

  entries.forEach((entry, i) => {
    const r = entry?.request;
    if (!r || !r.url) {
      warnings.push(`第 ${i + 1} 个 entry 无 request.url，已跳过`);
      return;
    }
    // headers 在 HAR 里是 [{name,value}] 数组（可能有重复名，后者覆盖前者 —— 与浏览器行为一致）
    const headers = {};
    for (const h of r.headers || []) {
      if (h && h.name) headers[h.name] = h.value == null ? '' : String(h.value);
    }
    let body = r.postData?.text;
    if (body != null && r.postData?.encoding === 'base64') {
      try {
        body = Buffer.from(String(body), 'base64').toString('utf8');
      } catch {
        warnings.push(`第 ${i + 1} 个 entry 的 postData 标注 base64 但解码失败，已按原文处理`);
      }
    }
    const raw = buildRawRequest({ method: r.method, url: r.url, headers, body });
    const parsed = toRequest(raw, includeRaw);
    if (!parsed) {
      warnings.push(`第 ${i + 1} 个 entry 解析失败（url=${r.url}）`);
      return;
    }
    // HAR 的 request.url 是权威 URL（含 scheme）—— 校正报文重建时被降级的协议
    requests.push({ ...withAuthoritativeUrl(parsed, r.url), label: `${r.method || 'GET'} ${r.url}` });
  });
  return { requests, warnings };
}

/**
 * Burp Suite XML 导出：<items><item>…<request base64="true">…</request>…</item></items>
 * 取 `<request>` 块直接用（它就是原始报文）；缺失时用 `<method>`/`<url>` 兜底。
 * 用字符串切分而非 XML 库：仓库无 XML 依赖，且 Burp 该结构固定、可控；
 * 解析不出的 item 计入 warnings 而不是静默丢弃。
 * @param {string} text Burp XML 全文
 * @param {boolean} [includeRaw] 是否附带原始报文
 * @returns {{requests: Array<object>, warnings: string[]}}
 */
function parseBurpXml(text, includeRaw = false) {
  const requests = [];
  const warnings = [];
  const blocks = text.split(/<item[\s>]/i).slice(1);
  if (!blocks.length) return { requests, warnings: ['未找到 <item> 节点（Burp 导出应为 <items><item>…）'] };

  blocks.forEach((block, i) => {
    const body0 = block.split(/<\/item>/i)[0];
    const reqMatch = /<request([^>]*)>([\s\S]*?)<\/request>/i.exec(body0);
    let raw = null;
    let label = '';
    const urlM = /<url>([\s\S]*?)<\/url>/i.exec(body0);
    const url = urlM ? stripCdata(urlM[1]).trim() : '';
    const methodM = /<method>([\s\S]*?)<\/method>/i.exec(body0);
    const method = methodM ? stripCdata(methodM[1]).trim() : 'GET';
    label = `${method} ${url}`.trim();

    // ⚠️ scheme 判定必须看 `<url>` 元素，不能看重建后的报文：报文只有请求行 + Host，
    // 没有 scheme，重建时会默认成 http —— 于是 `ftp://host/x` 会"变成" http://host/x，
    // 把「非 http(s) 跳过」这条既有语义静默破坏（本文件首版即如此，被 cli.log.test.js
    // 的既有用例与新增用例同时抓到）。此处显式跳过并留 warning。
    if (url && !/^https?:\/\//i.test(url)) {
      warnings.push(`第 ${i + 1} 个 item 的 <url> 非 http(s)，已跳过：${url}`);
      return;
    }

    if (reqMatch) {
      const attrs = reqMatch[1] || '';
      let content = reqMatch[2] || '';
      const isBase64 = /base64\s*=\s*"true"/i.test(attrs);
      if (isBase64) {
        try {
          // ⚠️ 必须先剥 CDATA 再解码：部分 Burp 版本/第三方导出会把 base64 写成
          // `<request base64="true"><![CDATA[BASE64…]]></request>`，直接解码拿到的是
          // 含 "<![CDATA[" 前缀的乱码 → 报文解析必失败（本文件首版即踩此坑，
          // 被单测「base64 解码」「POST body 参数」「多 item 保序」三条用例同时抓到）。
          const b64 = stripCdata(content).replace(/\s+/g, '');
          content = Buffer.from(b64, 'base64').toString('utf8');
        } catch {
          warnings.push(`第 ${i + 1} 个 item 的 request 标注 base64 但解码失败`);
          return;
        }
      } else {
        content = stripCdata(content);
      }
      raw = content.replace(/\r\n/g, '\n').replace(/\n/g, '\r\n').trimEnd();
    } else if (url) {
      // 兜底：只有 url/method（如手工整理的清单）——构造无 body 的报文
      warnings.push(`第 ${i + 1} 个 item 无 <request>，已用 <method>/<url> 兜底构造`);
      raw = buildRawRequest({ method, url, headers: {}, body: '' });
    } else {
      warnings.push(`第 ${i + 1} 个 item 既无 <request> 也无 <url>，已跳过`);
      return;
    }

    const parsed = toRequest(raw, includeRaw);
    if (!parsed) {
      warnings.push(`第 ${i + 1} 个 item 报文解析失败长度=${String(raw).length}`);
      return;
    }
    // `<url>` 元素是**权威 URL**（带 scheme），用它校正报文重建的结果：
    // 报文只有请求行 + Host，而 parseRequestFile 靠「Host 是否以 :443 结尾」判协议
    // （requestFileParser.js [B-9a]），Burp 的 Host 是裸域名 ⇒ https 目标会被降级成 http。
    // 实测该差异被 cli.log.test.js 既有用例抓到（期望 https、实际 http）。
    if (url && /^https?:\/\//i.test(url)) parsed.url = url;
    requests.push({ ...parsed, label });
  });
  return { requests, warnings };
}

function stripCdata(s) {
  const m = /^\s*<!\[CDATA\[([\s\S]*?)\]\]>\s*$/.exec(s);
  return m ? m[1] : s;
}

/** Postman 变量占位（{{baseUrl}} 等）：无法求值 → 跳过并提示，而不是拼出一个坏 URL */
const HAS_POSTMAN_VAR = /\{\{[^}]+\}\}/;

/** Postman Collection v2.x：{ info, item[] }；item 可嵌套（folder）需递归展开。@param {object} obj Postman 集合根对象 @param {boolean} [includeRaw] 是否附带原始报文 @returns {{requests: Array<object>, warnings: string[]}} */
function parsePostman(obj, includeRaw = false) {
  const requests = [];
  const warnings = [];
  const urlOf = (u) => {
    if (typeof u === 'string') return u;
    if (!u || typeof u !== 'object') return '';
    if (u.raw) return String(u.raw);
    const host = Array.isArray(u.host) ? u.host.join('.') : String(u.host || '');
    if (!host) return '';
    const path = Array.isArray(u.path) ? u.path.join('/') : String(u.path || '');
    const q = (u.query || []).filter((x) => x && x.key).map((x) => `${x.key}=${x.value ?? ''}`).join('&');
    return `${u.protocol || 'http'}://${host}${path ? '/' + path : ''}${q ? '?' + q : ''}`;
  };

  const walk = (items) => {
    for (const it of items || []) {
      if (!it || typeof it !== 'object') continue;
      if (Array.isArray(it.item)) { walk(it.item); continue; } // folder → 递归
      const r = it.request;
      if (!r || typeof r !== 'object') continue;
      const name = it.name ? `「${it.name}」` : '';
      const url = urlOf(r.url);
      if (!url) { warnings.push(`第 ${requests.length + 1} 个 item${name} 无可用 URL，已跳过`); continue; }
      if (HAS_POSTMAN_VAR.test(url)) {
        warnings.push(`item${name} 的 URL 含 Postman 变量（{{…}}）：${url.slice(0, 80)} —— 请先在 Postman 里替换变量后重新导出`);
        continue;
      }
      const headers = {};
      for (const h of r.header || []) {
        if (h && h.key && h.disabled !== true) headers[h.key] = h.value == null ? '' : String(h.value);
      }
      // body：四种 mode 归一化成"报文里的 body + 必要 Content-Type"
      let body = '';
      const b = r.body || {};
      const hasCt = Object.keys(headers).some((k) => /^content-type$/i.test(k));
      if (b.mode === 'raw') {
        body = String(b.raw ?? '');
      } else if (b.mode === 'urlencoded') {
        const pairs = (b.urlencoded || []).filter((x) => x && x.key && x.disabled !== true);
        body = pairs.map((x) => `${x.key}=${x.value ?? ''}`).join('&');
        if (!hasCt) headers['Content-Type'] = 'application/x-www-form-urlencoded';
      } else if (b.mode === 'formdata') {
        // 构造真实 multipart 报文（boundary + Content-Disposition），这样能复用
        // requestFileParser 的 multipart 提取 → bodyFields 拿到真实字段名而不是一个垃圾键
        const boundary = `----PostmanBoundary${Math.random().toString(36).slice(2, 10)}`;
        const chunks = [];
        for (const f of b.formdata || []) {
          if (!f || !f.key || f.disabled === true) continue;
          if (f.type === 'file') {
            const fn = String(f.src || 'file.bin').split(/[\\/]/).pop() || 'file.bin';
            chunks.push(
              `--${boundary}\r\nContent-Disposition: form-data; name="${f.key}"; filename="${fn}"\r\nContent-Type: application/octet-stream\r\n\r\n`
            );
          } else {
            chunks.push(`--${boundary}\r\nContent-Disposition: form-data; name="${f.key}"\r\n\r\n${f.value ?? ''}\r\n`);
          }
        }
        chunks.push(`--${boundary}--\r\n`);
        body = chunks.join('');
        headers['Content-Type'] = `multipart/form-data; boundary=${boundary}`;
      } else if (b.mode === 'graphql') {
        body = JSON.stringify({ query: b.graphql?.query || '', variables: safeJson(b.graphql?.variables) });
        if (!hasCt) headers['Content-Type'] = 'application/json';
      } else if (b.mode) {
        warnings.push(`item${name} 的 body.mode=${b.mode} 暂不支持，已按无 body 处理`);
      }

      const parsed = toRequest(buildRawRequest({ method: r.method, url, headers, body }), includeRaw);
      if (!parsed) { warnings.push(`item${name} 报文解析失败（url=${url.slice(0, 80)}）`); continue; }
      if (/^https?:\/\//i.test(url)) parsed.url = url; // Postman 的 url.raw 是权威值（含正确 scheme）
      requests.push({ ...parsed, label: `${String(r.method || 'GET').toUpperCase()} ${url}` });
    }
  };

  walk(obj.item);
  if (!requests.length && !warnings.length) warnings.push('Postman 集合里没有可解析的请求（item 为空？）');
  return { requests, warnings };
}

function safeJson(s) {
  if (s == null || s === '') return undefined;
  if (typeof s === 'object') return s;
  try { return JSON.parse(String(s)); } catch { return undefined; }
}

/** 从 parameter/schema 推一个样例值：有 example 用 example，否则按类型给可注入的占位 */
function sampleValue(prm) {
  const ex = prm.example ?? prm.schema?.example ?? prm.schema?.default;
  if (ex !== undefined && ex !== null) return String(ex);
  if (Array.isArray(prm.schema?.enum) && prm.schema.enum.length) return String(prm.schema.enum[0]);
  const t = prm.schema?.type;
  if (t === 'boolean') return 'true';
  // 数字/字符串统一给 '1'：数字形态在真实 SQL 里最可能被直接拼接，注入点更贴近实际
  return '1';
}

/** 递归从 JSON Schema 造样例（深度封顶，避免自引用 schema 打转） */
function schemaExample(schema, depth = 0) {
  if (!schema || typeof schema !== 'object' || depth > 3) return null;
  if (schema.example !== undefined) return schema.example;
  if (Array.isArray(schema.enum) && schema.enum.length) return schema.enum[0];
  if (schema.type === 'object' || schema.properties) {
    const o = {};
    for (const [k, v] of Object.entries(schema.properties || {})) o[k] = schemaExample(v, depth + 1) ?? '1';
    return o;
  }
  if (schema.type === 'array') return [schemaExample(schema.items, depth + 1) ?? '1'];
  if (schema.type === 'integer' || schema.type === 'number') return 1;
  if (schema.type === 'boolean') return true;
  return '1';
}

/** 查找文档内 `#/a/b` JSON Pointer；外部引用或断链返回 null。 */
function lookupOpenApiPointer(root, ref) {
  if (typeof ref !== 'string' || !ref.startsWith('#/')) return null;
  let cur = root;
  for (const raw of ref.slice(2).split('/')) {
    let key;
    try { key = decodeURIComponent(raw); } catch { key = raw; }
    key = key.replace(/~1/g, '/').replace(/~0/g, '~');
    if (cur && typeof cur === 'object' && Object.prototype.hasOwnProperty.call(cur, key)) cur = cur[key];
    else return null;
  }
  return cur;
}

/** 只解文档内 `$ref`；外部引用/断链记入 state.unsupportedRefs，绝不假装成功。 */
function derefOpenApiNode(root, node, state, depth = 0) {
  if (!node || typeof node !== 'object' || !node.$ref) return node;
  if (depth >= 10) { state.unsupportedRefs++; return null; }
  const target = lookupOpenApiPointer(root, node.$ref);
  if (!target || typeof target !== 'object') { state.unsupportedRefs++; return null; }
  return derefOpenApiNode(root, target, state, depth + 1);
}

/** allOf 合成一个 schema：子项 properties/required/type/example 合并（子项先解析 $ref）。 */
function mergeAllOfSchema(root, schema, state, depth) {
  const merged = { ...schema };
  delete merged.allOf;
  const props = { ...(merged.properties || {}) };
  const required = new Set(Array.isArray(merged.required) ? merged.required : []);
  for (const sub of schema.allOf) {
    const r = resolveSchemaNode(root, sub, state, depth + 1);
    if (!r || typeof r !== 'object') continue;
    if (r.properties && typeof r.properties === 'object') Object.assign(props, r.properties);
    if (Array.isArray(r.required)) r.required.forEach((x) => required.add(x));
    if (!merged.type && r.type) merged.type = r.type;
    if (merged.example === undefined && r.example !== undefined) merged.example = r.example;
  }
  if (Object.keys(props).length) merged.properties = props;
  if (required.size) merged.required = [...required];
  return merged;
}

/** oneOf / anyOf 取第一分支造样例（组合器取全量会造出互相矛盾的 body）。 */
function pickSchemaVariant(schema) {
  const variants = Array.isArray(schema.oneOf) ? schema.oneOf : (Array.isArray(schema.anyOf) ? schema.anyOf : null);
  if (!variants || !variants.length) return null;
  const rest = { ...schema };
  delete rest.oneOf;
  delete rest.anyOf;
  return { rest, branch: variants[0] };
}

/** 解析 properties / items 的子节点（单列以守住 resolveSchemaNode 的圈复杂度）。 */
function resolveSchemaChildren(root, schema, state, depth) {
  if (schema.properties && typeof schema.properties === 'object') {
    const properties = {};
    for (const [k, v] of Object.entries(schema.properties)) {
      properties[k] = resolveSchemaNode(root, v, state, depth + 1);
    }
    return { ...schema, properties };
  }
  if (schema.items) return { ...schema, items: resolveSchemaNode(root, schema.items, state, depth + 1) };
  return schema;
}

/** 递归解析 schema 里的 `$ref`（components.schemas / definitions），供 sample 与 schemaExample 使用。 */
function resolveSchemaNode(root, schema, state, depth = 0) {
  if (!schema || typeof schema !== 'object' || depth > 6) return schema;
  if (schema.$ref) {
    const target = derefOpenApiNode(root, schema, state);
    return target ? resolveSchemaNode(root, target, state, depth + 1) : {};
  }
  if (Array.isArray(schema.allOf) && schema.allOf.length) {
    return resolveSchemaNode(root, mergeAllOfSchema(root, schema, state, depth), state, depth + 1);
  }
  const variant = pickSchemaVariant(schema);
  if (variant) {
    const picked = resolveSchemaNode(root, variant.branch, state, depth + 1);
    const merged = { ...picked, ...variant.rest };
    if (picked?.properties) merged.properties = { ...picked.properties, ...(variant.rest.properties || {}) };
    return resolveSchemaNode(root, merged, state, depth + 1);
  }
  return resolveSchemaChildren(root, schema, state, depth);
}

function normalizeOpenApiTags(tags) {
  const arr = Array.isArray(tags) ? tags : String(tags || '').split(/[,\s]+/);
  const out = arr.map((t) => String(t).trim()).filter(Boolean);
  return out.length ? new Set(out) : null;
}

function matchesOpenApiTags(op, tagSet) {
  if (!tagSet) return true;
  const tags = Array.isArray(op.tags) ? op.tags.map((t) => String(t)) : [];
  return tags.some((t) => tagSet.has(t));
}

/** 替换 servers[0].variables 的默认值（缺省按 sqlmap 口径回退 enum[0] / '1'）。 */
function openApiServerUrl(server) {
  let url = String(server?.url || '');
  if (!url) return '';
  const vars = server.variables && typeof server.variables === 'object' ? server.variables : {};
  for (const [name, meta] of Object.entries(vars)) {
    const value = meta?.default ?? meta?.enum?.[0] ?? '1';
    url = url.split(`{${name}}`).join(String(value));
  }
  return url;
}

function openApiBasePath(root) {
  if (typeof root.basePath !== 'string' || !root.basePath) return '';
  return root.basePath.startsWith('/') ? root.basePath : `/${root.basePath}`;
}

function joinOpenApiOrigin(origin, url) {
  if (!origin) return '';
  return `${origin}/${String(url).replace(/^\/+/, '')}`.replace(/\/+$/, '');
}

/**
 * 基址优先级（对齐 sqlmap `--openapi-base` 语义）：
 * 绝对 servers[0].url > 相对 servers[0].url 拼接 origin > Swagger host/basePath > origin + basePath。
 * `opts.baseUrl`（--openapi-base）与 `opts.origin`（抓取规格的 URL origin）只作相对/缺省路径的基址，
 * **不覆盖**规范里写死的绝对 servers / host。
 */
function openApiBaseFor(root, servers, opts) {
  const origin = String(opts?.baseUrl || opts?.origin || '').replace(/\/+$/, '');
  const candidates = Array.isArray(servers) ? servers : root.servers;
  const first = Array.isArray(candidates) ? candidates[0] : null;
  if (first) {
    const url = openApiServerUrl(first);
    if (/^https?:\/\//i.test(url)) return url.replace(/\/+$/, '');
    if (url) return joinOpenApiOrigin(origin, url);
  }
  const basePath = openApiBasePath(root);
  if (root.host) {
    const scheme = Array.isArray(root.schemes) && root.schemes[0] ? root.schemes[0] : 'http';
    return `${scheme}://${root.host}${basePath}`.replace(/\/+$/, '');
  }
  return origin + basePath;
}

function collectOpenApiParams(root, item, op, state) {
  const out = [];
  const index = new Map();
  const raw = [
    ...(Array.isArray(item.parameters) ? item.parameters : []),
    ...(Array.isArray(op.parameters) ? op.parameters : []),
  ];
  for (const entry of raw) {
    const p = derefOpenApiNode(root, entry, state);
    if (!p || !p.name) continue;
    const key = `${p.in || ''}:${p.name}`;
    if (index.has(key)) out[index.get(key)] = p; // operation 级覆盖 path 级同名参数
    else { index.set(key, out.length); out.push(p); }
  }
  return out;
}

function openApiRequestBody(root, op, state) {
  const rb = derefOpenApiNode(root, op.requestBody, state);
  const content = rb?.content;
  if (!content || typeof content !== 'object') return null;
  return Object.entries(content)[0] || null;
}

function openApiMediaBody(media, root, state) {
  const schema = resolveSchemaNode(root, media?.schema, state);
  const ex = media?.example ?? schemaExample(schema);
  return typeof ex === 'string' ? ex : JSON.stringify(ex ?? {});
}

/** 从 requestBody / Swagger body / formData 造 body 与 Content-Type。 */
function buildOpenApiBody(root, op, params, form, state) {
  const headers = {};
  let body = '';
  const entry = openApiRequestBody(root, op, state);
  if (entry && entry[0]) {
    headers['Content-Type'] = entry[0];
    body = openApiMediaBody(entry[1], root, state);
  }
  const bodyParam = params.find((p) => p.in === 'body');
  if (!body && bodyParam) {
    const schema = resolveSchemaNode(root, bodyParam.schema, state);
    body = JSON.stringify(schemaExample(schema) ?? {});
    headers['Content-Type'] = 'application/json';
  }
  if (!body && form.length) {
    body = form.map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).join('&');
    headers['Content-Type'] = 'application/x-www-form-urlencoded';
  }
  return { headers, body };
}

function buildOpenApiParts(root, params, rawPath, op, state) {
  let path = String(rawPath);
  const query = [];
  const headers = {};
  const cookies = [];
  const form = [];
  for (const prm of params) {
    const val = sampleValue({ ...prm, schema: resolveSchemaNode(root, prm.schema, state) });
    const name = String(prm.name);
    if (prm.in === 'path') path = path.split(`{${name}}`).join(encodeURIComponent(val));
    else if (prm.in === 'query') query.push(`${encodeURIComponent(name)}=${encodeURIComponent(val)}`);
    else if (prm.in === 'header') headers[name] = val;
    else if (prm.in === 'cookie') cookies.push(`${name}=${String(val).replace(/[;,\s]/g, '')}`);
    else if (prm.in === 'formData') form.push([name, val]);
  }
  if (cookies.length) headers.Cookie = cookies.join('; ');
  const bodyParts = buildOpenApiBody(root, op, params, form, state);
  Object.assign(headers, bodyParts.headers);
  return { path, query, headers, body: bodyParts.body };
}

function buildOpenApiRequest(root, ctx) {
  const { rawPath, m, item, op, state, includeRaw, opts } = ctx;
  const opServers = Array.isArray(op.servers) && op.servers.length
    ? op.servers
    : (Array.isArray(item.servers) && item.servers.length ? item.servers : null);
  const base = openApiBaseFor(root, opServers || root.servers, opts);
  if (!base) return null;
  const params = collectOpenApiParams(root, item, op, state);
  const parts = buildOpenApiParts(root, params, rawPath, op, state);
  if (!parts) return null;
  const path = parts.path.startsWith('/') ? parts.path : `/${parts.path}`;
  let url = `${base.replace(/\/+$/, '')}${path}`.replace(/\{[^}]+\}/g, '1');
  if (parts.query.length) url += `?${parts.query.join('&')}`;
  const raw = buildRawRequest({ method: m.toUpperCase(), url, headers: parts.headers, body: parts.body });
  const parsed = toRequest(raw, includeRaw);
  if (!parsed) return null;
  parsed.url = url;
  return { ...parsed, label: `${m.toUpperCase()} ${url}` };
}

/**
 * OpenAPI 3.x / Swagger 2.0（JSON / YAML）→ 样例请求集合。
 * ⚠️ 与 HAR/Burp 有**本质区别**：接口定义不是抓包，参数值来自 example/default，
 * 缺失处用占位值。因此输出**必然带一条警示 warning**，不做"看起来像真请求"的伪装。
 * @param {object} obj OpenAPI / Swagger 根对象
 * @param {{includeRaw?: boolean, baseUrl?: string, origin?: string, tags?: string|string[]}} [opts]
 * @returns {{requests: Array<object>, warnings: string[]}}
 */
function parseOpenApi(obj, opts = {}) {
  const requests = [];
  const warnings = [];
  const state = { unsupportedRefs: 0, unresolvedBase: 0 };
  const tagSet = normalizeOpenApiTags(opts.tags);
  const rootBase = openApiBaseFor(obj, obj.servers, opts);
  const METHODS = ['get', 'post', 'put', 'patch', 'delete'];
  for (const [rawPath, rawItem] of Object.entries(obj.paths || {})) {
    const item = derefOpenApiNode(obj, rawItem, state);
    if (!item || typeof item !== 'object') continue;
    for (const m of METHODS) {
      const op = item[m];
      if (!op || typeof op !== 'object' || !matchesOpenApiTags(op, tagSet)) continue;
      const req = buildOpenApiRequest(obj, {
        rawPath, m, item, op, state, includeRaw: Boolean(opts.includeRaw), opts,
      });
      if (req) requests.push(req);
      else state.unresolvedBase++;
    }
  }
  if (requests.length) {
    warnings.push(
      `OpenAPI 是**接口定义**而非抓包：参数值取自 example/default，缺失处用占位 '1' —— ` +
      `共推导 ${requests.length} 个样例请求，实际参数需自行核对后再扫`
    );
  } else if (tagSet && rootBase) {
    warnings.push(`按 tags 过滤后没有匹配的 OpenAPI operation（tags=${[...tagSet].join(',')}）`);
  } else if (state.unresolvedBase) {
    warnings.push('OpenAPI 未声明 servers[0].url（Swagger 2.0 需 host/basePath）→ 无法拼出目标地址（或补 --openapi-base）');
  } else {
    warnings.push('OpenAPI 未展开出任何请求（paths 为空？或方法不在 GET/POST/PUT/PATCH/DELETE 内）');
  }
  if (requests.length && state.unresolvedBase) {
    warnings.push(`有 ${state.unresolvedBase} 个 operation 无法拼出绝对目标地址（检查 servers/host 或补 --openapi-base），已跳过`);
  }
  if (state.unsupportedRefs) warnings.push(`跳过 ${state.unsupportedRefs} 处未解析的 $ref（只支持文档内 #/ 引用）`);
  return { requests, warnings };
}

/**
 * 统一入口：识别格式 → 归一化成原始报文 → parseRequestFile。
 * @param {string} text 集合文件全文（Burp XML / HAR / Postman / OpenAPI / 单个原始报文）
 * @param {{includeRaw?: boolean, baseUrl?: string, origin?: string, tags?: string|string[]}} [opts] includeRaw=true 时每条结果附带 `raw`（原始报文文本），
 *   供桌面端批量导入把报文交回前端解析器，保证与「单请求文件导入」同一套表单语义
 * @returns {{format: string|null, requests: Array<object>, warnings: string[]}}
 */
export function parseRequestCollection(text, opts = {}) {
  const format = detectRequestFormat(text);
  if (!format) return { format, requests: [], warnings: ['内容为空'] };

  if (format === 'har') {
    let obj;
    try {
      obj = JSON.parse(text);
    } catch (e) {
      return { format, requests: [], warnings: [`HAR JSON 解析失败：${e.message}`] };
    }
    return { format, ...parseHar(obj, opts.includeRaw) };
  }

  if (format === 'burp-xml') return { format, ...parseBurpXml(text, opts.includeRaw) };

  if (format === 'postman' || format === 'openapi') {
    let obj;
    try {
      obj = JSON.parse(text);
    } catch (e) {
      return { format, requests: [], warnings: [`${format === 'postman' ? 'Postman' : 'OpenAPI'} JSON 解析失败：${e.message}`] };
    }
    return { format, ...(format === 'postman' ? parsePostman(obj, opts.includeRaw) : parseOpenApi(obj, opts)) };
  }

  if (format === 'openapi-yaml') {
    // [2026-10-02] YAML 此前一律「请转 JSON」—— 而 OpenAPI 规范**绝大多数以 YAML 流通**
    // （Swagger Editor / springdoc / FastAPI 默认导出都是 YAML），等于把这条入口堵死。
    // 现在走 `core/yamlLite.js`（零依赖子集解析器）：能解析就展开，解析不了**如实报原因**
    // 并保留转 JSON 的建议 —— 半解的 YAML 会展开出**错的**请求（少参数、少路径），
    // 那比明确说"解析不了"危险得多。
    const y = parseYamlLite(text);
    if (!y.ok) {
      return {
        format,
        requests: [],
        warnings: [
          `识别为 OpenAPI/Swagger 的 **YAML** 形式，但本工具的零依赖 YAML 子集解析器吃不下它`
          + `（${y.reason}）。请转成 JSON 后重试：Swagger Editor 里 `
          + 'File → Convert and save as JSON，或 `python -c "import yaml,json,sys;json.dump(yaml.safe_load(open(sys.argv[1])),open(sys.argv[2],\'w\'))" in.yaml out.json`',
        ],
      };
    }
    const obj = y.value;
    if (!obj || typeof obj !== 'object' || !(obj.openapi || obj.swagger)) {
      return { format, requests: [], warnings: ['YAML 解析成功，但顶层不是 OpenAPI/Swagger 文档（缺 openapi/swagger 键）'] };
    }
    const parsed = parseOpenApi(obj, opts);
    return {
      format,
      requests: parsed.requests,
      // 展开成功也要说明来源与局限：YAML 走的是子集解析器，值与 JSON 路径同源但语法覆盖更窄
      warnings: [
        'OpenAPI **YAML** 走零依赖子集解析器展开（锚点/别名/块标量等构造不支持，'
        + '遇到会如实报"解析不了"而不是半解）',
        ...parsed.warnings,
      ],
    };
  }

  if (format === 'unsupported') {
    return {
      format,
      requests: [],
      warnings: [
        '识别为暂不支持的格式（非 Burp 的 XML）。当前支持：Burp XML 导出、HAR、'
          + 'Postman Collection、OpenAPI/Swagger（JSON）；或直接给单个 Burp/curl 文本请求。',
      ],
    };
  }

  // raw：单请求文本，保持既有行为
  const parsed = toRequest(text, opts.includeRaw);
  return {
    format: 'raw',
    requests: parsed ? [{ ...parsed, label: `${parsed.method} ${parsed.url}` }] : [],
    warnings: parsed ? [] : ['不是合法的原始 HTTP 请求文本（缺少请求行或 Host）'],
  };
}
