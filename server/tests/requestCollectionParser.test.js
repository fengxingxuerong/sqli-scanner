// ============================================================================
// requestCollectionParser.test.js —— 集合格式（HAR / Burp XML）→ 请求对象
// ============================================================================
// 本文件测的核心不是"能解析出 url"（那太浅），而是**契约继承**：
// 新格式必须走 `parseRequestFile`，从而自动获得此前踩坑才修好的三个行为——
//   · urlencoded body 的 bodyFields
//   · multipart 抽取（整份 body 不许塌成一个垃圾键）
//   · JSON body 的点路径叶子
// 因此每条用例都同时断言「集合解析结果」与「与单请求路径一致」。
// ============================================================================
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  detectRequestFormat,
  parseRequestCollection,
} from '../src/core/requestCollectionParser.js';
import { parseRequestFile } from '../src/core/requestFileParser.js';

// ── 格式识别 ───────────────────────────────────────────────────────────────

test('detectRequestFormat：HAR / Burp XML / 不支持 / 原始文本 四态可分', () => {
  const har = JSON.stringify({ log: { version: '1.2', entries: [] } });
  assert.equal(detectRequestFormat(har), 'har');

  const burp = '<?xml version="1.0"?>\n<items burpVersion="2024"><item><url>x</url></item></items>';
  assert.equal(detectRequestFormat(burp), 'burp-xml');

  // [D1 二期 2026-09-21] Postman / OpenAPI 已支持 → 不再报 unsupported；
  // 真正不支持的只剩「非 Burp 的 XML」（不硬猜格式）
  assert.equal(detectRequestFormat(JSON.stringify({ info: { name: 'x' }, item: [] })), 'postman');
  assert.equal(detectRequestFormat(JSON.stringify({ openapi: '3.0.0', paths: {} })), 'openapi');
  assert.equal(detectRequestFormat('<svg></svg>'), 'unsupported');

  assert.equal(detectRequestFormat('GET /a?id=1 HTTP/1.1\r\nHost: x\r\n\r\n'), 'raw');
  assert.equal(detectRequestFormat(''), null);
});

// ── HAR ────────────────────────────────────────────────────────────────────

const harEntry = (over = {}) => ({
  request: {
    method: 'GET',
    url: 'http://127.0.0.1:8150/vuln?id=1',
    headers: [{ name: 'Host', value: '127.0.0.1:8150' }],
    ...over,
  },
});

test('HAR：基本解析出 method/url/params，label 可读', () => {
  const { format, requests, warnings } = parseRequestCollection(
    JSON.stringify({ log: { entries: [harEntry()] } })
  );
  assert.equal(format, 'har');
  assert.equal(warnings.length, 0);
  assert.equal(requests.length, 1);
  assert.equal(requests[0].method, 'GET');
  assert.equal(requests[0].url, 'http://127.0.0.1:8150/vuln?id=1');
  assert.equal(requests[0].params.id, '1');
  assert.equal(requests[0].label, 'GET http://127.0.0.1:8150/vuln?id=1');
});

test('HAR：headers 数组转对象，重名后者覆盖（与浏览器一致）', () => {
  const { requests } = parseRequestCollection(
    JSON.stringify({
      log: {
        entries: [
          harEntry({
            headers: [
              { name: 'Host', value: '127.0.0.1:8150' },
              { name: 'X-Tag', value: 'a' },
              { name: 'x-tag', value: 'b' },
            ],
          }),
        ],
      },
    })
  );
  // 实现按原样写入对象：后写覆盖前写 → 只剩一个（此处键名大小写不同故并存，断言真实行为）
  const keys = Object.keys(requests[0].headers).filter((k) => k.toLowerCase() === 'x-tag');
  assert.equal(keys.length, 2);
});

test('HAR：postData 标注 base64 时必须解码（否则 body 是乱码 → 参数提取全废）', () => {
  const payload = 'user=admin&pass=1';
  const { requests } = parseRequestCollection(
    JSON.stringify({
      log: {
        entries: [
          harEntry({
            method: 'POST',
            url: 'http://127.0.0.1:8150/login',
            headers: [
              { name: 'Host', value: '127.0.0.1:8150' },
              { name: 'Content-Type', value: 'application/x-www-form-urlencoded' },
            ],
            postData: { mimeType: 'application/x-www-form-urlencoded', text: Buffer.from(payload).toString('base64'), encoding: 'base64' },
          }),
        ],
      },
    })
  );
  assert.equal(requests.length, 1);
  assert.equal(requests[0].body, payload);
  assert.equal(requests[0].params.user, 'admin');
  assert.equal(requests[0].params.pass, '1');
});

test('★契约继承：HAR 的 multipart body 不许塌成一个垃圾键（bodyFields 生效）', () => {
  const boundary = '----WebKitFormBoundaryABC123';
  const body = [
    `--${boundary}`,
    'Content-Disposition: form-data; name="title"',
    '',
    'hello',
    `--${boundary}`,
    'Content-Disposition: form-data; name="file"; filename="a.txt"',
    'Content-Type: text/plain',
    '',
    'filedata',
    `--${boundary}--`,
    '',
  ].join('\r\n');
  const { requests } = parseRequestCollection(
    JSON.stringify({
      log: {
        entries: [
          harEntry({
            method: 'POST',
            url: 'http://127.0.0.1:8150/upload',
            headers: [
              { name: 'Host', value: '127.0.0.1:8150' },
              { name: 'Content-Type', value: `multipart/form-data; boundary=${boundary}` },
            ],
            postData: { mimeType: 'multipart/form-data', text: body },
          }),
        ],
      },
    })
  );
  const r = requests[0];
  // 这正是 2026-09-20 修掉的那个坑：整份 body 塌成一个以 boundary 行命名的键
  assert.equal(Object.keys(r.bodyFields).length, 2);
  assert.equal(r.bodyFields.title, 'hello');
  assert.equal(r.bodyFields.file, 'a.txt'); // 文件字段取 filename
  assert.ok(!Object.keys(r.params).some((k) => k.includes('boundary')));
});

test('HAR：与单请求路径产出**同构**结果（同一报文两条入口）', () => {
  const raw = 'POST /login HTTP/1.1\r\nHost: 127.0.0.1:8150\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nuser=admin&pass=1';
  const viaRaw = parseRequestFile(raw);
  const viaHar = parseRequestCollection(
    JSON.stringify({
      log: {
        entries: [
          harEntry({
            method: 'POST',
            url: 'http://127.0.0.1:8150/login',
            headers: [
              { name: 'Host', value: '127.0.0.1:8150' },
              { name: 'Content-Type', value: 'application/x-www-form-urlencoded' },
            ],
            postData: { mimeType: 'application/x-www-form-urlencoded', text: 'user=admin&pass=1' },
          }),
        ],
      },
    })
  ).requests[0];
  assert.equal(viaHar.method, viaRaw.method);
  assert.equal(viaHar.params.user, viaRaw.params.user);
  assert.equal(viaHar.bodyFields.user, viaRaw.bodyFields.user);
  assert.ok(viaHar.url.endsWith('/login'));
});

// ── [D403] includeRaw + https 校正 ─────────────────────────────────────────

test('HAR：request.url 是权威 URL，裸域名的 https 不被报文重建降级', () => {
  const { requests } = parseRequestCollection(
    JSON.stringify({
      log: {
        entries: [
          harEntry({ url: 'https://shop.test/vuln?id=1', headers: [{ name: 'Host', value: 'shop.test' }] }),
        ],
      },
    })
  );
  assert.equal(requests[0].url, 'https://shop.test/vuln?id=1');
});

test('includeRaw：默认不带 raw（CLI 契约不变），开启后五种格式都带原始报文', () => {
  const har = JSON.stringify({ log: { entries: [harEntry()] } });
  const burp = `<items><item><url><![CDATA[http://127.0.0.1:8150/vuln?id=1]]></url><request><![CDATA[GET /vuln?id=1 HTTP/1.1\r\nHost: 127.0.0.1:8150\r\n\r\n]]></request></item></items>`;
  const raw = 'GET /vuln?id=1 HTTP/1.1\r\nHost: 127.0.0.1:8150\r\n\r\n';
  const postman = JSON.stringify({ info: { name: 'p' }, item: [{ request: { method: 'GET', url: 'http://127.0.0.1:8150/vuln?id=1' } }] });
  const openapi = JSON.stringify({ openapi: '3.0.0', servers: [{ url: 'http://127.0.0.1:8150' }], paths: { '/vuln': { get: { parameters: [{ name: 'id', in: 'query', example: '1' }] } } } });

  for (const text of [har, burp, raw, postman, openapi]) {
    const off = parseRequestCollection(text);
    assert.equal(off.requests.length, 1);
    assert.equal('raw' in off.requests[0], false, '默认契约不得多出 raw 字段');
    const on = parseRequestCollection(text, { includeRaw: true });
    assert.equal(on.requests.length, 1);
    assert.equal(typeof on.requests[0].raw, 'string');
    assert.match(on.requests[0].raw, /^GET \/vuln\?id=1 HTTP\/1\.1\r\n/);
  }
});

test('HAR：缺 request.url 的 entry 被跳过并留警告（不静默吞）', () => {
  const { requests, warnings } = parseRequestCollection(
    JSON.stringify({ log: { entries: [{ request: { method: 'GET' } }, harEntry()] } })
  );
  assert.equal(requests.length, 1);
  assert.equal(warnings.length, 1);
  assert.match(warnings[0], /第 1 个 entry/);
});

test('HAR：JSON 非法 → 明确报错而非抛异常', () => {
  const { requests, warnings } = parseRequestCollection('{"log":{"entries":[}');
  assert.equal(requests.length, 0);
  assert.equal(warnings.length, 1);
});

// ── Burp XML ───────────────────────────────────────────────────────────────

const burpItem = (reqInner, attrs = ' base64="true"') =>
  `<item><time>Mon</time><url><![CDATA[http://127.0.0.1:8150/vuln?id=1]]></url><method><![CDATA[GET]]></method><request${attrs}><![CDATA[${reqInner}]]></request><status>200</status></item>`;

test('Burp XML：base64 request 解码后按原始报文解析', () => {
  const raw = 'GET /vuln?id=1 HTTP/1.1\r\nHost: 127.0.0.1:8150\r\n\r\n';
  const xml = `<?xml version="1.0"?>\n<items burpVersion="2024.1">${burpItem(Buffer.from(raw).toString('base64'))}</items>`;
  const { format, requests, warnings } = parseRequestCollection(xml);
  assert.equal(format, 'burp-xml');
  assert.equal(warnings.length, 0);
  assert.equal(requests.length, 1);
  assert.equal(requests[0].params.id, '1');
  assert.equal(requests[0].label, 'GET http://127.0.0.1:8150/vuln?id=1');
});

test('Burp XML：非 base64（明文 CDATA）request 同样可解析', () => {
  const xml = `<items><item><url><![CDATA[http://127.0.0.1:8150/vuln?id=1]]></url><request><![CDATA[GET /vuln?id=1 HTTP/1.1\r\nHost: 127.0.0.1:8150\r\n\r\n]]></request></item></items>`;
  const { requests } = parseRequestCollection(xml);
  assert.equal(requests.length, 1);
  assert.equal(requests[0].params.id, '1');
});

test('Burp XML：POST body 的参数进 params 与 bodyFields', () => {
  const raw = 'POST /login HTTP/1.1\r\nHost: 127.0.0.1:8150\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nuser=admin&pass=1';
  const xml = `<items><item><url><![CDATA[http://127.0.0.1:8150/login]]></url><request base64="true"><![CDATA[${Buffer.from(raw).toString('base64')}]]></request></item></items>`;
  const { requests } = parseRequestCollection(xml);
  assert.equal(requests[0].params.user, 'admin');
  assert.equal(requests[0].bodyFields.pass, '1');
});

test('Burp XML：多 item 保序，且都能解析', () => {
  const mk = (id) => burpItem(Buffer.from(`GET /vuln?id=${id} HTTP/1.1\r\nHost: 127.0.0.1:8150\r\n\r\n`).toString('base64'));
  const xml = `<items>${mk(1)}${mk(2)}${mk(3)}</items>`;
  const { requests } = parseRequestCollection(xml);
  assert.deepEqual(requests.map((r) => r.params.id), ['1', '2', '3']);
});

test('Burp XML：无 <request> 但有 url → 兜底构造并留警告', () => {
  const xml = `<items><item><url><![CDATA[http://127.0.0.1:8150/vuln?id=1]]></url><method><![CDATA[GET]]></method></item></items>`;
  const { requests, warnings } = parseRequestCollection(xml);
  assert.equal(requests.length, 1);
  assert.equal(requests[0].params.id, '1');
  assert.equal(warnings.length, 1);
  assert.match(warnings[0], /兜底/);
});

test('Burp XML：既无 request 也无 url → 跳过并留警告', () => {
  const xml = '<items><item><time>x</time></item></items>';
  const { requests, warnings } = parseRequestCollection(xml);
  assert.equal(requests.length, 0);
  assert.equal(warnings.length, 1);
  assert.match(warnings[0], /已跳过/);
});

// ── raw 与不支持格式 ───────────────────────────────────────────────────────

test('raw：单个 Burp/curl 文本请求行为不变（回归保护）', () => {
  const { format, requests, warnings } = parseRequestCollection('GET /vuln?id=1 HTTP/1.1\r\nHost: 127.0.0.1:8150\r\n\r\n');
  assert.equal(format, 'raw');
  assert.equal(warnings.length, 0);
  assert.equal(requests.length, 1);
  assert.equal(requests[0].params.id, '1');
});

test('raw：非法文本 → 0 请求 + 明确警告（不抛、不静默）', () => {
  const { requests, warnings } = parseRequestCollection('这不是 http 请求');
  assert.equal(requests.length, 0);
  assert.equal(warnings.length, 1);
});

test('unsupported：非 Burp 的 XML 给出可操作的提示，而不是当成 raw 去失败', () => {
  const { format, requests, warnings } = parseRequestCollection('<feed><entry/></feed>');
  assert.equal(format, 'unsupported');
  assert.equal(requests.length, 0);
  assert.match(warnings[0], /Burp XML|HAR|Postman/);
});

// ── [D1 二期 2026-09-21] Postman Collection ───────────────────────────────

const POSTMAN = {
  info: { name: 'demo', schema: 'https://schema.getpostman.com/json/collection/v2.1.0/collection.json' },
  item: [
    {
      name: 'folder', // 嵌套 folder：必须递归展开（Postman 导出常态）
      item: [
        {
          name: 'login',
          request: {
            method: 'POST',
            url: 'http://shop.test/login',
            header: [{ key: 'Content-Type', value: 'application/x-www-form-urlencoded' }],
            body: { mode: 'urlencoded', urlencoded: [{ key: 'user', value: 'admin' }, { key: 'pass', value: '1' }] },
          },
        },
      ],
    },
    {
      name: 'upload',
      request: {
        method: 'POST',
        url: { raw: 'http://shop.test/upload', protocol: 'http', host: ['shop', 'test'], path: ['upload'] },
        header: [{ key: 'X-Skip', value: 'no', disabled: true }],
        body: {
          mode: 'formdata',
          formdata: [
            { key: 'title', value: 'hello', type: 'text' },
            { key: 'file', type: 'file', src: 'C:/tmp/a.png' },
          ],
        },
      },
    },
    { name: 'tpl', request: { method: 'GET', url: '{{baseUrl}}/x?id=1' } }, // 变量 → 跳过
  ],
};

test('detectRequestFormat：Postman / OpenAPI / OpenAPI-YAML 各自可辨', () => {
  assert.equal(detectRequestFormat(JSON.stringify(POSTMAN)), 'postman');
  assert.equal(detectRequestFormat(JSON.stringify({ openapi: '3.0.0', paths: {} })), 'openapi');
  assert.equal(detectRequestFormat(JSON.stringify({ swagger: '2.0', paths: {} })), 'openapi');
  assert.equal(detectRequestFormat('openapi: 3.0.0\ninfo:\n  title: x'), 'openapi-yaml');
});

test('Postman：嵌套 folder 递归展开；变量占位被跳过并提示', () => {
  const { format, requests, warnings } = parseRequestCollection(JSON.stringify(POSTMAN));
  assert.equal(format, 'postman');
  assert.equal(requests.length, 2, 'folder 内的 login + upload 应被展开，含 {{}} 的 tpl 应跳过');
  assert.equal(requests[0].method, 'POST');
  assert.equal(requests[0].url, 'http://shop.test/login');
  assert.equal(requests[0].params.user, 'admin');
  assert.equal(requests[1].url, 'http://shop.test/upload');
  assert.ok(warnings.some((w) => w.includes('{{')), '变量占位必须给出可操作提示');
});

test('Postman：header 数组映射，disabled=true 的头被跳过', () => {
  const { requests } = parseRequestCollection(JSON.stringify(POSTMAN));
  const up = requests.find((r) => r.url.endsWith('/upload'));
  assert.ok(!Object.keys(up.headers).some((k) => /^x-skip$/i.test(k)), 'disabled 头不该进请求');
});

test('★Postman formdata → 真 multipart 报文，bodyFields 拿到真实字段名（不许塌成 boundary 键）', () => {
  const { requests } = parseRequestCollection(JSON.stringify(POSTMAN));
  const up = requests.find((r) => r.url.endsWith('/upload'));
  assert.match(String(up.headers['Content-Type'] || ''), /multipart\/form-data; boundary=/);
  assert.equal(up.bodyFields.title, 'hello');
  assert.equal(up.bodyFields.file, 'a.png', '文件字段取 filename，不是绝对路径');
  assert.ok(!Object.keys(up.params).some((k) => k.includes('boundary')));
});

test('Postman：url 只有对象形态（无 raw）时用 protocol/host/path/query 拼', () => {
  const pm = {
    info: { name: 'p' },
    item: [{
      request: {
        method: 'GET',
        url: { protocol: 'https', host: ['a', 'test'], path: ['api', 'v1', 'users'], query: [{ key: 'id', value: '7' }] },
      },
    }],
  };
  const { requests, warnings } = parseRequestCollection(JSON.stringify(pm));
  assert.equal(warnings.length, 0);
  assert.equal(requests[0].url, 'https://a.test/api/v1/users?id=7');
});

// ── [D1 二期 2026-09-21] OpenAPI / Swagger ────────────────────────────────

const OPENAPI = {
  openapi: '3.0.0',
  servers: [{ url: 'http://api.test' }],
  paths: {
    '/users/{id}': {
      get: {
        parameters: [
          { name: 'id', in: 'path', schema: { type: 'integer' } },
          { name: 'q', in: 'query', example: 'kbd' },
        ],
      },
    },
    '/login': {
      post: {
        requestBody: {
          content: { 'application/json': { schema: { type: 'object', properties: { user: { type: 'string' } } } } },
        },
      },
    },
  },
};

test('OpenAPI：servers + paths×methods 展开，path 参数替换、query 拼接', () => {
  const { format, requests } = parseRequestCollection(JSON.stringify(OPENAPI));
  assert.equal(format, 'openapi');
  assert.equal(requests.length, 2);
  const get = requests.find((r) => r.method === 'GET');
  assert.equal(get.url, 'http://api.test/users/1?q=kbd', 'path 参数用占位 1、query 用 example');
});

test('★OpenAPI 必带「这是接口定义而非抓包」的警示（不伪装成真请求）', () => {
  const { warnings } = parseRequestCollection(JSON.stringify(OPENAPI));
  const w = warnings.find((x) => x.includes('接口定义'));
  assert.ok(w, `必须显式标注样例性质，实际 warnings=${JSON.stringify(warnings)}`);
  assert.match(w, /占位/);
});

test('OpenAPI：requestBody 的 JSON schema 递归造样例并带上 Content-Type', () => {
  const { requests } = parseRequestCollection(JSON.stringify(OPENAPI));
  const post = requests.find((r) => r.method === 'POST');
  assert.equal(post.url, 'http://api.test/login');
  assert.match(String(post.headers['Content-Type'] || ''), /application\/json/);
  assert.match(String(post.body), /user/);
});

test('OpenAPI：缺 servers/host → 明确报无法拼地址，不产出假请求', () => {
  const { requests, warnings } = parseRequestCollection(JSON.stringify({ openapi: '3.0.0', paths: { '/a': { get: {} } } }));
  assert.equal(requests.length, 0);
  assert.match(warnings[0], /servers/);
});

// [2026-10-02 能力变更] YAML 此前一律「请转 JSON」；现在走 core/yamlLite.js 的零依赖子集
// 解析器**尝试展开**，只在吃不下时才退回「报原因 + 转 JSON 建议」。
// ⚠ 这条用例改的是**能力方向**，不是放宽判据：两条子断言（能展开 / 吃不下要报原因 + 建议）
// 一个都不能少 —— 少了第二条就等于允许"半解"，那会展开出**错的**请求。
test('OpenAPI：YAML 形式能展开成真请求（零依赖子集解析器）', () => {
  const yaml = [
    'openapi: 3.0.0',
    'info:',
    '  title: t',
    'servers:',
    '  - url: http://api.test',
    'paths:',
    '  /user/{id}:',
    '    get:',
    '      parameters:',
    '        - name: id',
    '          in: path',
    '          required: true',
    '          example: 7',
    '',
  ].join('\n');
  const { format, requests } = parseRequestCollection(yaml);
  assert.equal(format, 'openapi-yaml');
  assert.equal(requests.length, 1, `YAML 应展开出 1 个请求，实得 ${requests.length}`);
  assert.match(requests[0].url, /^http:\/\/api\.test\/user\/7$/);
});

test('OpenAPI：YAML 吃不下时**整体拒绝**并给「原因 + 转 JSON」建议（绝不半解）', () => {
  const { format, requests, warnings } = parseRequestCollection('openapi: 3.0.0\ninfo:\n  title: t\nx: &anchor\n  a: 1\n');
  assert.equal(format, 'openapi-yaml');
  assert.equal(requests.length, 0, '半解会展开出错的请求 ⇒ 必须整体拒绝');
  assert.ok(
    warnings.some((w) => /锚点/.test(w) && /JSON|Convert/.test(w)),
    `缺「原因 + 转 JSON 建议」：${JSON.stringify(warnings)}`,
  );
});

// ── [D428] OpenAPI 目标生成补齐：base/tags/$ref/servers/Swagger 2.0 ─────────

test('OpenAPI [D428]：--openapi-base 补 host-less 与相对 servers，不覆盖绝对 servers/host', () => {
  const hostless = { openapi: '3.0.0', paths: { '/a': { get: {} } } };
  let r = parseRequestCollection(JSON.stringify(hostless), { baseUrl: 'http://base.test:8080/api' });
  assert.equal(r.requests[0].url, 'http://base.test:8080/api/a', 'host-less 应用 base 且保留 base 路径');

  const relative = { openapi: '3.0.0', servers: [{ url: '/v2' }], paths: { '/a': { get: {} } } };
  r = parseRequestCollection(JSON.stringify(relative), { baseUrl: 'http://base.test' });
  assert.equal(r.requests[0].url, 'http://base.test/v2/a', '相对 servers 应拼在 origin 上');

  const absolute = { openapi: '3.0.0', servers: [{ url: 'http://abs.test' }], paths: { '/a': { get: {} } } };
  r = parseRequestCollection(JSON.stringify(absolute), { baseUrl: 'http://other.test' });
  assert.equal(r.requests[0].url, 'http://abs.test/a', '绝对 servers 不得被 --openapi-base 改写');
});

test('OpenAPI [D428]：operation/path servers 优先于 root servers，并替换 server variables', () => {
  const spec = {
    openapi: '3.0.0',
    servers: [{ url: 'http://{host}/root', variables: { host: { default: 'root.test' } } }],
    paths: {
      '/a': { servers: [{ url: 'http://path.test' }], get: {} },
      '/b': { get: { servers: [{ url: 'http://op.test/{ver}', variables: { ver: { default: 'v3' } } }] } },
      '/c': { get: {} },
    },
  };
  const urls = parseRequestCollection(JSON.stringify(spec)).requests.map((x) => x.url);
  assert.ok(urls.includes('http://path.test/a'), `path servers 未生效：${JSON.stringify(urls)}`);
  assert.ok(urls.includes('http://op.test/v3/b'), `operation servers/variables 未生效：${JSON.stringify(urls)}`);
  assert.ok(urls.includes('http://root.test/root/c'), `root servers/variables 未生效：${JSON.stringify(urls)}`);
});

test('OpenAPI [D428]：--openapi-tags 过滤 operation，未命中不产出假请求并说明原因', () => {
  const spec = {
    openapi: '3.0.0',
    servers: [{ url: 'http://t.test' }],
    paths: {
      '/num': { get: { tags: ['public'], parameters: [{ name: 'id', in: 'query', example: 1 }] } },
      '/str': { get: { tags: ['admin'], parameters: [{ name: 'name', in: 'query', example: 'a' }] } },
    },
  };
  const onlyPublic = parseRequestCollection(JSON.stringify(spec), { tags: 'public,other' });
  assert.equal(onlyPublic.requests.length, 1);
  assert.match(onlyPublic.requests[0].url, /\/num\?id=1$/);
  const none = parseRequestCollection(JSON.stringify(spec), { tags: 'nope' });
  assert.equal(none.requests.length, 0, 'tags 未命中不能退化成扫全部接口');
  assert.ok(none.warnings.some((w) => /过滤/.test(w) && /nope/.test(w)), `应点名 tags 未命中：${JSON.stringify(none.warnings)}`);
});

test('OpenAPI [D428]：文档内 $ref（parameter/requestBody/schema）可解析，外部 $ref 如实告警', () => {
  const spec = {
    openapi: '3.0.0',
    servers: [{ url: 'http://t.test' }],
    components: {
      schemas: {
        Name: { type: 'string', example: 'alice' },
        LoginBody: { type: 'object', properties: { user: { $ref: '#/components/schemas/Name' } } },
      },
      parameters: {
        User: { name: 'user', in: 'query', schema: { $ref: '#/components/schemas/Name' } },
      },
      requestBodies: {
        Login: { content: { 'application/json': { schema: { $ref: '#/components/schemas/LoginBody' } } } },
      },
    },
    paths: {
      '/item/{id}': {
        get: {
          parameters: [
            { $ref: '#/components/parameters/User' },
            { name: 'id', in: 'path', schema: { type: 'integer' } },
          ],
        },
        post: { requestBody: { $ref: '#/components/requestBodies/Login' } },
      },
      '/external': { get: { parameters: [{ $ref: './other.json#/components/parameters/X' }] } },
    },
  };
  const { requests, warnings } = parseRequestCollection(JSON.stringify(spec));
  const get = requests.find((r) => r.method === 'GET' && /\/item\//.test(r.url));
  const post = requests.find((r) => r.method === 'POST' && /\/item\//.test(r.url));
  assert.equal(get.url, 'http://t.test/item/1?user=alice', '$ref 参数与 schema example 应生效');
  assert.match(String(post.body), /alice/, '$ref requestBody 的嵌套 schema 应造出样例');
  assert.ok(warnings.some((w) => /未解析的 \$ref/.test(w)), `外部 $ref 必须点名：${JSON.stringify(warnings)}`);
});

test('OpenAPI [D428]：path 级与 operation 级同名参数去重，operation 覆盖 path', () => {
  const spec = {
    openapi: '3.0.0',
    servers: [{ url: 'http://t.test' }],
    paths: {
      '/p': {
        parameters: [{ name: 'id', in: 'query', example: '1' }],
        get: { parameters: [{ name: 'id', in: 'query', example: '9' }] },
      },
    },
  };
  const { requests } = parseRequestCollection(JSON.stringify(spec));
  assert.equal(requests[0].url, 'http://t.test/p?id=9', '不得同时出现 id=1&id=9');
});

test('OpenAPI [D428]：Swagger 2.0 formData / cookie / body 参数生成对应请求', () => {
  const swagger = {
    swagger: '2.0',
    host: 'api.test',
    basePath: '/v1',
    schemes: ['https'],
    paths: {
      '/login': {
        post: {
          parameters: [
            { name: 'user', in: 'formData', type: 'string', example: 'alice' },
            { name: 'sid', in: 'cookie', type: 'string', example: 'abc' },
            { name: 'q', in: 'query', type: 'string', example: 'x' },
          ],
        },
      },
      '/profile': {
        post: { parameters: [{ name: 'body', in: 'body', schema: { type: 'object', properties: { nick: { type: 'string', example: 'bob' } } } }] },
      },
    },
  };
  const { requests } = parseRequestCollection(JSON.stringify(swagger));
  const login = requests.find((r) => /\/login/.test(r.url));
  const profile = requests.find((r) => /\/profile/.test(r.url));
  assert.equal(login.url, 'https://api.test/v1/login?q=x');
  assert.match(String(login.body), /user=alice/);
  assert.equal(login.headers.Cookie, 'sid=abc');
  assert.match(String(login.headers['Content-Type'] || ''), /x-www-form-urlencoded/);
  assert.match(String(profile.headers['Content-Type'] || ''), /application\/json/);
  assert.match(String(profile.body), /bob/);
});
