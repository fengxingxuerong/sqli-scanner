// ============================================================================
// e2e/dedicated-lab/targets.mjs —— 专属靶场真值清单（单一事实源）
//
// 这份清单同时喂给三个消费方：
//   · lab.mjs      —— 靶站路由与 /__lab/targets 接口
//   · ui.mjs       —— 首页靶点卡片 / 扫描命令提示
//   · verify.mjs   —— 逐靶点跑真 CLI 并断言「有洞必中、无洞零误报」
//
// 每个靶点都声明 expect（vulnerable / safe）与 surface（注入面），
// 口径与 sqli-scanner 的 level 门控对齐：
//   query / body / form / json → level 1
//   cookie                     → level 2（--cookie）
//   header                     → --test-headers（X-Forwarded-For 属敏感头）
//   path                       → --test-path
//   second-order               → POST 存储 + --second-order 触发页
// ============================================================================

export const LAB_NAME = 'sqli-scanner 专属靶场';
export const DEFAULT_PORT = 8140;

/** 所有靶点共用的「仅本地」默认值：不带速率限制、60s 上限、JSON 报告 */
export const COMMON_CLI_ARGS = [
  '--technique', 'union,error,boolean',
  '--level', '1',
  '--risk', '1',
  '--rate', '0',
  '--req-rate', '0',
  '--timeout', '60000',
  '--format', 'json',
];

/**
 * @typedef {object} LabTarget
 * @property {string} id            唯一 id（也是 verify 报告文件名）
 * @property {string} name          展示名
 * @property {string} desc          一句话说明
 * @property {'GET'|'POST'} method
 * @property {string} path          请求路径
 * @property {string} [query]       默认查询串
 * @property {object} [body]        默认请求体（表单或 JSON）
 * @property {'form'|'json'} [contentType]
 * @property {string} surface       query|form|json|cookie|header|path|second-order
 * @property {string} param         期望命中的参数名（header 大小写不敏感）
 * @property {'vulnerable'|'safe'} expect
 * @property {string[]} techniques  期望检出的技术位（safe 靶点为空）
 * @property {string} [expectTechnique] 必须出现的 technique（如 second_order）
 * @property {string[]} [cli]       verify 时追加给 CLI 的靶点专属参数
 * @property {string} note          漏洞/安全实现说明
 * @property {{kind:'link'|'form'|'curl', href?:string, label?:string, curl?:string, fields?:Array<{name:string,label:string,value:string}>}} demo
 */

/** @type {LabTarget[]} */
export const TARGETS = [
  // ── 注入点（有洞）────────────────────────────────────────────────────────
  {
    id: 'query-num',
    name: '商品详情 · 数字型查询参数',
    desc: 'WHERE id = ${id} 直接拼接，3 列回显',
    method: 'GET',
    path: '/product',
    query: 'id=1',
    surface: 'query',
    param: 'id',
    expect: 'vulnerable',
    techniques: ['union', 'error', 'boolean'],
    note: '数字型：布尔真假 / UNION 回显 / SQLite 报错三通道均可触发',
    demo: { kind: 'link', href: '/product?id=1', label: '打开 /product?id=1' },
  },
  {
    id: 'query-str',
    name: '商品检索 · 字符型查询参数',
    desc: "WHERE name = '${q}' 直接拼接",
    method: 'GET',
    path: '/search',
    query: 'q=机械键盘',
    surface: 'query',
    param: 'q',
    expect: 'vulnerable',
    techniques: ['union', 'error', 'boolean'],
    note: '单引号闭合的字符型上下文；基线 q=机械键盘 命中 1 行',
    demo: { kind: 'link', href: '/search?q=机械键盘', label: '打开 /search?q=机械键盘' },
  },
  {
    id: 'form-login',
    name: '登录表单 · urlencoded 双字段',
    desc: "username / password 拼进 WHERE username = '...' AND password = '...'",
    method: 'POST',
    path: '/login',
    body: { username: 'alice', password: 'alice123' },
    contentType: 'form',
    surface: 'form',
    param: 'username',
    expect: 'vulnerable',
    techniques: ['union', 'error', 'boolean'],
    cli: ['--method', 'POST', '--body', '{"username":"alice","password":"alice123"}'],
    note: '经典万能密码 / 布尔盲注 / 报错注入；成功回显「欢迎，用户名」',
    demo: {
      kind: 'form',
      href: '/login',
      label: '提交登录表单',
      fields: [
        { name: 'username', label: '用户名', value: 'alice' },
        { name: 'password', label: '密码', value: 'alice123' },
      ],
    },
  },
  {
    id: 'json-body',
    name: 'JSON API · 请求体数字字段',
    desc: 'POST application/json {"id":1} 拼进 WHERE id = ${id}',
    method: 'POST',
    path: '/api/item',
    body: { id: 1 },
    contentType: 'json',
    surface: 'json',
    param: 'id',
    expect: 'vulnerable',
    techniques: ['union', 'error', 'boolean'],
    cli: ['--method', 'POST', '--body', '{"id":1}', '--header', 'Content-Type: application/json'],
    note: 'JSON 叶子注入点；响应为 JSON 数组，UNION 行可见',
    demo: {
      kind: 'curl',
      label: 'JSON 请求示例',
      curl: "curl -s -X POST http://127.0.0.1:8140/api/item -H 'Content-Type: application/json' -d '{\"id\":1}'",
    },
  },
  {
    id: 'cookie-uid',
    name: '个人中心 · Cookie 注入点',
    desc: 'Cookie uid 拼进 WHERE id = ${uid}（需 --cookie + level 2）',
    method: 'GET',
    path: '/profile',
    surface: 'cookie',
    param: 'uid',
    expect: 'vulnerable',
    techniques: ['union', 'error', 'boolean'],
    cli: ['--cookie', 'uid=1', '--level', '2'],
    note: 'Cookie 参数按 level≥2 生成注入点；缺省 uid=1 返回管理员资料',
    demo: {
      kind: 'curl',
      label: 'Cookie 请求示例',
      curl: "curl -s -b 'uid=1' http://127.0.0.1:8140/profile",
    },
  },
  {
    id: 'header-xff',
    name: '访问日志 · 请求头注入点',
    desc: "X-Forwarded-For 拼进 WHERE ip = '${xff}'（需 --test-headers）",
    method: 'GET',
    path: '/api/log',
    surface: 'header',
    param: 'X-Forwarded-For',
    expect: 'vulnerable',
    techniques: ['union', 'error', 'boolean'],
    cli: ['--header', 'X-Forwarded-For: 127.0.0.1', '--test-headers'],
    note: 'X-Forwarded-For 属敏感头：显式 --test-headers 才会成为注入点',
    demo: {
      kind: 'curl',
      label: '请求头示例',
      curl: "curl -s -H 'X-Forwarded-For: 127.0.0.1' http://127.0.0.1:8140/api/log",
    },
  },
  {
    id: 'path-seg',
    name: '用户主页 · URL 路径段注入点',
    desc: '路径中段 /user/1/profile 的 1 拼进 WHERE id = ${id}（需 --test-path）',
    method: 'GET',
    path: '/user/1/profile',
    surface: 'path',
    param: '1',
    expect: 'vulnerable',
    techniques: ['union', 'error', 'boolean'],
    cli: ['--test-path'],
    note: '中间数字段属数据段（D154 口径），纯路由段不会被误测',
    demo: { kind: 'link', href: '/user/1/profile', label: '打开 /user/1/profile' },
  },
  {
    id: 'second-order',
    name: '评论审核 · 二阶存储型注入',
    desc: 'POST /comment 存储 → GET /panel?item=1 触发拼接',
    method: 'POST',
    path: '/comment',
    body: { item_id: 1, author: 'tester', content: '质量不错' },
    contentType: 'json',
    surface: 'second-order',
    param: 'content',
    expect: 'vulnerable',
    techniques: ['second_order'],
    expectTechnique: 'second_order',
    cli: [
      '--method', 'POST',
      '--body', '{"item_id":1,"author":"tester","content":"质量不错"}',
      '--header', 'Content-Type: application/json',
      '--second-order', '__TRIGGER__',
      '--technique', 'second_order',
      '--no-production-mode',
    ],
    note: '评论内容参数化入库；/panel 读取最新评论时拼进 SQL —— 存储与触发分离',
    demo: {
      kind: 'form',
      href: '/comment',
      label: '提交评论后打开审核面板',
      fields: [
        { name: 'item_id', label: '商品 id', value: '1' },
        { name: 'author', label: '作者', value: 'tester' },
        { name: 'content', label: '评论内容', value: '质量不错' },
      ],
    },
  },
  // ── 安全对照（参数化，应 0 检出）──────────────────────────────────────────
  {
    id: 'safe-product',
    name: '安全对照 · 商品详情（参数化）',
    desc: '同形态 /safe/product?id=1，但使用预编译绑定参数',
    method: 'GET',
    path: '/safe/product',
    query: 'id=1',
    surface: 'query',
    param: 'id',
    expect: 'safe',
    techniques: [],
    note: '与 query-num 同路径形态、同数据表，唯一区别是参数绑定',
    demo: { kind: 'link', href: '/safe/product?id=1', label: '打开 /safe/product?id=1' },
  },
  {
    id: 'safe-search',
    name: '安全对照 · 商品检索（参数化）',
    desc: "同形态 /safe/search?q=机械键盘，使用绑定参数",
    method: 'GET',
    path: '/safe/search',
    query: 'q=机械键盘',
    surface: 'query',
    param: 'q',
    expect: 'safe',
    techniques: [],
    note: '与 query-str 同形态；单引号只会被当作普通字符查询',
    demo: { kind: 'link', href: '/safe/search?q=机械键盘', label: '打开 /safe/search?q=机械键盘' },
  },
  {
    id: 'safe-login',
    name: '安全对照 · 登录（参数化）',
    desc: '同形态 /safe/login，用户名/密码均绑定参数',
    method: 'POST',
    path: '/safe/login',
    body: { username: 'alice', password: 'alice123' },
    contentType: 'form',
    surface: 'form',
    param: 'username',
    expect: 'safe',
    techniques: [],
    cli: ['--method', 'POST', '--body', '{"username":"alice","password":"alice123"}'],
    note: '与 form-login 同形态；万能密码 payload 只会登录失败',
    demo: {
      kind: 'form',
      href: '/safe/login',
      label: '提交登录表单',
      fields: [
        { name: 'username', label: '用户名', value: 'alice' },
        { name: 'password', label: '密码', value: 'alice123' },
      ],
    },
  },
];

/** 供 verify / UI 复用的筛选视图 */
export const VULNERABLE_TARGETS = TARGETS.filter((t) => t.expect === 'vulnerable');
export const SAFE_TARGETS = TARGETS.filter((t) => t.expect === 'safe');

/** 按 id 取靶点（找不到返回 null） */
export function findTarget(id) {
  return TARGETS.find((t) => t.id === id) || null;
}
