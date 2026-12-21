import type { RiskLevel, TechniqueType, ScanConfig, SqlmapConfig, ExtractScopeMode } from './types';
import SHARED_SCAN_DEFAULTS from './scanDefaults.generated.json'; // [P1-CFG] 生成物，勿手改

/**
 * [2026-09-23 E2] 枚举 / 拖库动作表（对标 sqlmap 的枚举开关）。
 *
 * `needs` 声明该动作会用到的输入项 —— UI 据此禁用无关输入框，避免「填了表名但选的动作不看表名」
 * 这种「填了没用」的困惑（本仓对「勾了没生效」这类断链有专门纪律）。
 * 与 CLI 的对应关系见 server/bin/cli/config.js:314 buildExtractScope（同一套 mode 名）。
 */
export const EXTRACT_SCOPE_OPTIONS: { value: ExtractScopeMode; needs: ExtractScopeField[] }[] = [
  { value: 'dbs', needs: [] },
  { value: 'tables', needs: ['dbs'] },
  { value: 'columns', needs: ['dbs', 'tables'] },
  { value: 'dump', needs: ['dbs', 'tables', 'cols'] },
  { value: 'dumpAll', needs: [] },
  { value: 'commonTables', needs: ['dbs'] },
  { value: 'commonColumns', needs: ['dbs', 'tables'] },
  { value: 'search', needs: ['keyword'] },
  { value: 'currentDb', needs: [] },
  { value: 'currentUser', needs: [] },
  { value: 'hostname', needs: [] },
  { value: 'isDba', needs: [] },
  { value: 'users', needs: [] },
  { value: 'passwords', needs: [] },
  { value: 'schema', needs: ['dbs', 'tables'] },
  { value: 'privileges', needs: [] },
  { value: 'roles', needs: [] },
  { value: 'count', needs: ['dbs', 'tables'] },
];

/** 枚举动作会用到的输入项（与 ExtractScopeConfig 的子字段同名） */
export type ExtractScopeField = 'dbs' | 'tables' | 'cols' | 'keyword';


/** 检测技术列表（UI 勾选项；inline 内联查询对标 sqlmap Q，默认不勾选，需用户显式开启） */
export const TECHNIQUES: TechniqueType[] = ['union', 'error', 'boolean', 'time', 'stacked', 'inline'];

/** 风险等级中文标签 */
export const RISK_LABEL: Record<RiskLevel, string> = {
  Critical: '严重',
  High: '高危',
  Medium: '中危',
  Low: '低危',
};

/** 检测技术中文标签 */
export const TECHNIQUE_LABEL: Record<TechniqueType, string> = {
  union: '联合查询注入',
  error: '报错注入',
  boolean: '布尔盲注',
  time: '时间盲注',
  stacked: '堆叠注入',
  oob: '带外注入(OOB)',
  inline: '内联查询(Q)',
  second_order: '二阶注入',
};

/** 默认扫描配置（用于 UI 初始值与展示） */
export const DEFAULT_CONFIG: ScanConfig = {
  concurrency: SHARED_SCAN_DEFAULTS.concurrency,
  timeoutMs: SHARED_SCAN_DEFAULTS.timeoutMs,
  retry: SHARED_SCAN_DEFAULTS.retry,
  timeThresholdMs: SHARED_SCAN_DEFAULTS.timeThresholdMs,
  ratePerSec: SHARED_SCAN_DEFAULTS.ratePerSec,
  enableExtract: SHARED_SCAN_DEFAULTS.enableExtract,
  proxy: null,
  auth: null,
  wafEvasion: {
    randomUA: false,
    jitterMs: 0,
    obfuscate: false,
    // 可插拔 tamper 链式体系（对标 sqlmap --tamper）。默认全关，开启才对 payload 生效。
    tamper: { enabled: false, plugins: [], intensity: 'medium' },
  },
  techniques: ['union', 'error', 'boolean', 'time', 'stacked'], // 默认启用 5 种主要技术
  crawlDepth: SHARED_SCAN_DEFAULTS.crawlDepth, pocRedactAuth: SHARED_SCAN_DEFAULTS.pocRedactAuth, confirmFormWrites: SHARED_SCAN_DEFAULTS.confirmFormWrites,
  // 输入校验跳过（后端 defaults.validationSkip 同为 true）：参数被白名单拦死时短路跳过，
  // UI 开关默认勾选；关闭后对被拦死的点也照跑完整检测（审计场景）。
  validationSkip: true,
  // [2026-09-23] 注入点范围：默认只测 query + body（与 TargetParser 的默认一致）。
  // 注意后端还有一条隐式规则：level ≥ 3 时 testHeaders 会自动生效（TargetParser.js:129），
  // 因此这两个开关的语义是「在 level 门控之外**强制**追加」，不是「唯一入口」。
  testPath: false,
  testHeaders: false,
  // [D93] 参数名本身作为注入点（opt-in）：开启后每个 query 参数多一个点位，仅覆盖 URL 键名
  testParamNames: false,
  // [2026-10-02 竞品吸收] 参数挖掘（对标 Arjun）：默认关（opt-in，会向目标发额外探测请求）
  paramMine: false,
  // [2026-10-02 实战 P1-4] headless 浏览器爬取：默认关（opt-in，需 playwright + 系统浏览器）
  crawlBrowser: false,
};

// ── [P0-FIX 2026-09-09] /api/scan/start 的 config 契约：单一事实来源 ────────────────
/**
 * 前端会（且只能）通过 `config` 发给内置引擎的全部键。
 *
 * 为什么需要这张表（实战后果）：后端 `sanitizeStart` 只认 KNOWN_CFG_KEYS 白名单，
 * 白名单外的键被 `logger.debug` 静默丢弃——既不报错也不生效。「面板上勾了、引擎收不到」
 * 这类断链在本项目已连续出现三批（delay/reqRate/maxReq → prefilterSinglePoint → matchString），
 * 每一次都是靠人记住「新开关要接进请求体」。现在把它钉成契约（src/tests/scanConfig.contract.test.ts）：
 *   ① 面板上出现的每个可配置键，都必须出现在 startScan 实际发出的 body.config 里；
 *   ② body.config 里不得出现后端白名单之外的键（抄录白名单见该测试文件）；
 *   ③ 每个键的值类型必须与后端解析口径一致（见下方 SCAN_CONFIG_VALUE_TYPES）。
 * 新增开关的次序：先在这里登记键名 + 类型 → 再写 UI → CI 会替你记住接没接上。
 */
const BASE_SCAN_CONFIG_KEYS = [
  // 网络 / 调度
  'concurrency', 'timeoutMs', 'retry', 'ratePerSec', 'timeThresholdMs',
  // 检测强度与 payload
  'level', 'risk', 'techniques', 'prefix', 'suffix', 'dbms',
  'prefilter', 'skipStatic', 'prefilterSinglePoint', 'useRegistry', 'testFilter', 'testSkip',
  // [2026-09-23] 注入点范围：默认只测 query + body；这两键显式开启后追加 path 段与请求头。
  // 此前引擎已消费（TargetParser）、REST 白名单也已收（2026-09-20 CFG-REACH），
  // 唯独 UI 没有入口 → 使用者少测两类注入点，且报告只写「未检出」（能力缺失，不是便利开关）。
  'testPath', 'testHeaders',
  // [D93] 参数名注入点（opt-in，默认关）：与 testPath/testHeaders 同族，由 TargetParser 消费
  'testParamNames',
  // [2026-09-23 UI-REACH] 授权与安全护栏 + 请求节奏（四键此前无 UI 入口）
  'productionMode', 'confirmDestructive', 'delay', 'maxReq',
  // 盲注响应判定锚点（字符串，不是布尔）
  'matchString', 'notString',
  // [2026-09-26 UI-REACH] 响应判定锚点**族**的其余成员（对标 sqlmap --code/--regexp/--titles）。
  // 此前这 5 键引擎真消费（Detector._matchByCode/_matchByRegexp/_matchByTitle）、REST 白名单也收，
  // 唯独前端没有控件 → 只剩 matchString/notString 两条锚点可用；强动态页面（真假响应只差
  // 状态码或只差一个正则片段）上用户无法给出判据 → 判不出来就记「未检出」。
  // 这是**能力缺失**而非便利开关，故接进面板。
  'matchTitle', 'matchCode', 'matchRegexp', 'trueRegexp', 'falseRegexp',
  // 数据提取
  'enableExtract',
  // [2026-09-23 E2] 枚举 / 拖库动作族（对标 sqlmap --dbs/--tables/--columns/--dump/--dump-all/
  // --users/--passwords/--current-db/--current-user/--hostname/--is-dba/--schema/--privileges/
  // --roles/--count/--search/--common-tables/--common-columns）。
  // 此前这条链断在**两处**：引擎能跑、CLI 能用，但 REST 白名单没收该键（传了静默丢弃）、
  // UI 也没有入口 → Web/桌面/API 三端完全拿不到枚举与拖库能力。
  'extractScope',
  // 爬虫 / 会话 / 非 SQL 注入
  // [2026-09-26 UI-REACH] crawlForms（对标 sqlmap --forms）：默认 false，关着就**只测 URL 上的
  // 参数**，页面里的表单（POST body / 隐藏字段）一个都不进注入点清单 —— 少测一整类注入面，
  // 且报告只会写「未检出」。属能力缺失，故接进面板（与 crawlDepth 同组，开了爬虫才生效）。
  // [2026-10-02 竞品吸收] paramMine（对标 Arjun 参数发现）：默认 false，隐藏参数（URL/body
  // 里看不到、服务端却拼进 SQL 的参数）整体漏检。与爬虫同属「发现注入点」阶段能力，同组。
  // [2026-10-02 实战 P1-4] crawlBrowser（headless 浏览器爬取）：SPA 目标的 XHR 接口发现。
  'crawlDepth', 'crawlForms', 'paramMine', 'crawlBrowser', 'sessionFile', 'sessionDefault', 'noSql',
  // [2026-09-23 UI-REACH] 两条**整通道**接进 UI（此前 REST 白名单与引擎都支持，
  // 但前端只在 KNOWN_MISSING_UI_KEYS 里当债记着 → 界面用户永远测不到它们）
  'oob', 'secondOrder',
  // [批次14 实战 P1-6] login：登录编排最小版（标准表单登录自动提交 + 会话过期自动重登）
  'login',
  // [D36 实战 P0-2] bearerRefresh：Bearer/Token 自动续期（refresh 端点换新 access token）。
  // 与 login 同类且同组渲染：长扫描里 access token 半程过期 ⇒ 后半程全 401 ⇒ 报告写「未检出」，
  // 是假阴性而不是"没洞"，所以必须有界面入口。
  'bearerRefresh',
  // 出口层（代理 / 证书 / 授权范围）
  // [2026-10-01] clientCert：mTLS 客户端证书 PEM 路径（sqlmap --cert）。目标要求双向认证时
  // 没有证书连第一跳都过不去 ⇒ 整站测不了（能力缺失，不是便利开关），故接进面板。
  'proxy', 'auth', 'insecureTls', 'clientCert', 'validationSkip', 'scope',
  // [D32 实战 P0-1] requestScript：自定义请求变换脚本（签名/加密接口）。与 clientCert 同类：
  // 缺了它整站「扫不出」是能力缺失而非便利开关 —— 但它指的是**引擎所在机器**上的路径，
  // 且必须位于服务端环境变量 REQUEST_SCRIPT_DIR 内（面板填错会得到一句硬错误，不会静默继续）。
  'requestScript',
  // WAF 规避（tamper 链等整块配置）
  'wafEvasion',
  // [2026-09-29 UI-REACH] 能力缺失类 8 键接进面板（登记表分类治理时由守卫⑧钉住的那批：
  // 默认关/空 ⇒ 少测一整类注入面 ⇒ 假阴性，故接 UI 而不是记债）。
  // CSRF 会话层：CSRF 防护目标的 POST 注入点没有 token 全被 403/419 打回；
  // 会话保活：长扫描被踢会话 ⇒ 后半程全判「不可注入」；HPP：被拦目标少一条打穿路径；
  // matchText：强噪声页上 matchString 原文比对失效时的同族判定锚点。
  'csrfUrl', 'csrfTokenName', 'csrfMethod', 'csrfRefreshFreq',
  'safeUrl', 'safeFreq', 'hpp', 'matchText',
  // [2026-10-01 UI-REACH §1.3] 高级注入面 7 键：CLI 能用（args.js --no-cast/--hex/
  // --flush-session/--union-from/--union-cols/--param-del/--where）、引擎真读、REST 白名单
  // 已收（noCast/unionFrom 走 BACKFILL 标量回填；hex/flushSession 严格布尔；unionCols/
  // paramDel/dumpWhere 走 bespoke clamp），唯独内置引擎的 Web 面板没有入口 ——
  // SqlmapOptions 里的同名控件只作用于 /sqlmap/start 桥接模式，内置引擎用户拿不到。
  'noCast', 'hex', 'flushSession', 'unionFrom', 'unionCols', 'paramDel', 'dumpWhere',
  // [2026-10-03 UI-REACH] 拖库/提取治理 8 键 + 时间盲注标定 6 键（调优类缺口 52 → 38）：
  // 引擎真读、REST 白名单已收（scalarsCore 逐键 pickInt clamp），此前只有 CLI/REST 能设。
  // dump 族只在 enableExtract=true 时有意义（面板内同条件渲染）；时间盲注族挂在
  // RequestControlSection 的 timeThresholdMs 旁边（同属时序判定参数）。
  // 全部是「覆盖型」旋钮：undefined = 引擎内部兜底，请求体省键零行为变化。
  'extractConcurrency', 'dumpConcurrency', 'dumpDatabaseConcurrency', 'dumpMaxRows',
  'dumpRowLimit', 'dumpStart', 'dumpStop', 'maxColumnsGuess',
  'timeBlindSamples', 'timeBlindCalibrate', 'timeBlindCalibrateMin',
  'timeBlindSleepSec', 'timeProbeSleepSec', 'timeExtractSleepSec',
] as const;

// [P1-SAFE/P0-SEC 2026-11-02] 新增的护栏两键单独成表再拼接：避免在 80+ 项字面量数组中间插入 token，
// 触发重复代码门禁的窗口错位（见 docs/_dup-baseline.json 的 D93 注释）。
export const SCAN_CONFIG_KEYS = [...BASE_SCAN_CONFIG_KEYS, 'pocRedactAuth', 'confirmFormWrites'] as const;

/** 前端可控的扫描配置键名（由 SCAN_CONFIG_KEYS 推导，无手写重复） */
export type ScanConfigKey = (typeof SCAN_CONFIG_KEYS)[number];

/** 配置值类型（与后端 sanitizeStart 的 clampStr / pickBool / pickInt 口径对齐） */
export type ScanConfigValueType = 'boolean' | 'number' | 'string' | 'stringOrNull' | 'stringArray' | 'object';

/**
 * 逐键类型声明：`buildStartConfig` 据此归一化，保证不会出现「勾了但传了错的类型」。
 *   · string      → 非空字符串；trim 后为空 = 关闭态，该键从请求体里**省略**（后端 clampStr('') 同义）
 *   · stringOrNull→ 字符串或 null（null = 显式不配，与 DEFAULT_CONFIG 里 proxy/auth 的既有语义一致）
 *   · boolean     → 真正的布尔（false 也必须发——「关预筛」是需要能发出去的动作）
 *   · number      → 有限数（0 合法：delay=0 / crawlDepth=0 都是有效语义）
 *   · stringArray → 字符串数组（容错接受逗号串，后端 parseScope/selectPayloads 同源）
 *   · object      → 对象/数组/null 原样透传（子字段形状由后端逐项校）
 */
export const SCAN_CONFIG_VALUE_TYPES: Record<ScanConfigKey, ScanConfigValueType> = {
  concurrency: 'number',
  timeoutMs: 'number',
  retry: 'number',
  ratePerSec: 'number',
  timeThresholdMs: 'number',
  level: 'number',
  risk: 'number',
  crawlDepth: 'number',
  crawlForms: 'boolean',
  paramMine: 'boolean',
  crawlBrowser: 'boolean',
  techniques: 'stringArray',
  scope: 'stringArray',
  prefix: 'string',
  suffix: 'string',
  sessionFile: 'string',
  matchString: 'string',
  notString: 'string',
  // [2026-09-26] 判定锚点族。
  // matchCode 只有 **{ true, false } 精确期望**一种形态进 UI：后端 guard 另收 `true`（弱信号：
  // 真假状态码不同即信号），但 normalizeScanValue 的 object 分支会把标量 true 丢掉
  // （非对象一律 undefined）→ 面板发 true 等于没发。故 UI 只暴露强语义那一种，弱信号留给
  // REST/CLI（不是「忘了接」，是前端类型层走不通 —— 注释在此，别当漏项重做）。
  matchTitle: 'boolean',
  matchCode: 'object',
  matchRegexp: 'string',
  trueRegexp: 'string',
  falseRegexp: 'string',
  testFilter: 'string',
  testSkip: 'string',
  dbms: 'stringOrNull',
  proxy: 'stringOrNull',
  enableExtract: 'boolean',
  sessionDefault: 'boolean',
  insecureTls: 'boolean',
  // mTLS 证书路径：string（空 = 关闭态，从请求体省略；后端 clamp 同义）
  clientCert: 'string',
  // [D32] 请求变换脚本路径：string（空 = 不启用；后端 sanitize 只收非空串）
  requestScript: 'string',
  validationSkip: 'boolean',
  prefilter: 'boolean',
  skipStatic: 'boolean',
  prefilterSinglePoint: 'boolean',
  useRegistry: 'boolean',
  testPath: 'boolean',
  testHeaders: 'boolean',
  testParamNames: 'boolean',
  // 生产护栏两键走严格布尔（defaults.js 默认 productionMode=true / confirmDestructive=false，
  // 面板必须能把「显式脱离护栏」与「确认投放高危池」这两个动作如实发出去）
  productionMode: 'boolean', confirmDestructive: 'boolean', pocRedactAuth: 'boolean', confirmFormWrites: 'boolean',
  // 0 是合法值（delay=0 不延时 / maxReq=0 不限量），不能被当成「未配置」丢掉
  delay: 'number',
  maxReq: 'number',
  auth: 'object',
  noSql: 'object',
  // 嵌套对象：子字段形状由后端逐项 clamp（oob 的回调地址/端口、secondOrder 的触发页列表）
  oob: 'object',
  secondOrder: 'object',
  // [批次14 实战 P1-6] 登录编排对象（子字段由后端 guardLogin 逐项收紧）
  login: 'object',
  // [D36 实战 P0-2] Bearer 续期编排对象（子字段由后端 guardBearerRefresh 逐项收紧；
  // 面板只暴露 url/tokenField/refreshToken 三项，其余走 REST/CLI —— 与 login 的暴露面一致）
  bearerRefresh: 'object',
  wafEvasion: 'object',
  extractScope: 'object',
  // [2026-09-29 UI-REACH] 能力缺失类 8 键的类型（与后端 clamp 口径对齐：
  // csrfMethod 后端白名单只认 GET/POST；csrfRefreshFreq/safeFreq 后端 pickInt 1~10000；
  // csrfUrl/safeUrl 后端再过 http(s) 校验 + scope 硬约束，非法/越界配置被静默丢弃）
  csrfUrl: 'string',
  csrfTokenName: 'string',
  csrfMethod: 'string',
  csrfRefreshFreq: 'number',
  safeUrl: 'string',
  safeFreq: 'number',
  hpp: 'boolean',
  matchText: 'boolean',
  // [2026-10-01 UI-REACH §1.3] 高级注入面 7 键的类型（与后端 sanitizeStart 口径对齐：
  // noCast/hex/flushSession 引擎按 `=== true` 严格判定 → 严格布尔；
  // unionCols 后端收「1..200 整数的字符串形态」（Number(String(v).trim())）；
  // unionFrom 走标量回填（引擎侧 resolveFromClause + sanitizeUnionFrom 再校验）；
  // paramDel 必须 `;,|^~` 单字符；dumpWhere 原样拼进提取 SQL 的 WHERE 位、后端拒分号。
  // 四个字符串键留空 = 关闭态整个省键，不与「引擎默认 false/null」产生中间态。
  noCast: 'boolean',
  hex: 'boolean',
  flushSession: 'boolean',
  unionFrom: 'string',
  unionCols: 'string',
  paramDel: 'string',
  dumpWhere: 'string',
  // [2026-10-03 UI-REACH] 拖库/提取治理 + 时间盲注标定 14 键的类型（与后端 scalarsCore
  // clamp 口径对齐：全是 pickInt 整数族 + timeBlindCalibrate 严格布尔；dumpStart/dumpStop
  // 的 0 是合法值「从第 0 行起」，number 类型不会被当「未配置」丢掉）。
  extractConcurrency: 'number',
  dumpConcurrency: 'number',
  dumpDatabaseConcurrency: 'number',
  dumpMaxRows: 'number',
  dumpRowLimit: 'number',
  dumpStart: 'number',
  dumpStop: 'number',
  maxColumnsGuess: 'number',
  timeBlindSamples: 'number',
  timeBlindCalibrate: 'boolean',
  timeBlindCalibrateMin: 'number',
  timeBlindSleepSec: 'number',
  timeProbeSleepSec: 'number',
  timeExtractSleepSec: 'number',
};

/**
 * 内置引擎可选的 DBMS 规范名（[P0-FIX 2026-09-09]）。
 * ★ 这里列的是**引擎侧键名**（server/src/engine/payloads/index.js 的 PAYLOADS 键 +
 *   payloadRegistry 的 `p.dbms.includes(dbms)`），区分大小写；与 sqlmap CLI 的
 *   `--dbms=mysql` / `--dbms="microsoft sql server"` 拼写不通用（那份见 SQLMAP_DBMS_OPTIONS）。
 *   把 sqlmap 拼写喂给内置引擎 = 零 payload 命中，且引擎不会报错（“没测”看起来像“安”）。
 */
export const BUILTIN_DBMS_OPTIONS: { value: string; label: string }[] = [
  { value: 'MySQL', label: 'MySQL' },
  { value: 'MariaDB', label: 'MariaDB' },
  { value: 'TiDB', label: 'TiDB' },
  { value: 'PostgreSQL', label: 'PostgreSQL' },
  { value: 'SQL Server', label: 'SQL Server' },
  { value: 'Oracle', label: 'Oracle' },
  { value: 'SQLite', label: 'SQLite' },
];

// ── tamper 强度三档预设包（与后端 TamperRegistry 注册名严格一致）─────────────
// intensity 仅前端语义：点选即按预设填充 plugins，用户可在此之上微调。
// 预设里所有插件名均来自 tamperRegistry.list()（GET /api/tampers），无拼写漂移。
export const TAMPER_INTENSITY_PRESETS: Record<'low' | 'medium' | 'high', string[]> = {
  low: ['space2comment', 'randomcase'],
  medium: ['space2comment', 'randomcase', 'charencode'],
  high: ['space2comment', 'randomcase', 'charencode', 'modsecurityversioned', 'percentage', 'versionedkeywords'],
};

// ── sqlmap 高级模式专用常量 ──────────────────────────────────────
/** sqlmap 检测技术字母 + 中文标签（B/E/U/S/T/Q） */
export const SQLMAP_TECHNIQUES: { letter: string; label: string }[] = [
  { letter: 'B', label: '布尔盲注' },
  { letter: 'E', label: '报错注入' },
  { letter: 'U', label: '联合查询' },
  { letter: 'S', label: '堆叠注入' },
  { letter: 'T', label: '时间盲注' },
  { letter: 'Q', label: '内联查询' },
];

/** sqlmap 可指定后端 DBMS 选项（部分常用） */
export const SQLMAP_DBMS_OPTIONS: { value: string; label: string }[] = [
  { value: 'mysql', label: 'MySQL' },
  { value: 'postgresql', label: 'PostgreSQL' },
  { value: 'microsoft sql server', label: 'SQL Server' },
  { value: 'sqlite', label: 'SQLite' },
  { value: 'oracle', label: 'Oracle' },
];

/** 常用 tamper 脚本（WAF 绕过预设） */
export const SQLMAP_TAMPER_PRESETS: string[] = [
  'space2comment',
  'randomcase',
  'charencode',
  'equaltolike',
  'between',
  'sleep2getlock',
  'space2plus',
  'versionedkeywords',
];

/** sqlmap 默认配置 */
export const DEFAULT_SQLMAP_CONFIG: SqlmapConfig = {
  level: 1,
  risk: 1,
  techniques: ['B', 'E', 'U', 'T'],
  tamper: [],
  dbms: null,
  threads: 1,
  dump: false,
  osShell: false,
  fileRead: null,
  // 请求控制默认值（P0-U2）：代理直连、超时 30s、重试 3 次、随机 UA 关闭
  proxy: null,
  timeoutMs: 30000,
  retry: 3,
  randomUA: false,
  // 对标 sqlmap 高级参数默认值
  flushSession: false,
  freshQueries: false,
  unionCols: null,
  unionChar: null,
  unionFrom: null,
  smart: false,
  timeSec: null,
  ignoreCode: null,
  excludeSysdbs: true,
  verbose: null,
  // 低优先级 WAF 规避参数（默认关闭）
  noCast: false,
  hex: false,
  noEscape: false,
  // [D425] 附加原始 sqlmap 参数（默认留空）
  extraArgs: null,
};
