// 前后端共享类型定义（镜像后端 schema，保持契约一致）

/** 请求方法 */
export type MethodType = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';

/** 注入点位置 */
export type InjectionLocation = 'url' | 'body' | 'cookie' | 'header';

/** 检测技术 */
export type TechniqueType = 'union' | 'error' | 'boolean' | 'time' | 'stacked' | 'oob' | 'inline' | 'second_order';

/** 支持的数据库 */
export type DbmsType = 'MySQL' | 'PostgreSQL' | 'SQLite' | 'SQL Server' | 'Oracle' | 'TiDB' | 'DM8' | 'ClickHouse' | 'DB2' | 'Sybase' | 'Firebird' | 'Informix' | 'H2';

/** 风险等级 */
export type RiskLevel = 'Critical' | 'High' | 'Medium' | 'Low';

/** 扫描状态 */
export type ScanStatus = 'pending' | 'running' | 'paused' | 'completed' | 'stopped' | 'error';

/** 扫描引擎 */
export type EngineType = 'builtin' | 'sqlmap';

/** sqlmap 专属配置（仅高级模式启用后端 sqlmap 时使用） */
export interface SqlmapConfig {
  level: number; // 检测等级 1-5（越高越全，越慢）
  risk: number; // 风险等级 1-3（越高越可能触发破坏性）
  techniques: string[]; // 技术字母：B/E/U/S/T/Q（对应布尔/报错/联合/堆叠/时间/查询）
  tamper: string[]; // tamper 脚本名（WAF 绕过）
  dbms: string | null; // 指定后端 DBMS（如 'mysql'），null 为自动识别
  threads: number; // 并发线程 1-10
  dump: boolean; // 拖库（破坏性，需确认）
  osShell: boolean; // OS Shell（破坏性，需确认）
  fileRead: string | null; // 读文件（破坏性，需确认）
  // ── 请求控制（P0-U2 新增，透传给 sqlmap 桥，与 buildArgs 契约对齐）──
  proxy: string | null; // 代理地址（http/https/socks5://host:port），透传 --proxy；留空直连
  timeoutMs: number; // 单请求超时（毫秒），透传 --timeout；sqlmap 模式复用内置面板同单位语义
  retry: number; // 请求重试次数，透传 --retries（0 表示不重试）
  randomUA: boolean; // 随机 User-Agent 池，透传 --random-agent
  // ── 对标 sqlmap 高级参数 ──
  flushSession?: boolean; // 清会话缓存重测（--flush-session）
  freshQueries?: boolean; // 绕过查询结果缓存（--fresh-queries）
  unionCols?: string | null; // UNION 探测列数范围（--union-cols，如 "1-15"）
  unionChar?: string | null; // UNION SELECT 占位字符（--union-char，单字符 A-Za-z0-9）
  unionFrom?: string | null; // UNION SELECT 的 FROM 表（--union-from，表名，最多 128 字符）
  smart?: boolean; // 智能启发式（--smart，跳过非注入参数，默认 false）
  timeSec?: number | null; // 时间盲注秒数（--time-sec，1-60）
  ignoreCode?: number | null; // 忽略某 HTTP 状态码（--ignore-code）
  excludeSysdbs?: boolean; // 排除系统库（--exclude-sysdbs，默认 true）
  verbose?: number | null; // 日志详细度 0-6（-v）
  // ── 低优先级 WAF 规避参数 ──
  noCast?: boolean; // 禁止 CAST 包裹（--no-cast，防 CAST 触发 WAF）
  hex?: boolean; // 十六进制编码提取（--hex，盲注用 hex 替代字符二分）
  noEscape?: boolean; // 禁止字符串转义（--no-escape，payload 原样注入）
  // [D425] 附加原始 sqlmap 参数（空格分隔，全量目录校验 + 分级门控在服务端桥接层）
  extraArgs?: string | null;
}

/** tamper 变换配置（对齐后端 wafEvasion.tamper） */
export interface TamperConfig {
  enabled: boolean; // 总开关，默认 false
  plugins: string[]; // 有序插件名数组（顺序=链式顺序），默认 []
  intensity: 'low' | 'medium' | 'high'; // 强度预设档，默认 'medium'（仅前端语义 / 报告审计）
}

/** tamper 清单项（GET /api/tampers 返回，与 TamperRegistry.list() 一致） */
export interface TamperInfo {
  name: string; // 插件名，须与 TamperRegistry 注册名严格一致
  description: string; // 中文/英文说明
}

/** WAF 指纹识别候选（后端 → 前端事件载荷片段） */
export interface WafCandidate {
  vendor: string; // 如 'Cloudflare' / 'ModSecurity'
  confidence: number; // 0~1
  evidence: string; // 命中依据（如 'header: cf-ray'）
}

/** WAF 推荐组合（仅建议，不自动套用） */
export interface WafSuggestion {
  vendor: string;
  plugins: string[]; // 推荐 tamper 插件名（有序）
  intensity?: 'low' | 'medium' | 'high';
}

/** waf_detected 事件载荷（后端识别到 WAF 时经 SSE 推送） */
export interface WafDetectedPayload {
  vendors: WafCandidate[]; // 识别到的 WAF 候选（按置信度降序）
  suggestions: WafSuggestion[]; // 推荐 tamper 组合（仅建议，不自动套用）
}

/** SSE 事件类型 */
export type EventType =
  | 'scan_started'
  | 'scan_phase' // 阶段提示（payload: { phase: string, message: string }）
  | 'http_request' // 请求日志（payload: { method, url, status, ms }）
  | 'point_discovered'
  | 'point_stage' // [D381] 注入点内阶段进度（payload: { pointId, param, location, stage, techniques?, found? }）
  | 'point_testing'
  | 'point_skipped' // resume 模式跳过已完成注入点（payload: { pointId, reason }）
  | 'detection_found'
  | 'first_finding' // [2026-12-24] 首个命中即时事件（payload 见下；仅用于过程展示，不计入命中数）
  | 'extraction_progress'
  | 'scan_completed'
  | 'scan_stopped'
  | 'scan_paused' // [P0-FIX] 扫描暂停（payload: { scanId }）
  | 'scan_resumed' // 扫描恢复（payload: { scanId }）
  | 'scan_error'
  | 'sqlmap_log' // sqlmap 原始输出行（按级别着色）
  | 'sqlmap_vuln' // sqlmap 确认的注入点
  | 'waf_detected' // payload: { vendors: WafCandidate[]; suggestions: WafSuggestion[] }
  // ── [P0-FIX 2026-09-09] 结论可信度守卫（前端仅消费，不改引擎）──
  | 'scan_validity' // status!=='ok' 时推送的可信度摘要（payload 同 ScanValidity）
  | 'scan_validity_abort' // 守卫中止剩余注入点检测（payload: ScanValidity & { scanId }）
  | 'waf_block_policy'; // 拦截策略变更（payload: WafBlockPolicyPayload）

/** 结论可信度摘要（report.validity / report.summary.validity / scan_validity* 事件同构） */
export interface ScanValidity {
  status: 'ok' | 'blocked' | 'unreachable' | 'session_expired' | 'target_error' | 'transform_rejected' | 'aborted';
  reliable: boolean; // false = 阴性结论（未检出）不成立，UI 必须显式提示
  reason: string; // 后端给出的一句话原因（中文，含实测数字）
  counts: {
    total: number; // 累计请求数
    failStreak: number; // 连续失败峰值（unreachable 判定依据）
    blockHits: number; // 窗口内拦截特征命中次数
    serverErr: number; // 窗口内 5xx 次数
    authLostHits: number; // 会话失效命中次数
    // [D32 实战 P0-1] 自定义请求变换（签名/加密）一族的计数；未启用时全 0，字段恒存在
    // （报告契约不随配置漂移）。kind 区分两种处置：baseline=脚本本身配错，injection=签名没覆盖被注入的参数
    transform?: {
      baselineRejects: number;
      baselineRejectStreak: number;
      baselineOk: number;
      injectRejects: number;
      injectOk: number;
      netErr: number;
      kind: 'baseline' | 'injection' | null;
    };
  };
  blockRatio: number; // 拦截占比（0~1）
  suggestBackoffMs: number | null; // Retry-After 实测值（无则 null）
  inconclusivePoints: string[]; // 未完成有效检测的注入点 id
  advice: string; // 中文处置建议
}

/** waf_block_policy 事件载荷（拦截策略变更，仅提示不自动套用） */
export interface WafBlockPolicyPayload {
  action: 'none' | 'preferTamper' | 'pause';
  backoffMs: number | null;
  tamperHint: string[]; // 建议的 tamper 链（有序）
  reason: string; // 决策依据（中文）
}

/** 导出报告挂载的可复现 PoC 证据（仅导出路径生成；UI 拿不到时优雅降级） */
export interface VulnPoc {
  method: string;
  url: string;
  headers: Record<string, string>;
  body: string;
  payload: string;
  curl: string; // 单行 curl（复制即跑）
  raw: string; // 原始 HTTP 报文（Burp / sqlmap -r 可导入）
  note: string;
  generatedAt: string;
}

/** 基础认证凭据（Basic Auth） */
export interface BasicCred {
  username: string;
  password: string;
}

/** 认证与自定义头配置 */
export interface AuthConfig {
  basic?: BasicCred; // Basic Auth 用户名/密码
  cookie?: string; // 自定义 Cookie（随每次请求发送）
  headers?: Record<string, string>; // 自定义 Header 键值对（随每次请求发送）
}

/** WAF 规避配置（三项独立开关，默认全关） */
export interface WafEvasionConfig {
  randomUA: boolean; // 随机 User-Agent 池
  jitterMs: number; // 请求间随机延时（毫秒），0 表示不延时
  obfuscate: boolean; // Payload 混淆（legacy，已被 tamper 体系取代）
  tamper: TamperConfig; // 可插拔 tamper 链式体系（对标 sqlmap --tamper）
}

/** History index; full reports are stored separately in IndexedDB. */
export interface HistoryRecord {
  schemaVersion: number; // 存储结构版本，便于后续升级
  scanId: string;
  target: string; // 目标 URL（冗余存储，便于旧结构兼容展示）
  riskLevel: RiskLevel;
  finishedAt: string | null;
  report?: ReportModel; // Legacy or unsaved body; released after a successful commit.
  engine?: EngineType;
  vulnCount?: number;
  hasReport?: boolean;
  resumable?: boolean;
  historyOrder?: number;
}

/** 扫描配置 */
// ── [2026-09-23 E2] 枚举 / 拖库动作族（对标 sqlmap --dbs/--tables/--dump/--dump-all/…）──
// 与引擎侧的契约形状（engine/extractScope.js:109 的 switch + ScanManager._extractByScope）：
// 只有 mode 是必填，其余按所选动作填。后端形状校验见 scanRoutes 的 sanitizeExtractScope
// （mode 白名单 + 数组去重/限长/限数量 + 拒控制字符；**不做字符集白名单**，因为引擎侧已 escSql）。
export type ExtractScopeMode =
  | 'dbs' | 'tables' | 'columns' | 'dump' | 'dumpAll'
  | 'commonTables' | 'commonColumns' | 'search'
  | 'currentDb' | 'currentUser' | 'hostname' | 'isDba'
  | 'users' | 'passwords' | 'schema' | 'privileges' | 'roles' | 'count';

export interface ExtractScopeConfig {
  // [D300] mode 允许缺省：{blindDump:true} 单传时无 mode（引擎走全量拖库分支，
  // scan/extractExtended.js 扩展包装层读 blindDump）
  mode?: ExtractScopeMode;
  /** 目标数据库（多选）；留空 = 由引擎枚举 */
  dbs?: string[];
  /** 目标表（多选） */
  tables?: string[];
  /** 目标列（多选，仅 dump 用） */
  cols?: string[];
  /** search 模式的匹配关键字 */
  keyword?: string;
  /** 过滤系统库（默认 true，与 CLI 一致） */
  excludeSysdbs?: boolean;
  // [D300] 盲注 opt-in 拖库：boolean/time 命中后逐字节提 current_user()/database()/version()
  // 标量（单值上百请求，默认关）。UI 暂未暴露开关（与 productionMode/confirmDestructive 同形态的
  // 「UI 不可设」边界），REST `extractScope.blindDump` 与 CLI `--blind-dump` 可用。
  blindDump?: boolean;
}

export interface ScanConfig {
  concurrency: number;
  timeoutMs: number;
  retry: number;
  timeThresholdMs: number;
  ratePerSec: number;
  enableExtract: boolean;
  proxy: string | null;
  auth: AuthConfig | null;
  wafEvasion: WafEvasionConfig;
  techniques: TechniqueType[];
  level?: number; // 检测等级 1-5
  risk?: number; // 风险等级 1-3
  // payload 前缀/后缀（对标 sqlmap --prefix / --suffix）：注入点原值前拼接 prefix、
  // payload 后拼接 suffix，用于闭合引号/括号再注释尾部。空串 = 不拼接。
  prefix?: string;
  suffix?: string;
  // 会话持久化 / 断点续跑（对标 sqlmap --session / --resume，P2-S11）：
  // sessionFile = 显式会话文件名（后端白名单校验后落盘，下次续跑复用）；
  // sessionDefault = 自动用固定文件名 sqli-session-latest.json 落盘（同 URL 自动 resume）。
  sessionFile?: string;
  sessionDefault?: boolean;
  // 非 SQL 注入检测配置（NoSQL/GraphQL/SSTI），opt-in 独立趟，默认关闭
  noSql?: {
    enabled: boolean;
    kinds?: Array<'nosql' | 'graphql' | 'ssti'>;
  };
  // ── [2026-09-23 UI-REACH] 两条整通道此前「引擎/REST 都支持、UI 无入口」──
  // 带外通道（OOB，无回显盲注的兜底）。★ enabled 是**总开关**：即使 techniques 里勾了 oob，
  // 也需此处开启接收端才会启动（server/src/config/defaults.js 的 oob 段）。
  // 此前 UI 拿不到它 → 界面用户永远测不到带外通道，而该通道在「无回显 + WAF 拦 sleep/报错/union」
  // 的场景里是**唯一可达**的一条（e2e/oob-real-lab 真 PG 16.2 实测）。
  oob?: {
    enabled: boolean;
    callbackBase?: string; // 接收端可达地址（真实环境换成自有域名/公网 IP）
    httpPort?: number; // 接收端监听端口（独立于引擎端口）
    timeoutMs?: number; // 等待回连上限
    dnsOob?: boolean; // 走 DNS 通道替代 HTTP（防火墙几乎不拦 DNS 出站）
    dnsDomain?: string; // DNS 回调域名，token 放子域名里
    dnsPort?: number; // DNS 监听端口（默认 53，需管理员权限）
  };
  // 二阶注入（Second-order / 存储型）：先写进库、别处读取触发。
  // ★ 默认关闭是**产品语义而非未实现** —— 开启即代表将对目标发起**真实写请求**
  // （POST 注册/评论/资料），故面板必须给显式告知；triggerUrls 为空则不跑。
  secondOrder?: {
    enabled: boolean;
    triggerUrls?: string[]; // 候选触发页 URL（仅 http/https），可为多个；为空则不跑
    refreshCsrf?: boolean; // 存储前重抓 CSRF token（应对单次 token 失效）
    negativeControl?: boolean; // 存良性值→读触发页 的阴性对照（多一次写，提高置信）
    oobTrigger?: boolean; // 触发页无回显时改走带外（需 oob.enabled=true 且接收端就绪）
    secondUrl?: string; // 写入与读取分离：读取请求发往此处而非原始触发页
    // ★ 写确认位（server/src/api/scanRoutes.js:486）：productionMode=true 时，非幂等 method
    // （POST/PUT/PATCH/DELETE）与触发页写请求必须 allowWrites===true 才放行。
    // 二阶检测天然要「写一次」才能触发存储型路径，故这一位必须能在 UI 上给出，
    // 否则生产护栏一开、二阶就永远跑不起来（且报「未检出」）。
    allowWrites?: boolean;
    triggerMethod?: string; // 触发页请求方法（白名单归一化，非法值回落 GET）
    // 读写分离（对标 sqlmap --second-url / --second-method / --second-data）：读取阶段的请求
    // 发往 secondUrl、用 secondMethod（引擎 resolveSecondOrderMethod 做过白名单 + 幂等门）、
    // 携带 secondData。★ 这三个字段在 2026-09-23 之前**三条路径全不可达**（CLI 不能设、
    // REST clamp 不保留、UI 无入口）—— 而 SecondOrderDetector._trigger 一直在读它们。
    secondMethod?: string;
    secondData?: string;
  };
  // [批次14 实战 P1-6] 登录编排最小版：标准表单登录自动提交 + 会话过期（401/403/登录
  // 跳转）自动重登一次并重试原请求（loginFlow.withLoginFlow 消费，挂在 per-scan 客户端
  // 包装链上）。字段名默认由登录页 HTML 自动探测（detectLoginFields），可显式覆盖。
  // 诚实边界：OAuth/JWT 刷新、SAML、验证码、JS 加密提交不支持。
  login?: {
    url: string; // 登录提交地址（http/https；SSRF/scope 由 per-scan client 逐请求校验）
    username: string; // 必填：无凭据的登录编排没有意义（包装门按 username 存在与否判定）
    password?: string;
    usernameField?: string; // [A-Za-z0-9_-]，缺省自动探测
    passwordField?: string;
  };
  // [D36 实战 P0-2] Bearer/Token 自动续期（bearerKeeper.withBearerRefresh 消费）。
  // 与 login 的分工：login 是「表单换会话 cookie」，这里是「refresh 端点换新 access token」；
  // 挑战判定也不同（表单失效常 302 跳登录页，Bearer 失效是 401/403）。
  // 一次挑战只续一次、拿到新 token 前不动用户带来的 Authorization（模块头四条口径）。
  bearerRefresh?: {
    url: string; // 续期端点（http/https）
    method?: string; // 缺省 POST
    refreshToken?: string; // 缺省不带 ⇒ 目标从会话 Cookie 里取
    bodyField?: string; // refreshToken 放进 body 的哪个字段（缺省 refreshToken）
    bodyFormat?: 'json' | 'form'; // 缺省 json
    body?: Record<string, unknown>; // 额外固定字段（clientId / scope 之类）
    tokenField?: string; // 点路径取新 token（缺省按常见字段自动探测）
    headerName?: string; // 缺省 Authorization
    headerTemplate?: string; // 缺省 `Bearer {token}`；自定义头名时缺省 `{token}`
    headers?: Record<string, string>;
    eager?: boolean; // true = 首条请求前置一次续期（目标对无 token 请求不回挑战时）
  };
  // 站内链接爬取深度（对标 sqlmap --crawl=<depth>）：0=关闭，1-3=深度
  crawlDepth?: number;
  // [2026-09-26 UI-REACH] 表单爬取（对标 sqlmap --forms）：默认 false → 只测 URL 参数，
  // 页面表单（POST body / 隐藏字段）完全不进注入点清单。引擎侧 TargetParser._crawlForms
  // 一直读它，且已在 2026-09-13 与 level 解耦（独立开关），但前端此前无控件 → 一整类注入面
  // 对界面用户不可见。仅当 crawlDepth > 0 时才有意义（面板里据此置灰）。
  crawlForms?: boolean;
  // [2026-10-02 竞品吸收] 参数挖掘总开关（对标 Arjun 参数发现）：对目标 URL 主动探测字典参数
  // （分组发送+反射定位+二分收敛，请求预算硬顶），发现的隐藏参数自动加入注入点。
  // 引擎 TargetParser 6.6 步消费；仅 GET/HEAD query 与 POST urlencoded 载体生效。
  paramMine?: boolean;
  // [2026-10-02 实战 P1-4] headless 浏览器爬取总开关：Playwright 渲染页面收集 SPA 的
  // XHR/fetch 接口与 JS 动态链接为注入点（viaBrowser 标记来源）。playwright/浏览器
  // 不可用时引擎自动降级为 HTTP 爬虫；深度沿用 crawlDepth（0=只渲染入口页）。
  crawlBrowser?: boolean;
  // 授权范围（[P0-SEC] scope 硬约束）：CIDR/域名/URL 前缀列表；空/缺省 = 不启用。
  // 启用后目标与每一跳重定向都必须落在范围内，越界直接拒发（后端 scopeGuard 消费）。
  scope?: string[];
  // 忽略自签/内网 CA 证书（insecureTls=true：关闭证书校验，失去中间人防护，报告须注明）。
  insecureTls?: boolean;
  // [2026-10-01] mTLS 客户端证书 PEM 路径（对标 sqlmap --cert）：目标要求 TLS 双向认证时，
  // 没有客户端证书连第一跳都被拒 —— 检测阶段之前就已出局。与 insecureTls 正交：
  // 一个管「我信不信目标」，一个管「目标信不信我」。空串/未设 = 不启用。
  clientCert?: string;
  // [D32 实战 P0-1] 自定义请求变换脚本路径（签名/加密参数接口）：扫描/检测阶段每条出站请求的
  // 最后一环调用其 transform(req) 重算 sign / 重新加密整包（含保活、CSRF 取页、登录提交；
  // 注入点发现阶段的爬虫请求不经此层）。不带它，注入值会破坏签名 ⇒ 目标恒回 400
  // ⇒ 报告写「未检出」，而那不等于没有洞。⚠ 指引擎所在机器的路径，且必须位于服务端
  // REQUEST_SCRIPT_DIR 内；空串/未设 = 不启用（零行为变化）。详见 server/src/core/requestTransform.js
  requestScript?: string;
  // 输入校验跳过（默认开）：参数被白名单拦死时跳过 200+ 无效请求；false 可强制完整检测。
  validationSkip?: boolean;
  // ── [P0-FIX 2026-09-09] 后端已支持、UI 此前无入口的调优键 ──
  // 键名与 server/src/api/scanRoutes.js 的 KNOWN_CFG_KEYS 严格一致：白名单外的键被后端
  // `logger.debug` 静默丢弃（既不报错也不生效），所以任何新增键都必须同时登记进
  // src/shared/constants.ts 的 SCAN_CONFIG_KEYS，由契约测试钉住「面板有 → 请求体有」。
  // 参数预筛选总开关（scanRunner 消费）：默认开；关闭 = 每个点都跑完整检测（审计/对照场景，
  // 代价是请求量放大数倍）。prefilter=false 会让 prefilterSinglePoint / validationSkip 失效。
  prefilter?: boolean;
  // 静态参数跳过（对标 sqlmap --skip-static，opt-in）：多参数目标每点 1 请求做哨兵探测，
  // 响应与基线完全一致且哨兵值未回显的参数判为静态并跳过（换掉 46+ 请求/点的完整检测预算）。
  skipStatic?: boolean;
  // 单点目标也走廉价预筛（默认关）：唯一注入点时「探针无信号」不足以判定干净，误杀风险高，
  // 只在赶时间的全量复扫里开。
  prefilterSinglePoint?: boolean;
  // 声明式 payload 注册表（对标 sqlmap XML <test>）：false = 用扁平 payloads/*.js（零回归）；
  // true = 走 PAYLOAD_REGISTRY 按 level/risk/dbms/testFilter/testSkip 精确筛选。
  // ★ testFilter / testSkip 只有在本键为 true 时才生效——面板必须把这条依赖讲清楚。
  useRegistry?: boolean;
  // ── [2026-09-23] 注入点范围（对标 sqlmap 的 path/header 测试）──
  // 默认只测 query + body。这两键显式开启后，TargetParser 会把 REST 路径段 / 请求头值
  // 也当作候选注入点。后端还有一条隐式规则：level ≥ 3 时 testHeaders 自动生效
  // （TargetParser.js:129），故本键语义是「在 level 门控之外强制开启」。
  // 此前引擎已消费、REST 白名单已收（2026-09-20 CFG-REACH），但 UI 无入口 →
  // 使用者少测两类注入点，报告只会写「未检出」。
  testPath?: boolean;
  testHeaders?: boolean;
  // [D93] 参数名本身作为注入点：后端把 query 键名当列名/排序名拼 SQL 时（`WHERE ${col} = ?`），
  // 值被参数化 ⇒ 只有改键名能打。opt-in：每参数多一个点位（请求量约 +1 倍）。仅 URL query 键名。
  testParamNames?: boolean;
  // ── [2026-10-01 UI-REACH §1.3] 高级注入面（对标 sqlmap --no-cast/--hex/--flush-session/
  // --union-from/--union-cols/--param-del/--where）──
  // CLI 能用、引擎真读、REST 白名单已收，此前内置引擎面板无入口（SqlmapOptions 的同名
  // 控件只作用于 /sqlmap/start 桥接模式）。undefined = 关闭态：请求体省键、引擎走默认兜底，
  // 前端不设「假默认值」，与引擎侧 falsy 兜底语义对齐。
  noCast?: boolean; // 关闭数字/静态类型 CAST 包裹（防 CAST 形态触发 WAF）
  hex?: boolean; // 盲注提取改走 hex 编码回传（防字符集/引号转义干扰）
  flushSession?: boolean; // 丢弃既有会话缓存，重建注入基线
  unionFrom?: string | null; // UNION 注入起始列（列数偏移的手动对齐位）
  unionCols?: string | null; // 固定列数（跳过列数自动二分，1..200）
  paramDel?: string | null; // 多参数 URL 的参数分隔符（;,|^~ 单字符）
  dumpWhere?: string | null; // 拖库 SQL 追加的 WHERE 片段（如 id>100，后端拒分号）
  // ── [2026-09-23 UI-REACH] 授权与安全护栏（两键默认值即安全默认，但 UI 必须能看见并改）──
  // productionMode（默认 **true**）：把目标当**生产**系统 —— 高危池（写文件 / RCE / 永久改配置 /
  // DoS）只有在 confirmDestructive===true 时才投放，否则跳过并在 report.summary.constraints 记一条。
  // 设为 false 是**显式脱离护栏**（打靶场 / 自建演练环境）：注册表 risk≥3 即投放并打 warn。
  // ⚠️ 这两键不是可选调优项：UI 缺它们时，界面用户既无法「确认授权后投放高危载荷」，
  // 也无法「显式声明这是靶场」，而报告只会写「未检出」—— 能力被默认值锁死（与 OOB 同一形态）。
  productionMode?: boolean;
  confirmDestructive?: boolean;
  // [P0-SEC 2026-11-02] 报告 PoC 凭据脱敏：默认 true（Cookie/Authorization 在 curl/raw 中打码）。
  // 关闭前应确认报告不外发；CLI 对应 --no-poc-redact-auth。
  pocRedactAuth?: boolean;
  // [P1-SAFE 2026-11-02] 自动发现的表单 POST 写请求确认位：默认 false 时跳过非幂等表单 action；
  // 开启会向目标发送真实 POST（可能创建/修改数据），并登记 side-effect 台账。
  confirmFormWrites?: boolean;
  // ── [2026-09-23 UI-REACH] 请求节奏（对标 sqlmap --delay / --max-requests）──
  // delay：每次请求间的**固定**延时（秒；引擎侧 httpClient 夹到上限 60），用于规避 WAF 频率限制。
  // 与 ratePerSec 的令牌桶是两套机制（固定间隔 vs 平均速率），不是重复项。
  delay?: number;
  // maxReq：本次扫描的**总请求上限**（0 = 不限），达到即停 —— 靶场与大目标上的安全阀。
  maxReq?: number;
  // [2026-09-23 E2] 枚举 / 拖库动作族。undefined = 不启用（引擎走既有全量提取分支，零行为变化）。
  extractScope?: ExtractScopeConfig | null;
  // payload 白名单（对标 --test-filter）：逗号分隔的注册表 id 子串，大小写不敏感；空 = 不过滤。
  testFilter?: string;
  // payload 黑名单（对标 --test-skip）：逗号分隔的 id 子串，命中即排除；空 = 不跳过。
  testSkip?: string;
  // 强制指定 DBMS（对标 --dbms）：跳过指纹识别（省 8-9 请求/点，payload/提取语句语义确定）。
  // ★ 内置引擎按**引擎规范名精确匹配**（'MySQL' / 'PostgreSQL' / 'SQL Server'…，区分大小写），
  //   与 sqlmap CLI 的 'mysql' / 'microsoft sql server' 拼写不同——拼错等于零 payload 命中。
  //   null / 缺省 = 自动指纹识别（保持现状）。
  dbms?: string | null;
  // 盲注响应锚点（对标 sqlmap --string / --not-string）：真页面必含 / 假页面必含的文本。
  // ★ 后端是**字符串**（Detector.matchAnchors 走 text.includes(String(ms))），不是布尔开关：
  //   把它当开关传 true，判定就变成「真页必须包含字符 'true'」——强动态页面上直接静默失效。
  //   因此 UI 给文本输入框，关闭态省略该键（不发空串、不发布尔）。
  matchString?: string;
  notString?: string;
  // [2026-09-26 UI-REACH] 判定锚点族的其余成员（后端 Detector 已消费，前端此前无控件）。
  //   matchTitle   = --titles：真/假响应的 <title> 不同即信号（严格 === true 才启用）。
  //   matchCode    = --code：**精确期望**形态 { true, false }（100-599）。
  //                  ⚠️ 另有一种弱信号形态 `true`（真假状态码不同即可），后端也收，
  //                  但前端 normalizeScanValue 的 object 分支会把它丢掉 → 面板不暴露，留给 REST/CLI。
  //   matchRegexp  = --regexp：真响应命中、假响应不命中（或反之）即信号；正则源文本。
  //   trueRegexp / falseRegexp = 分别限定真/假侧**必须**命中的正则（可组合，也可单用）。
  // 关闭态一律省略该键（与 matchString 同口径：不发空串、不发布尔 false 冒充）。
  matchTitle?: boolean;
  matchCode?: { true?: number; false?: number };
  matchRegexp?: string;
  trueRegexp?: string;
  falseRegexp?: string;
  // ── [2026-09-29 UI-REACH] 能力缺失类 8 键接进 UI（登记表分类治理时被守卫⑧钉住的那批）──
  // CSRF 会话层（对标 --csrf-url/--csrf-token/--csrf-method/--csrf-freq）：
  // csrfUrl 为空 ⇒ 不取 token、每请求不带 ⇒ CSRF 防护目标的 POST 注入点被 403/419 全部打回。
  // 后端对 csrfUrl/safeUrl 同样执行 http(s) 校验 + 授权范围硬约束，越界配置会被丢弃。
  csrfUrl?: string;
  csrfTokenName?: string;
  csrfMethod?: string; // 后端白名单只认 GET/POST（大写归一），非法值回落默认
  csrfRefreshFreq?: number; // 每 N 个请求刷新一次 token（1-10000）
  // 会话保活（对标 --safe-url/--safe-freq）：长扫描防会话被服务端踢掉 —— 后半程
  // 若全变成登录页，所有点会判「无差异 → 不可注入」＝假阴性。safeFreq 依赖 safeUrl。
  safeUrl?: string;
  safeFreq?: number;
  // HTTP 参数污染（对标 --hpp）：注入参数 query+body 双份提交 —— 被拦目标上的
  // 备用代码路径/绕过形态。默认关。
  hpp?: boolean;
  // 剥标签纯文本判定（对标 --text-only）：真/假响应剥离 HTML 标签后比较 —— 强模板噪声
  // 页面上 matchString 原文比对会失效时的同族锚点。默认关。
  matchText?: boolean;
  // ── [2026-10-03 UI-REACH] 拖库/提取治理 + 时间盲注标定（此前 CLI/REST 可设、面板无入口）──
  // 全部是「覆盖型」旋钮：undefined = 引擎内部兜底（server defaults），请求体省键零行为变化；
  // 范围由后端 scalarsCore 逐键 clamp（前端不复制上限逻辑，避免两处漂移）。
  extractConcurrency?: number; // 提取阶段请求并发（1-16）
  dumpConcurrency?: number; // 拖库单表列并发（1-16）
  dumpDatabaseConcurrency?: number; // 跨库拖库并发（1-16）
  dumpMaxRows?: number; // deepDump 每表行数硬顶（1-50000）
  dumpRowLimit?: number; // 单次拖库返回行上限（1-1000）
  dumpStart?: number; // 行区间起点（对标 --start，0-1000000）
  dumpStop?: number; // 行区间终点（对标 --stop，0-1000000）
  maxColumnsGuess?: number; // 列数猜测上界（1-100）
  timeBlindSamples?: number; // 时间盲注每对采样次数（3-10；抖动链路加样本防误判）
  timeBlindCalibrate?: boolean; // 扫描前先标定链路固有延迟（慢/抖动链路的假阴性防线）
  timeBlindCalibrateMin?: number; // 标定用的最小 sleep 值（秒，1-30；仅 calibrate=true 时生效）
  timeBlindSleepSec?: number; // 时间盲注 payload 的 sleep 秒数（1-60）
  timeProbeSleepSec?: number; // 探测阶段覆盖值（1-60；不设沿用 timeBlindSleepSec）
  timeExtractSleepSec?: number; // 提取阶段覆盖值（1-60；不设沿用 timeBlindSleepSec）
}

/** 扫描目标 */
export interface Target {
  id: string;
  baseUrl: string;
  method: MethodType;
  bodyParams: Record<string, string>;
  cookieParams: Record<string, string>;
  headerParams: Record<string, string>;
  config: ScanConfig;
}

/** 注入点 */
export interface InjectionPoint {
  id: string;
  location: InjectionLocation;
  param: string;
  originalValue: string;
  confirmed: boolean;
  technique: TechniqueType | null;
  dbms: DbmsType | null;
  // ── 跳过留痕（[P1-AUDIT] 引擎写入；「没测」不得看起来像「测了且无漏洞」）──
  skipReason?: 'prefilter' | 'input_validation' | 'static';
  skipNote?: string;
}

/** 盲注判定采样点（时间线基础单元） */
export interface BlindSamplePoint {
  idx: number;
  len?: number; // 响应长度（布尔）
  likeBaseline?: boolean; // 该样本是否≈基线（布尔真假对）
  ms?: number; // 耗时秒（时间）
  delayed?: boolean; // 是否触发延迟（时间）
  excerpt?: string; // 响应片段（截断前 160 字符，便于人工审计"页面主体变化"）
}

/** 布尔盲注真假对逐采样差异摘要（前端时间线展开看"到底差在哪"） */
export interface BoolPairDiff {
  idx: number; // 采样序号
  lenDelta: number; // 假响应长度 - 真响应长度
  firstDiffOffset: number; // 首个不同字符下标（-1 表示完全相同）
  changedSnippet: string; // 假响应中变化区域片段（截断，差异点附近）
}

/** 布尔盲注真假对轨迹 */
export interface BooleanTracePair {
  ti: number;
  fi: number;
  trueSamples: BlindSamplePoint[];
  falseSamples: BlindSamplePoint[];
  trueRatio: number;
  falseRatio: number;
  meaningfulRatio: number;
  z: number | null;
  significant: boolean;
  diffs?: BoolPairDiff[]; // 逐采样真假差异摘要
}

/** 盲注统计判定结构化轨迹（供前端时间线可视化） */
export interface BlindTrace {
  technique: 'boolean' | 'time';
  adaptive: boolean;
  baselineNoiseRate?: number | null; // 仅布尔
  minStable?: number; // 仅布尔
  mu?: number;
  sigma?: number;
  threshold?: number;
  floor?: number;
  stableRatio?: number;
  baselineSamples: BlindSamplePoint[];
  pairs?: BooleanTracePair[]; // 仅布尔
  injectSamples?: BlindSamplePoint[]; // 仅时间
  decision: 'vulnerable' | 'clean';
}

/** 检测结果 */
export interface DetectionResult {
  pointId: string;
  technique: TechniqueType;
  vulnerable: boolean;
  dbms: DbmsType | null;
  evidence: string;
  payloads: string[];
  trace?: BlindTrace | null;
}

/** 漏洞 */
export type TriageStatus = 'open' | 'confirmed' | 'false_positive' | 'accepted_risk';

export interface FindingTriage {
  status: TriageStatus;
  note: string;
  updatedAt: string | null;
}

export interface Vulnerability {
  id: string;
  pointId: string;
  technique: TechniqueType;
  dbms: DbmsType | null;
  riskLevel: RiskLevel;
  payloads: string[];
  description: string;
  evidence?: string; // 检测器原始证据（P1-U2 新增，供详情页单独展示）
  trace?: BlindTrace | null;
  // [D125] 人工裁决：findingKey 跨扫描稳定；triage 缺省视为 open（老报告无此字段）
  findingKey?: string;
  triage?: FindingTriage;
  // 可复现 PoC（仅导出路径由 ReportGenerator 惰性挂载；UI 侧报告可能缺失，缺失时不渲染复现区）
  poc?: VulnPoc;
  // [D418] 引擎 attachVulnContext 回填的可读上下文（老报告/测试夹具可缺失）
  vulnType?: { key: string; nameZh: string; nameEn?: string; cwe?: string; owasp?: string; descZh?: string };
  param?: string;
  locationText?: string;
  affectedParam?: string;
}

/** 提取数据 */
export interface ExtractedData {
  databases: string[];
  tables: Record<string, string[]>;
  columns: Record<string, string[]>;
  rows: Record<string, object[]>;
}

/** 报告模型 */
/** 报告摘要（引擎在 _run 末尾写入；字段多为可选，向后兼容老报告） */
export interface ReportSummary {
  stackedEnabled?: boolean;
  stackedCorroborations?: Array<{ pointId: string; technique: string; dbms: string | null }>;
  // WAF 规避标注（F-20：新增 tamper 子对象）
  wafEvasion?: {
    randomUA: boolean;
    jitterMs: number;
    obfuscate: boolean;
    tamper: TamperConfig;
  };
  // F-20 新增：WAF 指纹识别汇总（来自指纹基线，零额外发包）
  wafDetected?: WafCandidate[];
  // ── [P0-FIX 2026-09-09] 结论可信度（旧报告缺省 = 未知，UI 走兼容分支）──
  verdict?: 'no_vulnerability_detected' | 'inconclusive';
  verdictNote?: string;
  validity?: ScanValidity;
  // [D125] 人工裁决计数（不改变 verdict/风险/条数）
  triage?: { total: number; open: number; confirmed: number; falsePositive: number; acceptedRisk: number };
  // [D418] 方言验证等级汇总（旧报告可缺失）
  dbmsEvidence?: {
    dbms: string | null; level: string; levelText?: string; evidence?: string | null; caveat?: string | null; all?: string[];
  };
}

export interface ReportModel {
  scanId: string;
  target: Target;
  startedAt: string;
  finishedAt: string | null;
  dbms: DbmsType | null;
  points: InjectionPoint[];
  vulns: Vulnerability[];
  data: ExtractedData | null;
  riskLevel: RiskLevel;
  summary: ReportSummary;
  // 结论可信度摘要（与 report.summary.validity 同构；老报告无此字段）
  validity?: ScanValidity;
  // ── sqlmap 高级模式附加（P0-U1 新增，仅 engine=sqlmap 的报告存在）──
  engine?: EngineType; // 报告来源引擎（内置引擎报告缺省为 builtin 语义，sqlmap 报告显式标注）
  sqlmap?: SqlmapReportData; // sqlmap 原始 {logs, vulns} 包装数据（内置引擎报告无此字段）
}

/** sqlmap 输出日志行（GET /sqlmap/:id/report 返回 logs 元素，与 sqlmapBridge 契约一致） */
export interface SqlmapLogEntry {
  level: 'error' | 'success' | 'info' | 'debug' | 'warn' | 'output';
  text: string;
  ts: string;
}

/** sqlmap 确认注入点（GET /sqlmap/:id/report 返回 vulns 元素，与 sqlmapBridge 契约一致） */
export interface SqlmapVulnEntry {
  param: string | null;
  technique: string;
  raw: string;
  /** [D421] 摘要块 `Parameter: id (GET)` 的位置词（GET/POST/COOKIE/(custom) HEADER/URI…）；旧报告无此字段 */
  location?: string | null;
  /** [D421] 摘要块每条 Type 的 Title（sqlmap 的细分类型说明）；旧报告无此字段 */
  titles?: string[];
}

/** [D426] sqlmap 枚举/拖库结果元信息（对应 sqlmapResultParser 的 info 块） */
export interface SqlmapResultInfo {
  dbms: string | null;
  currentDb: string | null;
  currentUser: string | null;
  hostname: string | null;
  isDba: boolean | null;
}

/** [D426] sqlmap --tables 解析出的表 */
export interface SqlmapTableEntry {
  database: string;
  name: string;
}

/** [D426] sqlmap --columns 解析出的列 */
export interface SqlmapColumnEntry {
  database: string;
  table: string;
  name: string;
  type: string | null;
}

/** [D426] sqlmap --dump 解析出的单表拖库结果（报告内最多保留前 200 行，完整数据看 SQLite 产物） */
export interface SqlmapDumpEntry {
  database: string;
  table: string;
  columns: string[];
  rows: Array<Record<string, string>>;
  rowCount: number;
  truncated: boolean;
}

/** [D426] sqlmap 拖库 SQLite 产物元数据（文件落盘在服务端报告产物目录，可经 REST 下载） */
export interface SqlmapArtifactEntry {
  id: string;
  name: string;
  kind: 'sqlite' | string;
  size: number;
  database?: string | null;
  tables?: string[];
}

/** [D426] sqlmap 枚举/拖库结构化结果（report.result；旧报告可能缺省） */
export interface SqlmapStructuredResult {
  info: SqlmapResultInfo;
  databases: string[];
  tables: SqlmapTableEntry[];
  columns: SqlmapColumnEntry[];
  dumps: SqlmapDumpEntry[];
  artifacts?: Array<{ file: string; database: string; tables: string[] }>;
  counts: { databases: number; tables: number; columns: number; dumpTables: number; dumpRows: number };
}

/** sqlmap 模式报告附加数据（桥 getReport 返回 {logs,vulns} 的包装） */
export interface SqlmapReportData {
  status: string; // completed / stopped / error / killed / running
  logs: SqlmapLogEntry[];
  vulns: SqlmapVulnEntry[];
  /** [D426] 枚举/拖库结构化结果（无枚举动作或旧报告为 null/缺省） */
  result?: SqlmapStructuredResult | null;
  /** [D426] 可下载的 SQLite 拖库产物清单 */
  artifacts?: SqlmapArtifactEntry[];
}

/** [D381] 注入点内阶段名（与 server/src/engine/scan/detect.js 的 emitPointStage 调用一致） */
export type PointStageName = 'boundary' | 'fingerprint' | 'fast' | 'slow' | 'adaptive-retry' | 'done';

/** [D381] 注入点内阶段事件载荷（只报阶段与参与技术，不带请求/响应正文，避免泄露凭据与刷屏） */
export interface PointStagePayload {
  pointId: string;
  param?: string;
  location?: string;
  stage: PointStageName;
  techniques?: string[];
  found?: number;
}

/** SSE 事件载荷类型映射（按 EventType 分发，消除 any） */
interface ScanEventPayloads {
  scan_started: { scanId: string; target: { url: string; method: MethodType } };
  scan_phase: { phase: string; message: string };
  http_request: { method: string; url: string; status: number; ms?: number };
  point_discovered: { points: InjectionPoint[] };
  point_stage: PointStagePayload;
  point_testing: { pointId: string; technique: string; tamperRetry?: boolean; param?: string; location?: string };
  point_skipped: { pointId: string; reason: string; note?: string };
  detection_found: DetectionResult & { riskLevel: RiskLevel };
  first_finding: {
    pointId: string | null;
    param?: string | null;
    location?: string | null;
    technique?: string | null;
    elapsedMs?: number | null;
  };
  extraction_progress: { db: string; table: string | null; count: number };
  scan_completed: { scanId: string; engine: 'builtin' | 'sqlmap'; status: string; finishedAt: string; riskLevel: RiskLevel; vulnCount: number };
  scan_stopped: { scanId: string };
  scan_paused: { scanId: string };
  scan_resumed: { scanId: string };
  scan_error: { message: string; code?: number };
  sqlmap_log: SqlmapLogEntry;
  sqlmap_vuln: SqlmapVulnEntry;
  waf_detected: WafDetectedPayload;
  scan_validity: ScanValidity;
  scan_validity_abort: ScanValidity & { scanId: string };
  waf_block_policy: WafBlockPolicyPayload;
}

/** SSE 事件（判别联合：按 type 分发 payload 类型，消除 any） */
export type ScanEvent = {
  [K in EventType]: {
    type: K;
    scanId: string;
    ts: string;
    /** 服务端单调递增序号，用于断线重连 lastEventId 续传（旧后端/测试构造的事件可缺省） */
    seq?: number;
    payload: ScanEventPayloads[K];
  };
}[EventType];

/** 统一响应包 */
export interface ApiResponse<T> {
  code: number;
  data: T;
  message: string;
}

/**
 * 错误码枚举（镜像后端 server/src/core/errors.js 的 ErrorCode，保持前后端契约一致）。
 * 前端通过此枚举判断错误类型以决定行为（重试 vs 提示），而非匹配中文 message 字符串。
 */
export const ErrorCode = {
  OK: 0,
  INVALID_TARGET: 1001, // 无效目标
  UNSUPPORTED_METHOD: 1002, // 不支持的请求方法
  INVALID_PARAM: 1003, // 入参非法
  SCAN_NOT_FOUND: 2001, // 扫描不存在/已结束
  ENGINE_BUSY: 2002, // 引擎忙
  HTTP_TIMEOUT: 3001, // HTTP 超时
  HTTP_ERROR: 3002, // HTTP 错误
  DETECT_FAILED: 4001, // 检测失败
  EXTRACT_FAILED: 5001, // 提取失败
  UNKNOWN: 9001, // 未知错误
  OOB_RECEIVER_START_FAILED: 6001, // 接收端启动失败
  OOB_DISABLED: 6002, // OOB 未启用
  TAMPER_INVALID_NAME: 6003, // tamper 插件缺唯一 name
  SECOND_ORDER_DISABLED: 6004, // 二阶检测未启用
  EXPLOIT_UNAUTHORIZED: 6005, // 利用操作未授权
  RATE_LIMITED: 4290, // 限速
} as const;

export type ErrorCodeValue = (typeof ErrorCode)[keyof typeof ErrorCode];

/** 利用目标上下文（注入点 + DBMS + 授权声明），对应后端 /exploit/* 入参 */
export interface ExploitTarget {
  target: {
    url: string;
    method: MethodType;
    bodyParams?: Record<string, string>;
    cookieParams?: Record<string, string>;
    headerParams?: Record<string, string>;
  };
  point: { originalValue: string; echoCols?: number };
  dbms: DbmsType;
  authorized: boolean;
  /**
   * [D366 F-3] 结构化授权声明。服务端默认 AUTH_DECLARATION_STRICT=strict，
   * 仅布尔 authorized=true 会被拒（AUTH_DECLARATION_MISSING）——桌面/网页利用台
   * 必须随请求发这个字段，否则默认配置下四个利用动作一律不可用。
   */
  authDeclaration?: AuthorizationDeclaration;
}

/** [D366 F-3] 与 server/src/core/authDeclaration.js 的校验形状对齐 */
export interface AuthorizationDeclaration {
  operator: string;
  scope: { hosts?: string[]; domains?: string[] };
  timestamp: number;
  validWindowMs?: number;
}

/**
 * 引用某次扫描已确认的点位做利用（服务端从报告解析 target/point/dbms）。
 * 为什么前端要有这条路：手工拼 target+point 时，location 只能填 url、boundary/echoCols
 * 拿不到、body/cookie/header 点位与编码点位必然失真 —— 而报告里这些字段本来就全。
 * 手工形态保留（用于"没扫过但已知注入点"的场景），两种形态由 ExploitRequest 并列表达。
 */
export interface ExploitScanRef {
  scanId: string;
  /** 报告里的点位 id；省略则由服务端取第一个已确认点位（响应 resolvedFrom 会说明用了哪个） */
  pointId?: string;
  /** 省略时沿用扫描的定库结果；扫描未定库成功时必须显式给 */
  dbms?: DbmsType;
  authorized: boolean;
  /** [D366 F-3] 同 ExploitTarget：strict 模式下必填 */
  authDeclaration?: AuthorizationDeclaration;
}

export type ExploitRequest = ExploitTarget | ExploitScanRef;

/** 服务端解析来源（scanId 形态才有，随结果回传供审计复放） */
export interface ExploitResolvedFrom {
  scanId: string;
  pointId: string | null;
  location: string | null;
  param: string | null;
  dbms: string;
  sessionInherited?: boolean;
}

/** 利用能力清单（GET /exploit/capabilities） */
export interface ExploitCapabilities {
  sqlShell: string[];
  fileRead: string[];
  fileWrite: string[];
  osShell: string[];
  /** DBMS → 各能力明细（supported / risk / requiredPriv / note）。
   *  服务端由能力表推导（2026-09-29 起不再是手写清单），前端暂只显示「有没有」。 */
  matrix?: Record<
    string,
    Partial<
      Record<
        'sqlShell' | 'fileRead' | 'fileWrite' | 'osShell' | 'udf' | 'registry',
        { supported: boolean; risk: string; requiredPriv?: string; note?: string }
      >
    >
  >;
  /** 利用总开关（EXPLOIT_ENABLED）当前是否开启 */
  enabled?: boolean;
}

/** 利用结果（覆盖四动作返回形态，宽松结构） */
export interface ExploitResult {
  ok: boolean;
  error?: string;
  type?: string;
  value?: string | null;
  path?: string;
  status?: number | null;
  raw?: string;
  echoed?: string | null;
  wrote?: boolean;
  verified?: boolean;
  readback?: string | null;
  note?: string;
  /** SQL 已投递但未取回值时为 true（配合 ok:false + error 阅读） */
  delivered?: boolean;
  /** scanId 形态：服务端实际用了哪个点位/定库结果 */
  resolvedFrom?: ExploitResolvedFrom;
}
