// ============================================================================
// args.js —— CLI 输入解析族（参数 / 请求文件 / 代理日志 / 头与认证）
//
// 从 bin/cli.js 抽离，[拆上帝对象 2026-09-14]。抽离依据：这组符号的依赖**完全闭环在族内**，
// 族外依赖为 0（族内仅 applyRequestFile→bodyToJsonString、buildAuth→parseAuth/parseHeaders）。
//
// cli.js 会再导出其中的公开符号 —— 8 个测试文件从 '../bin/cli.js' 导入这些函数，
// 保持导入路径不变是硬约束。
// ============================================================================
import { readFileSync, existsSync } from 'node:fs';
import { parseRequestFile } from '../../src/core/requestFileParser.js';
// [COLLECTION-2026-09-21] 抓包**集合**格式（Burp XML 导出 / HAR）→ 原始报文 → 上面这个解析器。
// 归一化统一走 requestFileParser，故 params/bodyFields/multipart 的既有修复自动继承。
import { parseRequestCollection } from '../../src/core/requestCollectionParser.js';
import { logger } from '../../src/core/logger.js';
// [P1-CFG 2026-11-02] CLI 默认值与引擎/REST/UI 同一真源
import { SHARED_SCAN_DEFAULTS } from '../../src/config/sharedDefaults.js';
import { tamperRegistry } from '../../src/core/tamper/TamperRegistry.js';
// [D198 对标 sqlmap --load-cookies] cookie 文件的解析/主机过滤/合并（与 --live-cookies 同一真源）
import { parseCookieFile, selectCookies, mergeCookieStrings, parseCookieHeader, hostOf } from '../../src/core/cookieFile.js';
import path from 'node:path';
import { pathToFileURL } from 'node:url';


/**
 * 通道总开关族（[D87 抽离]）：--no-sql / --oob / --oob-interactsh。
 *
 * 从 parseArgs 抽出的原因有两条，都不是为了好看：
 *   ① parseArgs 已是 227 行 / 214 圈的存量巨兽，复杂度基线是**只许持平或变浅**的棘轮
 *      —— 新增一个旗标不该靠抬基线过关（本仓明确禁止），该拆就拆；
 *   ② 这三个旗标语义同族（都是「默认关的通道总开关」），抽成一处后
 *      「谁知道 technique 与 enabled 正交」这件事只有一个落点，不再散在长链里。
 *
 * @param {string} a 当前 token
 * @param {any} args 累积中的参数对象（命中即原地写入）
 * @returns {boolean} 是否已被本族消费
 */
export function applyChannelFlag(a, args) {
  if (a === '--no-sql') { args.noSql = true; return true; }
  if (a === '--oob') { args.oob = true; return true; }
  // [D87 2026-10-18] 外部协作端隧道（interactsh 协议）：开这条即同时开 oob 总开关
  // ——隧道是 oob 的一种回连拓扑，总开关不开检测器根本不跑。只要求扫描器能出网。
  if (a === '--oob-interactsh') { args.oob = true; args.oobInteractsh = true; return true; }
  // [D108] 背景 OOB 哨兵（对标 Collaborator Everywhere）：开总开关 + background 子开关。
  // 哨兵是 oob 的一种投放形态，总开关不开检测器拿不到隧道 ⇒ 一并打开。
  if (a === '--oob-background') { args.oob = true; args.oobBackground = true; return true; }
  // [D181] 只读安全配置审计（对标 sqlmap --audit）：纯布尔开关，归到「默认关的附加摸底」族。
  // 放在这里而不是主 if 链：parseArgs 已卡在行数硬上限，加一行就得抬基线（纪律禁止）。
  if (a === '--audit') { args.audit = true; return true; }
  // [D197 2026-10-30 对标 sqlmap] 出口形态两项：**引擎早已实现、此前 CLI 无入口**
  //   --no-keep-alive   → httpClient.request(opts.disableKeepAlive)（每次新建连接）
  //   --drop-set-cookie → sessionState / cookieJar（不把响应 Set-Cookie 回发）
  // 两项都在 REST 白名单里、都是「能力有 ≠ 装得上」的那一格。
  if (a === '--no-keep-alive') { args.disableKeepAlive = true; return true; }
  if (a === '--drop-set-cookie') { args.dropSetCookie = true; return true; }
  // [D201 2026-11-04 对标 sqlmap --http2/--http1/--null-connection] 传输形态收口（此前
  // args.js 头注释「刻意没收」的三项，本批把半成品做完后正式收参）：
  //   · --http2 → config.http2（undici ALPN h2 优先；egress 出口 opts 同源透传，注入链路生效）
  //   · --http1 → 显式压回 HTTP/1.1（与 --http2 互斥，buildConfig 硬拒双给）
  //   · --null-connection → config.nullConnection（布尔通道 HEAD 元数据快判相位，见
  //     BooleanBlindDetector._nullConnDetect；元数据不可决时照常落回 body 相位，不牺牲判据）
  if (a === '--http2') { args.http2 = true; return true; }
  if (a === '--http1') { args.http1 = true; return true; }
  if (a === '--null-connection') { args.nullConnection = true; return true; }
  // [P0-SEC/P1-SAFE 2026-11-02] 报告 PoC 脱敏（默认开）/ 自动表单写请求（默认关）：
  // 走本函数而不是主 if 链 —— parseArgs 的复杂度基线不可再涨。
  if (a === '--poc-redact-auth') { args.pocRedactAuth = true; return true; }
  if (a === '--no-poc-redact-auth') { args.pocRedactAuth = false; return true; }
  if (a === '--confirm-form-writes') { args.confirmFormWrites = true; return true; }
  // [D202 对标 sqlmap --fingerprint] 报告级指纹汇总（只汇总已采集信号，不做主动探测）
  if (a === '--fingerprint') { args.fingerprint = true; return true; }
  // [D203] 新旗标走独立子函数：本函数圈复杂度已到新代码软上限 15，
  // 再加两个 if 会顶破（complexity-guard 实测 17）。委托而非新增分支，
  // 既不抬基线也不改 parseArgs 的主链。
  return applyNonSqlKindFlag(a, args);
}

/**
 * [D203 2026-11-04] 非 SQL 通道的 LDAP / XPath 两类（对标 sqlmap --ldap / --xpath）。
 * 与 --no-sql 同族，作用是**收窄** noSql.kinds 到所选类别，不是新增顶层配置组。
 * 旗标用「token 与旗标字符串做字面量比较」的形态，cliFlags()/readme-flag-coverage
 * 才能扫到（⑰ 双向核对）。⚠ 别在注释里写这种比较的示例：扫描器按源码文本取旗标，
 * 注释里的示例串会被当成真旗标（D95 记过同一形态的假阳性，本批实测又撞上一次）。
 * @param {string} a 当前 token
 * @param {any} args 累积中的参数对象
 * @returns {boolean} 是否已被本族消费
 */
function applyNonSqlKindFlag(a, args) {
  if (a === '--ldap') { args.ldap = true; return true; }
  if (a === '--xpath') { args.xpath = true; return true; }
  return false;
}

/** 可选值旗标：带值 = 取该值；不带值 = `true`（布尔/交互语义）。共用一张表，避免 if 链继续膨胀。 */
const OPTIONAL_VALUE_FLAGS = new Map([
  ['--sql-shell', 'sqlShell'],
  ['--os-shell', 'osShell'],
  // [D176] --fix-prompt[=dir]：扫描后生成「给编码代理的修复提示词」（改哪 / 怎么改 / 改完怎么验）。
  // 不带值 = 落在 --out 目录（或当前目录）的 fix-prompts/；带值 = 直接写进该目录。
  // 刻意不自动改代码：提示词只给可执行指令与复测命令，改完由人/代理自己验证。
  ['--fix-prompt', 'fixPrompt'],
  // [D177] --repro-check[=dir]：重放每条 finding 的 PoC 两次判定稳定性（一致才标「已复现」），
  // 并把 repro.sh + expect.json 落盘。不带值 = <--out 目录或当前目录>/repro/。
  ['--repro-check', 'reproCheck'],
  // [D205] --ai-report[=dir]：扫描后用 LLM 生成自然语言报告（analyst→writer→reviewer）。
  // 不带值 = <--out 目录或当前目录>/ai-report/。env 未配齐由 buildConfig 硬拒（开扫前就报，
  // 不让用户白等三分钟）——REST 侧 /report/ai 早就有，CLI 侧此前完全没入口。
  ['--ai-report', 'aiReport'],
  // [D198 2026-10-30 对标 sqlmap --load-cookies/--live-cookies] 会话文件两件套：
  //   静态（开扫读一次，并进 auth.cookie）与动态（每请求重读，覆盖同名会话 cookie）。
  // 走本表而不是主 if 链的原因与上面同：parseArgs 已卡在行数硬上限（加一行就顶破基线）。
  // 不带值时落 `true` —— 由 buildConfig 硬拒（「收参数不生效」是红线，宁可拒绝启动）。
  ['--load-cookies', 'loadCookies'],
  ['--live-cookies', 'liveCookies'],
  // [D200 2026-11-04 对标 sqlmap --reg-*] Windows 注册表面（仅 MSSQL xp_reg*；EXPLOIT 双闸）：
  //   三操作旗标带值 = 键路径速记（等价 --reg-key），不带值 = 布尔；键/值/数据/类型走四个参数面。
  //   引擎 registryRead/registryWrite/registryDelete 早已就位，本表只补 CLI 参数面 ——
  //   走表而非主 if 链的原因同上：parseArgs 复杂度基线（224 行存量债）只许持平。
  ['--reg-read', 'regRead'],
  ['--reg-add', 'regAdd'],
  ['--reg-del', 'regDel'],
  ['--reg-key', 'regKey'],
  ['--reg-value', 'regValue'],
  ['--reg-data', 'regData'],
  ['--reg-type', 'regType'],
  // [D198 对标 sqlmap --cleanup] 利用后清理（UDF DROP / reg delete / 删落盘文件）：
  // 撤销配方来自写副作用台账，执行走 exploit 同一套双闸（EXPLOIT_ENABLED + --authorized）。
  ['--cleanup', 'cleanup'],
  // [D199 2026-11-04 对标 sqlmap --chunked/--skip-urlencode/--skip-xmlencode/--skip-waf/
  // --retry-on/--crawl-exclude/--alert] 协议形态与宿主钩子七件（组 = 底账 D199）：
  //   四布尔（chunked / skip-urlencode / skip-xmlencode / skip-waf）+ 三值型
  //   （retry-on=状态码正则 / crawl-exclude=URL 排除正则 / alert=命中联动宿主命令）。
  //   值型不带值落 true ⇒ buildConfig 硬拒（同 --load-cookies「收参数不生效」口径）。
  //   alert 只认命令行字面量：不进 --config 档案（KNOWN_ARG_KEYS 不收录）、REST 不可达
  //   ——本机宿主动作不能由一份外来配置文件触发。
  ['--chunked', 'chunked'],
  ['--skip-urlencode', 'skipUrlencode'],
  ['--skip-xmlencode', 'skipXmlencode'],
  ['--skip-waf', 'skipWaf'],
  ['--retry-on', 'retryOn'],
  ['--crawl-exclude', 'crawlExclude'],
  ['--alert', 'alert'],
  // [D202 对标 sqlmap --os/--encoding/--charset] 三个值型「强制面」：
  //   os=windows|linux（覆盖 UDF 平台/指纹标注）、encoding=页面字符集标签、
  //   charset=盲注字节提取的候选字符集。缺值落 true ⇒ buildConfig 硬拒。
  // [D423 对标 sqlmap -v/--verbose 与 --tor-type] 详细度 0-6 与 Tor 代理类型。
  //   走本表而非 if 链：applyOutputMiscArgs 圈复杂度已贴 15 上限（与 --load-cookies 同因）。
  //   值型不带值落 true ⇒ buildConfig 硬拒（--tor-type）/按 1 处理（-v）。
  ['-v', 'verbose'],
  ['--verbose', 'verbose'],
  ['--tor-type', 'torType'],
  ['--os', 'os'],
  ['--encoding', 'encoding'],
  ['--charset', 'charset'],
  // [D425] --engine sqlmap 附加原始参数串（全量 sqlmap 选项目录校验在桥接层）；
  // 走本表是因为 parseArgs 已贴行数/复杂度基线，单个参数面统一收编。
  ['--sqlmap-args', 'sqlmapArgs'],
]);

/**
 * 可选值旗标取值：--sqlmap-args 必须原样消费下一个 token（值本身通常以 -- 开头，
 * 如 "--dbs --tables"），不能走「下一个以 -- 开头就当布尔」的 peekValue 语义；
 * 其余旗标保持原语义。缺值落 true，由 buildSqlmapInput / buildConfig 硬拒。
 */
function readOptionalValue(flag, next, peekValue) {
  if (flag === '--sqlmap-args') return next() ?? true;
  return peekValue() ?? true;
}

/**
 * [D240] 旗标族统一入口：通道总开关（D87）+ 原始流量落盘（D240）。
 * 为什么合成一个函数而不是在 parseArgs 里写 `a || b`：**`||` 在复杂度门禁里也算一个分支**，
 * 并列两个族会让 parseArgs 的圈复杂度 +1（基线是棘轮，只许持平或变浅）。
 * @param {string} a 当前 token
 * @param {any} args 累积结果
 * @param {() => string} next 取下一个参数
 * @returns {boolean} 是否已被消费
 */
function applyFlagFamily(a, args, next) {
  if (applyChannelFlag(a, args)) return true;
  if (parseTrafficArg(a, args, next)) return true;
  return parseMiscArg(a, args, next);
}

/**
 * [D241 对标 sqlmap --sql-file] 长尾小旗标族：从文件读 SQL 再执行。
 * 与 `--sql-shell` 的差别只在来源（文件 vs 命令行串），执行路径完全复用。
 * @param {string} a 当前参数
 * @param {any} args 累积结果
 * @param {() => string} next 取下一个参数
 * @returns {boolean} 是否已消费该参数
 */
function parseMiscArg(a, args, next) {
  if (a === '--sql-file') { args.sqlFile = next(); return true; }
  // [D242 对标 sqlmap --check-internet] 开扫前本机联网自检（区分「本机断网」与「目标不可达」）
  if (a === '--check-internet') { args.checkInternet = true; return true; }
  // [D243 对标 sqlmap --no-truncate] 导出时长字段不截断（取证：长 payload / 长响应）
  if (a === '--no-truncate') { args.noTruncate = true; return true; }
  // [D245 对标 sqlmap --dump-file] 拖库独立产物的落盘路径（绝对路径或 --out 内相对名）
  if (a === '--dump-file') { args.dumpFile = next(); return true; }
  // [D245 对标 sqlmap --csv-del] CSV 导出分隔符（默认逗号；Excel 本地化场景常用分号/制表符）
  if (a === '--csv-del') { args.csvDelimiter = next(); return true; }
  // [DATADIR 2026-11-05] 台账目录显式指定（优先级高于 SQLI_LEDGER_DIR 与形态默认值）。
  // 两种写法都收：`--data-dir <path>` 与 `--data-dir=<path>`；相对路径在 cli.js 里按 cwd 解析。
  if (a === '--data-dir') { args.dataDir = next(); return true; }
  if (a.startsWith('--data-dir=')) { args.dataDir = a.slice(11); return true; }
  return false;
}

/**
 * [D240 对标 sqlmap -t/--traffic-file] 解析「原始流量落盘」两旗标。
 * 抽成独立函数的原因：parseArgs 已贴行数与复杂度基线，直接加两条 `else if` 就超
 * （门禁口径是「先拆，不许抬基线」）。本函数对不匹配的参数只做两次字符串比较。
 * @param {string} a 当前参数
 * @param {any} args 累积结果
 * @param {() => string} next 取下一个参数
 * @returns {boolean} 是否已消费该参数
 */
function parseTrafficArg(a, args, next) {
  if (a === '-t' || a === '--traffic-file') { args.trafficFile = next(); return true; }
  if (a === '--traffic-max-body') { args.trafficMaxBody = Number(next()); return true; }
  return false;
}

// ============================================================================
// [D281 2026-11-09 复杂度债 B3] parseArgs 主链族拆分（12 族，本仓既有模式：
// 同 applyChannelFlag / parseTrafficArg / parseMiscArg）。
//
// 拆分依据（两条，都不是为了好看）：
//   ① parseArgs 存量 212 圈 / 223 行是复杂度基线里最深的一格 —— 棘轮只许持平或变浅，
//      此前每加一个旗标都要靠「三键合一行」这种手段保基线（D93 实测）；
//   ② readme-flag-coverage ⑰ 的真源扫描只认 `a === '--xxx'` / `case '--xxx':` 字面量
//      形态（正则钉死）—— **表驱动会全量失踪**，所以族内分支必须逐字保留字面量比较。
//
// 行为等价依据：全链 token 唯一（D21 曾实测出 --random-agent 重复分支且第二支永不执行，
// 已删）⇒ 族间求值顺序无关；唯一顺序敏感点是 unknown 尾巴必须最后 —— 照旧留在链尾。
// A/B：拆分前后各跑一次黄金快照（66 向量 × 默认对象全量 112 键）逐字节比对一致；
// 判牙：族函数注释掉 ⇒ 对应旗标落 unknownFlags ⇒ actionYaml.wiring / golden 双红。
//
// ⚠️ [D281 收口 2026-11-09 · 按 §3.5 停用上述自述] 上面两行是拆分当时的口头结论，
//    仓库内并无 golden 快照产物（glob **/*golden* 命中 0），「66 向量 × 112 键」
//    与「golden 双红」均不可复现 ⇒ 停用，不得再对外引用；原文保留不删 = 留教训。
//    本批重新取证（可复现）：HEAD 单链版与族拆分版 parseArgs 对 215 个长旗标 ×
//    436 条向量（逐旗标带值/裸旗标 + 组合/短名/equals/preset/空向量）逐字节
//    JSON 比对 diff=0；族函数漏接由常驻判据
//    server/tests/cli.parseArgsFamily.wiring.test.js 钉住（注入复验：摘掉一个族调用
//    ⇒ 该族 10 个旗标当场落 unknownFlags 报红）；重复旗标由 D21 判据钉住。
// ============================================================================

/** 攻击操作与利用面（对标 sqlmap --os-cmd/--sql-shell/--file-*；需 EXPLOIT_ENABLED=1） */
function applyAttackAndTargetArgs(a, args, next) {
  if (a === '--os-cmd') { args.osCmd = next(); return true; }
  if (a === '--file-read') { args.fileRead = next(); return true; }
  if (a === '--file-write') { args.fileWrite = next(); return true; }
  if (a === '--file-dest') { args.fileDest = next(); return true; }
  if (a === '--udf-hex') { args.udfHex = next(); return true; }
  if (a === '--udf-install') { args.udfInstall = true; return true; }
  // —— 强制 DBMS / 二阶触发页 / 授权声明 ——
  if (a === '--dbms') { args.dbms = next(); return true; }
  if (a === '--second-order') { args.secondOrderUrl = next(); return true; }
  // [D42 2026-10-11 对标 sqlmap --second-req] 二阶触发页整请求文件（-r 同源解析器）：
  // 触发页需要 POST + 头 + CSRF 时 --second-order <url> 表达不了，这里吃完整抓包。
  if (a === '--second-req') { args.secondReq = next(); return true; }
  if (a === '--authorized') { args.authorized = true; return true; }
  return false;
}

/** 目标与载荷通道：URL/Direct/模板/驱动/批处理/方法体/XML 通道（子族见下） */
function applyTransportArgs(a, args, next) {
  if (applyOpenApiArgs(a, args, next)) return true;
  if (applyTransportBaseArgs(a, args, next)) return true;
  return applyChannelHeadersArgs(a, args, next);
}
function applyOpenApiArgs(a, args, next) {
  // [D428 对标 sqlmap 1.10.12] OpenAPI 目标生成：文件/URL 均可，base 与 tags 穿透解析器
  if (a === '--openapi') { args.openapi = next(); return true; }
  if (a === '--openapi-base') { args.openapiBase = next(); return true; }
  if (a === '--openapi-tags') { args.openapiTags = next(); return true; }
  return false;
}
function applyTransportBaseArgs(a, args, next) {
  if (a === '-u' || a === '--url') { args.url = next(); return true; }
  // [D411] 引擎选择：默认内置引擎；sqlmap 走 SqlmapBridge（单目标；CLI/MCP 与 GUI 同源）
  if (a === '--engine') { args.engine = next(); return true; }
  if (a === '-d' || a === '--direct') { args.direct = next(); return true; }
  if (a === '--sql-template') { args.sqlTemplate = next(); return true; }
  if (a === '--driver') { args.driverType = next(); return true; }
  if (a === '-m' || a === '--batch') { args.batch = next(); return true; }
  if (a === '--method') { args.method = next(); return true; }
  if (a === '--body') { args.body = next(); return true; }
  // [2026-10-01] XML / SOAP body 通道（对标 ghauri XML·SOAP）。--body 走 JSON 解析，
  // XML 不是合法 JSON ⇒ 必须独立入口；--xml-body-file 便于多行 XML/SOAP 信封。
  if (a === '--xml-body') { args.xmlBody = next(); return true; }
  if (a === '--xml-body-file') { args.xmlBodyFile = next(); return true; }
  // [D422] GraphQL 裸查询 body（application/graphql 原文）：与 --xml-body 同因，--body 是 JSON 解析。
  if (a === '--graphql-body') { args.graphqlBody = next(); return true; }
  return false;
}
function applyChannelHeadersArgs(a, args, next) {
  if (a === '--cookie') { args.cookie = next(); return true; }
  if (a === '--header' || a === '--headers') { args.headers = next(); return true; }
  if (a === '--technique') { args.technique = next(); return true; }
  return false;
}

/** 检测调参（子族：失效值/level/risk 与 注入点扩展/登录编排） */
function applyTuningArgs(a, args, next) {
  if (applyInvalidLevelArgs(a, args, next)) return true;
  return applyInjectionPointArgs(a, args, next);
}
function applyInvalidLevelArgs(a, args, next) {
  // [P0 2026-09-09 实战批次] 失效值替换 + 已知注入点直通（对标 sqlmap --invalid-*）
  if (a === '--invalid-bignum') { args.invalidBignum = true; return true; }
  if (a === '--invalid-logical') { args.invalidLogical = true; return true; }
  if (a === '--invalid-string') { args.invalidString = true; return true; }
  if (a === '--known-point') { args.knownPoint = next(); return true; }
  if (a === '--level') { args.level = Number(next()) || null; return true; }
  if (a === '--risk') { args.risk = Number(next()) || null; return true; }
  if (a === '--test-filter') { args.testFilter = next(); return true; }
  if (a === '--test-skip') { args.testSkip = next(); return true; }
  return false;
}
function applyInjectionPointArgs(a, args, next) {
  // —— 注入点扩展开关（本期新增，默认关闭，零回归）——（[D93] 曾三键合一行保基线）
  if (a === '--test-headers') { args.testHeaders = true; return true; }
  if (a === '--test-path') { args.testPath = true; return true; }
  if (a === '--test-param-names') { args.testParamNames = true; return true; }
  // [2026-10-02 竞品吸收] --param-mine：参数挖掘总开关（对标 Arjun 参数发现，默认关闭零回归）
  if (a === '--param-mine') { args.paramMine = true; return true; }
  // [2026-10-02 实战 P1-4] --crawl-browser：headless 浏览器爬取（SPA 目标 XHR 接口发现）
  if (a === '--crawl-browser') { args.crawlBrowser = true; return true; }
  // [批次14 实战 P1-6] 登录编排：--login-url（凭据复用 --auth user:pass）
  if (a === '--login-url') { args.loginUrl = next(); return true; }
  if (a === '--login-user-field') { args.loginUserField = next(); return true; }
  if (a === '--login-pass-field') { args.loginPassField = next(); return true; }
  return false;
}

/** 风险评估与 WAF 面（子族：--advise 确认链 与 字典/tamper/代理） */
function applyAdvisoryAndWafArgs(a, args, next) {
  if (applyAdvisoryArgs(a, args, next)) return true;
  return applyWafDictArgs(a, args, next);
}
function applyAdvisoryArgs(a, args, next) {
  // —— 扫描前风险评估（--advise）：只打印建议，不执行；配 --yes 才继续扫描 ——
  if (a === '--advise') { args.advise = true; return true; }
  if (a === '--yes') { args.yes = true; return true; }
  // 极高危专用：`--yes` 不够，必须再加本开关（防把「我看过建议」当成「我接受后果」）
  if (a === '--confirm-extreme') { args.confirmExtreme = true; return true; }
  if (a === '--use-registry') { args.useRegistry = true; return true; }
  if (a === '--dump') { args.dump = true; return true; }
  // [对标 sqlmap --dump-all] 全库拖库（枚举所有库 → 逐库逐表拖）
  if (a === '--dump-all') { args.dumpAll = true; return true; }
  // [D300] 盲注 opt-in 拖库：boolean/time 命中后逐字节提 current_user()/database()/version()
  //   标量（单值上百请求，默认关，显式开启才对目标施压）。二阶命中自动拖库不受此开关约束。
  if (a === '--blind-dump') { args.blindDump = true; return true; }
  // [对标 sqlmap --identify-waf] 主动识别 WAF 厂商并给出推荐 tamper 链（不触发注入检测）
  if (a === '--identify-waf') { args.identifyWaf = true; return true; }
  // [D44 2026-10-11] --active-waf-probe：扫描期主动 WAF 探测（此前只有 REST 与 --identify-waf
  // 能触发，CLI 侧不可达 —— configReachability 同族的「能力在、入口不在」）。
  if (a === '--active-waf-probe') { args.activeWafProbe = true; return true; }
  return false;
}
function applyWafDictArgs(a, args, next) {
  // [对标 sqlmap --common-tables / --common-columns] 字典爆破表名/列名
  //   （information_schema 被 WAF 拦 / 权限不足 / 非 MySQL 时的唯一出路）
  if (a === '--common-tables') { args.commonTables = '1'; return true; }
  if (a === '--common-columns') { args.commonColumns = '1'; return true; }
  // [对标 sqlmap --random-agent] 每次请求从 UA 池随机取（含桌面 + 移动端）
  if (a === '--random-agent') { args.randomAgent = true; return true; }
  // [对标 sqlmap --where] 拖库条件过滤（仅 --dump / --dump-all 生效）
  if (a === '--where') { args.where = next(); return true; }
  // [对标 sqlmap --param-del] 自定义参数分隔符（默认 &，用于 a=1;b=2 这类非标准站点）
  if (a === '--param-del') { args.paramDel = next(); return true; }
  if (a === '--tamper') { args.tamper = next(); return true; }
  // [D24 2026-10-09 扩展生态] 追加自定义检测条目（JSON 文件，与 registry.json 同 schema）。
  // 只追加不覆盖；加载/校验失败一律硬失败（不静默忽略，否则用户以为自定义生效了）。
  if (a === '--payload-file') { args.payloadFile = next(); return true; }
  if (a === '--proxy') { args.proxy = next(); return true; }
  return false;
}

const AUTHZ_BOOLEAN_FLAGS = {
  '--no-validation-skip': 'noValidationSkip',
  '--confirm-destructive': 'confirmDestructive',
  '--allow-inconclusive': 'allowInconclusive',
  '--no-production-mode': 'noProductionMode',
  '--allow-second-order-writes': 'allowSecondOrderWrites',
  '--no-xp-auto-enable': 'noXpAutoEnable',
};

/** 授权范围 / 传输安全 / 脚本变换 / Bearer 续期 / 生产护栏开关 */
function applyScopeAuthzArgs(a, args, next) {
  if (a === '--scope') { args.scope = next(); return true; }
  if (a === '--insecure') { args.insecureTls = true; return true; }
  if (a === '--cert') { args.clientCert = next(); return true; } // mTLS 客户端证书 PEM（sqlmap --cert 语义）
  // [D32 实战 P0-1] 自定义请求变换脚本（签名/加密接口）；须位于 REQUEST_SCRIPT_DIR 内
  if (a === '--request-script') { args.requestScript = next(); return true; }
  // [D52] 自定义响应解密脚本（加密/编码响应体）；须位于 RESPONSE_SCRIPT_DIR 内。
  // 与 --request-script 对偶：那个治「发不出合法请求」，这个治「读不懂合法响应」。
  if (a === '--postprocess') { args.postprocess = next(); return true; }
  // [D53] 时间提取基线漂移重采样间隔（个探针，0=关闭跟踪）：健康提取靠判假探针的
  // 免费 RTT 样本连续跟踪，连续 N 个探针没拿到干净样本时才补发一次基线请求。
  if (a === '--time-baseline-every') { args.timeBaselineEvery = next(); return true; }
  // [D36 实战 P0-2] Bearer/Token 自动续期（--refresh-url 为主开关，另两个是可选形状）
  if (a === '--refresh-url') { args.refreshUrl = next(); return true; }
  if (a === '--refresh-token') { args.refreshToken = next(); return true; }
  if (a === '--refresh-field') { args.refreshField = next(); return true; }
  // [D380 对标 sqlmap --unstable] 弱网档：默认重试/超时/sleep 翻倍（仅影响未显式指定的键）
  if (a === '--unstable') { args.unstable = true; return true; }
  // [2026-12-24] 提速档：只压布尔确认的重复采样（booleanSamples 3→2、baselineSamples 5→3、
  // boolStableDiffSamples 3→2），不动判据与阈值；与 --unstable 互斥（一个减采样、一个加）。
  if (a === '--fast') { args.fast = true; return true; }
  const booleanFlag = AUTHZ_BOOLEAN_FLAGS[a];
  if (booleanFlag) { args[booleanFlag] = true; return true; }
  return false;
}

/**
 * [D423] --rate 数值解析：**显式 0 = 不限速**（与 REST `ratePerSec:0`、`--req-rate 0`、
 * 引擎 TokenBucket「<=0 不限速」同义；help/verify 的 COMMON_CLI_ARGS 都按 0=不限速用）。
 * 旧实现 `Number(next()) || 默认值` 把 0 当 falsy 回落成 10 req/s —— 同一专属靶场对比
 * sqlmap（无隐式限速，2.3s/靶点）时我方 10-16s 的真因就是它，不是引擎慢。
 * 非法/缺值/负数仍回落默认值（不把 NaN 或负速率传进配置）。上限对齐 TokenBucket 10000。
 * @param {string|undefined} raw 旗标后的原始实参
 * @returns {number}
 */
function parseRateLimit(raw) {
  if (raw === undefined || raw === null || raw === '') return SHARED_SCAN_DEFAULTS.ratePerSec;
  const n = Number(raw);
  if (!Number.isFinite(n) || n < 0) return SHARED_SCAN_DEFAULTS.ratePerSec;
  return Math.min(n, 10000);
}

/** 认证与性能格式（子族：--auth/速率·格式 与 网络·性能·协议层/--help） */
function applyPerfFormatArgs(a, args, next) {
  if (applyAuthFormatArgs(a, args, next)) return true;
  return applyNetPerfArgs(a, args, next);
}
function applyAuthFormatArgs(a, args, next) {
  if (a === '--auth') { args.auth = next(); return true; }
  if (a === '--auth-type') { args.authType = next(); return true; }
  if (a === '--rate' || a === '--ratePerSec') { args.ratePerSec = parseRateLimit(next()); return true; }
  if (a === '--threads' || a === '--concurrency-det') { args.concurrencyDet = Number(next()) || SHARED_SCAN_DEFAULTS.concurrency; return true; }
  if (a === '--format' || a === '-f') { args.format = next(); return true; }
  if (a === '--out' || a === '-o') { args.out = next(); return true; }
  return false;
}
function applyNetPerfArgs(a, args, next) {
  if (a === '--timeout') { args.timeoutMs = Number(next()) || 0; return true; }
  // [D41 2026-10-11] --retries / --http-timeout：单请求层的重试次数与超时（config.retry / config.timeoutMs，
  //   引擎与 REST 白名单早已消费这两键，此前只有 REST 能配 —— CLI 侧一直缺入口）。
  //   命名刻意避开既有 --timeout（那是整场扫描的轮询上限，cli.js:293 消费）。
  if (a === '--retries') { args.retries = Number(next()); return true; }
  if (a === '--http-timeout') { args.httpTimeoutMs = Number(next()); return true; }
  if (a === '--concurrency' || a === '-c') { args.concurrency = Number(next()) || 1; return true; }
  // —— HTTP 协议层（对标 sqlmap --force-ssl / --ignore-redirects / --hpp）——
  if (a === '--force-ssl') { args.forceSsl = true; return true; }
  if (a === '--ignore-redirects') { args.ignoreRedirects = true; return true; }
  if (a === '--hpp') { args.hpp = true; return true; }
  if (a === '--parse-errors') { args.parseErrors = true; return true; }
  if (a === '-h' || a === '--help') { args.help = true; return true; }
  return false;
}

/** 枚举主族（子族：枚举模式开关 与 目标选择 -D/-T/-C） */
function applyEnumArgs(a, args, next) {
  if (applyEnumModeArgs(a, args, next)) return true;
  return applyEnumTargetArgs(a, args, next);
}
function applyEnumModeArgs(a, args, next) {
  // —— 枚举模式（对标 sqlmap --dbs/--tables/--columns/--dump/-D/-T/-C/...）——
  if (a === '--dbs') { args.dbs = true; return true; }
  if (a === '--tables') { args.tables = true; return true; }
  if (a === '--columns') { args.columns = true; return true; }
  // [D46 对标 sqlmap] 运维侦察枚举 + 过滤
  if (a === '-b' || a === '--banner') { args.banner = true; return true; }
  if (a === '--statements') { args.statements = true; return true; }
  if (a === '--procs') { args.procs = true; return true; }
  if (a === '-U' || a === '--user') { args.user = next(); return true; }
  if (a === '--exclude') { args.exclude = next(); return true; }
  return false;
}
function applyEnumTargetArgs(a, args, next) {
  if (a === '-D' || a === '--db') { args.db = next(); return true; }
  if (a === '-T' || a === '--table') { args.table = next(); return true; }
  if (a === '-C' || a === '--columns-list') { args.columnsList = next(); return true; }
  if (a === '--current-db') { args.currentDb = true; return true; }
  if (a === '--current-user') { args.currentUser = true; return true; }
  return false;
}

/** 枚举扩展与过滤：用户口令主机 / 权限角色 / 系统库排除 / 代理旁路 / --search / --smart */
function applyEnumMoreArgs(a, args, next) {
  if (a === '--users') { args.users = true; return true; }
  if (a === '--passwords') { args.passwords = true; return true; }
  if (a === '--hostname') { args.hostname = true; return true; }
  if (a === '--is-dba') { args.isDba = true; return true; }
  if (a === '--schema') { args.schema = true; return true; }
  if (a === '--privileges') { args.privileges = true; return true; }
  if (a === '--roles') { args.roles = true; return true; }
  if (a === '--count') { args.count = true; return true; }
  if (a === '--exclude-sysdbs') { args.excludeSysdbs = true; return true; }
  if (a === '--no-exclude-sysdbs') { args.excludeSysdbs = false; return true; }
  if (a === '--proxy-bypass-local') { args.proxyBypassLocal = true; return true; }
  if (a === '--no-proxy-bypass-local') { args.proxyBypassLocal = false; return true; }
  if (a === '--search') { args.search = next(); return true; }
  if (a === '--smart') { args.smart = true; return true; }
  return false;
}

/** 高级检测参数（对标 sqlmap 页面匹配/注入上下文） */
function applyMatchArgs(a, args, next) {
  if (a === '--prefix') { args.prefix = next(); return true; }
  if (a === '--suffix') { args.suffix = next(); return true; }
  if (a === '--string') { args.string = next(); return true; }
  if (a === '--not-string') { args.notString = next(); return true; }
  if (a === '--code') { args.code = Number(next()) || null; return true; }
  if (a === '--text-only') { args.textOnly = true; return true; }
  if (a === '--titles') { args.titles = true; return true; }
  if (a === '--regexp') { args.regexp = next(); return true; }
  return false;
}

/** 爬虫/表单/会话/配置档案（对标 sqlmap --forms/--crawl/--session-file/-c/--save） */
function applyCrawlSessionArgs(a, args, next) {
  // —— 爬虫/表单/会话/延迟等高级参数（对标 sqlmap）——
  if (a === '--forms') { args.forms = true; return true; }
  if (a === '--crawl') { args.crawl = Number(next()) || 1; return true; }
  if (a === '--session-file') { args.sessionFile = next(); return true; }
  // [D41 2026-10-11 对标 sqlmap -c/--save + ffuf -config] 配置档案：--config 从 JSON 文件预载参数，
  //   CLI 显式传入的开关优先生效；--save-config 把本次实际生效的参数增量写回 JSON（可复扫）。
  if (a === '--config') { args.configFile = next(); return true; }
  if (a === '--save-config') { args.saveConfigFile = next(); return true; }
  if (a === '--time-sec') { args.timeSec = Number(next()) || null; return true; }
  return false;
}

/** 延迟抖动/请求预算（子族）与行范围导出 + 保活探测（对标 sqlmap --delay/--start/--stop/--safe-*） */
function applyDelayRangeArgs(a, args, next) {
  if (applyDelayBudgetArgs(a, args, next)) return true;
  return applyRangeArgs(a, args, next);
}
function applyDelayBudgetArgs(a, args, next) {
  // 注意：--delay 是毫秒级随机抖动（wafEvasion.jitterMs，WAF 规避）；
  // 固定请求间隔（秒）用 --delay-sec（对应 config.delay，对标 sqlmap --delay）。
  if (a === '--delay') { args.delay = Number(next()) || 0; return true; }
  if (a === '--delay-sec') { args.delaySec = Number(next()) || 0; return true; }
  if (a === '--max-requests') { args.maxRequests = Number(next()) || 0; return true; }
  // [D380 对标 sqlmap --abort-code] 命中指定 HTTP 状态码即中止整场（风控/封禁早停）；与 --max-requests 同属停止条件
  if (a === '--abort-code') { args.abortCode = next(); return true; }
  if (a === '--req-rate') { args.reqRate = Number(next()) || 0; return true; }
  if (a === '--predict-output') { args.predictOutput = true; return true; }
  if (a === '--skip-static') { args.skipStatic = true; return true; }
  return false;
}
function applyRangeArgs(a, args, next) {
  // —— 行范围导出 + 保活探测（对标 sqlmap --start/--stop/--safe-url/--safe-freq）——
  if (a === '--start') { args.startRow = Number(next()) || 0; return true; }
  if (a === '--stop') { args.stopRow = Number(next()) || 0; return true; }
  if (a === '--safe-url') { args.safeUrl = next(); return true; }
  if (a === '--safe-freq') { args.safeFreq = Number(next()) || 0; return true; }
  // [D379 对标 sqlmap --safe-post] 保活请求带表单体（POST）
  if (a === '--safe-post') { args.safePost = next(); return true; }
  return false;
}

/** CSRF 会话层与参数选择（对标 sqlmap --csrf-* / -p / --param-exclude / --param-filter） */
function applyCsrfParamArgs(a, args, next) {
  // —— CSRF 会话层（对标 sqlmap --csrf-url/--csrf-token）——
  if (a === '--csrf-url') { args.csrfUrl = next(); return true; }
  if (a === '--csrf-token') { args.csrfTokenName = next(); return true; }
  if (a === '--csrf-method') { args.csrfMethod = String(next()).toUpperCase(); return true; }
  if (a === '--csrf-refresh') { args.csrfRefreshFreq = Number(next()) || 50; return true; }
  // [D379 对标 sqlmap --csrf-data] 取 token 的 POST 附加表单体
  if (a === '--csrf-data') { args.csrfData = next(); return true; }
  // [D423 对标 sqlmap --csrf-retries] 取 token 失败/缺失时的重试次数（0-10，默认 0）
  if (a === '--csrf-retries') { args.csrfRetries = Number(next()) || 0; return true; }
  if (a === '--skip') { args.skipParams = String(next()).split(',').map((s) => s.trim()).filter(Boolean); return true; }
  // [D41 2026-10-11 对标 sqlmap -p] 只测指定参数（逗号分隔；config.js → config.testParameter）
  if (a === '-p' || a === '--test-param') { args.testParam = next(); return true; }
  // [D41 2026-10-11 对标 sqlmap --param-exclude] 按正则排除参数（paramSelection.js 消费）
  if (a === '--param-exclude') { args.paramExclude = next(); return true; }
  // [D41 2026-10-11 对标 sqlmap --param-filter] 按位置筛选（url/body/header/cookie/path 及 GET/POST 别名）
  if (a === '--param-filter') { args.paramFilter = next(); return true; }
  return false;
}

/** 输出杂项与提取复核（对标 sqlmap 四件 + --tor/--mobile + 增强参数） */
function applyOutputMiscArgs(a, args, next) {
  // —— [D42 2026-10-11 对标 sqlmap 四件] ——
  // --ignore-code：忽略指定 HTTP 错误码（不再计入拦截/会话失效/服务器错误判定）
  if (a === '--ignore-code') { args.ignoreCode = next(); return true; }
  // --randomize：每条注入请求随机化指定参数的值（防反爆破/风控锁定）
  if (a === '--randomize') { args.randomize = next(); return true; }
  // --dump-format：拖库数据产物格式（csv/sql/html/json；产物层用，不影响内嵌报告）
  if (a === '--dump-format') { args.dumpFormat = next(); return true; }
  // [D50 2026-10-12] --fetch-using：盲注提取比较算子。`>`/`<` 被 WAF 过滤而 BETWEEN
  // 仍放行的目标上，between 让长度/字节二分继续收敛（cls 类探测早已单方面依赖 BETWEEN
  // 可用）。默认 gt（历史行为）；'in' 不实现（IN 为假时无法定位区间，TODO 已留证）。
  if (a === '--fetch-using') { args.fetchUsing = next(); return true; }
  // --verify / --no-verify：盲注提取复核开关（引擎默认开：每字节等值确认 + 完整值复验）
  if (a === '--verify') { args.extractVerify = true; return true; }
  if (a === '--no-verify') { args.extractVerify = false; return true; }
  // —— 对标 sqlmap 最后两个参数（--tor/--mobile）——
  if (a === '--tor') { args.tor = true; return true; }
  if (a === '--mobile') { args.mobile = true; return true; }
  // —— 对标 sqlmap 增强参数（不改变引擎行为，仅控制采样/编码）——
  // [D21 2026-10-09] `--random-agent` 的解析只在 applyAdvisoryAndWafArgs 那处 —— 本族曾有
  //   重复的一条 `else if (a === '--random-agent') args.randomUA = true;`：同一条 else-if
  //   链里第二个分支**永不执行** ⇒ `args.randomUA` 恒为 undefined ⇒ config.js 里
  //   `if (args.randomUA) config.randomUA = true` 是死代码（顶层 randomUA 在 server/src 内
  //   0 个读取点）。真开关是 `wafEvasion.randomUA`，由 args.randomAgent 驱动。教训保留下：
  //   族拆分后 token 唯一性是行为等价的前提，新旗标先查重复再落族。
  if (a === '--flush-session') { args.flushSession = true; return true; }
  if (a === '--fresh-queries') { args.freshQueries = true; return true; }
  if (a === '--no-cast') { args.noCast = true; return true; }
  if (a === '--hex') { args.hex = true; return true; }
  if (a === '--union-cols') { args.unionCols = next(); return true; }
  if (a === '--union-from') { args.unionFrom = next(); return true; }
  return false;
}

/** 台账保留策略 + 已移除旗标的显式识别（不消费，但绝不能落 unknown —— 警告不能骗人） */
function applyLegacyReservedArgs(a, args, next) {
  // [2026-09-29] 这两个开关由 `cli.js ledger prune` 子命令自己解析（见 cli.js 的 argOf），
  // 本文件不消费。但**必须显式识别**：否则它们落到最后那条 else 里被记成 unknownFlag，
  // 打印「无法识别的参数（不会生效）」—— 而它其实是生效的。那条警告变成在骗人，
  // 比"静默丢弃"更糟（用户会以为没传进去，再去配一遍）。同理：被排到尾部候选之前。
  if (a === '--max' || a.startsWith('--max=') || a === '--days' || a.startsWith('--days=')) { void a; return true; }
  // --no-escape / --union-char：已移除（详见 buildConfig 尾部注释）。
  // 保留显式识别并给出可操作提示，避免用户以为"传了没生效"而反复排查。
  if (a === '--no-escape' || a === '--union-char') {
    const flag = a;
    if (a === '--union-char') next(); // 吃掉它的值，避免被当成 URL
    console.error(
      `[warn] ${flag} 暂不支持（本项目未实现，原 help 标注的"保留接口"已移除）：` +
        '--union-char 涉及 tamper 标记保护链改造，--no-escape 与本项目转义实现不同源。' +
        '参数已被忽略，扫描继续。'
    );
    return true;
  }
  return false;
}

export function parseArgs(argv, preset) {
  /** @type {any} */
  const args = {
    url: null, batch: null, method: 'GET', body: null, cookie: null, headers: null,
    format: 'json', out: null, fixPrompt: null, reproCheck: null, aiReport: null, timeoutMs: 0, concurrency: 1, help: false, pocRedactAuth: true, confirmFormWrites: false,
    technique: null, level: null, risk: null, dump: false, tamper: null, proxy: null, auth: null,
    // —— 授权范围 / 传输安全 / 输入校验跳过（[P0-SEC 2026-09-09] 对应引擎新增三能力）——
    scope: null, insecureTls: false, noValidationSkip: false,
    // [P0-FIX 2026-09-09] 生产护栏开关：高危池投放确认 / 脱离护栏 / 二阶写请求放行
    confirmDestructive: false, noProductionMode: false, allowSecondOrderWrites: false, allowInconclusive: false,
    // [2026-09-24] 不可逆动作拒绝位：MSSQL 自动 sp_configure 开启 xp_cmdshell（实例级永久变更）
    noXpAutoEnable: false,
    // —— HTTP 协议层（对标 sqlmap --force-ssl / --ignore-redirects / --hpp）——
    forceSsl: false, ignoreRedirects: false, hpp: false,
    ratePerSec: SHARED_SCAN_DEFAULTS.ratePerSec, concurrencyDet: SHARED_SCAN_DEFAULTS.concurrency,
    direct: null, sqlTemplate: null, driverType: null,
    // —— 枚举模式（对标 sqlmap）——
    dbs: false, tables: false, columns: false,
    db: null, table: null, columnsList: null,
    currentDb: false, currentUser: false, count: false,
    users: false, passwords: false,
    hostname: false, isDba: false, schema: false, privileges: false, roles: false,
    search: null, // --search <keyword>
    excludeSysdbs: true,
    // [D46 2026-10-11 对标 sqlmap] 运维侦察枚举：-b/--banner · --statements · --procs
    // 与 -U/--user（用户过滤）、--exclude（库排除）
    banner: false, statements: false, procs: false, user: null, exclude: null,
    smart: false,
    requestFile: null, openapi: null, openapiBase: null, openapiTags: null, // 对标 sqlmap -r / --openapi*：从请求文件或 OpenAPI 目标导入
    logFile: null,     // 对标 sqlmap -l：从代理/Burp 日志批量导入请求
    // —— 注入点扩展开关（本期新增，默认关闭，零回归）——
    // --test-headers：把显式传入的请求头（--header / -r 解析的 headerObj）作为注入点
    //   （引擎 TargetParser 早已支持 header/cookie 注入点，此前 CLI 从未填充这些字段，
    //   导致 Cookie / X-Forwarded-For 等真实注入点被完全跳过）。
    // --test-path：把 URL path 末段作为注入点（path 型注入点）。
    // [D93] testParamNames（--test-param-names）：把 query **键名**本身作为注入点（后端
    // `WHERE ${key}=?` / 键名当列名的 ORDER BY 拼接）。默认关：每参数多一个点位（请求量约 +1 倍）。
    // [D103] 同开关覆盖 JSON body 键名（`Object.keys(req.body)[0]` 同型）。
    // [D105] 同开关覆盖 XML body 元素名（算术位移探针；NameChar 不承载布尔载荷）。
    testHeaders: false, testPath: false, testParamNames: false,
    // [D41 2026-10-11 对标 sqlmap -p/--param-exclude/--param-filter] 注入点筛选三件套
    testParam: null, paramExclude: null, paramFilter: null,
    // [2026-10-02 竞品吸收] --param-mine：参数挖掘总开关（默认关闭零回归）
    paramMine: false,
    // [2026-10-02 实战 P1-4] --crawl-browser：headless 浏览器爬取（默认关闭零回归）
    crawlBrowser: false,
    // [批次14 实战 P1-6] 登录编排：登录页 URL（默认 null 关闭；凭据复用 --auth）
    loginUrl: null, loginUserField: null, loginPassField: null,
    checkTor: false, checkInternet: false,   // 对标 sqlmap --check-tor / --check-internet
    // —— 攻击操作（对标 sqlmap --os-cmd/--sql-shell/--file-read/--file-write；需 EXPLOIT_ENABLED=1）——
    osCmd: null, sqlShell: null, sqlFile: null, fileRead: null, fileWrite: null, fileDest: null,
    // —— 强制 DBMS / 二阶触发页 / 授权声明 ——
    dbms: null, secondOrderUrl: null, authorized: false,
    // [D42 2026-10-11 对标 sqlmap] --second-req：二阶触发页从抓包请求文件导入（整请求形态）
    secondReq: null,
    // [D42 2026-10-11 对标 sqlmap] --ignore-code / --randomize / --dump-format / --verify
    // [D240 2026-11-04 对标 sqlmap -t] 同组：原始 HTTP 流量落盘（trafficFile / trafficMaxBody）
    ignoreCode: null, abortCode: null, randomize: null, dumpFormat: null, dumpFile: null, extractVerify: null, trafficFile: null, trafficMaxBody: null,
    // [D50 2026-10-12] --fetch-using：盲注提取比较算子（gt|between，默认 gt）
    dumpAll: false, identifyWaf: false, commonTables: null, commonColumns: null, fetchUsing: null, noTruncate: false, csvDelimiter: null,
    randomAgent: false, where: null, paramDel: null, blindDump: false,
    // [2026-10-12 优化空间勘查 §A2] NoSQL / OOB 两个**默认关的整通道**开关。
    // 缺口实录：这两个通道引擎早有（ScanManager._runNoSql / oobReceiver），UI（constants.ts
    // 「带外注入(OOB)」分组）与 REST（KNOWN_CFG_KEYS）都可达，唯独 CLI 一无旗标、二不在
    // configFile 登记表 ⇒ --config 档案也会被未知键硬拒 ⇒ CLI/脚本用户**完全开不了**。
    // 布尔 = 只开总开关；子键（oob.callbackHost/dnsPort、noSql.kinds/concurrency）
    // 走 --config 档案整组透传（见 buildConfig 的 patchGroup 分支）。
    // [D197 2026-10-30 对标 sqlmap] HTTP 出口形态（引擎已实现，见 applyChannelFlag 注释）：
    // --no-keep-alive / --drop-set-cookie —— 并入上一行以保住 parseArgs 的行数基线
    noSql: false, ldap: false, xpath: false, oob: false, disableKeepAlive: false, dropSetCookie: false,
    // 内部：从请求文件解析出的 header 对象（buildAuth 直接使用）
    headerObj: null,
    // 无法识别的开关收集在此（不再静默忽略）：告警见循环末尾，硬拒见 unknownFlagError()
    unknownFlags: [],
  };
  // [D41 2026-10-11] --config 配置档案预载（对标 sqlmap -c + ffuf -config）：
  // 档案键作为底、内置默认之上、argv 之下 —— 循环里任何显式传入的开关都会覆盖档案值。
  // preset 来自 configFile.loadConfigFile（内部键已剔除、未知键已在上游硬拒），不再校验。
  if (preset && typeof preset === 'object') Object.assign(args, preset);
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const next = () => argv[++i];
    // peekValue：可选值参数——下一参数存在且不以 -- 开头时取值，否则返回 null（布尔开关语义）
    const peekValue = () => {
      const v = argv[i + 1];
      return v != null && !v.startsWith('--') ? argv[++i] : null;
    };
    // [FIX 2026-11-03] 这三条与下面的 else-if 链被 const optionalKey 断开：值虽已被消费，
    // 同一个 token 仍会再落进下面那条链的尾部被记成 unknownFlags ⇒ `-r` 恒被硬拒
    // （e2e/detect-surface-lab 的 8 个 -r 用例全部 exit 2 实测证实）。补 continue 即止。
    if (a === '-r' || a === '--request-file') { args.requestFile = next(); continue; }
    else if (a === '-l' || a === '--log-file') { args.logFile = next(); continue; }
    else if (a === '--check-tor') { args.checkTor = true; continue; }
    // —— 攻击操作（对标 sqlmap --os-cmd/--sql-shell/--file-read/--file-write）——
    // --sql-shell / --os-shell / --fix-prompt：带值=单次执行；不带值=交互式 REPL / 布尔语义
    //（对标 sqlmap 同名参数）。三者共用一张表，避免给 if 链再添分支（复杂度门禁盯 parseArgs）。
    const optionalKey = OPTIONAL_VALUE_FLAGS.get(a);
    if (optionalKey) args[optionalKey] = readOptionalValue(a, next, peekValue);
    // [D281 族拆分] 以下 13 族按既有族模式收编主链（依据与 A/B 见 applyAttackAndTargetArgs
    // 头注）；token 全链唯一 ⇒ 族间求值顺序无关；unknown 尾巴仍必须最后。
    else if (applyAttackAndTargetArgs(a, args, next)) { /* 攻击/利用/DBMS/二阶 */ }
    else if (applyTransportArgs(a, args, next)) { /* url/direct/批量/方法体/xml/cookie 头/technique */ }
    // [2026-10-12 §A2] NoSQL / OOB 默认关通道总开关（子键走 --config 档案，见 help）。
    // 与 --no-cast 同族命名（noSql → --no-sql）；oob 与 --technique oob 正交：
    // technique 只决定"测不测"，oob.enabled 决定"起不起接收端"（defaults.js:292-293 明写
    // 「即使 techniques 含 oob，也需此处开启接收端才启动」）——这正是此前 CLI 不可达的那半。
    // [D240 对标 sqlmap -t] 原始流量落盘（-t/--traffic-file、--traffic-max-body）走同一入口：
    // parseArgs 的复杂度基线是棘轮，`||` 也算一个分支，所以两个族收进一个函数而不是并列。
    else if (applyFlagFamily(a, args, next)) { /* --no-sql/--oob（D87）+ traffic（D240） */ }
    else if (applyTuningArgs(a, args, next)) { /* invalid 系列 / level / risk / test 系列 / param-mine / crawl-browser / login-* */ }
    else if (applyAdvisoryAndWafArgs(a, args, next)) { /* advise/yes/dump/waf/字典/tamper/proxy */ }
    else if (applyScopeAuthzArgs(a, args, next)) { /* scope/insecure/脚本变换/refresh/护栏 */ }
    else if (applyPerfFormatArgs(a, args, next)) { /* auth/速率并发超时/format·out/http 协议/help */ }
    else if (applyEnumArgs(a, args, next)) { /* dbs/tables/columns/-b/-U/--exclude/-D/-T/-C */ }
    else if (applyEnumMoreArgs(a, args, next)) { /* users/passwords/schema/权限/排除/搜索/smart */ }
    else if (applyMatchArgs(a, args, next)) { /* prefix/suffix/string/code/titles/regexp */ }
    else if (applyCrawlSessionArgs(a, args, next)) { /* forms/crawl/session/config/time-sec */ }
    else if (applyDelayRangeArgs(a, args, next)) { /* delay/max-requests/predict/skip-static/start-stop */ }
    else if (applyCsrfParamArgs(a, args, next)) { /* csrf 系列 / skip / -p / param-exclude / param-filter */ }
    else if (applyOutputMiscArgs(a, args, next)) { /* ignore-code/randomize/dump-format/fetch-using/verify/tor/mobile */ }
    else if (applyLegacyReservedArgs(a, args, next)) { /* --max/--days void + --no-escape/--union-char 提示 */ }
    // [UNKNOWN-FLAG 2026-09-25] 这条必须接在同一条 if/else 链的**尾巴**上。
    //   原先这里是空的 else（拼错的开关被**静默丢弃**），而我第一版把它写成了链外的独立
    //   语句 —— 结果每个 token 都被记成未识别（`-u` 也中招），当场被自己的测试打回：
    //   "不该有未识别开关：-d,--driver,--scope,--sql-template,--tech,--risk"。
    //   本文件对 --no-escape / --union-char 已写了「保留显式识别并给出可操作提示，避免用户
    //   以为传了没生效而反复排查」—— 那是同一条政策的两个特例，其余上百个开关仍一声不响。
    //   实测代价落在红线上（同一个意图、三种写法、三种结果）：
    //     -d <dsn> --driver mysql  --scope 10.20.0.0/16 ⇒ 越界主机被拒（正确）
    //     -d <dsn> --driver sqlite --scope 10.20.0.0/16 ⇒ 内嵌驱动放行（正确）
    //     -d <dsn> --scope-typo 10.20.0.0/16            ⇒ 红线整个消失，命令还照常跑完
    //   最后一条是**假安全**：退出码 0、看着像设了范围，实际一个约束都没生效。
    else if (a.startsWith('-')) args.unknownFlags.push(a);
  }
  if (args.unknownFlags.length) {
    console.error("[cli] 无法识别的参数（不会生效）：" + args.unknownFlags.join(" "));
  }
  return args;
}

/**
 * 入口层的硬拒判据：有未识别开关时返回错误文案（由调用方打印并以非零退出）。
 * 为什么不在 parseArgs 里直接 exit：它被单测与 one-click 复用，"要不要终止" 属于入口决定。
 */
export function unknownFlagError(args) {
  const u = (args && args.unknownFlags) || [];
  if (!u.length) return null;
  return (
    '无法识别的参数：' + u.join(' ') + '\n' +
    '  这些开关不会生效，本次启动已拒绝 —— 宁可少跑一次，也不让「以为设了」变成实际没设。\n' +
    '  用 --help 核对开关名（例如 --driver 而不是 --driver-type；--scope 而不是 --scopes）。'
  );
}


export function readUrlList(filePath) {
  if (!existsSync(filePath)) { console.error(`文件不存在: ${filePath}`); process.exit(1); }
  const content = readFileSync(filePath, 'utf-8');
  return content.split(/\r?\n/).map(l => l.trim()).filter(l => l && !l.startsWith('#'));
}

// 对标 sqlmap -l：从代理/Burp 日志文件批量提取请求。
// 支持两种常见格式（无法识别时整文件按单请求文本尝试）：
//   ① 纯文本多请求：连续的多段 "METHOD URL HTTP/1.1 ..."（Burp 剪贴板 / 代理 txt 日志），
//      请求行可带时间戳/前缀（如 "2026-09-01 12:00:00 GET https://... HTTP/1.1"）
//   ② Burp XML 导出（items 列表，按 <url>/<method> 提取，payload 从 url/body 注入）
// 返回 [{ url, method, headers, body }]，解析失败返回空数组。
export const REQ_LINE_RE = /(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\S+)\s+HTTP\/\d/i;
export function parseLogFile(filePath) {
  if (!existsSync(filePath)) {
    console.error(`日志文件不存在: ${filePath}`);
    return [];
  }
  const text = readFileSync(filePath, 'utf-8');
  // —— Burp XML：优先识别 ——
  // [COLLECTION-2026-09-21] 改走 requestCollectionParser（取 <request> 原始报文解析）。
  // 原实现只按 `<url>/<method>` 提取并硬写 `headers: {}` / `body: null` ⇒ **Cookie、
  // Content-Type、POST body 全丢**：`-l` 扫 Burp 导出时 body 注入点拿不到、需登录的目标
  // 也扫不到。该缺陷此前无测试覆盖（cli.log.test.js 只断言了 url，没断言 headers/body）。
  // 现与 `-r` 共用同一条归一化路径，方法/URL 过滤语义保持不变。
  if (/<items|<item\b|<burp/i.test(text)) {
    return parseRequestCollection(text).requests
      .map((r) => ({
        url: r.url,
        method: r.method,
        headers: r.headers || {},
        body: r.body || null,
      }))
      .filter((r) => /^https?:\/\//i.test(r.url) && ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].includes(r.method));
  }
  // —— 纯文本多请求：按请求行切分，剥时间戳/前缀重建规范请求行 ——
  const lines = text.split(/\r?\n/);
  const segments = [];
  let cur = [];
  let curReqLine = null;
  for (const line of lines) {
    const m = line.match(REQ_LINE_RE);
    if (m) {
      if (curReqLine && cur.length > 0) {
        segments.push([curReqLine, ...cur].join('\n'));
        cur = [];
      }
      curReqLine = `${m[1]} ${m[2]} HTTP/1.1`;
    } else {
      cur.push(line);
    }
  }
  if (curReqLine) segments.push([curReqLine, ...cur].join('\n'));
  const out = [];
  for (const seg of segments) {
    const parsed = parseRequestFile(seg);
    if (parsed && /^https?:\/\//i.test(parsed.url)) {
      out.push({
        url: parsed.url,
        method: parsed.method,
        headers: parsed.headers || {},
        body: parsed.body || null,
      });
    }
  }
  return out;
}

// 对标 sqlmap --check-tor：通过 Tor 本地代理访问检测端点，确认出口为 Tor 节点。
// 返回 true=出口为 Tor（可继续扫描）；false=不可用（调用方应退出）。
export async function checkTor(proxyUrl) {
  const { HttpClient } = await import('../../src/core/httpClient.js');
  const client = new HttpClient();
  try {
    console.error(`[tor] 通过代理 ${proxyUrl} 检测 Tor 出口…`);
    const res = await client.request({
      url: 'https://check.torproject.org/',
      proxy: proxyUrl,
      timeoutMs: 15000,
      retry: 0,
      headers: {},
    });
    const body = String(res?.data ?? '');
    const isTor = /congratulations/i.test(body);
    if (isTor) {
      console.error('[tor] ✓ 出口为 Tor 节点，匿名化生效');
      return true;
    }
    console.error('[tor] ✗ 出口不是 Tor 节点（代理可能未生效或未走 Tor）');
    return false;
  } catch (e) {
    console.error(`[tor] ✗ 无法通过代理访问检测端点：${e?.message || e}`);
    return false;
  } finally {
    try { client.close?.(); } catch { /* ignore */ }
  }
}

// 对标 sqlmap --tamper=path/to/script.py：支持自定义 tamper 文件。
// 本项目插件为 JS 模块（{ name, transform(payload, ctx) }），文件以 .js 结尾且存在时动态加载
// 并注册到 TamperRegistry，返回插件名；非文件值（内置插件名）原样返回。加载失败返回空数组。
export async function resolveTamperPlugins(tamperArg) {
  const parts = String(tamperArg).split(',').map(s => s.trim()).filter(Boolean);
  const out = [];
  for (const p of parts) {
    if (p.endsWith('.js')) {
      if (!existsSync(p)) {
        logger.warn(`[tamper] 自定义插件文件不存在: ${p}，已忽略`);
        continue;
      }
      try {
        const mod = await import(pathToFileURL(path.resolve(p)).href);
        const plugin = mod.default || Object.values(mod)[0];
        if (plugin && typeof plugin.transform === 'function') {
          const name = plugin.name || path.basename(p, '.js');
          tamperRegistry.register({ name, description: plugin.description || `自定义 tamper: ${p}`, transform: plugin.transform });
          out.push(name);
          logger.info(`[tamper] 已加载自定义插件 ${name} ← ${p}`);
        } else {
          logger.warn(`[tamper] 自定义插件 ${p} 缺少 transform 函数，已忽略`);
        }
      } catch (e) {
        logger.warn(`[tamper] 自定义插件加载失败 ${p}: ${e.message}`);
      }
    } else {
      out.push(p);
    }
  }
  return out;
}

// 解析 --header "k:v,k:v" → auth.headers 对象
export function parseHeaders(str) {
  if (!str) return undefined;
  const out = {};
  for (const pair of String(str).split(',')) {
    const idx = pair.indexOf(':');
    if (idx <= 0) continue;
    const k = pair.slice(0, idx).trim();
    const v = pair.slice(idx + 1).trim();
    if (k) out[k] = v;
  }
  return Object.keys(out).length ? out : undefined;
}

// 解析 --auth "user:pass" → auth.basic（--auth-type 决定 scheme）
// 对标 sqlmap --auth-type=Basic|Digest|NTLM|PKI：默认 Basic（既有行为）；
// Digest → 标 type:'digest'（httpClient 走 RFC 7616 挑战-响应）；
// [P0-FIX 2026-10-02] NTLM 解禁：引擎 Type1-3 握手早已完整实现（ntlmAuth.js 自带
// MD4+DES-L、ntlmHandshake.js 按 host 缓存状态，e2e/ntlm-lab 真机验证），
// 此前 CLI 却按「未实现」拒收——报错文本与引擎现状相矛盾（实战分析 P0-1 查实）。
// NTLM 凭据形态对齐 sqlmap --auth-cred：DOMAIN\username:password（domain 可省略），
// 解析结果仍落 auth.basic，buildAuth 会按 --auth-type 挂 type:'ntlm'
// （ntlmHandshake.cred 的约定形态：auth.type==='ntlm' ? auth.basic）。
// PKI/未知 scheme 维持不支持（客户端证书走独立的 --client-cert）。
export function parseAuth(str, type) {
  const t = type ? String(type).toLowerCase() : 'basic';
  if (t !== 'basic' && t !== 'digest' && t !== 'ntlm') {
    return { unsupported: true, type: t };
  }
  if (!str) return undefined;
  let s = str;
  let domain;
  if (t === 'ntlm') {
    const bs = s.indexOf('\\');
    if (bs > 0) {
      domain = s.slice(0, bs);
      s = s.slice(bs + 1);
    }
  }
  const idx = s.indexOf(':');
  const cred = idx < 0
    ? { username: s, password: '' }
    : { username: s.slice(0, idx), password: s.slice(idx + 1) };
  if (t === 'digest') return { digest: cred };
  if (domain) cred.domain = domain;
  return { basic: cred };
}

// 请求 body → JSON 字符串（runSingleScan 用 JSON.parse 消费）
// 支持 JSON 与 form-urlencoded 两种形态；无法转换返回 null
// 注：这里只负责"变成字符串"。嵌套 JSON 走 jsonBody 还是扁平走 bodyParams，
// 由 runSingleScan 的 [JSON-BODY-FIX] 判定——-r 导入的抓包里嵌套 body 很常见，
// 所以这个判定必须留在消费侧，不能在两处各写一份。
export function bodyToJsonString(body) {
  if (!body) return null;
  try { return JSON.stringify(JSON.parse(body)); } catch { /* fallthrough */ }
  if (body.includes('=')) {
    const out = {};
    for (const pair of body.split('&')) {
      const idx = pair.indexOf('=');
      if (idx > 0) {
        const k = decodeURIComponent(pair.slice(0, idx));
        const v = decodeURIComponent(pair.slice(idx + 1));
        if (k) out[k] = v;
      }
    }
    if (Object.keys(out).length) return JSON.stringify(out);
  }
  return null;
}

// [D159 2026-10-25] multipart 抓包 → args.body（文本字段）+ args.fileParts（文件字段）。
//
// 历史：原实现把整个 multipart 目标**降级**成 urlencoded，理由是「引擎不支持发送 multipart」。
// 该理由 2026-09-22 起已不成立（injection.js 的 buildMultipartBody 会按 boundary 重建报文，
// e2e/pentest-lab 的 `/mp` 是端到端证据）。降级的实际后果是：只认 multipart 的上传表单
// 收到 urlencoded ⇒ 415/400 ⇒ 注入值从未进业务逻辑 ⇒ **静默 0 检出**，而 Burp 抓到的上传
// 接口恰好是最常见的一类 multipart 目标。
// 现在：Content-Type 原样保留；文本字段进 bodyParams；文件字段进 fileParts（发送侧按
// `name="x"; filename="…"` 重建，注入值写进 filename）。文件字段**不**进 bodyParams ——
// filename 是文件字段的属性，不是文本字段的内容。
/**
 * @param {any} args
 * @param {any} parsed parseRequestFile / parseRequestCollection 的单条结果
 */
function applyMultipartBody(args, parsed) {
  const allFields = parsed.bodyFields || {};
  const fileNames = new Set((parsed.fileParts || []).map((f) => f.name).filter(Boolean));
  const fields = {};
  for (const [k, v] of Object.entries(allFields)) {
    if (!fileNames.has(k)) fields[k] = v;
  }
  if (Object.keys(fields).length) args.body = JSON.stringify(fields);
  args.fileParts = Array.isArray(parsed.fileParts) ? parsed.fileParts : [];
  const names = args.fileParts.map((f) => f.name).filter(Boolean);
  console.warn(
    `  [i] -r multipart：文本字段 ${Object.keys(fields).join(', ') || '(无)'}`
    + `；文件字段 ${names.join(', ') || '(无)'}（按 multipart 重建，文件字段注入 filename）。`
    + (names.length ? '' : '\n      若本次抓包本就只有文件字段，注入面来自 filename。')
  );
}

// [D159 拆分] body 通道路由：multipart 走真实重建，其余沿用原有的 JSON/urlencoded 启发式。
/**
 * @param {any} args
 * @param {any} parsed
 * @param {string} ctForBody 抓包里声明的 Content-Type
 */
function applyBodyToArgs(args, parsed, ctForBody) {
  // [D422] GraphQL 裸查询 body：整串就是查询原文，不按 JSON/表单拆（-r 抓包装
  // Content-Type: application/graphql 时自动走这里，此前整段 body 被静默丢弃 ⇒ 0 注入点）。
  if (/application\/graphql/i.test(ctForBody) && String(parsed.body || '').trim()) {
    args.graphqlBody = String(parsed.body);
    return;
  }
  if (/multipart\/form-data/i.test(ctForBody)) {
    applyMultipartBody(args, parsed);
    return;
  }
  const bodyJson = bodyToJsonString(parsed.body);
  if (bodyJson) { args.body = bodyJson; return; }
  // [D160 2026-10-25] 声明了 JSON 却解析不出来：必须出声。
  // 旧行为是静默丢弃 body ⇒ 引擎收到 0 个 body 注入点、扫描照常跑完、报告写「未检出」，
  // 与「这个站没洞」完全同形。真实场景：抓包被截断（Burp 只存了 header）、body 是
  // jsonp/前后空格/多段拼接、或 CT 写的是 json 但实际是自定义序列化。
  if (/json/i.test(ctForBody)) {
    const preview = String(parsed.body || '').slice(0, 60).replace(/\s+/g, ' ');
    console.warn(
      `  [!] -r 抓到 Content-Type: ${ctForBody.split(';')[0]}，但 body 不是合法 JSON（前 60 字：${preview || '(空)'}）。`
      + '\n      本次不会生成任何 body 注入点 —— 「未检出」不代表没有注入，请核对抓包 body 是否完整。'
    );
  }
}

// 对标 sqlmap -r：读取请求文件 → 解析 → 覆盖 args 的 url/method/body/headers/cookie
// 返回 null 表示文件读取或解析失败（调用方应退出并报错）
export function applyRequestFile(args) {
  if (!args.requestFile) return args;
  if (!existsSync(args.requestFile)) {
    console.error(`请求文件不存在: ${args.requestFile}`);
    return null;
  }
  // [COLLECTION-2026-09-21] 从「只认单个文本请求」扩到「也认集合格式」：
  // 实战交付的起点常是 Burp 的 XML 导出或浏览器/Charles 的 HAR —— 原先一律抛
  // 「需为 Burp/curl 文本 HTTP 请求格式」，第一步就卡住。现在统一经
  // parseRequestCollection 归一化（内部仍走 parseRequestFile，契约不变）。
  const coll = parseRequestCollection(readFileSync(args.requestFile, 'utf-8'), { baseUrl: args.openapiBase, tags: args.openapiTags });
  if (!coll.requests.length) {
    console.error(`请求文件解析失败: ${args.requestFile}`);
    for (const w of coll.warnings) console.error(`  · ${w}`);
    return null;
  }
  const parsed = coll.requests[0];
  // 集合里多于一条时**必须说出来**：静默取第一条会让人以为整份都测了
  // （本仓教训：静默降级比报错更难查）。
  if (coll.requests.length > 1) {
    console.error(
      `[集合导入] 识别为 ${coll.format}，共 ${coll.requests.length} 个请求；本次只扫描第 1 个：${parsed.label || parsed.url}`
    );
    console.error('           其余请求未扫描；要逐个测请拆分文件后分别用 -r。');
  }
  for (const w of coll.warnings) console.error(`  [提示] ${w}`);
  args.url = parsed.url;
  if (parsed.method === 'HEAD' || parsed.method === 'OPTIONS' || parsed.method === 'TRACE' || parsed.method === 'CONNECT') {
    // MethodType 仅支持 GET/POST/PUT/PATCH/DELETE，越界方法回退 GET
    args.method = 'GET';
  } else {
    args.method = parsed.method;
  }
  const ctKeyForBody = Object.keys(parsed.headers || {}).find((k) => /^content-type$/i.test(k));
  const ctForBody = ctKeyForBody ? String(parsed.headers[ctKeyForBody]) : '';
  applyBodyToArgs(args, parsed, ctForBody);
  // Cookie 头 → args.cookie；其余请求头 → args.headerObj
  const cookieKey = Object.keys(parsed.headers).find(k => k.toLowerCase() === 'cookie');
  if (cookieKey) args.cookie = parsed.headers[cookieKey];
  const other = {};
  for (const [k, v] of Object.entries(parsed.headers)) {
    const kl = k.toLowerCase();
    if (kl === 'cookie' || kl === 'host' || kl === 'content-length') continue; // Host/CL 由引擎按 URL/body 重建
    other[k] = v;
  }
  if (Object.keys(other).length) args.headerObj = other;
  return args;
}

// 合并 --cookie / --header / --auth / --proxy → auth 对象
/**
 * [D198 对标 sqlmap --load-cookies] cookie 文件（Netscape/wget · JSON · Cookie 头文本）
 * → 会话 cookie 串，与显式 `--cookie` 合并。
 *
 * 优先级：**显式 --cookie 优先，文件补齐其余**。理由是与本仓既有纪律一致（cookie jar 的
 * `mergeInto`、D101 的对外披露都是「用户显式优先」）；同名冲突时打一行提示，
 * 而不是静默丢弃文件里的新值（静默正是这类会话类旗标最容易骗人的地方）。
 *
 * 只匹配目标主机（domain 为空则视为通用）：cookie 是凭据，不发给不该给的主机。
 * 没有任何条目匹配时**如实告警**——否则使用者会以为文件加载成功，实际整场在裸跑。
 * @param {any} args CLI 参数
 * @param {string|undefined} explicit 显式 --cookie
 * @returns {string|undefined} 合并后的 Cookie 串
 */
export function applyLoadCookies(args, explicit) {
  if (args.loadCookies == null) return explicit;
  if (args.loadCookies === true) throw new Error('--load-cookies 需要一个 cookie 文件路径（支持 Netscape/wget cookies.txt、JSON 数组、或一段 Cookie 头文本）');
  const file = String(args.loadCookies);
  let parsed;
  try {
    parsed = parseCookieFile(readFileSync(file, 'utf8'));
  } catch (e) {
    // [D205 代 D198 收口] preserve-caught-error：原始异常要挂 cause，否则只剩一句拼好的文案
    throw new Error(`--load-cookies 读取失败（${file}）：${e.message}`, { cause: e });
  }
  const sel = selectCookies(parsed.entries, args.url);
  if (sel.skippedHost > 0 || sel.matched.length === 0) {
    logger.warn(`--load-cookies：${file}（${parsed.format}）共 ${sel.total} 条，匹配目标主机 ${hostOf(args.url) || '(未知)'} ${sel.matched.length} 条（域名不符 ${sel.skippedHost} · 过期 ${sel.skippedExpired} · secure 不适用 ${sel.skippedSecure}）`);
  }
  const fromFile = sel.header;
  if (!fromFile) return explicit;
  const explicitPairs = parseCookieHeader(explicit || '').map((p) => p.name);
  const clash = parseCookieHeader(fromFile).filter((p) => explicitPairs.includes(p.name)).map((p) => p.name);
  if (clash.length) logger.warn(`--load-cookies：${clash.join('、')} 同时来自 --cookie 与文件，按「显式优先」取 --cookie 的值`);
  // [D205 代 D198 收口] explicit 可能为 undefined（没传 --cookie 只给了文件）：
  // mergeCookieStrings 的 primary 类型是 string，运行时也靠 parseCookieHeader 兜底 —— 这里显式给空串
  return mergeCookieStrings(explicit || '', fromFile);
}

export function buildAuth(args) {
  /** @type {any} */ let auth = undefined;
  if (args.cookie) auth = { ...auth, cookie: args.cookie };
  // [D198] --load-cookies：文件条目并入（显式 --cookie 同名优先，见 applyLoadCookies）
  const withFile = applyLoadCookies(args, auth?.cookie);
  if (withFile) auth = { ...auth, cookie: withFile };
  // 请求文件解析出的 header 对象优先（值可能含逗号，避免被 parseHeaders 截断）
  if (args.headerObj) auth = { ...auth, headers: { ...(auth?.headers || {}), ...args.headerObj } };
  else if (args.headers) auth = { ...auth, headers: parseHeaders(args.headers) };
  if (args.auth) {
    const pa = parseAuth(args.auth, args.authType);
    if (pa && pa.unsupported) {
      // [P0-FIX 2026-10-02] NTLM 已解禁（引擎 Type1-3 握手完整，ntlm-lab 真机验证），
      // 不支持面只剩 PKI/未知 scheme —— 客户端证书请走 --client-cert
      throw new Error(`--auth-type=${args.authType} 暂不支持（本引擎支持 Basic/Digest/NTLM；PKI 类客户端证书请用 --client-cert）`);
    }
    auth = { ...auth, ...(pa || {}) };
    if (args.authType && String(args.authType).toLowerCase() !== 'basic') {
      auth.type = String(args.authType).toLowerCase();
    }
  }
  return auth;
}
