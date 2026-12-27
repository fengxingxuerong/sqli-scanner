// ============================================================================
// scanRoutes.js —— 扫描 API 路由
// 功能：
//   sanitizeStart 目标 URL SSRF 校验 + method 白名单 + headerParams/bodyParams/cookieParams 校验
//   ratePerSec clamp + 报告守卫 token 恒时比较 + requireReport 挂在所有 :id 端点
//   /scan/:id/report/export 导出 JSON/HTML/CSV/Markdown
//   直连模式（-d）+ 枚举模式（extractScope）+ AI 报告
// ============================================================================

import { Router } from 'express';
import crypto from 'node:crypto';
import { nanoid } from 'nanoid';
import { ScanManager, TERMINAL_STATUSES } from '../engine/ScanManager.js';
import { ScanWorkerManager } from '../engine/worker/scanWorkerManager.js';
import * as eventBus from '../core/eventBus.js';
import { ErrorCode, AppError } from '../core/errors.js';
import { PAYLOADS, FINGERPRINT } from '../engine/payloads.js';
import { logger } from '../core/logger.js';
// [2026-09-24] 提取/统计层调优旋钮的入口收敛（11 键），见 api/scanConfigTuning.js。
import { warnDroppedConfigKeys } from './scanConfigTuning.js';
// [全方位优化建议 2026-09-30 §1.2] 持有 token 即可无限开新扫描是唯一明显的安全缺口：
// POST /scan/start 挂分钟级配额（并发槽管「同时跑几个」，这里管「每分钟能开几个」）。
// exploit/*（已有 5 req/s 桶）与 /report/ai（已有每 IP 每分钟 3 次内联限速）不在本档叠加。
import { scanStartLimiter } from './rateLimit.js';
import { assertSafeHttpTarget } from '../core/httpClient.js';
// [交付场景] 两次扫描差异对比（纯函数，便于单测；见 tests/scanDiff.test.js）
import { diffReports } from '../engine/scanDiff.js';
// [P0-SEC 2026-09-08] 授权范围（scope）硬约束 + 逐跳登记
// [大文件拆分 2026-09-21] releaseScanScope 随 trackScanTerminal 一并移至 scanGovernance.js
// （本文件的唯一调用点就在那簇里），故此处不再 import。
import { parseScope, assertInScope, registerScanScope } from '../core/scopeGuard.js';
import { parseXmlBody } from '../core/xmlBody.js';
// [D422] GraphQL 裸查询 body（application/graphql 原文）的形态校验
import { looksLikeGraphQLQuery } from '../engine/graphqlInline.js';
// [大文件拆分 2026-09-21] 两簇外移后的引用（下方同时 re-export 保路径）
import { clampParams } from './scanConfigUtils.js';
import { acquireScanSlot, trackScanTerminal, _scanGovernance } from './scanGovernance.js';
import { buildDirectTarget } from './directTarget.js';
// 配置守卫（两条入口共用；为何单独成文件见其文件头）
import { buildGuardedConfig } from './scanConfigGuard.js';
// [D101 2026-10-18] 注入点 × auth 同名夹击去重（与 CLI 共用同一实现，取代 D92 的本地副本）
import { applyDropInjectionOverlap } from '../core/authInjectionOverlap.js';
// 报告回退与历史列表的数据源（引擎上下文完成后 30s 回收，台账才是服务端那一份）
import { readReport, listScans, countScans, ledgerRoot, highestRisk } from '../services/scanLedger.js';
// [D356] 任务账本（重启后可查、崩溃收尾 interrupted）
// [D356-4] claimJob：预生成 scanId 后原子认领 + 全局并发判定
import { listJobs, getJob, claimJob, recordJobFinish } from '../services/jobStore.js';
// [D125] 人工裁决：报告读取时合并，PATCH 写入；REST/MCP/导出共用同一份合并逻辑
import { attachTriage, setFindingTriage } from '../services/findingTriage.js';
// [D355] 导出分块写出（详见 reportStream.js 头注释：生成仍是整串，只把"写出去"切段）
import { streamText } from './reportStream.js';
// [D433] GUI「整套报告」ZIP：全部格式 + manifest，与单格式导出共用 renderReportExport
import { scanBundleHandler } from './reportBundleRoutes.js';
// 抽到守卫模块后仍从本文件 re-export，保住既有引用路径（与 acquireScanSlot 同一做法）
export { sanitizeExtractScope } from './scanConfigGuard.js';
export { acquireScanSlot, _scanGovernance };

// [大文件拆分 2026-09-21] clamp 家族（clampInt / clampNum / boolOf / clampStr /
// pickInt / pickBool / sanitizeCookieMap）已外移至 api/scanConfigUtils.js（纯函数、零依赖）。
// 它们是配置入口的第一道闸门（数值区间 / 长度上限 / 原型污染键过滤），
// 抽出来后每条闸门都能单独穷举测试。

// 白名单字段全集（原逻辑不变）
const KNOWN_CFG_KEYS = new Set([
  'ratePerSec', 'concurrency', 'retry', 'timeoutMs', 'timeThresholdMs', 'enableExtract',
  // [D354] 请求级并发上限（单扫描在飞 HTTP 请求数）。与 concurrency（点级）分开治理：
  // 不登记 ⇒ REST/MCP 传了会被白名单丢掉，使用者以为限住了、实际仍是几十路并发。
  'requestConcurrency',
  // [D352] 扫描总超时：与单请求超时 timeoutMs **分开治理**（0/缺省=不限）。
  // 此前 MCP 把"整场扫描等待上限"塞进 timeoutMs（= 单请求超时），总超时实际从未被执行。
  'totalTimeoutMs',
  'extractConcurrency', 'dumpMaxRows', 'timeBlindSamples', 'maxColumnsGuess', 'dumpRowLimit',
  'dumpConcurrency', 'dumpDatabaseConcurrency', 'crawlForms', 'crawlDepth', 'auth', 'proxy', 'techniques',
  // [sqlmap 对标] 行范围导出 + 保活探测（--start/--stop/--safe-url/--safe-freq）
  'dumpStart', 'dumpStop', 'safeUrl', 'safeFreq', 'safePost',
  // [sqlmap 对标 2026-09-14] --csrf-url/--csrf-token/--csrf-method（CSRF 会话层）
  'csrfUrl', 'csrfTokenName', 'csrfMethod', 'csrfRefreshFreq', 'csrfData',
  'skipParams',
  // [D41 2026-10-11 对标 sqlmap -p/--param-exclude/--param-filter] 注入点筛选三件套
  //（scalarsCore 归一化 → engine/paramSelection.js 在 TargetParser 收口，筛光即硬拒）
  'testParameter', 'paramExclude', 'paramFilter',
  // [D42 2026-10-11 对标 sqlmap] --ignore-code / --randomize（--dump-format 为 CLI 产物层选项，不进 REST）
  'ignoreCodes', 'randomize',
  'secondOrder', 'wafEvasion', 'oob', 'noSql', 'blindRobust', 'sessionFile',
  // [P0-FIX 2026-09-10] 布尔盲注二级判据：组间稳定差异（boolStableDiff 总开关 + 采样数）
  'boolStableDiff', 'boolStableDiffSamples',
  'sessionDefault',
  'level', 'risk', 'prefix', 'suffix',
  // [对标 sqlmap --dbms] 强制指定 DBMS（scanRunner 消费：跳过指纹直接按指定库检测）
  'dbms',
  // [B-perf] skip-static 参数预筛选 / 响应相似度锚点（--string/--not-string）
  'skipStatic', 'matchString', 'notString',
  // [perf-FIX 2026-09-07] 单点目标 opt-in 预筛选（--prefilter-single-point）
  'prefilterSinglePoint',
  // [P0 2026-09-09 实战批次] 失效值替换（--invalid-bignum/--invalid-logical/--invalid-string）
  // + 已知注入点直通（手工确认的可注入参数跳过预筛选/闭合探测）
  'invalidValue', 'knownPoint',
  // [P1 批次 2026-09-08] 白名单漂移补齐（configWhitelist.guard.test 守卫检出）：
  // 以下键均为引擎实际消费的用户扫描配置（defaults.js 顶层），此前不在白名单导致
  // REST 传入被静默忽略（配置语义漂移）。
  'prefilter', // 参数预筛选总开关（scanRunner 消费）
  'testFilter', 'testSkip', 'useRegistry', // 声明式注册表筛选（payloadRegistry 消费）
  'excludeSysdbs', 'nullConnection', // --exclude-sysdbs / --null-connection
  // [P0-SEC 2026-09-08] 授权范围硬约束（数组或逗号串，条目形如 example.com / *.example.com /
  // 10.0.0.0/8 / https://a.example.com/portal）；非空即强制，越界直接拒绝启动。
  'scope',
  // [P1-FIX 2026-09-08 实战批次] HTTP 层实战能力：自签证书目标 / 环境变量代理 / 代理下目标校验下放
  'insecureTls', 'trustProxyEnv', 'ssrfViaProxy', 'clientCert',
  // [D32 实战 P0-1] 自定义请求变换脚本路径（签名/加密接口）。⚠ 只到「形状合法」为止，
  // 真正加载在 ScanManager.start（ensureScanTransform），失败即不启动扫描。
  'requestScript',
  // [D52] 自定义响应解密脚本路径（--postprocess，与 requestScript 对偶）。同样只做形状，
  // 真正加载在 ScanManager.start（ensureResponseTransform），失败即不启动扫描。
  'postprocess',
  // [D53] 时间提取基线漂移重采样间隔（0=关闭）。不登记 ⇒ REST 传了被白名单滤掉、
  // 调用方拿到 200 + scanId 却跑出「未检出」的静默假阴性（configReachability 守卫口径）。
  'timeBaselineEvery',
  // [P0-FIX 2026-09-09] 本地/私网目标绕过环境变量代理（默认 true）
  'proxyBypassLocal',
  // [2026-09-24] 引擎真读、此前**任何入口都设不了**的三键（见 sanitizeStart 内注释）：
  // http2 / disableKeepAlive（传输形态）+ xpAutoEnable（不可逆动作的拒绝位）
  'http2', 'disableKeepAlive', 'xpAutoEnable',
  // [D199 2026-11-04 对标 sqlmap] 协议形态与宿主钩子六键（CLI 旗标同源）：
  // 四布尔（chunked / skip-*）+ 两正则串（retryOn / crawlExclude）。
  // ⚠️ alert 刻意不在此表 —— 它是本机宿主动作，只认 CLI 命令行字面量。
  // 透传与严格类型校验在 scanGuard/scalarsEgress.js（applyWireTogglesGuarded），
  // 仅登记白名单而不透传会重演「REST 收了、引擎收不到」的静默假阴性。
  'chunked', 'skipUrlencode', 'skipXmlencode', 'skipWaf', 'retryOn', 'crawlExclude',
  // [D202 2026-11-04] 强制面四键：os / encoding / charset / fingerprint。
  // 严格校验与透传在 scanGuard/scalarsEgress.js（applyForcedSurfacesGuarded），
  // 不进 BACKFILL_SCALAR_KEYS —— 宽松兜底与 bespoke 校验语义冲突（D199 实测过的坑）。
  'os', 'encoding', 'charset', 'fingerprint',
  // [P1-PERF 2026-09-08] 输入校验型目标的可证安全跳过开关 + PoC 凭据脱敏开关
  'validationSkip', 'pocRedactAuth',
  // [P0-FIX 2026-09-09] 生产护栏：高危池（RCE/写文件/DoS 类）投放必须显式确认。
  // 这两个键必须可达 REST：否则「引擎实现了、API 收不到」会重演——使用者以为 risk=3 就真能控住风险。
  'productionMode', 'confirmDestructive', 'confirmFormWrites', // 后两者=高危池确认 / 自动表单写确认
  'delay', 'reqRate', 'maxReq', // --delay/--reqrate/--max-requests 限速治理
  'forceSsl', 'ignoreRedirects', // HTTPS 强制 / 重定向跟随开关
  'hpp', 'activeWafProbe', // HTTP 参数污染 / WAF 主动探测（opt-in）
  // [主代理收尾] 盲注响应匹配多指标（--text-only/--code/--regexp/--titles）
  'matchText', 'matchCode', 'matchRegexp', 'trueRegexp', 'falseRegexp', 'matchTitle',
  // [sqlmap 对标] 动态内容块自动排除（对标 sqlmap 默认动态内容感知）
  'autoDynamicBlock', 'predictOutput',
  // [T4 标定] 时间盲注自适应标定（--time-sec 自适应）+ 探测/提取 sleep 参数化
  'timeBlindCalibrate', 'timeBlindCalibrateMin',
  'timeBlindSleepSec', 'timeProbeSleepSec', 'timeExtractSleepSec',
  // [P1-FIX 2026-09-05] Cookie Jar（自动会话保持）+ --drop-set-cookie 对标
  'cookieJar', 'dropSetCookie',
  // [D198 2026-10-30 对标 sqlmap --live-cookies] 每请求重读的 cookie 文件：
  // 调用方给的路径按 sessionFile 同一套白名单收窄（scanGuard/bespokeKeys.js），
  // 因为它的内容会被当作 cookie 原样发给目标（放开绝对路径＝任意文件读取原语）。
  'liveCookiesFile',
  // [G4 对标 sqlmap --parse-errors] 错误响应原文/上下文进证据链（opt-in boolean）
  'parseErrors',
  // [P1-FIX 2026-09-09] freshQueries：面板（SqlmapOptions）有开关、scanRunner 也读 cfg.freshQueries，
  // 但白名单里没有这个键 → 勾了等于没勾（本批前端契约测试抱出来的活例）。
  'freshQueries',
  // [CFG-REACH 2026-09-20] 一批「CLI 能设、引擎真读、REST 收不到」的键。判据不是 grep 猜测，
  // 而是把两端交叉：CLI 往 config 上写的键 ∩ engine 用 config.X / ctx.config?.X 读的键，
  // 再减去 KNOWN_CFG_KEYS —— 第一轮剩下这 9 个。后果与普通 bug 不同：调用方传了 testPath=true
  // 会得到 200 + 一个正常 scanId，只是引擎**根本没开路径注入点探测**，报告写「未检出」。
  // 那是管道造成的假阴性，而假阴性对扫描器是最贵的一类错。
  // 由 server/tests/configReachability.guard.test.js 逐键真调 sanitizeStart 钉住（含反向：
  // 以后再加 CLI 可设键忘了进白名单，测试当场红，不必再靠人一轮轮手工补）。
  'testPath', 'testHeaders', // --test-path / --test-headers（TargetParser 消费）
  'noCast', 'flushSession', // --no-cast（DBFingerprinter/Extractor）/ --flush-session（sqlmapBridge）
  'dumpWhere', // --where：提取阶段的 WHERE 片段（extractScope 消费；会拼进 SQL，故下方拒分号）
  'unionCols', // --union-cols：固定列数、跳过 ORDER BY 二分（UnionDetector 消费）
  'paramDel', // --param-del：自定义参数分隔符（injection/TargetParser 消费，会进 URL，故下方强校验）
  // [2026-10-02 竞品吸收] paramMine：参数挖掘总开关（TargetParser 6.6 步消费，Arjun 式
  // 分组探测+二分收敛）。引擎按 `config.paramMine === true` 严格判定，默认关闭零回归。
  'paramMine',
  // [2026-10-02 实战 P1-4] crawlBrowser：headless 浏览器爬取总开关（TargetParser 6.55 步
  // 消费，SPA 目标的 XHR 接口发现）。严格布尔，默认关闭零回归。
  'crawlBrowser',
  // [批次14 实战 P1-6] login：登录编排最小版对象（objectGroups.guardLogin 收紧形状；
  // 标准表单登录自动提交 + 会话过期自动重登，loginFlow.js 消费）。
  'login',
  // [D36 实战 P0-2] Bearer/Token 自动续期（bearerKeeper.js 消费）
  'bearerRefresh',
  // [2026-10-03] rateGroup：批量共享限速桶的组 id（形态由 guardScalarsCore 收紧）。
  'rateGroup',
  // hex / unionFrom 是这支守卫测试第一次跑就自己抱出来的——我先前手工 triage 时把 `hex`
  // 当成 grep 噪声丢了（`hex` 这个词在 server/src 有上百处无关命中）。教训：判据要能跑，
  // 不能靠人眼看 grep。unionFrom 无需在此再加校验——引擎侧 resolveFromClause 已经过
  // sanitizeUnionFrom（仅 [A-Za-z0-9_ .$] 与括号），REST 再校一遍只会多一处会漂移的口径。
  'hex', // --hex：字符常量十六进制化（Extractor.searchColumnData → buildLikePattern）
  'unionFrom', // --union-from：强制 UNION FROM 子句（blindExtractor/Extractor/injection 四处消费）
  // [2026-09-23] 报错模板按机制族裁剪（默认 false：见 defaults.js 里写明的实测代价）
  'compactErrorTemplates',
  // [2026-09-24 接入口] 引擎读取点一直在、注释也一直写着"可经 config.X 调整"，
  // 但 X 在 defaults / 本白名单 / CLI / 面板**四处都没有** ⇒ 那承诺只有写单测的人能兑现。
  // 默认值逐个等于引擎内部兜底，故零行为变化；细节见 defaults.js 同批注释。
  'blindBitwise', 'blindMaxLen', 'booleanOrFallback', 'unionSkipGate',
  // [D308] XOR 布尔对（WAF 过滤 AND/OR 时的替代运算符，默认关、opt-in）
  'booleanXor',
  // [D50 2026-10-12] 盲注提取比较算子（--fetch-using）：gt|between。`>`/`<` 被 WAF
  // 过滤而 BETWEEN 仍放行的目标上，between 让长度/字节二分继续收敛（cls 类探测早已
  // 单方面依赖 BETWEEN 可用）。非法值在 scanConfigTuning 入口即丢弃并告警（不静默回落）。
  'fetchUsing',
  'deepDumpPageSize', 'dumpCheckpointInterval', 'fingerprintSleepSec', 'fingerprintTimeThresholdMs',
  // 预筛选时间预算（prefilter.js 明写"手动 cfg.prefilterBudgetMs 仍最高优先"）与
  // 提取响应上限（Extractor.js:121 回落 EXTRACT_MAX_BODY_BYTES，env 之外的 per-scan 覆盖）
  'prefilterBudgetMs', 'maxExtractBodyBytes',
  // 结论可信度守卫的阈值组（scanValidityGuard.VALIDITY_DEFAULTS 的 7 个阈值 + enabled 逃生口）
  'scanValidity',
  // [2026-09-23 E2] 枚举 / 拖库动作族：--dbs/--tables/--columns/--dump/--dump-all/--users/
  // --passwords/--current-db/--current-user/--hostname/--is-dba/--schema/--privileges/--roles/
  // --count/--search/--common-tables/--common-columns。CLI 一路把参数解析成 config.extractScope
  // 交给引擎（bin/cli/config.js:314 → ScanManager._extractByScope），而**此白名单从未收录它**
  // → Web / 桌面 / API 三端完全没有枚举与拖库能力（传了被当未知字段静默丢弃）。
  // 形状校验见下方 sanitizeExtractScope。
  'extractScope',
  // [D93] --test-param-names：参数名本身作为注入点（TargetParser 消费）
  'testParamNames',
]);
// [D380 对标 sqlmap --abort-code] 单独登记而非挤进上面的字面量列表：该列表已贴重复代码基线，多一个 token 就触发门禁
KNOWN_CFG_KEYS.add('abortCodes');
// [D423 对标 sqlmap --csrf-retries] 同上：单独登记（字面量多一个 token 即触发重复度门禁）
KNOWN_CFG_KEYS.add('csrfRetries');


// 禁止由调用者覆写的头名（P2-8，与 httpClient 侧 FORBIDDEN_HEADERS 保持一致）
const FORBIDDEN_HEADER_NAMES = new Set([
  'host', 'content-length', 'transfer-encoding', 'connection', 'upgrade',
  'proxy-connection', 'keep-alive', 'te', 'trailer', 'expect',
]);

// 直连模式专用键：HTTP 模式下 sanitizeStart 不会把它们写进 config（走 isDirect 早退分支），
// 所以"发了却没落地"在这里**不是**丢弃 —— 差分时必须排除，否则每个直连配置混进 HTTP 请求体
// 都会误报一条"设置不会生效"。
const DIRECT_ONLY_CFG_KEYS = new Set(['db', 'connectionString', 'sqlTemplate', 'mode']);

/**
 * [D422 抽取] XML / SOAP body 通道校验（逻辑与原内联块一致；抽出给 graphqlBody 腾
 * sanitizeStart 的行数/复杂度预算，该函数在复杂度基线在册、只许持平）。
 * 只接受 ≤10KB 的 XML 字符串，并用引擎同一把解析器校验 —— 解析失败即 warn 并置 null。
 * @param {unknown} raw
 * @returns {string|null}
 */
function clampXmlBody(raw) {
  if (raw == null) return null;
  if (typeof raw !== 'string') {
    logger.warn('xmlBody 须为 XML 字符串，忽略');
    return null;
  }
  if (raw.length > 10000) {
    logger.warn('xmlBody 超 10KB 上限，忽略（防超大 body DoS）');
    return null;
  }
  const probe = parseXmlBody(raw);
  if (probe.ok) return raw;
  logger.warn(`xmlBody 解析失败（${probe.reason}），忽略 —— 本通道只支持「元素+文本」形态的 XML`);
  return null;
}

/**
 * [D422] GraphQL 裸查询 body 通道校验：只接受 ≤10KB、形态像 GraphQL 查询串的字符串。
 * 不像查询串也不静默收下 —— 否则引擎生成 0 个点、报告写「未检出」，与「没洞」同形。
 * @param {unknown} raw
 * @returns {string|null}
 */
function clampGraphqlBody(raw) {
  if (raw == null) return null;
  if (typeof raw !== 'string') {
    logger.warn('graphqlBody 须为 GraphQL 查询字符串，忽略');
    return null;
  }
  if (raw.length > 10000) {
    logger.warn('graphqlBody 超 10KB 上限，忽略（防超大 body DoS）');
    return null;
  }
  if (looksLikeGraphQLQuery(raw)) return raw;
  logger.warn('graphqlBody 不像 GraphQL 查询串（需以 query/mutation/subscription/fragment 或 { 字段 开头），忽略');
  return null;
}

/**
 * 校验并收敛 /scan/start 入参（HTTP 与直连两条入口共用同一套守卫）。
 * 纯同步：SSRF 需要 DNS 解析，放在路由处理器里 await。
 * @param {object} body 请求体
 * @returns {object} 规范化后的目标与 config（含 bodyParams / jsonBody / xmlBody / graphqlBody / scope 等）
 */
export function sanitizeStart(body) {
  const b = body || {};
  const cfg = b.config || {};

  // ── 直连模式（对标 sqlmap -d）：不走 HTTP，直接连库执行 SQL 模板 ──
  // 校验、规范化、以及**对数据库主机的 scope 判定**都在 api/directTarget.js（纯函数）。
  // 原实现只认 http:// 目标，mode/db/connectionString 全被丢弃 ⇒ 直连能力在 API 层不可达。
  if (b.mode === 'direct' || b.db || b.connectionString) {
    const direct = buildDirectTarget(b, cfg);
    // 「传了但不会生效」的播报同样要覆盖这条入口 —— 原先只有 HTTP 分支喊，直连是静默的。
    // 位置与 HTTP 分支同规则：必须在全部分支（含兜底透传）之后，否则会把兜底落地的键误报成丢弃。
    warnDroppedConfigKeys(cfg, KNOWN_CFG_KEYS, direct.config, DIRECT_ONLY_CFG_KEYS);
    return direct;
  }

  const src = b.target && typeof b.target === 'object' ? b.target : b;
  const rawUrl = typeof src.url === 'string' ? src.url : '';
  if (!rawUrl.trim()) {
    throw new AppError(ErrorCode.INVALID_PARAM, '缺少目标 URL');
  }
  let u;
  try {
    u = new URL(rawUrl);
  } catch {
    throw new AppError(ErrorCode.INVALID_PARAM, '目标 URL 格式非法');
  }
  if (!/^https?:$/i.test(u.protocol)) {
    throw new AppError(ErrorCode.INVALID_PARAM, '仅支持 http/https 目标');
  }

  // [P0-SEC 2026-09-08] 授权范围（scope）硬约束——渗透作战第一红线：
  //   SSRF 防护管的是「别打自己人」，scope 管的是「别打没授权的人」。真实事故往往是手滑把同 C 段
  //   的预发系统 / 第三方 SaaS（支付、短信网关、客服）当授权目标打了进去。配置了就是硬约束
  //   （不提供「只告警」模式——告警模式等于没有）；未配置时行为与历史一致。
  //   重定向跳的校验由 HttpClient 按 scanId 登记的 scope 执行（见 scopeGuard.registerScanScope）。
  const scopeRules = parseScope(cfg.scope);
  if (scopeRules.enabled) assertInScope(u.toString(), scopeRules);

  // —— 配置守卫：整段 clamp / 形状校验 / 白名单键落地已抽出到 api/scanConfigGuard.js ——
  // 抽出去不是为了好看：直连分支（buildDirectTarget）此前**完全绕过**这段，越界值原样进引擎。
  // 现在两条入口共用同一个函数 ⇒ 新增键只需改一处，不会再出现"一边 clamp 了、另一边漏掉"。
  const config = buildGuardedConfig(cfg, scopeRules);

  const method = (src.method || 'GET').toUpperCase();
  if (!['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) {
    throw new AppError(ErrorCode.INVALID_PARAM, `不支持的请求方法：${method}`);
  }
  // [P2-8] headerParams 头名黑名单过滤：禁止调用者覆写 Host/Content-Length 等，
  // 防止对目标发起请求走私式探测 / 虚拟主机绕过。
  const headerParams = { ...(src.headerParams || {}) };
  for (const key of Object.keys(headerParams)) {
    if (FORBIDDEN_HEADER_NAMES.has(String(key).toLowerCase())) {
      logger.warn(`headerParams 忽略禁止覆写的头：${key}`);
      delete headerParams[key];
    }
  }
  // [P1 批次 2026-09-08] JSON body 注入通道透传：JSON 对象（POST application/json 目标）。
  // 安全校验：仅接受纯 JSON 对象（无函数/undefined 等非法值——REST 入参经 JSON 解析天然满足）；
  // 体积限制与 clampParams 同级（序列化后 10KB），防超大 JSON body 注入 DoS。
  // null/undefined/非对象 → null（不启用 JSON 语义，走 bodyParams 表单）。
  let jsonBody = null;
  if (src.jsonBody != null && typeof src.jsonBody === 'object' && !Array.isArray(src.jsonBody)) {
    try {
      const s = JSON.stringify(src.jsonBody);
      if (s && s.length <= 10000) jsonBody = JSON.parse(s);
      else logger.warn('jsonBody 序列化超 10KB 上限，忽略（防超大 body DoS）');
    } catch {
      logger.warn('jsonBody 非法 JSON 对象，忽略');
    }
  }
  // [2026-10-01] XML / SOAP body 通道（对标 ghauri XML·SOAP）+ [D422] GraphQL 裸查询 body 通道：
  // 两者的校验分别抽到 clampXmlBody / clampGraphqlBody（同口径：字符串 ≤10KB + 形态校验，
  // 不像就 warn 并置 null，绝不静默收下让调用方以为在测）。
  // [JSON-BODY-FIX 2026-09-20] bodyParams 里放嵌套对象 = 得到一个不可能注入的畸形点。
  // clampParams 对非字符串值做 String(v)（:696），于是 {user:{id:1}} 变成 body 参数
  // `user=[object Object]`，扫描照常跑完、报告写「未检出」—— 与同批修的「CLI 嵌套 body
  // 摊平」「白名单静默丢键」是同一类：能力在引擎（jsonBody + _discoverJsonLeaves）齐备，
  // 用错字段的那一方什么提示都收不到。这里不改行为（改成自动路由到 jsonBody 会让两个
  // 字段的语义纠缠不清），只把提示打出来：该走 jsonBody 的人一眼就知道自己走错了门。
  const nestedBodyKeys = Object.entries(src.bodyParams || {})
    .filter(([, v]) => v !== null && typeof v === 'object')
    .map(([k]) => String(k).slice(0, 100));
  if (nestedBodyKeys.length) {
    logger.warn(
      `bodyParams 含 ${nestedBodyKeys.length} 个对象/数组值（${nestedBodyKeys.slice(0, 5).join(', ')}），`
      + '会被 String() 成不可注入的畸形值——嵌套 body 请改用 jsonBody（引擎按叶子路径如发现 user.id 注入点）'
    );
  }
  warnDroppedConfigKeys(cfg, KNOWN_CFG_KEYS, config, DIRECT_ONLY_CFG_KEYS);
  // [D-REDACT 2026-10-12] redactPasswords 开关（spec 5.3.1 规则 1/2，默认 false 向后兼容）
  const redactPasswords = b.redactPasswords === true || cfg.redactPasswords === true; applyDropInjectionOverlap(config, { headerParams, cookieParams: clampParams(src.cookieParams) }); // [D101] 注入点 × auth 同名夹击去重（共享单点实现；D92 起 REST 对齐 CLI，D101 收敛实现 + 覆盖 auth.cookie 同名对、去重门改为「实际同名」；仅引用变化时回写，避免凭空造 auth 键。分支在 helper 内：sanitizeStart 复杂度基线只许持平）——与上一句同行的原因见上
  return {
    url: u.toString(),
    method,
    bodyParams: clampParams(src.bodyParams),
    jsonBody,
    xmlBody: clampXmlBody(src.xmlBody),
    graphqlBody: clampGraphqlBody(src.graphqlBody),
    cookieParams: clampParams(src.cookieParams),
    headerParams,
    config,
    redactPasswords,
  };
}

// ── 并发扫描上限（原逻辑不变）──
// [大文件拆分 2026-09-21] 并发额度与扫描终结回收已外移至 api/scanGovernance.js。
// 下方 re-export 保住既有 import 路径：tests/securityGovernance.test.js 从本文件
// import 了 acquireScanSlot / _scanGovernance。导出的是**同一对象引用**，
// 故测试读写的仍是 scanGovernance.js 里那份 activeScanCount 状态 —— 语义不变。

// ── 报告访问护栏（P2-1：恒时比较）───────────────────────────────────────────
/**
 * 构造报告访问护栏：配置了 token 时恒时比较 x-scan-token / x-api-token / Bearer / ?token。
 * @param {string} [tokenOverride] 测试用 token 覆盖（undefined 时读 SCAN_API_TOKEN）
 * @returns {(req: import('express').Request, res: import('express').Response, next: import('express').NextFunction) => void}
 */
function createReportGuard(tokenOverride) {
  const resolveToken = () =>
    tokenOverride !== undefined ? tokenOverride : process.env.SCAN_API_TOKEN || '';
  /** @param {any} a @param {any} b @returns {boolean} 恒时比较（先 SHA-256 归一长度） */
  const safeEqual = (a, b) => {
    const ha = crypto.createHash('sha256').update(String(a ?? '')).digest();
    const hb = crypto.createHash('sha256').update(String(b ?? '')).digest();
    return crypto.timingSafeEqual(ha, hb);
  };
  /** @param {import('express').Request} req @param {import('express').Response} res @param {import('express').NextFunction} next @returns {void} */
  return (req, res, next) => {
    const token = resolveToken();
    if (!token) return next();
    // [P0-FIX] query token 兜底：EventSource 无法设置自定义头，前端 SSE 只能以
    // ?token=... 携带（与全局 token 中间件 index.js 的 req.query.token 语义对齐）。
    const provided =
      String(req.headers['x-scan-token'] || '') ||
      String(req.headers['x-api-token'] || '') ||
      String(req.headers['authorization'] || '').replace(/^Bearer\s+/i, '') ||
      String((req.query && req.query.token) || '').trim();
    if (provided && safeEqual(provided, token)) return next();
    return res.status(401).json({ code: 401, data: null, message: '需要有效的 API Token' });
  };
}

/**
 * [D125] 校验人工裁决请求：findingId 形状 + body 只允许 status/note。
 * @param {object} req
 * @returns {{findingId: string, body: object, error?: undefined} | {findingId?: undefined, body?: undefined, error: {status: number, code: number, message: string}}}
 */
function validateTriageRequest(req) {
  const findingId = String(req.params.findingId || '');
  if (!findingId || findingId.length > 500) {
    return { error: { status: 400, code: ErrorCode.INVALID_PARAM, message: 'findingId 非法' } };
  }
  const body = req.body && typeof req.body === 'object' ? req.body : {};
  const unknown = Object.keys(body).filter((k) => k !== 'status' && k !== 'note');
  if (unknown.length) {
    return { error: { status: 400, code: ErrorCode.INVALID_PARAM, message: `未知字段：${unknown.join(',')}` } };
  }
  return { findingId, body };
}

/**
 * [D125] 把 AppError 映射为 HTTP 响应形态。
 * @param {unknown} e
 * @returns {{status: number, code: number, message: string}}
 */
function triageErrorOf(e) {
  const code = e instanceof AppError ? e.code : ErrorCode.INVALID_PARAM;
  return {
    status: code === ErrorCode.SCAN_NOT_FOUND ? 404 : 400,
    code,
    message: e instanceof Error ? e.message : '裁决保存失败',
  };
}

/**
 * [D356] 注册只读/下载尾段路由：任务账本 + [D433] 整套报告 ZIP。
 *
 * 抽成模块级函数的原因同 D354 的 registerStatusRoute：`createRoutes` 的 295 行/133 复杂度
 * 是存量基线（只许持平），两条路由直接内联会把它顶破。
 * @param {object} router Express Router
 * @param {{requireReport: Function, reportWithFallback: Function, sm: object}} deps 鉴权守卫 / 报告读取 / 扫描管理器
 * @returns {void}
 */
function registerAuxRoutes(router, deps) {
  const { requireReport } = deps;
  router.get('/scan/:id/report/bundle', requireReport, scanBundleHandler(deps)); // [D433] 整套报告 ZIP
  /** GET /jobs —— 任务列表（含 interrupted）。@param {import('express').Request} req @param {import('express').Response} res @returns {void} */
  router.get('/jobs', requireReport, (req, res) => {
    const limit = Math.min(Math.max(Number(req.query.limit) || 50, 1), 200);
    res.json({ code: 0, data: { jobs: listJobs({ limit }) }, message: 'ok' });
  });
  /** GET /jobs/:id —— 单个任务状态（不存在 404）。@param {import('express').Request} req @param {import('express').Response} res @returns {void} */
  router.get('/jobs/:id', requireReport, (req, res) => {
    const job = getJob(req.params.id);
    if (!job) return res.status(404).json({ code: ErrorCode.SCAN_NOT_FOUND, data: null, message: '任务不存在' });
    return res.json({ code: 0, data: job, message: 'ok' });
  });
}

/**
 * [D355] 把导出内容分块写进响应，并兜住写失败。
 *
 * 为什么抽成模块级函数：`createRoutes` 的行数与圈复杂度都在基线上（存量只许持平），
 * 内联 try/catch 直接把它顶破。这里只负责"写 + 错误映射"，不含任何导出格式判断。
 * @param {import('express').Response} res
 * @param {string} out 已渲染好的导出正文
 * @param {string} scanId 仅用于日志定位
 * @param {string} format 仅用于日志定位
 * @returns {Promise<void>}
 */
async function respondExport(res, out, scanId, format) {
  try {
    await streamText(res, out);
  } catch (e) {
    logger.warn(`导出写出失败（${scanId}/${format}）：${e?.message || e}`);
    // 头已发出时不能改状态码，也不能再塞 JSON 错误体（会把附件写坏）：直接断连。
    if (!res.headersSent) {
      res.status(500).json({ code: ErrorCode.UNKNOWN, data: null, message: '导出写出失败' });
      return;
    }
    res.destroy();
  }
}

/**
 * [D125] 注册人工裁决路由（从 createRoutes 抽出，避免门面函数体继续膨胀）。
 * @param {object} router Express Router
 * @param {Function} requireReport 报告鉴权守卫
 * @param {Function} reportWithFallback 报告读取（内存→台账）
 * @returns {void}
 */
function registerFindingTriageRoute(router, requireReport, reportWithFallback) {
  /** PATCH /scan/:id/findings/:findingId/triage —— 人工裁决写入（open/confirmed/false_positive/accepted_risk）。@param {import('express').Request} req @param {import('express').Response} res @returns {void} */
  router.patch('/scan/:id/findings/:findingId/triage', requireReport, async (req, res) => {
    const parsed = validateTriageRequest(req);
    if (parsed.error) {
      return res.status(parsed.error.status).json({ code: parsed.error.code, data: null, message: parsed.error.message });
    }
    const found = await reportWithFallback(req.params.id);
    if (!found) {
      return res.status(404).json({ code: ErrorCode.SCAN_NOT_FOUND, data: null, message: '扫描不存在或已结束' });
    }
    try {
      const out = setFindingTriage({
        report: found.report,
        scanId: req.params.id,
        findingId: parsed.findingId,
        status: parsed.body.status,
        note: parsed.body.note,
      });
      return res.json({ code: 0, data: out, message: 'ok' });
    } catch (e) {
      const err = triageErrorOf(e);
      return res.status(err.status).json({ code: err.code, data: null, message: err.message });
    }
  });
}

/**
 * [D354] 注册轻量状态路由（从 createRoutes 抽出：createRoutes 的函数体与圈复杂度贴基线）。
 *
 * 为什么必须拆：`GET /scan/:id` 走完整报告读取 + PoC 挂载 + 脱敏，而状态轮询是
 * Agent/REST 最高频的动作（每秒一次也合理）——10MB 报告每次轮询都付整份序列化成本。
 * 本端点只回 `ScanManager.status()` 的字段（KB 级、不读报告正文）；上下文回收后回落台账行。
 * @param {object} router Express Router
 * @param {Function} requireReport 报告鉴权守卫
 * @param {object} sm ScanManager
 * @returns {void}
 */
function registerStatusRoute(router, requireReport, sm) {
  /** GET /scan/:id/status —— 轻量运行态（轮询用；完整报告请走 /scan/:id/report）。@param {import('express').Request} req @param {import('express').Response} res @returns {void} */
  router.get('/scan/:id/status', requireReport, (req, res) => {
    const id = req.params.id;
    const st = sm.status(id);
    if (st) return res.json({ code: 0, data: { ...st, source: 'live' }, message: 'ok' });
    const row = listScans(500).find((r) => r.scanId === id);
    if (!row) {
      return res.json({ code: ErrorCode.SCAN_NOT_FOUND, data: null, message: '扫描不存在或已结束' });
    }
    return res.json({
      code: 0,
      data: { ...row, status: 'finished', source: 'ledger', paused: false, retired: true },
      message: 'ok',
    });
  });
}

/**
 * [D354] 报告「元信息面」路由注册：轻量状态（`GET /scan/:id/status`）+ 人工裁决
 * （`PATCH …/triage`）。两者都只操作报告的元信息（运行态 / 交付标注），**不返回整份报告**
 * —— 与 `GET /scan/:id`（完整快照）刻意分开。合到一个入口是为守住 createRoutes 的函数体基线
 * （门禁口径是「先拆，不许抬基线」）。
 * @param {object} router Express Router
 * @param {Function} requireReport 报告鉴权守卫
 * @param {object} sm ScanManager
 * @param {Function} reportWithFallback 报告读取（内存→台账）
 * @returns {void}
 */
function registerReportMetaRoutes(router, requireReport, sm, reportWithFallback) {
  registerStatusRoute(router, requireReport, sm);
  registerFindingTriageRoute(router, requireReport, reportWithFallback);
}

/**
 * [D125] 报告读取（内存优先，台账兜底；两者都合并人工裁决）。
 * 为什么必须有台账这一路：ScanManager 完成后 30s 回收上下文，而台账才是服务端留存的那一份。
 * @param {object} sm ScanManager
 * @returns {(scanId: string) => Promise<{report: object, source: 'live'|'ledger'}|null>}
 */
function makeReportWithFallback(sm) {
  /** @param {string} scanId 扫描 id @returns {Promise<{report: object, source: 'live'|'ledger'}|null>} */
  return async (scanId) => {
    const live = await sm.getReport(scanId);
    if (live) return { report: attachTriage(live), source: 'live' };
    const persisted = readReport(scanId);
    if (persisted) return { report: attachTriage(persisted), source: 'ledger' };
    return null;
  };
}

/**
 * [D243] 报告导出的运行时覆盖项（query 驱动）。
 * 抽成模块级函数的理由：`createRoutes` 的行数与圈复杂度都贴基线，两个 `?xxx=1` 判断
 * 直接写在里面会让它超（门禁口径是「先拆，不许抬基线」）。
 * @param {any} query Express 的 req.query
 * @returns {{redactPasswords?: boolean, noTruncate?: boolean}} 覆盖项（无参数时为空对象）
 */
function exportOverride(query) {
  /** @type {{redactPasswords?: boolean, noTruncate?: boolean}} */
  const o = {};
  if (String(query.redactPasswords || '') === '1') o.redactPasswords = true;
  // 取证场景：长 payload / 长响应不截断（对标 sqlmap --no-truncate）
  if (String(query.noTruncate || '') === '1') o.noTruncate = true;
  return o;
}

/**
 * [D356-4] 主目标 SSRF 校验（从 start 路由抽出，避免路由箭头复杂度顶破硬上限）。
 * @param {any} sanitized
 * @returns {Promise<void>}
 */
async function assertPrimaryTarget(sanitized) {
  if (sanitized.mode === 'direct') return;
  await assertSafeHttpTarget(/** @type {string} */ (sanitized.url)).catch((e) => {
    throw e instanceof AppError ? e : new AppError(ErrorCode.INVALID_PARAM, e.message || '目标 URL 校验失败');
  });
}

/**
 * [D356-4] 二阶触发页 SSRF/scope 校验（非法项剔除）。
 * @param {any} config
 * @returns {Promise<void>}
 */
async function checkSecondOrderTriggers(config) {
  const soTrigger = config?.secondOrder?.triggerUrls;
  if (!Array.isArray(soTrigger) || !soTrigger.length) return;
  const scopeRules = parseScope(config?.scope);
  const checked = [];
  for (const u2 of soTrigger) {
    try {
      // 逐项校验；外层 validateStartTarget 负责按顺序 await 各个校验器
      await assertSafeHttpTarget(u2);
      if (scopeRules.enabled) assertInScope(u2, scopeRules);
      checked.push(u2);
    } catch (e) {
      logger.warn(`二阶触发页 ${u2} 未通过 SSRF/授权范围校验，已剔除：${e.message}`);
    }
  }
  config.secondOrder.triggerUrls = checked;
}

/**
 * [D356-4] 读写分离的 secondUrl 与触发页同权：校验不过清空，回退触发页。
 * @param {any} config
 * @returns {Promise<void>}
 */
async function checkSecondUrl(config) {
  const secondUrl = config?.secondOrder?.secondUrl;
  if (typeof secondUrl !== 'string' || !secondUrl) return;
  try {
    await assertSafeHttpTarget(secondUrl);
    const rules = parseScope(config.scope);
    if (rules.enabled) assertInScope(secondUrl, rules);
  } catch (e) {
    logger.warn(`二阶读取页 ${secondUrl} 未通过 SSRF/授权范围校验，已清空（回退触发页）：${e.message}`);
    config.secondOrder.secondUrl = '';
  }
}

/**
 * [D356-4] 整请求触发页与 secondUrl 同权：校验不过整体丢弃。
 * @param {any} config
 * @returns {Promise<void>}
 */
async function checkTriggerRequest(config) {
  const trigReq = config?.secondOrder?.triggerRequest;
  if (!trigReq || typeof trigReq.url !== 'string' || !trigReq.url) return;
  try {
    await assertSafeHttpTarget(trigReq.url);
    const rules = parseScope(config.scope);
    if (rules.enabled) assertInScope(trigReq.url, rules);
  } catch (e) {
    logger.warn(`二阶触发请求 ${trigReq.url} 未通过 SSRF/授权范围校验，已整体丢弃（回落 URL 触发源）：${e.message}`);
    config.secondOrder.triggerRequest = null;
  }
}

/**
 * 启动前的目标校验总入口。
 * @param {any} sanitized
 * @returns {Promise<void>}
 */
async function validateStartTarget(sanitized) {
  await assertPrimaryTarget(sanitized);
  await checkSecondOrderTriggers(sanitized.config);
  await checkSecondUrl(sanitized.config);
  await checkTriggerRequest(sanitized.config);
}

/**
 * [D356-4] 认领 + 启动 + 接线一条扫描：把两个路由共用的跨进程 claim 逻辑收在一处。
 *
 * 失败语义：
 *   · 全局额度满 / 抢锁失败 → 释放进程内槽并抛 ENGINE_BUSY（路由层统一映射）；
 *   · 引擎启动失败 → 账本补 finish(error, start-failed)，避免 running 占着全局额度；
 *   · 成功后由 trackScanTerminal 接管终态；`jobStarted:true` 防止重复写 start。
 * @param {{sm: any, bus: any, input: object, target: string, scope?: any, release: () => void}} p
 * @returns {Promise<string>} 真正启动的 scanId
 */
async function startClaimedScan({ sm, bus, input, target, scope, release }) {
  const scanId = nanoid(12);
  if (!claimJob({
    jobId: scanId,
    target,
    maxConcurrent: _scanGovernance.maxConcurrent,
  })) {
    release();
    throw new AppError(ErrorCode.ENGINE_BUSY, '引擎忙：全局并发扫描已达上限，请稍后再试');
  }
  try {
    const started = await sm.start(input, { scanId });
    try {
      registerScanScope(started, parseScope(scope));
    } catch { /* 登记失败不影响扫描启动（启动前已做过入口校验） */ }
    trackScanTerminal(sm, bus, started, release, { jobStarted: true });
    return started;
  } catch (e) {
    recordJobFinish({ jobId: scanId, status: 'error', error: 'start-failed' });
    throw e;
  }
}

/**
 * @param {any} base
 * @param {string} pointId
 * @returns {{point: any, target: any}}
 */
function retestContextOf(base, pointId) {
  if (!base) throw new AppError(ErrorCode.SCAN_NOT_FOUND, '基线扫描不存在');
  const point = (base.points || []).find((p) => p.id === pointId);
  if (!point) throw new AppError(ErrorCode.SCAN_NOT_FOUND, '注入点不存在（pointId 需来自同一份报告）');
  const target = base.target || {};
  if (!target.baseUrl) throw new AppError(ErrorCode.INVALID_PARAM, '基线报告缺少目标信息，无法重测');
  return { point, target };
}

/**
 * @param {any} target
 * @param {any} point
 * @param {any} body
 * @returns {Promise<{payload: object, merged: any}>}
 */
async function buildRetestPayload(target, point, body) {
  const override = (body && body.config) || {};
  const merged = sanitizeStart({
    url: target.baseUrl,
    method: target.method || 'GET',
    config: { ...(target.config || {}), ...override },
  }).config;
  delete merged.extractScope;
  merged.onlyPoint = { location: point.location, param: point.param };
  const payload = {
    url: target.baseUrl, method: target.method || 'GET',
    bodyParams: target.bodyParams || {}, jsonBody: target.jsonBody || null,
    cookieParams: target.cookieParams || {}, headerParams: target.headerParams || {},
    config: merged,
  };
  await assertSafeHttpTarget(payload.url).catch((e) => {
    throw e instanceof AppError ? e : new AppError(ErrorCode.INVALID_PARAM, e.message || '目标 URL 校验失败');
  });
  return { payload, merged };
}

/**
 * [D356-4] 单点重测的前置校验/配置合并（从路由箭头抽出，压回硬上限内）。
 * 找不到基线/点位/目标时抛 AppError，由路由统一映射为原错误码。
 * @param {any} base
 * @param {string} pointId
 * @param {any} body
 * @returns {Promise<{payload: object, merged: any, point: any}>}
 */
async function prepareRetest(base, pointId, body) {
  const { point, target } = retestContextOf(base, pointId);
  const { payload, merged } = await buildRetestPayload(target, point, body);
  return { payload, merged, point };
}

/** [D413] live 扫描行的目标地址（从 /scans 路由箭头与合并循环抽出，压复杂度） */
function liveScanTarget(rep) {
  return rep.target?.baseUrl || rep.target?.url || '-';
}

/** [D413] 内存扫描 → 清单行（形状与台账行对齐；status/source 标 live） */
function liveScanRow(scanId, s) {
  const rep = s.report || {};
  return {
    scanId,
    target: liveScanTarget(rep),
    method: rep.target?.method || 'GET',
    startedAt: rep.startedAt || null,
    finishedAt: rep.finishedAt || null,
    points: (rep.points || []).length,
    vulns: (rep.vulns || []).length,
    dbms: rep.dbms || null,
    verdict: rep.summary?.verdict || null,
    // 与 ledger 行走同一个 highestRisk，避免一份列表两种算法、色标随 source 跳变。
    riskLevel: highestRisk(rep.vulns || []),
    status: s.status,
    source: 'live',
  };
}

/** [D413] 清单排序：按 startedAt（缺则 finishedAt）新→旧 */
function byScanTimeDesc(a, b) {
  return String(b.startedAt || b.finishedAt || '').localeCompare(String(a.startedAt || a.finishedAt || ''));
}

/**
 * [D413] 把台账行 + 内存 live 扫描合并成统一清单行（同名以内存为准），按时间新→旧排序。
 * 从 /scans 路由箭头抽出：加 offset 分页后箭头超复杂度基线（只许持平或下降）。
 * @param {Map<string, any>} liveScans ScanManager.scans
 * @param {object[]} ledgerRows listScans 返回的台账行
 * @returns {object[]}
 */
function mergeScanListRows(liveScans, ledgerRows) {
  const byId = new Map();
  for (const row of ledgerRows) {
    if (row && row.scanId) byId.set(row.scanId, { ...row, source: 'ledger', riskLevel: row.highestRisk ?? null });
  }
  // 内存里的在途/刚结束扫描覆盖台账同名条目（状态更新）
  for (const [scanId, s] of liveScans.entries()) byId.set(scanId, liveScanRow(scanId, s));
  return [...byId.values()].sort(byScanTimeDesc);
}

/**
 * [D413] 清单全量去重条数 = 台账全量（countScans 按 scanId 去重）+ 内存中尚未落账的 live。
 * live 都是刚发生的扫描（startedAt 最新）⇒ 已在账的 live id 必然出现在候选台账行里。
 * @param {Map<string, any>} liveScans
 * @param {object[]} ledgerRows
 * @returns {number}
 */
function countMergedScans(liveScans, ledgerRows) {
  const ledgerIds = new Set();
  for (const row of ledgerRows) if (row && row.scanId) ledgerIds.add(row.scanId);
  let liveOnly = 0;
  for (const scanId of liveScans.keys()) if (!ledgerIds.has(scanId)) liveOnly += 1;
  return countScans() + liveOnly;
}

/**
 * 创建扫描相关路由。
 * @param {object} [opts]
 * @param {import('../engine/ScanManager.js').ScanManager | import('../engine/worker/scanWorkerManager.js').ScanWorkerManager} [opts.scanManager] 不传则内部自建
 * @param {any} [opts.eventBus] 事件总线（默认取模块级 eventBus 单例）
 * @param {string} [opts.reportToken] 报告导出接口的访问令牌
 * @returns {import('express').Router}
 */
export function createRoutes({ scanManager, eventBus: bus = eventBus, reportToken } = {}) {
  const sm = scanManager || new ScanManager();
  const router = Router();
  const requireReport = createReportGuard(reportToken);

  // [D125] 报告读取（内存优先、台账兜底 + 统一合并裁决）抽到模块级，守 createRoutes 门面基线。
  const reportWithFallback = makeReportWithFallback(sm);

  // [P0-SEC 2026-09-08] scanId 形状校验：scanId 会被拼进导出响应的 Content-Disposition 文件名，
  // 且出现在日志里。引擎自身用 nanoid(10) 生成，但路由不得假定调用方传得对：
  // 带 CR/LF 的 id 可试响应头注入，带 ../ 的 id 会被任何后续“落盘/拉取”型逻辑当路径用。
  // 统一用 router.param 拦住所有 :id 端点（比逐路由判更不容易漏）。
  /** router.param 守卫：所有 :id 端点共用 scanId 形状校验。@param {import('express').Request} req @param {import('express').Response} res @param {import('express').NextFunction} next @param {string} id 扫描 id @returns {void} */
  router.param('id', (req, res, next, id) => {
    if (typeof id !== 'string' || !/^[A-Za-z0-9_-]{1,64}$/.test(id)) {
      return res.status(400).json({ code: ErrorCode.SCAN_ID_INVALID, data: null, message: 'scanId 格式非法' });
    }
    next();
  });

  /** POST /scan/start —— 启动扫描（限速 + 并发槽 + SSRF/scope 校验）。@param {import('express').Request} req @param {import('express').Response} res @returns {Promise<void>} */
  router.post('/scan/start', scanStartLimiter, async (req, res) => {
    const release = acquireScanSlot();
    if (!release) {
      return res.json({
        code: ErrorCode.ENGINE_BUSY,
        data: null,
        message: '引擎忙：并发扫描已达上限，请稍后再试',
      });
    }
    try {
      const sanitized = sanitizeStart(req.body); // 同步（测试契约）
      // [D356-4] SSRF/scope 校验已抽到模块级 validateStartTarget，避免路由箭头复杂度顶破 25。
      await validateStartTarget(sanitized);
      const scanId = await startClaimedScan({
        sm,
        bus,
        input: sanitized,
        target: sanitized.url,
        scope: sanitized.config?.scope,
        release,
      });
      res.json({ code: 0, data: { scanId }, message: 'ok' });
    } catch (e) {
      release();
      const err = e instanceof AppError ? e : new AppError(ErrorCode.UNKNOWN, e.message);
      // [P2-SEC 2026-09-08] 不把整段 e.stack 写进日志：本仓日志级别是 warn（不是 debug），
      // 且会落到 logs/engine.log（任本机用户可读）。框架层堆栈会带入调用方传入的
      // config/headers 片段（旧版 redact 不盖 JSON 形态的 key），现在只留栈顶一帧定位，
      // 完整堆栈降到 debug（需要时手动开）。
      const topFrame = String(e.stack || '').split('\n').slice(1, 3).join(' | ').trim();
      logger.warn(`启动扫描失败：${err.message}${topFrame ? `（${topFrame}）` : ''}`);
      logger.debug(`启动扫描失败堆栈：${e.stack || ''}`);
      res.json({ code: err.code, data: null, message: err.message });
    }
  });

  // [P2-11] 实时报告快照同样挂报告守卫（token 未设置时为 no-op，行为不变）
  /** GET /scan/:id —— 扫描状态与进度。@param {import('express').Request} req @param {import('express').Response} res @returns {void} */
  router.get('/scan/:id', requireReport, async (req, res) => {
    const found = await reportWithFallback(req.params.id);
    if (!found) {
      return res.json({ code: ErrorCode.SCAN_NOT_FOUND, data: null, message: '扫描不存在或已结束' });
    }
    const st = found.source === 'live' ? sm.status(req.params.id) : { status: 'completed', paused: false, retired: true, persisted: true };
    // [2026-10-01] 与导出同源脱敏（查看口径）：auth/proxy/db.* 打码；
    // cookieParams/headerParams 不掩（前端 PoC 渲染需要，且 poc 字段本就含同值）。
    const view = typeof sm.reportGen?.sanitizeForView === 'function' ? sm.reportGen.sanitizeForView(found.report) : found.report;
    res.json({
      code: 0,
      data: { ...view, source: found.source, status: st?.status ?? null, state: st },
      message: 'ok',
    });
  });

  // [P2-11] SSE 进度流挂报告守卫（事件内容含扫描目标与完整报告，见 ScanManager 脱敏 patch）
  /** GET /scan/:id/events —— SSE 实时事件流（EventSource 不能带头，token 走 query）。@param {import('express').Request} req @param {import('express').Response} res @returns {void} */
  router.get('/scan/:id/events', requireReport, (req, res) => {
    bus.toSSE(req.params.id, req, res);
  });

  /** POST /scan/:id/stop —— 停止扫描（未知 id 不回 code:0）。@param {import('express').Request} req @param {import('express').Response} res @returns {void} */
  router.post('/scan/:id/stop', requireReport, async (req, res) => {
    // 三种情形必须可区分（接口靶场实测：旧实现对不存在的 scanId 也返回 code:0 +
    // {stopped:false}，调用方据此以为"已经停了"；而终态扫描被改写成 'stopped'，
    // 交付报告里一次正常跑完的扫描成了"被人中断"）。
    const st = sm.status(req.params.id);
    if (!st) {
      return res.json({
        code: ErrorCode.SCAN_NOT_FOUND,
        data: { stopped: false },
        message: '扫描不存在或上下文已回收（完成 30s 后），无法停止',
      });
    }
    if (TERMINAL_STATUSES.includes(st.status)) {
      return res.json({
        code: 0,
        data: { stopped: false, alreadyFinished: true, status: st.status },
        message: `扫描已处于终态 ${st.status}，无需停止`,
      });
    }
    const ok = await sm.stop(req.params.id);
    res.json({ code: ok ? 0 : ErrorCode.SCAN_NOT_FOUND, data: { stopped: ok, status: ok ? 'stopped' : st.status }, message: ok ? 'ok' : '停止失败' });
  });

  // [实战最高频动作] 单点重测：调完参（level/risk/tamper/technique…）只重跑某个注入点。
  // POST /api/scan/:id/point/:pointId/retest   body: { config?: {...覆盖项} }
  // 旧实现只能整站重扫——调参验证一次要等几分钟。这里复用原扫描的 target + 新 config，
  // 通过 config.onlyPoint 把注入点收敛到目标点，请求量从数百降到几十，且对检测主流程零侵入。
  // 返回新的 scanId（与 /scan/start 一致，异步扫描，用 /scan/:id/report 取结果）。
  /** POST /scan/:id/point/:pointId/retest —— 单点复测（复用原扫描的 target/config）。@param {import('express').Request} req @param {import('express').Response} res @returns {Promise<void>} */
  router.post('/scan/:id/point/:pointId/retest', requireReport, async (req, res) => {
    const release = acquireScanSlot();
    if (!release) {
      return res.json({ code: ErrorCode.ENGINE_BUSY, data: null, message: '引擎忙：并发扫描已达上限，请稍后再试' });
    }
    try {
      const baseFound = await reportWithFallback(req.params.id);
      // 配置守卫 / onlyPoint 净化 / SSRF 校验都在 prepareRetest 内（与 /scan/start 同口径）。
      const { payload, merged, point } = await prepareRetest(baseFound?.report, req.params.pointId, req.body);
      const scanId = await startClaimedScan({
        sm,
        bus,
        input: payload,
        target: payload.url,
        scope: merged.scope,
        release,
      });
      res.json({
        code: 0,
        data: {
          scanId,
          point: { id: point.id, location: point.location, param: point.param, encoding: point.encoding || null },
          // 自报字段必须指向**引擎真正读的那个键**。内置引擎的 tamper 在
          // `config.wafEvasion.tamper`（见 scanConfigTuning / Detector），顶层 `tamper` 只有
          // sqlmap 桥接层用（input.config.sqlmap.tamper）。原来回显 `merged.tamper ?? null` ⇒
          // 用户设了 tamper 复测，接口报 "tamper: null"（说了没做）；而若有人从 sqlmap 面板
          // 串过来一个顶层 tamper，它会被报成"已应用"，实际内置引擎根本没看它（做了没说反过
          // 来更糟：报了一个不存在的效果）。
          configApplied: {
            level: merged.level ?? null,
            risk: merged.risk ?? null,
            tamper: merged.wafEvasion?.tamper ?? null, // 引擎真正读的键（顶层 tamper 只有 sqlmap 桥接层用）
            techniques: merged.techniques ?? null,
          },
        },
        message: 'ok',
      });
    } catch (e) {
      release();
      const err = e instanceof AppError ? e : new AppError(ErrorCode.UNKNOWN, e.message);
      logger.warn(`单点重测启动失败：${err.message}`);
      res.json({ code: err.code, data: null, message: err.message });
    }
  });

  // [P0-FIX] 暂停/续跑扫描（对标 sqlmap Ctrl+C 暂停语义；仅 running 可暂停、paused 可恢复）
  /** POST /scan/:id/pause —— 暂停扫描。@param {import('express').Request} req @param {import('express').Response} res @returns {void} */
  router.post('/scan/:id/pause', requireReport, async (req, res) => {
    const ok = await sm.pause(req.params.id);
    res.json({ code: ok ? 0 : ErrorCode.SCAN_NOT_FOUND, data: { paused: ok }, message: ok ? 'ok' : '扫描不在运行中，无法暂停' });
  });

  /** POST /scan/:id/resume —— 继续已暂停的扫描。@param {import('express').Request} req @param {import('express').Response} res @returns {void} */
  router.post('/scan/:id/resume', requireReport, async (req, res) => {
    const ok = await sm.resume(req.params.id);
    res.json({ code: ok ? 0 : ErrorCode.SCAN_NOT_FOUND, data: { resumed: ok }, message: ok ? 'ok' : '扫描未处于暂停状态' });
  });

  // [D125 2026-10-22] 人工裁决（confirmed / false_positive / accepted_risk / open）
  // 裁决是交付层标注：不改 verdict、exit code、风险等级或漏洞条数；复扫后按稳定指纹继续生效。
  // [D354] 同一入口顺带注册轻量状态路由（`GET /scan/:id/status`），见 registerReportMetaRoutes。
  registerReportMetaRoutes(router, requireReport, sm, reportWithFallback);

  /** GET /scan/:id/report —— 完整报告（内存优先，台账兜底）。@param {import('express').Request} req @param {import('express').Response} res @returns {void} */
  router.get('/scan/:id/report', requireReport, async (req, res) => {
    const found = await reportWithFallback(req.params.id);
    if (!found) {
      return res.json({ code: ErrorCode.SCAN_NOT_FOUND, data: null, message: '扫描不存在或已结束' });
    }
    // [P1-UX 2026-09-08] 查看报告同样带 PoC 证据（与导出同源、纯函数浅拷贝）：
    // 实战里「在界面上看到可复制的 curl」是开完台本后立刻要用的东西，不该为了一条命令再导一次报告。
    let data = found.report;
    // 台账里存的已经是 attachPoc 之后的形态；只对内存那份补挂，避免重复渲染。
    if (found.source === 'live' && typeof sm.reportGen?.attachPoc === 'function') {
      try {
        data = sm.reportGen.attachPoc(found.report);
      } catch { /* PoC 是增强项，失败不影响报告主体 */ }
    }
    // [2026-10-01] 与导出同源脱敏（查看口径，此前本端点返回未脱敏原 report ⇒ 两条口径）
    if (typeof sm.reportGen?.sanitizeForView === 'function') data = sm.reportGen.sanitizeForView(data);
    res.json({ code: 0, data: { ...data, source: found.source }, message: 'ok' });
  });

  // [交付场景] 两次扫描差异对比：修完漏洞后要能证明「确实修好了」。
  // GET /api/scan/:id/diff?base=<scanId>
  //   比对键 = location:param:technique（不用 pointId——每次扫描的 pointId 都是新生成的，
  //   用它比对会把「同一个注入点」算成新增+已修复各一条，结果毫无意义）。
  //   输出三组：fixed（基线有、本次无）/ new（本次有、基线无）/ remaining（两次都有）。
  /** GET /scan/:id/diff?base= —— 与基线扫描对比（新增/修复/未变）。@param {import('express').Request} req @param {import('express').Response} res @returns {void} */
  router.get('/scan/:id/diff', requireReport, async (req, res) => {
    const baseId = String(req.query.base || '').trim();
    if (!baseId) {
      return res.json({ code: ErrorCode.INVALID_ARGUMENT ?? 1, data: null, message: '缺少 base 参数（基线扫描 id）：/api/scan/<id>/diff?base=<scanId>' });
    }
    const cur = await reportWithFallback(req.params.id);
    const base = await reportWithFallback(baseId);
    if (!cur) return res.json({ code: ErrorCode.SCAN_NOT_FOUND, data: null, message: '当前扫描不存在' });
    if (!base) return res.json({ code: ErrorCode.SCAN_NOT_FOUND, data: null, message: '基线扫描不存在' });

    res.json({ code: 0, data: diffReports(base.report, cur.report), message: 'ok' });
  });

  /** GET /scan/:id/report/export?format=json|html|markdown|sarif|csv —— 报告导出（attachment）。@param {import('express').Request} req @param {import('express').Response} res @returns {Promise<void>} */
  router.get('/scan/:id/report/export', requireReport, async (req, res) => {
    const format = (req.query.format || 'json').toString().toLowerCase();
    // [P0-SEC 2026-09-08] format 白名单：它既进 Content-Type 又拼进 Content-Disposition 文件名，
    // 原实现直接透传 `req.query.format` → 带 `"` / CR / LF 的取值可闭合头字段或注入额外响应头。
    const FORMAT_EXT = { json: 'json', html: 'html', csv: 'csv', markdown: 'markdown', md: 'markdown', 'db-json': 'db.json', sarif: 'sarif' };
    if (!Object.prototype.hasOwnProperty.call(FORMAT_EXT, format)) {
      return res.status(400).json({ code: ErrorCode.INVALID_PARAM, data: null, message: 'format 非法，仅支持 json/html/csv/markdown/md/db-json/sarif' });
    }
    // [D125] 导出与查看/差异走同一个 reportWithFallback：内存优先、台账兜底，并统一合并
    // 人工裁决。此前导出自己再读一次台账，等于把「报告从哪来」复制成两份真相。
    // [D-REDACT 2026-10-12] ?redactPasswords=1 运行时覆盖（spec 5.3.1 规则 2）
    // [D243] 导出覆盖项（脱敏 / 不截断）抽成模块级函数：createRoutes 的行数与圈复杂度都贴基线，
    // 两个 `?xxx=1` 判断直接写在这里会让它超。
    const redactOverride = exportOverride(req.query);
    const found = await reportWithFallback(req.params.id);
    if (!found) {
      // 必须是 4xx：这是一条**文件下载**端点。历史上它返回 200 + `application/json` 且不带
      // Content-Disposition，而前端只判 `res.ok` 就把响应体另存盘 ⇒ 用户拿到一个装着
      // {"code":2001,"message":"扫描不存在或已结束"} 的 "report_xxx.csv"，看起来像报告坏了，
      // 实际是扫描早已被回收。实测复现过（2026-09-25）。
      // 只改这一条端点的状态码：`/scan/:id/diff` 那类 JSON 接口按 200+code 契约被前端正常解包。
      return res.status(404).json({ code: ErrorCode.SCAN_NOT_FOUND, data: null, message: '扫描不存在或已结束' });
    }
    const out = await sm.exportReport(req.params.id, format, found.report, redactOverride);
    if (out == null) {
      return res.status(404).json({ code: ErrorCode.SCAN_NOT_FOUND, data: null, message: '扫描不存在或已结束' });
    }
    // [P0-FIX 2026-09-28 接口靶场] db-json 无数据时必须明确拒绝，而不是发一个 4 字节的
    // "null" 附件：这是一条**下载**端点，用户看到的是 report_x.db.json 打不开/是空的，
    // 真实原因是这次扫描没带 config.extractScope（没做枚举/拖库）。
    if (format === 'db-json' && ['null', '{}', ''].includes(String(out).trim())) {
      return res.status(400).json({
        code: ErrorCode.INVALID_PARAM,
        data: null,
        message: '该扫描没有枚举/拖库数据，无可导出内容：请在 /scan/start 的 config 里带 extractScope（如 {mode:"dbs"}）或 enableExtract 后重扫',
      });
    }
    const contentTypes = {
      html: 'text/html; charset=utf-8',
      csv: 'text/csv; charset=utf-8',
      markdown: 'text/markdown; charset=utf-8',
      sarif: 'application/sarif+json; charset=utf-8',
      md: 'text/markdown; charset=utf-8',
      json: 'application/json; charset=utf-8',
      'db-json': 'application/json; charset=utf-8',
    };
    res.setHeader('Content-Type', contentTypes[format] || contentTypes.json);
    const ext = FORMAT_EXT[format];
    res.setHeader(
      'Content-Disposition',
      `attachment; filename="report_${req.params.id}.${ext}"`
    );
    // [D355] 分块写出（生成仍整串，属 D356）；不设 Content-Length，改走 chunked transfer。
    return respondExport(res, out, req.params.id, format);
  });

  registerAuxRoutes(router, { requireReport, reportWithFallback, sm }); // [D356] 任务账本 + [D433] 整套报告 ZIP
  // GET /api/scans —— 历史与在途扫描清单（台账 + 内存合并，服务端才是事实源）
  // 为什么必须有这条：Web/桌面端此前**没有**任何服务端历史可读 —— 上下文 30s 回收后
  // 报告就取不到，History 页显示的是浏览器 localStorage（换机器/清缓存/服务重启即丢）。
  // 台账（CLI 早就在写）第一次被接口暴露出来。注意它不在 PUBLIC_READONLY 里：
  // 清单含目标 URL 与结论，属扫描数据，必须带 token。
  // [D413] 支持 `offset` 分页；`total` 改为全量去重条数（旧实现 = 本页返回行数，
  //   台账超过 limit 条时首页/历史页永远只能说「共 50 条」）。
  /** GET /scans —— 历史扫描列表（分页：limit/offset；total=全量去重条数）。@param {import('express').Request} req @param {import('express').Response} res @returns {void} */
  router.get('/scans', requireReport, (req, res) => {
    const limit = Math.min(Math.max(Math.floor(Number(req.query.limit)) || 50, 1), 500);
    const rawOffset = Number(req.query.offset);
    const offset = Number.isFinite(rawOffset) && rawOffset > 0 ? Math.min(Math.floor(rawOffset), 100000) : 0;
    // [D413] 取「前 offset+limit 条」候选再合并排序切片：只取一段的话，内存里的在途扫描
    // 插进排序后会把页界挤错位。offset 上限 100000 防深翻页把索引读穿。
    const ledgerRows = listScans(limit + offset);
    const rows = mergeScanListRows(sm.scans, ledgerRows);
    res.json({
      code: 0,
      data: {
        total: countMergedScans(sm.scans, ledgerRows),
        offset,
        limit,
        scans: rows.slice(offset, offset + limit),
        ledgerRoot: ledgerRoot(),
      },
      message: 'ok',
    });
  });

  // GET /api/payloads?dbms=&technique= —— 只读查看 Payload 模板
  /** GET /payloads —— 当前生效的 payload 目录（只读元信息）。@param {import('express').Request} req @param {import('express').Response} res @returns {void} */
  router.get('/payloads', (req, res) => {
    const dbms = req.query.dbms?.toString();
    const technique = req.query.technique?.toString();
    let data;
    if (dbms && technique) {
      data = (PAYLOADS[dbms] && PAYLOADS[dbms][technique]) || [];
    } else if (dbms) {
      data = PAYLOADS[dbms] || {};
    } else {
      data = { ...PAYLOADS, fingerprint: FINGERPRINT };
    }
    res.json({ code: 0, data, message: 'ok' });
  });

  return router;
}

// 默认单例扫描管理器（供 index.js 优雅关闭时访问在途扫描状态）。
// [D356-2] `SQLI_SCAN_WORKER=1` 时换成子进程代理：扫描在独立 Worker 里跑，API 只拿快照；
// 默认仍是进程内 ScanManager（行为、测试、CLI 零变化）。
export const defaultScanManager = process.env.SQLI_SCAN_WORKER === '1'
  ? new ScanWorkerManager()
  : new ScanManager();

// 默认单例路由
export const scanRoutes = createRoutes({ scanManager: defaultScanManager });

// ── 注入点头去重（D92 立，D101 迁移至共享实现）────────────────────────────────
// 原 `dropInjectedHeadersFromAuth` 本地副本已移至 `core/authInjectionOverlap.js`
// （`dropInjectionOverlapFromAuth`，CLI 与 REST 单点实现）。迁移时的两处收紧：
//   ① 去重门从「testHeaders === true」改为「headerParams 与 auth.headers 实际同名」——
//      构造层对每个请求都写 `{...target.headerParams}`（injection.js:147），level≥3 无
//      testHeaders 时同名 auth 副本同样会静默顶替显式传入值（静默替换，不限于注入点）；
//   ② 新增 auth.cookie 同名对去重（cookieParams ∩ auth.cookie ⇒ 双份 `uid=<payload>; uid=1`
//      的生效顺序取决于目标解析，CLI 早已有 leftover 逻辑，REST 此前没有）。
// 调用点在 sanitizeStart 内（与 redactPasswords 同行，复杂度基线的原因见该行注释）。
