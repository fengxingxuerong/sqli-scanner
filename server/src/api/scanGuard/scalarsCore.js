// =====================================================================
// scalarsCore.js — buildGuardedConfig 的标量主序列（网络/调度/提取/响应锚点族）。
// 自 scanConfigGuard.js 拆出（纯搬移）：逐键 clamp 序列整段平移为函数，config 原地写。
// 依赖入参 scopeRules（safeUrl/csrf 的授权范围约束）——调用方保证顺序：
//   本函数先于 bespokeKeys（extractScope 隐含开 enableExtract 依赖此处已落的 enableExtract）。
//
// [D67 2026-10-14] 单函数（94 圈/172 行）按主题拆为 12 个 helper（逐字搬移，
// 零行为变化）：ratePerSec/rateGroup 由不同的「静默失效防护」理由驱动，各自成段；
// 段与段之间共享 config/cfg 原地写、键间无依赖，调用顺序 = 原语句顺序（守恒）。
// =====================================================================
import { clampInt, clampStr, pickInt, pickBool } from '../scanConfigUtils.js';
import { defaults } from '../../config/defaults.js';
import { logger } from '../../core/logger.js';
import { filterInScope } from '../../core/scopeGuard.js';
// [D41 2026-10-11] 注入点筛选三件套的归一化（与 TargetParser 同源，防两处口径漂移）
import { normalizeParamFilter, normalizeTestParameter } from '../../engine/paramSelection.js';

/**
 * —— 网络/调度：ratePerSec 类型归一 + rateGroup 形态收紧 ——
 * [REVERTED P2-3] ratePerSec 不 clamp（既有契约「原样透传 P0-P1③」），限速治理归
 * httpClient/defaults。但不 clamp ≠ 不管类型：下游用 Number.isFinite 严格判定而它**不转
 * 类型** ⇒ 数字字符串 "20" 被判成 0，而 0 的语义是「不限速」（tokenBucket.js:23）——
 * 刚设的闸门被静默关掉，且"键在值也在"所以 dropped 告警不响。这里只做类型归一：
 * 数字字符串→数字；非数字形态不写入 config（按 defaults 治理）并喊出来，绝不降级成不限速。
 * [2026-10-03] rateGroup：批量共享限速桶的组 id（优化项，非能力开关）。
 * 形态必须收紧：它会当 Map 的 key（组桶登记表），任意字符串 ⇒ 调用方可构造海量 key
 * 把桶表撑爆，或拼出与既有 scanId 撞名的 key 去蹭别的扫描的桶。故只认 [A-Za-z0-9_-]，
 * 非法形态**整体丢弃**并由 logger 喊出来（不静默降级：静默丢弃会让用户以为开了共享桶）。
 * @param {object} config 目标 config（原地写）
 * @param {object} cfg 请求载荷
 */
function applyRateGovernance(config, cfg) {
  if (cfg.ratePerSec !== undefined && cfg.ratePerSec !== null) {
    const raw = cfg.ratePerSec;
    const n = typeof raw === 'string' ? Number(raw.trim()) : raw;
    if (typeof n === 'number' && Number.isFinite(n)) config.ratePerSec = n;
    else logger.warn(`ratePerSec 值不可用作速率（${JSON.stringify(raw)}），已忽略并按默认限速治理；要不限速请显式传数字 0`);
  }
  if (cfg.rateGroup !== undefined && cfg.rateGroup !== null && cfg.rateGroup !== '') {
    const g = clampStr(cfg.rateGroup, undefined, 64);
    if (g && /^[A-Za-z0-9_-]{1,64}$/.test(g)) config.rateGroup = g;
    else logger.warn(`rateGroup 形态非法（只认字母/数字/下划线/连字符，最长 64），已忽略：${JSON.stringify(cfg.rateGroup)}`);
  }
}

/**
 * 调度/扫描级标量：并发、重试、超时、时间阈值、基线漂移重采样、level/risk、前后缀、提取总开关。
 * @param {object} config 目标 config（原地写）
 * @param {object} cfg 请求载荷
 */
function applySchedulingScalars(config, cfg) {
  const concurrency = pickInt(cfg, 'concurrency', defaults.concurrency, 1, 10);
  if (concurrency !== undefined) config.concurrency = concurrency;
  // [D354] 请求级并发上限（0 = 自动：concurrency × 4 且 ≥ 8）。上限 64 与连接池容量同量级，
  // 再高已无意义（Agent 侧本来就会排队）；真正的全局额度在 requestGate 的全局上限。
  const requestConcurrency = pickInt(cfg, 'requestConcurrency', defaults.requestConcurrency, 0, 64);
  if (requestConcurrency !== undefined) config.requestConcurrency = requestConcurrency;
  const retry = pickInt(cfg, 'retry', defaults.retry, 0, 5);
  if (retry !== undefined) config.retry = retry;
  const timeoutMs = pickInt(cfg, 'timeoutMs', defaults.timeoutMs, 1000, 60000);
  if (timeoutMs !== undefined) config.timeoutMs = timeoutMs;
  // [D352] 扫描总超时（整场上限，0=不限）：**不给默认值** —— "不传"就是"不限"。
  // 若拿 defaults.timeoutMs 顶替，等于把单请求超时又当整场上限用，正是 AGT-02 的老缺陷。
  // 上限 24h 是防"写个天文数字等于永不触发"的静默失效：要关就显式传 0。
  const totalTimeoutMs = pickInt(cfg, 'totalTimeoutMs', undefined, 0, 86400000);
  if (totalTimeoutMs !== undefined) config.totalTimeoutMs = totalTimeoutMs;
  const timeThresholdMs = pickInt(cfg, 'timeThresholdMs', defaults.timeThresholdMs, 100, 60000);
  if (timeThresholdMs !== undefined) config.timeThresholdMs = timeThresholdMs;
  // [D53] 时间提取基线漂移重采样间隔（0=关闭跟踪）。上限 1000 是防「写成 999999 等于永不补采」
  // 的静默失效：真要关就用 0，别用一个大到等于关的值（那和 --postprocess 传个不存在的路径一样
  // 属于「传了没生效」）。非法值由引擎侧 resolveTimeBaselineEvery 硬失败兜底。
  const timeBaselineEvery = pickInt(cfg, 'timeBaselineEvery', defaults.timeBaselineEvery, 0, 1000);
  if (timeBaselineEvery !== undefined) config.timeBaselineEvery = timeBaselineEvery;
  const level = pickInt(cfg, 'level', defaults.level, 1, 5);
  if (level !== undefined) config.level = level;
  const risk = pickInt(cfg, 'risk', defaults.risk, 1, 3);
  if (risk !== undefined) config.risk = risk;
  const prefix = clampStr(cfg.prefix, '', 200);
  if (prefix !== undefined) config.prefix = prefix;
  const suffix = clampStr(cfg.suffix, '', 200);
  if (suffix !== undefined) config.suffix = suffix;
  // [P1-CFG 2026-11-02] 缺省值取 defaults（= sharedDefaults 单源），不再硬编码 false：
  // 否则 sharedDefaults 改默认时 REST 入口不会跟着变，四个入口再次漂移。
  const enableExtract = pickBool(cfg, 'enableExtract');
  config.enableExtract = enableExtract !== undefined ? enableExtract : defaults.enableExtract;
}

/**
 * —— P0-S3 新增显式收编字段（原逻辑不变）——提取/导出族标量。
 * [T4 标定] 时间盲注自适应标定（--time-sec 自适应）+ 探测/提取 sleep 参数化透传。
 * [sqlmap 对标] 行范围导出：--start/--stop → dumpStart/dumpStop（绝对行号，clamp 0~1000000）。
 * @param {object} config 目标 config（原地写）
 * @param {object} cfg 请求载荷
 */
function applyExtractScalars(config, cfg) {
  const extractConcurrency = pickInt(cfg, 'extractConcurrency', defaults.extractConcurrency, 1, 16);
  if (extractConcurrency !== undefined) config.extractConcurrency = extractConcurrency;
  const dumpMaxRows = pickInt(cfg, 'dumpMaxRows', 50000, 1, 50000);
  if (dumpMaxRows !== undefined) config.dumpMaxRows = dumpMaxRows;
  const timeBlindSamples = pickInt(cfg, 'timeBlindSamples', defaults.timeBlindSamples, 3, 10);
  if (timeBlindSamples !== undefined) config.timeBlindSamples = timeBlindSamples;
  const timeBlindCalibrate = pickBool(cfg, 'timeBlindCalibrate');
  if (timeBlindCalibrate !== undefined) config.timeBlindCalibrate = timeBlindCalibrate;
  const timeBlindCalibrateMin = pickInt(cfg, 'timeBlindCalibrateMin', defaults.timeBlindCalibrateMin, 1, 30);
  if (timeBlindCalibrateMin !== undefined) config.timeBlindCalibrateMin = timeBlindCalibrateMin;
  const timeBlindSleepSec = pickInt(cfg, 'timeBlindSleepSec', defaults.timeBlindSleepSec, 1, 60);
  if (timeBlindSleepSec !== undefined) config.timeBlindSleepSec = timeBlindSleepSec;
  const timeProbeSleepSec = pickInt(cfg, 'timeProbeSleepSec', undefined, 1, 60);
  if (timeProbeSleepSec !== undefined) config.timeProbeSleepSec = timeProbeSleepSec;
  const timeExtractSleepSec = pickInt(cfg, 'timeExtractSleepSec', undefined, 1, 60);
  if (timeExtractSleepSec !== undefined) config.timeExtractSleepSec = timeExtractSleepSec;
  const maxColumnsGuess = pickInt(cfg, 'maxColumnsGuess', defaults.maxColumnsGuess, 1, 100);
  if (maxColumnsGuess !== undefined) config.maxColumnsGuess = maxColumnsGuess;
  const dumpRowLimit = pickInt(cfg, 'dumpRowLimit', defaults.dumpRowLimit, 1, 1000);
  if (dumpRowLimit !== undefined) config.dumpRowLimit = dumpRowLimit;
  const dumpStart = pickInt(cfg, 'dumpStart', defaults.dumpStart, 0, 1000000);
  if (dumpStart !== undefined) config.dumpStart = dumpStart;
  const dumpStop = pickInt(cfg, 'dumpStop', defaults.dumpStop, 0, 1000000);
  if (dumpStop !== undefined) config.dumpStop = dumpStop;
}

/**
 * [sqlmap 对标] 保活探测：--safe-url 仅放行 http(s)（SSRF 在 client.request 内逐请求校验）；
 * safeFreq clamp 1~10000。非法协议静默丢弃（不阻断启动）。
 * [P0-SEC 2026-09-08] safeUrl 也受授权范围约束：保活探测页常是另一个主机（/health 走网关），
 * 不校就等于开了一个「扫描器自己往圈外发请求」的旁路，而且会携带 Cookie/Authorization。
 * @param {object} config 目标 config（原地写）
 * @param {object} cfg 请求载荷
 * @param {object} scopeRules 授权范围规则（enabled + 域名清单）
 */
function applySafeUrlGuard(config, cfg, scopeRules) {
  if (typeof cfg.safeUrl === 'string' && /^https?:\/\//i.test(cfg.safeUrl.trim())) {
    const safeUrlInScope = !scopeRules.enabled || filterInScope([cfg.safeUrl.trim()], scopeRules).allowed.length > 0;
    if (!safeUrlInScope) {
      logger.warn(`safeUrl ${cfg.safeUrl.trim()} 越出授权范围（scope），已丢弃该配置`);
    } else {
      config.safeUrl = clampStr(cfg.safeUrl.trim(), '', 2000);
      const safeFreq = pickInt(cfg, 'safeFreq', defaults.safeFreq, 1, 10000);
      if (safeFreq !== undefined) config.safeFreq = safeFreq;
      // [D379 对标 sqlmap --safe-post] 保活 POST 体（随 safeUrl 同批生效）
      if (typeof cfg.safePost === 'string' && cfg.safePost.trim()) {
        config.safePost = clampStr(cfg.safePost.trim(), '', 4096);
      }
    }
  }
}

/**
 * [批次 5 补遗 2026-09-14] CSRF 会话层透传（KNOWN_CFG_KEYS 守卫要求：白名单键必须在
 * sanitizeStart 落地，否则 REST/API 路径收不到——CLI 单独走自己的映射不受影响）。
 * csrfUrl 与 safeUrl 同款：仅放行 http(s) + 受授权范围约束。
 * [位置修复 2026-09-14] 原插入落在 safeUrl 的 else 分支内 → 单独配置 csrfUrl（不带
 * safeUrl）时透传不执行，契约守卫 FAIL（5 键全 miss）。移出到顶层平级。
 * @param {object} config 目标 config（原地写）
 * @param {object} cfg 请求载荷
 * @param {object} scopeRules 授权范围规则
 */
function applyCsrfGuard(config, cfg, scopeRules) {
  if (typeof cfg.csrfUrl === 'string' && cfg.csrfUrl.trim()) {
    const csrfUrl = cfg.csrfUrl.trim();
    if (!/^https?:\/\//i.test(csrfUrl)) {
      logger.warn(`csrfUrl ${csrfUrl} 非法协议，已丢弃该配置`);
    } else if (scopeRules.enabled && filterInScope([csrfUrl], scopeRules).allowed.length === 0) {
      logger.warn(`csrfUrl ${csrfUrl} 越出授权范围（scope），已丢弃该配置`);
    } else {
      config.csrfUrl = clampStr(csrfUrl, '', 2048);
      if (typeof cfg.csrfTokenName === 'string' && cfg.csrfTokenName.trim()) {
        config.csrfTokenName = clampStr(cfg.csrfTokenName.trim(), '', 128);
      }
      if (typeof cfg.csrfMethod === 'string' && cfg.csrfMethod.trim()) {
        const m = cfg.csrfMethod.trim().toUpperCase();
        if (['GET', 'POST'].includes(m)) config.csrfMethod = m;
      }
      const csrfFreq = pickInt(cfg, 'csrfRefreshFreq', defaults.csrfRefreshFreq, 1, 10000);
      if (csrfFreq !== undefined) config.csrfRefreshFreq = csrfFreq;
      // [D379 对标 sqlmap --csrf-data] 取 token POST 的附加表单体
      if (typeof cfg.csrfData === 'string' && cfg.csrfData.trim()) {
        config.csrfData = clampStr(cfg.csrfData.trim(), '', 4096);
      }
      // [D423 对标 sqlmap --csrf-retries] 取 token 失败/缺失时的重试次数（0-10；0=只取一次）
      const csrfRetries = pickInt(cfg, 'csrfRetries', defaults.csrfRetries, 0, 10);
      if (csrfRetries !== undefined) config.csrfRetries = csrfRetries;
    }
  }
}

/**
 * --skip 参数名数组 + [D41 2026-10-11 对标 sqlmap -p/--param-exclude/--param-filter]
 * 注入点筛选三件套（REST 口径）。归一化/硬拒判据在 engine/paramSelection.js
 * （TargetParser 收口）；这里只做形态收紧：
 *   testParameter：字符串数组（clamp 32）；paramExclude：单串 clamp 200（正则合法性由引擎判，
 *   这里不 pre-parse —— JS RegExp 无内联 flag，提前编译两次只会制造口径分叉）；
 *   paramFilter：接受逗号串或数组，归一化走 normalizeParamFilter（未知位置在这里就拒）。
 * @param {object} config 目标 config（原地写）
 * @param {object} cfg 请求载荷
 */
function applyParamSelection(config, cfg) {
  if (Array.isArray(cfg.skipParams)) {
    const sp = [...new Set(cfg.skipParams.map((s) => String(s).trim()).filter(Boolean))].slice(0, 64);
    if (sp.length) config.skipParams = sp;
  }
  if (Array.isArray(cfg.testParameter)) {
    const tp = cfg.testParameter.map((s) => String(s).trim()).filter(Boolean).slice(0, 32);
    if (tp.length) config.testParameter = tp;
  } else if (typeof cfg.testParameter === 'string' && cfg.testParameter.trim()) {
    const tp = normalizeTestParameter(cfg.testParameter);
    if (tp) config.testParameter = tp;
  }
  const paramExclude = clampStr(cfg.paramExclude, '', 200);
  if (paramExclude) config.paramExclude = paramExclude;
  if (cfg.paramFilter != null) {
    try {
      const pf = normalizeParamFilter(cfg.paramFilter);
      if (pf) config.paramFilter = pf;
    } catch (e) {
      logger.warn(`paramFilter 形态非法，已忽略（${e?.message || e}）`);
    }
  }
}

/**
 * [D42 2026-10-11 对标 sqlmap --ignore-code / --randomize]（REST 口径，clamp 与 CLI 同源）。
 * @param {object} config 目标 config（原地写）
 * @param {object} cfg 请求载荷
 */
function applyIgnoreAndRandomize(config, cfg) {
  // [D42] ignoreCodes / [D380 对标 sqlmap --abort-code] abortCodes：同一口径 clamp
  // （100-599 整数、最多 16 个、去重）；循环处理避免两段同形代码触发重复代码门禁。
  for (const key of ['ignoreCodes', 'abortCodes']) {
    if (!Array.isArray(cfg[key])) continue;
    const codes = cfg[key]
      .map((n) => Number(n))
      .filter((n) => Number.isInteger(n) && n >= 100 && n <= 599)
      .slice(0, 16);
    if (codes.length) config[key] = [...new Set(codes)];
  }
  if (Array.isArray(cfg.randomize)) {
    const list = cfg.randomize.map((s) => String(s).trim()).filter(Boolean).slice(0, 16);
    if (list.length) config.randomize = list;
  }
}

/**
 * 导出/爬取并发 + [2026-10-02 竞品吸收] 各 opt-in 开关（paramMine/crawlBrowser/
 * skipStatic/validationSkip/pocRedactAuth/prefilterSinglePoint）。
 * [2026-10-02 竞品吸收] paramMine 参数挖掘总开关（TargetParser 6.6 步按 === true 严格判定）。
 * 走 pickBool 而非兜底透传（与 compactErrorTemplates 同理由）：`1`/`"true"` 若被收下，
 * 引擎侧不生效，又成「白名单有、引擎收不到」的假开关。
 * [2026-10-02 实战 P1-4] crawlBrowser：headless 浏览器爬取总开关（TargetParser 6.55 步
 * 按 === true 严格判定），与 paramMine 同口径。
 * [B-perf] skip-static 参数预筛选（对标 --skip-static）：boolean 化透传，默认关（opt-in）。
 * [P1-PERF 2026-09-08] 输入校验跳过的开关（默认 true，需能透传 false 才能关）。
 * [P0-SEC 2026-09-08] PoC 凭据脱敏开关（交付型报告建议开）。
 * [perf-FIX 2026-09-07] 单点目标 opt-in 预筛选：默认关闭（不配置时单点不预筛，行为与历史一致）。
 * @param {object} config 目标 config（原地写）
 * @param {object} cfg 请求载荷
 */
function applyConcurrencyAndMine(config, cfg) {
  const dumpConcurrency = pickInt(cfg, 'dumpConcurrency', defaults.dumpConcurrency, 1, 16);
  if (dumpConcurrency !== undefined) config.dumpConcurrency = dumpConcurrency;
  const dumpDatabaseConcurrency = pickInt(cfg, 'dumpDatabaseConcurrency', defaults.dumpDatabaseConcurrency, 1, 16);
  if (dumpDatabaseConcurrency !== undefined) config.dumpDatabaseConcurrency = dumpDatabaseConcurrency;
  // [D202] 表驱动：原 8 行逐键 pickBool 链与 scalarsEgress 的同形链在令牌窗口上
  // 反复重叠（duplication-guard 的 6 个重复块）。循环后逐键语义与顺序完全一致，
  // 不是放宽判据，是把重复代码真的删掉。
  for (const key of [
    'crawlForms', 'paramMine', 'crawlBrowser', 'skipStatic', 'validationSkip',
    'pocRedactAuth', 'confirmFormWrites', 'prefilterSinglePoint',
  ]) {
    const v = pickBool(cfg, key);
    if (v !== undefined) config[key] = v;
  }
}

/**
 * [B-perf] 响应相似度锚点（对标 --string / --not-string）：Detector.matchAnchors / _boundarySimilar
 * 消费 config.matchString / config.notString（此前不在白名单被静默丢弃）。字符串截断到 500。
 * [主代理收尾] 盲注响应匹配多指标布尔开关（严格 === true 才启用）。
 * @param {object} config 目标 config（原地写）
 * @param {object} cfg 请求载荷
 */
function applyResponseAnchors(config, cfg) {
  const matchString = clampStr(cfg.matchString, undefined, 500);
  if (matchString !== undefined) config.matchString = matchString;
  const notString = clampStr(cfg.notString, undefined, 500);
  if (notString !== undefined) config.notString = notString;
  const matchText = pickBool(cfg, 'matchText');
  if (matchText !== undefined) config.matchText = matchText;
  const matchTitle = pickBool(cfg, 'matchTitle');
  if (matchTitle !== undefined) config.matchTitle = matchTitle;
}

/**
 * [主代理收尾] matchCode = true（弱信号：真假状态码不同）或 { true, false } 期望状态码（100-599）。
 * @param {object} config 目标 config（原地写）
 * @param {object} cfg 请求载荷
 */
function applyMatchCode(config, cfg) {
  if (cfg.matchCode !== undefined && cfg.matchCode !== null) {
    const mc = cfg.matchCode;
    if (mc === true) {
      config.matchCode = true;
    } else if (typeof mc === 'object' && !Array.isArray(mc)) {
      const expected = {};
      const mcTrue = clampInt(mc.true, undefined, 100, 599);
      if (mcTrue !== undefined) expected.true = mcTrue;
      const mcFalse = clampInt(mc.false, undefined, 100, 599);
      if (mcFalse !== undefined) expected.false = mcFalse;
      if (Object.keys(expected).length) config.matchCode = expected;
    }
  }
}

/**
 * [主代理收尾] matchRegexp/trueRegexp/falseRegexp = 正则源文本（500 截断，非法正则引擎侧回落）。
 * @param {object} config 目标 config（原地写）
 * @param {object} cfg 请求载荷
 */
function applyRegexpAnchors(config, cfg) {
  const matchRegexp = clampStr(cfg.matchRegexp, undefined, 500);
  if (matchRegexp !== undefined) config.matchRegexp = matchRegexp;
  const trueRegexp = clampStr(cfg.trueRegexp, undefined, 500);
  if (trueRegexp !== undefined) config.trueRegexp = trueRegexp;
  const falseRegexp = clampStr(cfg.falseRegexp, undefined, 500);
  if (falseRegexp !== undefined) config.falseRegexp = falseRegexp;
}

/**
 * 尾部开关：[sqlmap 对标] 动态内容块自动排除 + 提取常见值缓存（此前未透传 → ctx.config
 * 永远缺此字段，检测器/提取器一律走 null/默认路径，对标能力形同虚设。透传 + defaults 落地）。
 * [P0-FIX 2026-09-10] 布尔盲注二级判据（组间稳定差异）开关 + 采样数。
 * @param {object} config 目标 config（原地写）
 * @param {object} cfg 请求载荷
 */
function applyTailSwitches(config, cfg) {
  const autoDynamicBlock = pickBool(cfg, 'autoDynamicBlock');
  config.autoDynamicBlock = autoDynamicBlock !== undefined ? autoDynamicBlock : defaults.autoDynamicBlock;
  const boolStableDiff = pickBool(cfg, 'boolStableDiff');
  config.boolStableDiff = boolStableDiff !== undefined ? boolStableDiff : defaults.boolStableDiff;
  const boolStableDiffSamples = pickInt(cfg, 'boolStableDiffSamples', defaults.boolStableDiffSamples, 2, 4);
  if (boolStableDiffSamples !== undefined) config.boolStableDiffSamples = boolStableDiffSamples;
  const predictOutput = pickBool(cfg, 'predictOutput');
  if (predictOutput !== undefined) config.predictOutput = predictOutput;
  const crawlDepth = pickInt(cfg, 'crawlDepth', defaults.crawlDepth, 0, 3);
  if (crawlDepth !== undefined) config.crawlDepth = crawlDepth;
}

/**
 * 逐键 clamp 主序列（D67 拆分为按主题的 helper；调用顺序 = 原语句顺序）。
 * @param {object} config 目标 config（原地写）
 * @param {object} cfg 请求载荷
 * @param {object} scopeRules 授权范围规则（safeUrl/csrf 段消费）
 */
export function guardScalarsCore(config, cfg, scopeRules) {
  applyRateGovernance(config, cfg); // —— 网络/调度 ——
  applySchedulingScalars(config, cfg);
  applyExtractScalars(config, cfg); // —— P0-S3 显式收编字段 ——
  applySafeUrlGuard(config, cfg, scopeRules);
  applyCsrfGuard(config, cfg, scopeRules);
  applyParamSelection(config, cfg);
  applyIgnoreAndRandomize(config, cfg);
  applyConcurrencyAndMine(config, cfg);
  applyResponseAnchors(config, cfg);
  applyMatchCode(config, cfg);
  applyRegexpAnchors(config, cfg);
  applyTailSwitches(config, cfg);
}
