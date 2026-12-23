// ============================================================================
// config.js —— 参数 → 运行配置的转换层（注入点 / 配置对象 / 枚举范围）
//
// 从 bin/cli.js 抽离，[拆上帝对象 2026-09-14]。抽离依据：整族依赖闭环，
// 族内仅 buildConfig→isEnumMode，族外为 0（脚本报的 buildConfig→main 是注释里
// 出现 `main()` 字样造成的假阳性，已逐行核实）。
//
// cli.js 保留 import 与 export —— 6 个测试文件从 '../bin/cli.js' 导入 buildConfig 等，
// 导入路径不变是硬约束。
//
// [D67 2026-10-14] buildConfig（169 圈/248 行）按语义拆为 16 个 apply* helper
//（逐字搬移，零行为变化）：CLI 是**显式键清单**式透传，段与段之间共享 config 原地写；
// 调用顺序 = 原语句顺序（守恒）——个别键有跨段顺序依赖（如 --tor 依赖 config.proxy
// 已由段 3 落值），改序前先读对应 helper 的注释。
// ============================================================================
import { parseHeaders, parseAuth } from './args.js';
// [D199] --alert 启动期校验：命令只认 argv 字面量，不落 config（见 cli/alert.js 的安全边界）
import { validateAlertCommand } from './alert.js';
// [D202] 强制面四键单源校验（CLI ⇄ REST 同一份判定）
import { FORCED_SURFACE_KEYS, normalizeForcedSurface } from '../../src/config/forcedSurfaces.js';
// [D205] --ai-report 的开扫前预检（env 不全直接拒绝，不让用户扫完三分钟才发现没配上）
import { assertAiReportUsable } from '../../src/services/aiReportCli.js';
import { readFileSync, existsSync } from 'node:fs';
import { logger } from '../../src/core/logger.js';
import { defaults } from '../../src/config/defaults.js';
import { PAYLOADS, enableDestructivePayloads } from '../../src/engine/payloads.js';
// [D42 2026-10-11] --second-req：二阶触发页抓包文件解析（与 -r 同源归一化）
import { parseRequestCollection } from '../../src/core/requestCollectionParser.js';
// [CodeQL js/regex-injection] 用户正则白名单校验（不直构 argv 串，见 core/safeUserRegex.js）
import { assertSafeUserRegex } from '../../src/core/safeUserRegex.js';

/**
 * Cookie 串（`a=1; b=2`）→ 键值对象；无 `=` 的片段忽略。
 * @param {string} raw @param {Record<string,string>} into
 */
export function parseCookiePairs(raw, into) {
  for (const pair of String(raw || '').split(';')) {
    const eq = pair.indexOf('=');
    if (eq > 0) {
      const name = pair.slice(0, eq).trim();
      const val = pair.slice(eq + 1).trim();
      if (name) into[name] = val;
    }
  }
  return into;
}

/**
 * --body 解析结果 → 该走哪条 body 通道。
 *
 * 为什么需要这个判定（[JSON-BODY-FIX 2026-09-20]）：help.js 写的 --body 语义是「JSON 对象
 * 字符串」，但原来一律摊进 bodyParams，而 TargetParser 对每个 body 值做 String(v) ——
 *   --body '{"user":{"id":1},"tags":["a","b"]}'
 * 实测只得到两个**结构上不可能注入**的点：body:user="[object Object]"、body:tags="a,b"；
 * 同一份 body 走 REST 的 jsonBody 会得到 4 个真叶子点（user.id / user.name / tags.0 / tags.1）。
 * 也就是「嵌套 JSON 注入点只有 REST 用户测得到」，而 CLI 用户看到的是一句未检出。
 * 引擎侧 _discoverJsonLeaves 早就有，缺的只是把 CLI 接过去。
 *
 * 判定刻意保持保守：**只有真含嵌套才切通道**。扁平 body 继续 bodyParams（urlencoded），
 * 既有行为一字不变 —— 否则会把"目标是表单接口、但顺手用了 JSON 语法写扁平 body"的
 * 既有扫描全改成 application/json，那是回归不是修复。
 *
 * [D155 2026-10-25] 上面那条保守规则只对「没声明 Content-Type」的情况成立。声明了
 * `application/json`（`--header` 或 `-r` 抓包带来的）却仍按 urlencoded 发，是另一件事：
 * 目标多半只吃 JSON、CT 不对直接 415/400 ⇒ 注入值从未进业务逻辑 ⇒ **静默 0 检出**。
 * 实测（`e2e/detect-surface-lab` 的 `/api/json`，只认 application/json）：
 *   `--method POST --body '{"id":1}' --header 'Content-Type: application/json'` → 0 检出。
 * 所以第二个参数只做**窄修复**：声明了 JSON 且 body 是对象/数组 ⇒ 走 jsonBody；
 * 没声明 CT 的调用方（含所有既有测试）行为逐位不变。
 * @param {unknown} parsed JSON.parse(args.body) 的结果
 * @param {string} [declaredContentType] 请求头里声明的 Content-Type（可带 charset 参数）
 * @returns {{ bodyParams: Record<string, any>, jsonBody: object|null }}
 */
export function resolveBodyChannel(parsed, declaredContentType) {
  const isObj = !!parsed && typeof parsed === 'object';
  const ct = String(declaredContentType || '').toLowerCase().split(';')[0].trim();
  const jsonish = ct === 'application/json' || ct === 'text/json' || /\+json$/.test(ct);
  // [D155] 显式声明 JSON：对象/数组一律走 jsonBody（扁平 JSON API 的常态）
  if (jsonish && isObj) return { bodyParams: {}, jsonBody: parsed };
  const isPlainObject = isObj && !Array.isArray(parsed);
  const hasNested = isPlainObject
    && Object.values(parsed).some((v) => v !== null && typeof v === 'object');
  return hasNested ? { bodyParams: {}, jsonBody: parsed } : { bodyParams: parsed ?? {}, jsonBody: null };
}

/**
 * [D155] 取本次调用**声明**的 Content-Type。
 *
 * 取值优先级**刻意与 buildAuth 一致**（args.headerObj 优先，否则才解析 --header）：
 * 本函数是用来判断「实际会发出去的报文声明了什么」，若它读到的是 --header 而 buildAuth
 * 用的是 -r 的 headerObj，就会出现「按 JSON 发 body、却声明 form」的自相矛盾报文 ——
 * 那种报文目标必然解析失败，比不修还糟。
 * 只读，不参与注入点筛选（Content-Type 在 buildInjectionTargets 里是排除项）。
 * @param {any} args 解析后的 CLI 参数
 * @returns {string} 未声明时返回空串
 */
export function declaredContentType(args) {
  /** @type {Record<string, any>} */
  let hdrs = {};
  if (args.headerObj) hdrs = { ...args.headerObj };
  else if (args.headers) hdrs = parseHeaders(String(args.headers)) || {};
  const k = Object.keys(hdrs).find((x) => /^content-type$/i.test(String(x)));
  return k ? String(hdrs[k]) : '';
}

/**
 * 由 CLI 参数解析「显式注入点目标」：--test-headers 时的请求头（除传输层/认证类）与 Cookie 键值。
 * 产物被 target 构造层消费（headerParams/cookieParams 每请求携带），并被 D101 的
 * auth 夹击去重（core/authInjectionOverlap.js）作为「显式键」输入。
 * @param {any} args 解析后的 CLI 参数
 * @returns {{cookieParams?: Record<string,string>, headerParams?: Record<string,string>}}
 */
export function buildInjectionTargets(args) {
  /** @type {{cookieParams?: Record<string,string>, headerParams?: Record<string,string>}} */
  const result = {};
  // [P0-FIX 2026-09-18] `--cookie` 本身就是「这个 Cookie 是注入面」的显式表达，不再要求
  // 同时给 `--test-headers`。此前 cookieParams 只能从 `--header 'cookie: …'` 那条路填进来，
  // 于是最主流的写法反而静默失效：实测 `--cookie uid=1 -u …/api/profile --level 5` 解析出
  // **0 个注入点** → 0 请求 → 报告「未检出」。cookie 型数字注入在 PHP/JSP 老系统上是高频洞，
  // 而「参数被忽略」比慢更糟——它看起来像一次干净的低风险扫描。
  // 是否真的投放 cookie 注入点仍由 TargetParser 的 level≥2 门控决定（与 sqlmap 同语义）。
  const cookieObj = parseCookiePairs(args.cookie, {});
  if (!args.testHeaders) {
    if (Object.keys(cookieObj).length) result.cookieParams = cookieObj;
    return result;
  }
  /** @type {Record<string,string>} */
  const hdrs = {};
  if (args.headerObj) Object.assign(hdrs, args.headerObj);
  const parsed = args.headers ? parseHeaders(args.headers) : undefined;
  if (parsed) Object.assign(hdrs, parsed);
  const EXCLUDE = new Set(['host', 'content-length', 'content-type', 'authorization']);
  /** @type {Record<string,string>} */
  const headerParams = {};
  for (const [k, v] of Object.entries(hdrs)) {
    const lk = String(k).toLowerCase();
    if (EXCLUDE.has(lk)) continue; // 传输层/认证类头排除
    if (lk === 'cookie') {
      // Cookie 头：解析为 k=v，填入 cookieParams（TargetParser 在 level≥2 生成 cookie 注入点）。
      // 同名键以 `--cookie` 为准（显式参数优先于从 --header 顺带解析出来的那一份）。
      for (const [name, val] of Object.entries(parseCookiePairs(v, {}))) {
        if (!(name in cookieObj)) cookieObj[name] = val;
      }
      continue;
    }
    headerParams[k] = v;
  }
  if (Object.keys(headerParams).length) result.headerParams = headerParams;
  if (Object.keys(cookieObj).length) result.cookieParams = cookieObj;
  return result;
}

// [2026-09-24] CLI 侧的**嵌套配置组**必须带 defaults 底重建。
//
// 为什么单独一个函数：引擎在 models.js:90/113 做的是**浅合并**（{...defaults,
// ...input.config}），REST 那侧由 sanitizeStart 逐组带底重建（见 api/scanRoutes.js
// 的同名注释），而 CLI 直接产 config 交给 ScanManager —— 这里整体替换一个组，
// 就等于把该组其余子键在引擎侧变成 undefined。
//
// 实测代价（本函数诞生的原因）：`--tamper space2comment` 过去产出
// `wafEvasion = {tamper:{…}}`（9 键只剩 1 键），而 scan/detect.js:398 的判据是
// `filterAdaptive === true` ⇒ 关键词「静默过滤」型目标上那一整轮自适应重跑**静默消失**
// （默认档 filterAdaptive=true 实测把靶场从 [error] 提到 [error,boolean]）。
// 扫描照常跑完、照常报绿，使用者完全看不出少了一轮绕过。
//
// @param {object} config buildConfig 的产物
// @param {string} name defaults 里的嵌套组名（wafEvasion / secondOrder / oob / blindRobust）
// @param {object} patch 本次 CLI 参数要覆盖的子键
// @returns {object} 带底合并后的组对象（可继续就地改其子键）
function patchGroup(config, name, patch = {}) {
  const base = defaults[name] && typeof defaults[name] === 'object' ? defaults[name] : {};
  config[name] = { ...base, ...(config[name] || {}), ...patch };
  return config[name];
}

// tamper 是 wafEvasion 里唯一的二级对象，同样带底（漏键后果同上）
function patchTamper(config, patch) {
  const waf = patchGroup(config, 'wafEvasion');
  waf.tamper = { ...defaults.wafEvasion.tamper, ...(waf.tamper || {}), ...patch };
  return waf.tamper;
}

// ── buildConfig 的 apply* helper（D67 自 127-480 行的单函数逐段搬移）────────────

/**
 * 扫描级别/风险/授权位：rateGroup、level、risk、productionMode/confirmDestructive、
 * xpAutoEnable、二阶写开关，以及 --risk=3 的高危池投放硬门。
 * [2026-10-03 CI #131] rateGroup 必须显式透传 —— buildConfig 是显式键清单，不加这行
 * CLI 批量生成的组 id 就到不了 target.config，getScanClient 拿到 undefined ⇒ 每个目标
 * 退化成独立的 per-scan 桶（实测 CI Linux：3 目标 × 6 req/s ≈ 18 req/s，「总量 ≤ rate」
 * 的保证静默失效；本机因引擎 CPU 处理慢、自然发包率到不了桶上限而被掩盖）。
 * 形态收紧与 REST 侧 scalarsCore 同口径：值由 cli.js 内部生成（batch-<base36>-<rand>，
 * 落在 [A-Za-z0-9_-] 内），这里不做二次校验；若未来开放成 CLI 旗标，必须先加同款字符集收紧。
 * --risk=3 注释见下方块内（[P0-FIX 2026-09-09] 高危池投放硬门）。
 * @param {object} config 目标 config（原地写）
 * @param {object} args CLI 参数
 */
function applyScanLevelAndRisk(config, args) {
  if (args.rateGroup) config.rateGroup = args.rateGroup;
  if (args.level != null) config.level = Math.max(1, Math.min(5, args.level));
  else if (args.crawl || args.forms) config.level = 5; // [UX] --crawl/--forms 隐含 level 5（TargetParser 要求）
  if (args.risk != null) config.risk = Math.max(1, Math.min(3, args.risk));
  // --risk=3：显式启用高危 payload 池（写文件 / RCE / 外连 / DoS 类向量）。
  // [P0-FIX 2026-09-09] 高危池投放必须 --confirm-destructive 硬门：risk=3 本身不是「授权声明」。
  // 旧行为是 `--risk 3` 直接往进程级 PAYLOADS 合并 DROP/写文件/RCE 向量，一行拼错就打到不相关的
  // 主机（一个进程只跑一个扫描时看不出来，共用引擎时污染面更大）。
  // 逃生口：--no-production-mode（靶场/自建演练环境）等价于已确认。
  config.productionMode = !args.noProductionMode;
  config.confirmDestructive = args.confirmDestructive === true;
  // [P0-SEC 2026-11-02] 报告 PoC 凭据默认脱敏（引擎默认同值，这里显式落键便于 --save-config 复现）。
  config.pocRedactAuth = args.pocRedactAuth !== false;
  // [P1-SAFE 2026-11-02] 自动发现的表单 POST 默认不投放；显式 --confirm-form-writes 才放行。
  config.confirmFormWrites = args.confirmFormWrites === true;
  // [2026-09-24] 不可逆动作拒绝位：MSSQL 的 os shell 通路在 xp_cmdshell 未启用时会自动发
  // `sp_configure 'xp_cmdshell',1; RECONFIGURE`（Exploiter.js:450，判据 `!== false`）。
  // 那是**实例级永久配置变更**，与「只读复核」不是同一件事；引擎侧一直支持拒绝，
  // 但这个键在 CLI/REST 都不存在 ⇒ 使用者无法把扫描留在授权边界内。
  // 默认保持 true（零行为变化），这里补的是**拒绝**的入口。
  if (args.noXpAutoEnable) config.xpAutoEnable = false;
  if (args.allowSecondOrderWrites) {
    patchGroup(config, 'secondOrder', { allowWrites: true });
  }
  if (config.risk >= 3) {
    if (!config.confirmDestructive && config.productionMode) {
      logger.warn(
        'ℹ --risk=3 但本次未投放高危 payload 池：写文件 / 命令执行 / 资源消耗型向量均**未发送**。' +
          '确认目标已书面授权且可承担影响时，加 --confirm-destructive（或在靶场用 --no-production-mode）。'
      );
      config.destructiveSuppressed = true;
    } else {
      try {
        enableDestructivePayloads(PAYLOADS, config.risk);
        logger.warn(
          '⚠️ --risk=3 + 已确认：高危 payload 池已投放（含文件读写 / 命令执行 / 外连探测 / 资源消耗型向量）。' +
            '仅在已获书面授权的渗透测试中使用，且注意本进程内其他扫描会共享同一份 payload 池。'
        );
      } catch (e) {
        logger.error(`高危 payload 池启用失败：${e.message}`);
      }
    }
  }
}

/**
 * 检测族开关：testFilter/testSkip/useRegistry + 注入点扩展开关（testHeaders/testPath）
 * + 参数挖掘/浏览器爬取。
 * @param {object} config 目标 config（原地写）
 * @param {object} args CLI 参数
 */
function applyTestFilterSwitches(config, args) {
  // --test-filter / --test-skip / --use-registry（对标 sqlmap --test-filter / --test-skip）
  if (args.testFilter) config.testFilter = args.testFilter;
  if (args.testSkip) config.testSkip = args.testSkip;
  if (args.useRegistry) config.useRegistry = true;
  // 注入点扩展开关（本期新增，默认关闭，零回归）：透传给 TargetParser 决定是否把请求头 / path 末段生成注入点
  if (args.testHeaders) config.testHeaders = true;
  if (args.testPath) config.testPath = true;
  // [D93] --test-param-names：参数名本身作为注入点（URL query 键名 + [D103] JSON body 键名
  // + [D105] XML body 元素名）
  if (args.testParamNames) config.testParamNames = true;
  // [2026-10-02 竞品吸收] --param-mine：参数挖掘总开关（TargetParser 6.6 步，Arjun 式发现隐藏参数）
  if (args.paramMine) config.paramMine = true;
  // [2026-10-02 实战 P1-4] --crawl-browser：headless 浏览器爬取（TargetParser 6.55 步，SPA 接口发现）
  if (args.crawlBrowser) config.crawlBrowser = true;
}

/**
 * 登录编排 + 技术位限定（--technique 白名单过滤）。
 * [批次14 实战 P1-6] 登录编排最小版：--login-url 开启，凭据复用 --auth user:pass
 *（basic/digest 形态解析出的 username/password 正是表单登录要的凭据）。
 * 字段名默认由登录页 HTML 自动探测（loginFlow.detectLoginFields），显式 flag 可覆盖。
 * @param {object} config 目标 config（原地写）
 * @param {object} args CLI 参数
 */
function applyLoginAndTechnique(config, args) {
  if (args.loginUrl) {
    const cred = parseAuth(args.auth || '', 'basic');
    if (!cred || !cred.basic || !cred.basic.username) {
      throw new Error('--login-url 需要 --auth user:pass 提供登录凭据（表单登录无凭据没有意义）');
    }
    config.login = {
      url: args.loginUrl,
      username: cred.basic.username,
      password: cred.basic.password,
      ...(args.loginUserField ? { usernameField: args.loginUserField } : {}),
      ...(args.loginPassField ? { passwordField: args.loginPassField } : {}),
    };
  }
  if (args.technique) {
    // [realcap 2026-12-13] 未知 technique 不得静默过滤后回落默认池：实测
    // `--technique bogus` 照常全量扫描并 exit 2，用户以为只测了指定通道；
    // 帮助里宣传的 BEUSTQ 单字母此前也不在白名单内，同样被静默吞掉。
    // 与未知开关同一政策：宁可拒绝启动，不静默降级。字母映射对齐 sqlmap：
    // B=boolean E=error U=union S=stacked T=time Q=inline，A=全部。
    const valid = ['union', 'error', 'boolean', 'time', 'stacked', 'oob', 'inline', 'second_order'];
    const letters = { b: 'boolean', e: 'error', u: 'union', s: 'stacked', t: 'time', q: 'inline' };
    const raw = String(args.technique).split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
    const list = [];
    for (const token of raw) {
      if (valid.includes(token)) list.push(token);
      else if (token === 'a') list.push(...valid);
      else if (/^[beustq]+$/.test(token)) list.push(...[...token].map((ch) => letters[ch]));
      else throw new Error(`--technique 未知技术：${token}（支持 ${valid.join('/')} 或 BEUSTQ 字母）`);
    }
    if (list.length) config.techniques = [...new Set(list)];
  }
}

/**
 * [2026-10-12 优化空间勘查 §A2] NoSQL / OOB 两个默认关通道的 CLI 入口（旗标 + 档案整组透传）：
 *   ① --no-sql / --oob：只开总开关（enabled=true），子键保持引擎默认；
 *   ② args.noSql / args.oob 为对象（来自 --config 档案）：带底合并进 config ——
 *      必须走 patchGroup 而不是整体赋值，否则该组其余子键在引擎侧变 undefined
 *      （wafEvasion 曾因此静默丢掉整轮自适应重跑，见 patchGroup 头部取证）。
 * REST/UI 早已可达（KNOWN_CFG_KEYS 有 oob/noSql）；本条补的是 CLI/脚本侧。
 * @param {object} config 目标 config（原地写）
 * @param {object} args CLI 参数
 */
function applyChannelToggles(config, args) {
  if (args.noSql === true) patchGroup(config, 'noSql', { enabled: true });
  else if (args.noSql && typeof args.noSql === 'object') patchGroup(config, 'noSql', args.noSql);
  // [D203] --ldap / --xpath 把非 SQL 通道收窄到显式选中的类别（argv > 档案 > 默认）：
  // 两个同给则两类都跑；与 --no-sql 同给时以本次选中的类别为准（flags 后写覆盖 kinds）。
  // 只开总开关会连同默认的 nosql/graphql/ssti 一起跑，对 LDAP/XPath 目标是纯噪声请求。
  const channelKinds = [];
  if (args.ldap === true) channelKinds.push('ldap');
  if (args.xpath === true) channelKinds.push('xpath');
  if (channelKinds.length) patchGroup(config, 'noSql', { enabled: true, kinds: channelKinds });
  if (args.oob === true) patchGroup(config, 'oob', { enabled: true });
  else if (args.oob && typeof args.oob === 'object') patchGroup(config, 'oob', args.oob);
  // [D87] --oob-interactsh：外部协作端隧道。开总开关 + interactsh 子开关；
  // 首个候选协作端数组/单服务器仍可由 --config 档案覆盖（patchGroup 带底合并，不整体赋值）。
  if (args.oobInteractsh === true) {
    patchGroup(config, 'oob', { enabled: true, interactsh: { enabled: true } });
  }
  // [D108] --oob-background：背景哨兵。background 是组内对象键，patchGroup 是浅合并 ——
  // 直接传 { background: { enabled: true } } 会把默认的 maxRequests/timeoutMs/headers 抹掉
  // （引擎侧读到 undefined）。必须带底合并：defaults.background ← 已有配置 ← 本次开关。
  if (args.oobBackground === true) {
    const cur = (config.oob && config.oob.background) || {};
    patchGroup(config, 'oob', {
      enabled: true,
      background: { ...defaults.oob.background, ...cur, enabled: true },
    });
  }
}

/**
 * tamper + 出口/代理层：--tamper、--proxy、--scope、--insecure、--cert、
 * --request-script、--postprocess。
 * [P0-SEC] --scope：授权范围硬约束（CIDR/域名/URL 前缀，逗号分隔）；空=不启用（零行为变化）。
 * 引擎侧 scopeGuard 在目标解析与每一跳重定向前校验，越界直接拒发。
 * [D32 实战 P0-1] --request-script：自定义请求变换脚本（签名/加密参数接口）。
 * 与 --cert 同层级（出口层），但加载失败是**硬失败**：ScanManager.start 里抛错、扫描不启动
 *（静默忽略脚本 = 跑一整轮全被目标拒的请求，最后产出「未检出」）。
 * [D52] --postprocess：自定义响应解密脚本。与 requestScript 同口径——入口只透传路径，
 * 存在性/RESPONSE_SCRIPT_DIR 白名单/导出形态三道校验在 ScanManager.start 硬失败。
 * @param {object} config 目标 config（原地写）
 * @param {object} args CLI 参数
 */
function applyTamperAndEgress(config, args) {
  if (args.tamper) {
    // 自定义 tamper 文件已在 main() 经 resolveTamperPlugins 异步解析（args.tamperResolved）
    const plugins = Array.isArray(args.tamperResolved) && args.tamperResolved.length
      ? args.tamperResolved
      : String(args.tamper).split(',').map(s => s.trim()).filter(Boolean);
    if (plugins.length) {
      patchTamper(config, { enabled: true, plugins, intensity: 'medium' });
    }
  }
  if (args.proxy) config.proxy = args.proxy;
  if (args.scope) {
    const rules = String(args.scope).split(',').map(s => s.trim()).filter(Boolean);
    if (rules.length) config.scope = rules;
  }
  // --insecure：config.insecureTls=true（HttpClient 换用 rejectUnauthorized:false 专用 Agent）
  if (args.insecureTls) config.insecureTls = true;
  // --cert：mTLS 客户端证书 PEM 路径（证书+私钥同文件；引擎加载时校验形状，失败抛错）
  if (typeof args.clientCert === 'string' && args.clientCert) config.clientCert = args.clientCert;
  if (typeof args.requestScript === 'string' && args.requestScript) config.requestScript = args.requestScript;
  if (typeof args.postprocess === 'string' && args.postprocess) config.postprocess = args.postprocess;
}

/**
 * 时间基线漂移重采样 + Bearer 续期 + 输入校验开关。
 * [D53] --time-baseline-every：时间提取基线漂移重采样间隔（非负整数，0=关闭跟踪）。
 * 非法值**拒启动**（与 --fetch-using 同口径）：静默回落等于用户以为关了实际没关（或反之）。
 * ⚠ 判据用 `!= null` 而不是「非空串才校验」：给了开关却给空值属于**输入错误**，
 * 静默当成没给 ⇒ 用户以为关了（或设了）实际相反，正是「传了没生效」红线。
 * [D36 实战 P0-2] --refresh-url：Bearer 自动续期。只给 URL 也能用（刷新凭据走会话 Cookie）；
 * --refresh-token / --refresh-field 是可选精调。非法 URL 由入口 guard 丢弃并 warn（不静默启用半套）。
 * --no-validation-skip：显式关闭输入校验短路（引擎默认开）；不影响预筛 prefilter。
 * [P0-FIX 2026-09-09] --no-proxy-bypass-local：显式恢复「本地也走环境变量代理」。
 * @param {object} config 目标 config（原地写）
 * @param {object} args CLI 参数
 */
function applyTimeAndRefresh(config, args) {
  if (args.timeBaselineEvery != null) {
    const raw = String(args.timeBaselineEvery).trim();
    const n = /^\d+$/.test(raw) ? Number(raw) : NaN;
    if (!Number.isInteger(n)) {
      throw new Error(`--time-baseline-every 只认非负整数（0=关闭漂移跟踪），收到：${args.timeBaselineEvery}`);
    }
    config.timeBaselineEvery = n;
  }
  if (typeof args.refreshUrl === 'string' && args.refreshUrl.trim()) {
    const br = { url: args.refreshUrl.trim() };
    if (typeof args.refreshToken === 'string' && args.refreshToken.trim()) br.refreshToken = args.refreshToken.trim();
    if (typeof args.refreshField === 'string' && args.refreshField.trim()) br.tokenField = args.refreshField.trim();
    config.bearerRefresh = br;
  }
  if (args.noValidationSkip) config.validationSkip = false;
  if (args.proxyBypassLocal === true) config.proxyBypassLocal = true;
  else if (args.proxyBypassLocal === false) config.proxyBypassLocal = false;
}

/**
 * DBMS 指定 + 二阶触发（URL 与整请求文件两条入口）。
 * [对标 sqlmap --dbms] 强制指定 DBMS（scanRunner 消费：跳过指纹直接按指定库检测）。
 * [D42 2026-10-11 对标 sqlmap --second-req] 二阶触发页整请求文件：
 * 触发页常需 POST + 认证头 + CSRF —— --second-order <url> 只有 URL，表达不了这些。
 * 与 -r 共用同一解析器（Burp/curl/HAR 集合格式都吃）；方法/头/体原样进
 * secondOrder.triggerRequest，幂等门与 SSRF 校验仍由引擎/路由层执行（不在此放行）。
 * @param {object} config 目标 config（原地写）
 * @param {object} args CLI 参数
 */
/**
 * [D301] secondOrder 整组档案透传（对齐 noSql/oob 的 §A2 先例）：--config 档案可写
 * {"secondOrder":{"enabled":true,"triggerUrls":[…],"diffJudge":true,…}}，必须 patchGroup
 * 带底合并（整体赋值会让组内其余子键在引擎侧变 undefined）。旗标派生字段
 *（--second-order / --second-req / --allow-second-order-writes）在调用方后段覆盖同一组
 *（argv > 档案的既定优先级）。缺这个口的后果：diffJudge 等子键 CLI/脚本用户零可达
 *（与 extractScope/§A2 同型的「能力在、入口缺一半」病灶）。
 * 独立成函数的原因：applyDbmsAndSecondOrder 贴着软上限，分支放新函数（远低于上限）。
 * @param {object} config 目标 config（原地写）
 * @param {object} args CLI 参数
 */
function applySecondOrderGroup(config, args) {
  if (args.secondOrder && typeof args.secondOrder === 'object' && !Array.isArray(args.secondOrder)) {
    patchGroup(config, 'secondOrder', args.secondOrder);
  }
}

function applyDbmsAndSecondOrder(config, args) {
  applySecondOrderGroup(config, args);
  if (args.dbms) config.dbms = String(args.dbms).trim();
  if (args.secondOrderUrl && /^https?:\/\//i.test(args.secondOrderUrl)) {
    const so = patchGroup(config, 'secondOrder', { enabled: true });
    so.triggerUrls = [...(so.triggerUrls || []), args.secondOrderUrl];
  }
  if (typeof args.secondReq === 'string' && args.secondReq) {
    let coll;
    try {
      coll = parseRequestCollection(readFileSync(args.secondReq, 'utf-8'));
    } catch (e) {
      throw new Error(`--second-req 文件读取失败：${args.secondReq}（${e?.message || e}）`, { cause: e });
    }
    if (!coll.requests.length) {
      throw new Error(`--second-req 请求文件解析失败（未见合法请求行）：${args.secondReq}`);
    }
    const r0 = coll.requests[0];
    if (coll.requests.length > 1) {
      logger.warn(`--second-req 识别出 ${coll.requests.length} 个请求，只取第 1 个：${r0.label || r0.url}`);
    }
    if (!/^https?:\/\//i.test(r0.url)) {
      throw new Error(`--second-req 第 1 个请求不是 http(s) URL：${r0.url}`);
    }
    const so = patchGroup(config, 'secondOrder', { enabled: true });
    so.triggerRequest = {
      url: r0.url,
      method: String(r0.method || 'GET').toUpperCase(),
      headers: r0.headers && typeof r0.headers === 'object' ? r0.headers : {},
      body: typeof r0.body === 'string' ? r0.body : '',
    };
  }
}

/**
 * [D42 2026-10-11] 对标 sqlmap 的码/格式族：--ignore-code / --randomize /
 * --dump-format / --fetch-using（非法一律拒启动，不静默回落）。
 * @param {object} config 目标 config（原地写）
 * @param {object} args CLI 参数
 */
/**
 * [D245 对标 sqlmap --dump-file / --csv-del] 导出层两个参数：产物落盘路径与 CSV 分隔符。
 * 抽成独立函数的理由：`applyD42CodesAndFormats` 的圈复杂度已到软上限（15），内联会超。
 * @param {Record<string, any>} config 目标配置（原地写入）
 * @param {any} args CLI 参数
 * @returns {void}
 */
function applyExportPaths(config, args) {
  // --dump-file：绝对路径直接用，相对名落在 --out 目录内（落盘侧解析）
  if (args.dumpFile != null && String(args.dumpFile).trim()) config.dumpFile = String(args.dumpFile).trim();
  // --csv-del：单字符，或 `\t` 表示制表符（Excel 本地化场景）；多字符直接拒启动，不静默回落
  if (args.csvDelimiter != null && String(args.csvDelimiter).trim()) {
    const d = String(args.csvDelimiter);
    if (d === '\\t') config.csvDelimiter = '\t';
    else if (d.length === 1) config.csvDelimiter = d;
    else throw new Error(`--csv-del 只认单个字符（或用 \\t 表示制表符），收到：${d}`);
  }
}

/**
 * [D380 对标 sqlmap --abort-code] 命中指定 HTTP 状态码即中止整场扫描（风控/封禁早停）。
 * 独立函数而非折进 applyD42CodesAndFormats：后者圈复杂度已贴软上限（见其注释）。
 * @param {Record<string, any>} config @param {any} args
 */
function applyAbortCode(config, args) {
  if (args.abortCode == null || !String(args.abortCode).trim()) return;
  const codes = String(args.abortCode)
    .split(',')
    .map((s) => Number(s.trim()))
    .filter((n) => Number.isInteger(n) && n >= 100 && n <= 599)
    .slice(0, 16);
  if (!codes.length) throw new Error(`--abort-code 无法解析出合法状态码（100-599，逗号分隔）：${args.abortCode}`);
  config.abortCodes = [...new Set(codes)];
}

/**
 * [D380 对标 sqlmap --unstable] 弱网档：默认 retry / timeoutMs / timeBlindSleepSec 翻倍，
 * 仅作用于**未显式指定**的项（sqlmap 同样只翻默认值）。三个上限沿用本仓既有 clamp：
 * retry 上限 5（sqlmap 默认 3→6，本仓 REST 闸门是 0..5）、timeoutMs 上限 60000、sleep 上限 60。
 * 不复制 sqlmap 的 forcePartial（本仓无 partial 模式概念）。
 * @param {Record<string, any>} config @param {any} args
 */
function applyUnstableProfile(config, args) {
  if (args.unstable !== true) return;
  if (!(Number.isFinite(args.httpTimeoutMs) && args.httpTimeoutMs > 0)) {
    config.timeoutMs = Math.min(60000, defaults.timeoutMs * 2);
  }
  if (!Number.isFinite(args.retries)) {
    config.retry = Math.min(5, defaults.retry * 2);
  }
  if (!args.timeSec) {
    config.timeBlindSleepSec = Math.min(60, defaults.timeBlindSleepSec * 2);
  }
}

/**
 * [2026-12-24] --fast：显式提速档。
 *
 * 只压「布尔确认的重复采样」，不动任何判据/阈值：
 *   blindRobust.booleanSamples 3→2、blindRobust.baselineSamples 5→3、boolStableDiffSamples 3→2。
 * 实测（Juice/VAmPI/DVWA 三目标、boolean 单技术）：请求 -9%~-12%，墙钟 -5%~-28%，检出不变；
 * 抖动明显或弱网目标不要用（那类目标需要的是 --unstable，两者互斥）。
 * @param {Record<string, any>} config @param {any} args
 */
function applyFastProfile(config, args) {
  if (args.fast !== true) return;
  if (args.unstable === true) {
    throw new Error('--fast 与 --unstable 互斥：前者减少采样，后者为弱网增加采样与超时');
  }
  patchGroup(config, 'blindRobust', { booleanSamples: 2, baselineSamples: 3 });
  config.boolStableDiffSamples = 2;
}

function applyD42CodesAndFormats(config, args) {
  if (args.ignoreCode != null && String(args.ignoreCode).trim()) {
    const codes = String(args.ignoreCode)
      .split(',')
      .map((s) => Number(s.trim()))
      .filter((n) => Number.isInteger(n) && n >= 100 && n <= 599)
      .slice(0, 16);
    if (codes.length) config.ignoreCodes = [...new Set(codes)];
    else throw new Error(`--ignore-code 无法解析出合法状态码（100-599，逗号分隔）：${args.ignoreCode}`);
  }
  if (args.randomize != null && String(args.randomize).trim()) {
    const list = String(args.randomize).split(',').map((s) => s.trim()).filter(Boolean).slice(0, 16);
    if (list.length) config.randomize = list;
  }
  if (args.dumpFormat != null && String(args.dumpFormat).trim()) {
    const fmt = String(args.dumpFormat).trim().toLowerCase();
    if (!['csv', 'sql', 'html', 'json'].includes(fmt)) {
      throw new Error(`--dump-format 只认 csv/sql/html/json，收到：${args.dumpFormat}`);
    }
    config.dumpFormat = fmt;
  }
  // [D245] --dump-file / --csv-del：两个导出层参数抽成独立函数 ——
  // applyD42CodesAndFormats 的圈复杂度已到软上限，直接内联会超。
  applyExportPaths(config, args);
  // [D50 2026-10-12] --fetch-using：盲注提取比较算子（非法直接拒启动，不静默回落）
  if (args.fetchUsing != null && String(args.fetchUsing).trim()) {
    const op = String(args.fetchUsing).trim().toLowerCase();
    if (!['gt', 'between'].includes(op)) {
      throw new Error(`--fetch-using 只认 gt/between，收到：${args.fetchUsing}`);
    }
    config.fetchUsing = op;
  }
}

/**
 * 提取复核/预筛/WAF 探测 + [D41 2026-10-11 对标 sqlmap -p/--param-exclude/--param-filter]
 * 注入点筛选三件套（CLI 侧只做形态透传，归一化在 engine/paramSelection.js）。
 * @param {object} config 目标 config（原地写）
 * @param {object} args CLI 参数
 */
function applyVerifyAndParamSelection(config, args) {
  if (args.extractVerify === true) patchGroup(config, 'blindRobust', { extractVerify: true });
  else if (args.extractVerify === false) patchGroup(config, 'blindRobust', { extractVerify: false });
  if (args.smart) config.prefilter = true;
  // [D44 2026-10-11] --active-waf-probe：扫描期主动 WAF 探测总开关（REST 同名键既有，
  // 白名单在 scanRoutes.js:104；探测请求预算 = 良性 1 + 向量 4（连接级失败向量重试 +1））
  if (args.activeWafProbe) config.activeWafProbe = true;
  const _testParam = args.testParam != null ? String(args.testParam).split(',').map((s) => s.trim()).filter(Boolean).slice(0, 32) : null;
  if (_testParam && _testParam.length) config.testParameter = _testParam;
  if (args.paramExclude != null && String(args.paramExclude).trim()) config.paramExclude = String(args.paramExclude).slice(0, 200);
  if (args.paramFilter != null && String(args.paramFilter).trim()) config.paramFilter = String(args.paramFilter).slice(0, 200);
}

/**
 * [P0 2026-09-09 实战批次] 失效值替换（对标 sqlmap --invalid-bignum/--invalid-logical/--invalid-string）：
 * 布尔盲注的有效值前缀替换为随机大数/恒真逻辑式/随机串，规避缓存页/静态页噪声。
 * @param {object} config 目标 config（原地写）
 * @param {object} args CLI 参数
 */
function applyInvalidValue(config, args) {
  if (args.invalidBignum) config.invalidValue = 'bignum';
  else if (args.invalidLogical) config.invalidValue = 'logical';
  else if (args.invalidString) config.invalidValue = 'string';
}

/**
 * [P0 2026-09-09 实战批次] 已知注入点直通：--known-point "param=id;quote=';paren=);techniques=union,error"
 * 键值对用 ; 分隔（techniques 值内含逗号，与 --technique 同名法）
 * 手工确认的可注入参数跳过预筛选与闭合探测；techniques 限定技术位。
 * @param {object} config 目标 config（原地写）
 * @param {object} args CLI 参数
 */
function applyKnownPoint(config, args) {
  if (!args.knownPoint) return;
  try {
    const kp = {};
    for (const pair of String(args.knownPoint).split(';')) {
      const i = pair.indexOf('=');
      if (i <= 0) continue;
      const k = pair.slice(0, i).trim();
      const v = pair.slice(i + 1).trim();
      if (k === 'param') kp.param = v;
      else if (k === 'quote') kp.quote = v;
      else if (k === 'paren') kp.paren = v;
      else if (k === 'techniques') kp.techniques = v;
    }
    if (kp.param) {
      config.knownPoint = { param: kp.param };
      if (kp.quote != null) config.knownPoint.quote = kp.quote;
      if (kp.paren != null) config.knownPoint.paren = kp.paren;
      if (kp.techniques) {
        const valid = ['union', 'error', 'boolean', 'time', 'stacked', 'oob', 'inline', 'second_order'];
        const list = String(kp.techniques).split(',').map((s) => s.trim().toLowerCase()).filter((t) => valid.includes(t));
        if (list.length) config.knownPoint.techniques = list;
      }
    } else {
      logger.warn('--known-point 缺少 param= 键，已忽略（示例：--known-point "param=id,quote=\',techniques=union"）');
    }
  } catch (e) {
    logger.warn(`--known-point 解析失败，已忽略：${e.message}`);
  }
}

/**
 * 限速三件套（对标 sqlmap --delay / --reqrate / --max-requests）+ 高级检测参数
 *（对标 sqlmap --prefix/--suffix/--string/--not-string/--code/--text-only/--titles/--regexp）。
 * @param {object} config 目标 config（原地写）
 * @param {object} args CLI 参数
 */
function applyThrottleAndAdvanced(config, args) {
  if (args.delaySec > 0) config.delay = Math.min(Number(args.delaySec) || 0, 60);
  if (args.reqRate > 0) config.reqRate = Number(args.reqRate) || 0;
  if (args.maxRequests > 0) config.maxReq = Number(args.maxRequests) || 0;
  if (args.prefix) config.prefix = args.prefix;
  if (args.suffix) config.suffix = args.suffix;
  if (args.string) config.matchString = args.string;
  if (args.notString) config.notString = args.notString; // [P1-3] 引擎消费 notString（非 matchNotString）
  if (args.code != null) config.matchCode = { true: args.code }; // [P1-3] 状态码精确匹配语义
  if (args.textOnly) config.matchText = true; // [P1-3] 引擎消费 matchText（非 textOnly）
  if (args.titles) config.matchTitle = true;
  if (args.regexp) config.matchRegexp = args.regexp;
}

/**
 * 爬虫/表单/会话/延迟参数（对标 sqlmap --forms/--crawl/--session-file/--time-sec/--delay/--predict-output/--skip-static）。
 * @param {object} config 目标 config（原地写）
 * @param {object} args CLI 参数
 */
function applyCrawlAndAnchorSwitches(config, args) {
  if (args.forms) config.crawlForms = true; // [验证] 引擎消费 crawlForms（TargetParser.js:94）
  if (args.crawl) config.crawlDepth = args.crawl;
  if (args.sessionFile) config.sessionFile = args.sessionFile;
  if (args.timeSec) config.timeBlindSleepSec = args.timeSec;
  // [验证] 引擎延迟走 wafEvasion.jitterMs（httpClient.js applyJitter），非独立 requestDelayMs 字段
  if (args.delay) patchGroup(config, 'wafEvasion', { jitterMs: args.delay });
  if (args.predictOutput) config.predictOutput = true;
  if (args.skipStatic) config.skipStatic = true;
}

/**
 * —— 行范围导出 + 保活探测（对标 sqlmap --start/--stop/--safe-url/--safe-freq）——
 * [sqlmap 对标 2026-09-14] CSRF 会话层。
 * ⚠ 依赖 config.proxy：本段须在 applyTamperAndEgress 之后（无直接依赖，顺序守恒）。
 * @param {object} config 目标 config（原地写）
 * @param {object} args CLI 参数
 */
function applyDumpRangeAndSessionUrls(config, args) {
  if (args.startRow > 0) config.dumpStart = Math.min(args.startRow, 1000000);
  if (args.stopRow > 0) config.dumpStop = Math.min(args.stopRow, 1000000);
  if (args.safeUrl && /^https?:\/\//i.test(args.safeUrl)) {
    config.safeUrl = args.safeUrl;
    config.safeFreq = args.safeFreq > 0 ? args.safeFreq : 1;
    // [D379 对标 sqlmap --safe-post] 保活 POST 体（与 REST 同口径：上限 4096）
    if (typeof args.safePost === 'string' && args.safePost.trim()) config.safePost = args.safePost.trim().slice(0, 4096);
  }
  if (args.csrfUrl && /^https?:\/\//i.test(args.csrfUrl)) {
    config.csrfUrl = args.csrfUrl;
    if (args.csrfTokenName) config.csrfTokenName = args.csrfTokenName;
    if (args.csrfMethod) config.csrfMethod = args.csrfMethod;
    if (args.csrfRefreshFreq > 0) config.csrfRefreshFreq = Math.min(args.csrfRefreshFreq, 10000);
    // [D379 对标 sqlmap --csrf-data] 取 token POST 的附加表单体
    if (typeof args.csrfData === 'string' && args.csrfData.trim()) config.csrfData = args.csrfData.trim().slice(0, 4096);
    // [D423 对标 sqlmap --csrf-retries] 取 token 失败/缺失时的重试次数（0-10；0=只取一次）
    applyCsrfRetriesOpt(config, args);
  }
}

/**
 * [D423 对标 sqlmap --csrf-retries] 仅正数写入（0/缺省=默认，零回归）；上限 10。
 * 拆出以守住 applyDumpRangeAndSessionUrls 的圈复杂度基线（调用语句不加分支）。
 * @param {object} config @param {any} args
 */
function applyCsrfRetriesOpt(config, args) {
  if (Number.isFinite(args.csrfRetries) && args.csrfRetries > 0) {
    config.csrfRetries = Math.min(10, Math.floor(args.csrfRetries));
  }
}

/**
 * --skip + [D41 2026-10-11] --retries / --http-timeout：单请求层重试与超时
 *（引擎 config.retry/timeoutMs 既有键；REST 侧 scalarsCore clamp 0-5 / 1000-60000，这里同口径）。
 * [D41 修复] --skip 原本嵌在 csrfUrl 块内 —— 不配 --csrf-url 时 --skip 静默失效
 *（「传了没生效」红线：用户以为排除了会话参数，实际照扫）。移出块外，无条件生效。
 * @param {object} config 目标 config（原地写）
 * @param {object} args CLI 参数
 */
function applySkipAndRequestLayer(config, args) {
  if (Array.isArray(args.skipParams) && args.skipParams.length) config.skipParams = args.skipParams.slice(0, 64);
  if (Number.isFinite(args.retries)) config.retry = Math.max(0, Math.min(5, Math.floor(args.retries)));
  if (Number.isFinite(args.httpTimeoutMs) && args.httpTimeoutMs > 0) {
    config.timeoutMs = Math.max(1000, Math.min(60000, Math.floor(args.httpTimeoutMs)));
  }
}

/**
 * --tor / --mobile / --random-agent + [对标 sqlmap --where/--param-del]。
 * --tor：Tor 本地代理（默认 socks5://127.0.0.1:9050）；已设 --proxy 时不覆盖
 * ⚠ 依赖 config.proxy（由 applyTamperAndEgress 落值）——顺序不得前移。
 * --mobile：随机移动端 UA 池
 * randomUA 在这里是**字符串**（'mobile' / 'desktop'）：httpClient.js:836 按
 * 「==='mobile' 只取移动池，其余真值取全池」消费，所以窄语义在 CLI 路径上是有效的。
 * 注意 REST 侧（scanRoutes 的 pickBool）会把它压成 true —— 想在 Web/桌面端表达
 * 「只要移动池」需要另设显式键，不能照抄这个字符串形态。
 * [对标 sqlmap --random-agent] 随机桌面/移动 UA（--mobile 更窄，两者都给时 --mobile 优先）。
 * @param {object} config 目标 config（原地写）
 * @param {object} args CLI 参数
 */
/** [D423] --tor-type 合法值（与 sqlmap --tor-type 的 SOCKS4/SOCKS5/HTTP 对齐） */
const TOR_TYPES = new Set(['socks4', 'socks5', 'http']);

function applyTorUaAndDumpOpts(config, args) {
  // [D423 对标 sqlmap --tor-type] Tor 出口类型：socks4/socks5/http（sqlmap 三选一），仅与 --tor 同用。
  // 传了 --tor-type 却没开 --tor ⇒ 硬拒（「传了没生效」红线：不能假装配置了代理实际直连）。
  // 值来自 OPTIONAL_VALUE_FLAGS（无分支解析）：转小写后校验，缺值 true 自然落入非法值分支。
  if (args.torType !== undefined) {
    const torType = String(args.torType).toLowerCase();
    if (!TOR_TYPES.has(torType)) {
      throw new Error(`--tor-type 仅支持 socks4 / socks5 / http（收到 ${JSON.stringify(args.torType)}）`);
    }
    if (!args.tor) throw new Error('--tor-type 需要与 --tor 同用（当前未启用 Tor 出口）');
    if (!config.proxy) config.proxy = `${torType}://127.0.0.1:9050`;
  }
  if (args.tor && !config.proxy) config.proxy = 'socks5://127.0.0.1:9050';
  if (args.mobile) patchGroup(config, 'wafEvasion', { randomUA: 'mobile' });
  if (args.randomAgent && !args.mobile) patchGroup(config, 'wafEvasion', { randomUA: 'desktop' });
  if (args.where) config.dumpWhere = String(args.where);
  if (args.paramDel) config.paramDel = String(args.paramDel).slice(0, 1);
}

/**
 * [D201 2026-11-04 对标 sqlmap --http2/--http1/--null-connection] 传输形态三键：
 *   http2 → per-scan 客户端 undici agent（构造期）+ egress 出口 opts（请求期，本批接通）；
 *   http1 → 显式压回 HTTP/1.1（undici ALPN 本会自动降级，本键表达「明确不用 h2」，可覆盖
 *           --config 档案里的 http2:true —— argv > 档案的既定优先级）；
 *   nullConnection → 布尔通道 HEAD 元数据快判（BooleanBlindDetector._nullConnDetect）。
 * 独立成函数：applyProtocolAndMisc 复杂度本已贴线，三键进来按守卫建议按职责拆出。
 * @param {object} config 目标 config（原地写）
 * @param {object} args CLI 参数
 * @returns {void}
 */
function applyTransportForm(config, args) {
  if (args.http1 && args.http2) {
    throw new Error('--http1 与 --http2 互斥：一个只要 HTTP/1.1，一个首选 HTTP/2（undici 会自动降级），不能同时给');
  }
  if (args.http2) config.http2 = true;
  if (args.http1) config.http2 = false;
  if (args.nullConnection) config.nullConnection = true;
}

/**
 * —— HTTP 协议层（对标 sqlmap --force-ssl / --ignore-redirects / --hpp）——
 * + 对标 sqlmap 增强参数透传（引擎消费同名字段）。
 * [D21 2026-10-09] 此处原有 `if (args.randomUA) config.randomUA = true;` —— **死代码**：
 *   args.js 里 `--random-agent` 被两条 else-if 重复解析，后者永不执行 ⇒ `args.randomUA`
 *   恒 undefined；且顶层 `config.randomUA` 在 server/src 内 0 个读取点。
 *   真正的 UA 随机化走 `wafEvasion.randomUA`（见 applyTorUaAndDumpOpts）。
 * [对标 sqlmap --hex] 字符常量十六进制化：作用于 --search 的 LIKE 模式
 *   （Extractor.searchColumnData → hexLiteral.buildLikePattern）。
 *   仅 MySQL/MariaDB/TiDB/SQLServer/PostgreSQL/SQLite 有明确写法，其余方言提取时告警并回退。
 * 注：--no-escape / --union-char 已移除（原为"保留接口"= 收参数不生效）。
 *   --union-char 若要实现，需改 marker.js 的 MARKER_RE 与 tamper 保护链（P0-D3 高危区），
 *   评估后判定风险 > 收益；--no-escape 与本项目的转义实现不同源，语义无法对齐。
 * @param {object} config 目标 config（原地写）
 * @param {object} args CLI 参数
 */
function applyProtocolAndMisc(config, args) {
  // forceSsl：目标 http:// 强制升级 https（对标 sqlmap --force-ssl，httpClient.request 消费）
  if (args.forceSsl) config.forceSsl = true;
  // ignoreRedirects：不跟随 3xx 跳转，直接返回跳转响应（对标 sqlmap --ignore-redirects；
  // httpClient.request 消费——跳转上限置 0。注意：目标本身上行 302 到登录页等场景会因此
  // 看到 3xx 而非最终页，检测判定以状态码/头为准时需知悉）
  if (args.ignoreRedirects) config.ignoreRedirects = true;
  // hpp：注入参数双份提交（query+body 同名，对标 sqlmap --hpp 的 WAF 绕过形态，
  // buildInjectionRequest 消费——仅注入请求生效，基线请求不污染）
  if (args.hpp) config.hpp = true;
  // parseErrors：解析错误响应原文 + SQL 上下文进证据链（对标 sqlmap --parse-errors，
  // ErrorDetector 消费，opt-in 默认关闭）
  if (args.parseErrors) config.parseErrors = true;
  if (args.flushSession) config.flushSession = true;
  if (args.freshQueries) config.freshQueries = true;
  if (args.noCast) config.noCast = true;
  if (args.hex) config.hex = true;
  if (args.unionCols) config.unionCols = String(args.unionCols).slice(0, 16);
  if (args.unionFrom) config.unionFrom = String(args.unionFrom).slice(0, 100);
  // [D197 2026-10-30 对标 sqlmap] 出口形态两项 —— 引擎消费点早已存在，缺的只是 CLI→config 这一跳：
  //   config.disableKeepAlive → 出口选项（egressOpts 已把本键纳入受治清单 → 检测/提取/指纹同一形态）
  //   config.dropSetCookie    → buildEgressOpts → cookieJar（不回发响应 Set-Cookie）
  if (args.disableKeepAlive) config.disableKeepAlive = true;
  if (args.dropSetCookie) config.dropSetCookie = true;
  // [D201 2026-11-04 对标 sqlmap --http2/--http1/--null-connection] 传输形态三项收口
  //（互斥校验 + config 落地，见 applyTransportForm；本函数复杂度按守卫建议保持拆分）
  applyTransportForm(config, args);
  // [D199 2026-11-04 对标 sqlmap --chunked/--skip-*-encode/--skip-waf/--retry-on/
  // --crawl-exclude/--alert] 协议形态与宿主钩子七件（见 applyWireToggles）
  applyWireToggles(config, args);
  // [D198 对标 sqlmap --live-cookies] 每请求重读的 cookie 文件（见 applyLiveCookies）
  applyLiveCookies(config, args);
}

/**
 * [D199 2026-11-04 对标 sqlmap] 协议形态与宿主钩子七件（底账 D199 组）：
 *   chunked / skip-urlencode / skip-xmlencode / skip-waf：四布尔（默认关，默认路径零变化）；
 *   retry-on / crawl-exclude：值型正则——**启动即预编译**（非法正则拒绝启动，不在
 *   扫描中途炸）；retry-on 经受治出口清单进 httpClient（egressOpts），crawl-exclude
 *   在 crawler 链接收录处消费；
 *   alert：**不落 config** ——它是本机宿主动作（命中联动命令），只能由命令行字面量给出，
 *   不能被 --config 档案（KNOWN_ARG_KEYS 不收录）或 REST 触发；缺值硬拒。
 * 独立成函数：applyProtocolAndMisc 复杂度贴线（D201 已拆过一次），七件再进来必超软上限。
 * @param {object} config 目标 config（原地写）
 * @param {object} args CLI 参数
 * @returns {void}
 */
/**
 * [D202 2026-11-04 对标 sqlmap] 强制面四项：--os / --encoding / --charset / --fingerprint。
 * 独立成函数：applyProtocolAndMisc 与 applyWireToggles 都贴复杂度软上限（只许持平或变浅）。
 * 校验逻辑单源在 src/config/forcedSurfaces.js（与 REST 共用，防两处正则漂移）。
 * 值型缺值/非法值一律硬拒（「收参数不生效」是红线）；fingerprint 是布尔总开关。
 * @param {object} config 目标 config（原地写）
 * @param {object} args CLI 参数
 * @returns {void}
 */
function applyForcedSurfaces(config, args) {
  for (const [k, label] of [['os', '--os'], ['encoding', '--encoding'], ['charset', '--charset']]) {
    if (args[k] === true) throw new Error(`${label} 需要值（os=windows|linux / encoding=字符集标签 / charset=候选字符集）`);
  }
  for (const k of FORCED_SURFACE_KEYS) {
    const v = normalizeForcedSurface(k, args[k]);
    if (v !== undefined) config[k] = v;
  }
}

function applyWireToggles(config, args) {
  if (args.retryOn === true) throw new Error('--retry-on 需要值：命中即重试的状态码正则（如 "408|429|50[23]"）');
  if (args.crawlExclude === true) throw new Error('--crawl-exclude 需要值：爬虫 URL 排除正则（如 "logout|admin"）');
  validateAlertCommand(args.alert); // [D199] 缺值/过长/换行硬拒；命令本身不落 config（宿主动作只认 argv 字面量）
  // 用户正则走白名单子集校验（safeUserRegex）：非法/灾难性回溯形态启动期硬拒，
  // 不把 argv 串原样喂给 RegExp 构造器（CodeQL js/regex-injection）；
  // 超长不再静默截断（截断会改语义，属「收参数不生效」），与 REST 入口同口径硬拒。
  const userRegexKeys = /** @type {Array<[string, string, number]>} */ (
    [['retryOn', '--retry-on', 200], ['crawlExclude', '--crawl-exclude', 500]]
  );
  for (const [key, flag, maxLen] of userRegexKeys) {
    if (!args[key]) continue;
    const re = String(args[key]);
    try {
      assertSafeUserRegex(re, { maxLen });
    } catch (e) {
      throw new Error(`${flag} 正则无效：${e.message}`, { cause: e });
    }
    config[key] = re;
  }
  if (args.skipUrlencode) config.skipUrlencode = true;
  if (args.skipXmlencode) config.skipXmlencode = true;
  if (args.skipWaf) config.skipWaf = true;
  if (args.chunked) config.chunked = true;
  applyForcedSurfaces(config, args); // [D202] 强制面四项（独立函数，本函数复杂度不增）
}

/**
 * [D205 代 D198 收口] `--live-cookies` 接线，从 `applyProtocolAndMisc` 抽出
 *（那里每加一个 if 都算圈复杂度，抽前已到 16 > 软上限 15）。
 * 不带值 = 收参数不生效，故**拒绝启动**（本仓红线）；启动前自检可读性 ——
 * 让「路径写错」在开扫那一刻报出来，而不是扫完半小时才发现整场在用过期会话（那种报告长得像「未检出」）。
 * @param {Record<string, any>} config 目标配置（原地写）
 * @param {Record<string, any>} args CLI 参数
 * @returns {void}
 * @throws {Error} 不带值（true）或文件不存在
 */
function applyLiveCookies(config, args) {
  if (args.liveCookies == null) return;
  if (args.liveCookies === true) throw new Error('--live-cookies 需要一个 cookie 文件路径（支持 Netscape/wget cookies.txt、JSON 数组、或一段 Cookie 头文本）');
  const file = String(args.liveCookies);
  if (!existsSync(file)) throw new Error(`--live-cookies 文件不存在：${file}`);
  config.liveCookiesFile = file;
}

// 构建 config：透传 level/risk/technique/dump/tamper/proxy/rate/threads
export function buildConfig(args) {
  // [D250] --cleanup 是布尔开关（对标 sqlmap --cleanup）：清理的是**本次扫描**的写副作用台账。
  // 带值（看起来像扫描 id/路径）不会生效 ⇒ 明确拒绝，避免「收参数不生效」。
  if (typeof args.cleanup === 'string') {
    throw new Error(`--cleanup 不接受值（收到 ${args.cleanup}）：它清理本次扫描的写副作用台账`);
  }
  // [D205] AI 报告预检：`--ai-report` 已给但 AI_REPORT_API_BASE/KEY 未配齐 → 这里就抛，
  // 不等到扫描跑完三分钟才在落盘阶段失败（收参数不生效是本仓红线）。
  assertAiReportUsable(args);
  const enumActive = isEnumMode(args);
  // 显式标注为开放对象：下面各 apply* helper 会往里加键（提取/导出族、通道开关等），
  // 若让 TS 按字面量推断成封闭类型，任何新增键都会报 TS2339（D181 加 audit 时踩到）。
  /** @type {Record<string, any>} */
  const config = {
    concurrency: args.concurrencyDet,
    // [D354] 请求级并发上限：与 concurrencyDet（点级）分开。CLI 走 --config 档案预载
    // （configFile 动态键登记表已收此键）；不给默认值 = 引擎按 concurrency×4 自动推导。
    ...(Number.isFinite(args.requestConcurrency) ? { requestConcurrency: args.requestConcurrency } : {}),
    ratePerSec: args.ratePerSec,
    enableExtract: args.dump || enumActive,
    // [D181] 只读安全配置审计（对标 sqlmap --audit）：仅在 -d 直连下有意义，
    // 但此处不硬拦——非直连时 auditPhase 会写一条「需要直连」的 unknown 说明（不静默跳过）。
    ...(args.audit ? { audit: true } : {}),
  };
  // [D67] 调用顺序 = 原语句顺序（逐段搬移的守恒约束；跨段依赖见各 helper 注释）
  applyScanLevelAndRisk(config, args);
  applyTestFilterSwitches(config, args);
  applyLoginAndTechnique(config, args);
  applyChannelToggles(config, args);
  applyTamperAndEgress(config, args);
  applyTimeAndRefresh(config, args);
  applyDbmsAndSecondOrder(config, args);
  applyD42CodesAndFormats(config, args);
  applyAbortCode(config, args);
  applyUnstableProfile(config, args);
  applyFastProfile(config, args);
  applyVerifyAndParamSelection(config, args);
  applyInvalidValue(config, args);
  applyKnownPoint(config, args);
  applyThrottleAndAdvanced(config, args);
  applyCrawlAndAnchorSwitches(config, args);
  applyDumpRangeAndSessionUrls(config, args);
  applySkipAndRequestLayer(config, args);
  applyTorUaAndDumpOpts(config, args);
  applyProtocolAndMisc(config, args);
  return config;
}

// 是否处于枚举模式（任一枚举开关开启）
export function isEnumMode(args) {
  return !!(args.dbs || args.tables || args.columns || args.currentDb || args.currentUser || args.count || args.users || args.passwords || args.hostname || args.isDba || args.schema || args.privileges || args.roles || !!args.search
    || args.dumpAll || args.commonTables || args.commonColumns || args.blindDump // [D300] 盲注 opt-in 拖库也算枚举意图（enableExtract 联动）
    // [D46] 运维侦察三模式
    || args.banner || args.statements || args.procs);
}

// 构造 extractScope（对标 sqlmap 枚举模式）：
//   --dbs            → { mode:'dbs' }
//   --tables  -D db  → { mode:'tables', dbs:[db] }
//   --columns -D db -T t → { mode:'columns', dbs:[db], tables:[t] }
//   --dump    -D db [-T t] [-C a,b] → { mode:'dump', dbs:[db], tables?:[t], cols?:[a,b] }
//   --current-db     → { mode:'currentDb' }
//   --current-user   → { mode:'currentUser' }
//   --users          → { mode:'users' }
//   --passwords      → { mode:'passwords' }
//   --hostname       → { mode:'hostname' }
//   --is-dba         → { mode:'isDba' }
//   --schema -D db -T t → { mode:'schema', dbs:[db], tables:[t] }
//   --privileges     → { mode:'privileges' }
//   --roles          → { mode:'roles' }
//   --count   -D db -T t → { mode:'count', dbs:[db], tables:[t] }
// 无枚举开关返回 undefined（--dump 走既有全量拖库分支）
export function buildExtractScope(args) {
  const scope = buildExtractScopeBase(args);
  // [D300] 盲注 opt-in 拖库：可与任一枚举模式叠加；单独传时无 mode（引擎对无 mode 的
  // scope 走全量拖库分支 extractScope.js:15，扩展包装层 scan/extractExtended.js 读 blindDump）。
  if (!scope) return args.blindDump ? { blindDump: true } : undefined;
  return args.blindDump ? { ...scope, blindDump: true } : scope;
}

function buildExtractScopeBase(args) {
  // [D46] -U / --exclude 挂到任何枚举模式上（引擎按模式语义消费；不适用的模式由 extractScope 警告）
  const excludeDbs = args.exclude
    ? String(args.exclude).split(',').map((s) => s.trim()).filter(Boolean).slice(0, 16)
    : [];
  const ex = (scope) => ({
    excludeSysdbs: args.excludeSysdbs !== false,
    ...scope,
    ...(args.user && String(args.user).trim() ? { user: String(args.user).trim().slice(0, 128) } : {}),
    ...(excludeDbs.length ? { excludeDbs } : {}),
  });
  // 全库拖库优先（对标 sqlmap --dump-all：忽略 -D/-T，直接枚举全部库并拖）
  if (args.dumpAll) return ex({ mode: 'dumpAll' });
  // 字典爆破：表名/列名（对标 sqlmap --common-tables / --common-columns）
  // information_schema 不可用时（WAF 拦截 / 权限不足 / 非 MySQL）继续推进枚举的唯一路径。
  if (args.commonTables) return ex({ mode: 'commonTables', dbs: args.db ? [args.db] : [] });
  if (args.commonColumns) return ex({ mode: 'commonColumns', dbs: args.db ? [args.db] : [], tables: args.table ? [args.table] : [] });
  // [D46 对标 sqlmap -b/--statements/--procs] 运维侦察三模式
  if (args.banner) return ex({ mode: 'banner' });
  if (args.statements) return ex({ mode: 'statements' });
  if (args.procs) return ex({ mode: 'procs' });
  if (args.search) return ex({ mode: 'search', keyword: args.search });
  if (args.dbs) return ex({ mode: 'dbs' });
  if (args.tables) return ex({ mode: 'tables', dbs: args.db ? [args.db] : (args.excludeSysdbs ? [] : []) });
  if (args.columns) return ex({ mode: 'columns', dbs: args.db ? [args.db] : (args.excludeSysdbs ? [] : []), tables: args.table ? [args.table] : [] });
  if (args.currentDb) return ex({ mode: 'currentDb' });
  if (args.currentUser) return ex({ mode: 'currentUser' });
  if (args.users) return ex({ mode: 'users' });
  if (args.passwords) return ex({ mode: 'passwords' });
  if (args.hostname) return ex({ mode: 'hostname' });
  if (args.isDba) return ex({ mode: 'isDba' });
  if (args.schema) return ex({ mode: 'schema', dbs: args.db ? [args.db] : [], tables: args.table ? [args.table] : [] });
  if (args.privileges) return ex({ mode: 'privileges' });
  if (args.roles) return ex({ mode: 'roles' });
  if (args.count) return ex({ mode: 'count', dbs: args.db ? [args.db] : (args.excludeSysdbs ? [] : []), tables: args.table ? [args.table] : [] });
  if (args.dump && (args.db || args.table || args.columnsList)) {
    return ex({
      mode: 'dump',
      dbs: args.db ? [args.db] : [],
      tables: args.table ? [args.table] : [],
      cols: args.columnsList ? String(args.columnsList).split(',').map(s => s.trim()).filter(Boolean) : undefined,
    });
  }
  return undefined;
}

// 校验枚举参数组合（对标 sqlmap 用法约束）；非法返回错误串，合法返回 null。
export function validateEnumArgs(args) {
  if (args.tables && !args.db) return '使用 --tables 需指定数据库：-D <dbname>';
  if (args.columns && (!args.db || !args.table)) return '使用 --columns 需指定：-D <dbname> -T <table>';
  if (args.count && (!args.db || !args.table)) return '使用 --count 需指定：-D <dbname> -T <table>';
  if (args.schema && (!args.db || !args.table)) return '使用 --schema 需指定：-D <dbname> -T <table>';
  if (args.columnsList && !args.table) return '使用 -C/--columns-list 需配合 -T <table>';
  if (args.columnsList && !args.dump) return '-C/--columns-list 仅在 --dump 模式下生效';
  // [D46] -U 只对用户/凭据枚举有意义（权限/角色枚举仅覆盖当前用户，库/表枚举无用户维度）
  if (args.user && String(args.user).trim() && !args.users && !args.passwords) {
    return '-U/--user 仅在 --users / --passwords 模式下生效（--privileges/--roles 只覆盖当前用户；库/表枚举无用户维度）';
  }
  return null;
}
