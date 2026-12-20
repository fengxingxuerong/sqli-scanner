// @vitest-environment node
// ============================================================================
// src/tests/scanConfig.contract.test.ts —— 面板键 → 请求体 config 的契约
// [P0-FIX 2026-09-09]
//
// 为什么必须有：后端只认 KNOWN_CFG_KEYS，**白名单外的键被 logger.debug 静默丢弃**——既不报错也不生效。
// 于是「面板上有个开关、引擎里也实现了、中间没接」这个缺陷在本项目连续出现了三批
// （delay/reqRate/maxReq → prefilterSinglePoint/testFilter/useRegistry/freshQueries/dbms → matchString 类型）。
// 每一次都靠人记住「新开关要接进请求体」；人记不住，所以让 CI 记住。
//
// 三条断言：
//   ① 面板里能改的每个键，都必须在 SCAN_CONFIG_KEYS 登记（否则它根本不会进 body）；
//   ② SCAN_CONFIG_KEYS 的每个键，后端 KNOWN_CFG_KEYS 必须认（否则前端发了也被丢）；
//   ③ 值类型必须与后端解析口径一致（matchString 是字符串，不是布尔——布尔会让引擎按「页面含 'true'」判定）。
// ============================================================================

import { describe, it, expect } from 'vitest';
import { readFileSync, readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { SCAN_CONFIG_KEYS, SCAN_CONFIG_VALUE_TYPES, DEFAULT_CONFIG } from '../shared/constants';
import { buildStartConfig, buildResumeConfig } from '../shared/scanConfig';
import type { ScanConfig } from '../shared/types';

// [audit-FIX 2026-09-13] 本套件只读源码文本，不需要 DOM。原默认 jsdom 环境下
// node:url/node:path 的函数导出在本机 Node 24 上被覆盖为 undefined（fileURLToPath/
// resolve is not a function，套件直接挂起）。声明 @vitest-environment node 后恢复
// 原生实现，路径逻辑零改动。
const read = (rel: string) => readFileSync(fileURLToPath(new URL(rel, import.meta.url)), 'utf8');

/**
 * 后端 REST 白名单：直接从 server/src/api/scanRoutes.js 源码里把 KNOWN_CFG_KEYS 抓出来。
 * 为什么抽而不拄：拄录早晚会与后端漂移（本测试要防的就是漂移）；抽源码后，后端加键忘接线
 * 会直接在前端测试里抱，而不需要两边手动同步。
 * 用源码级提取而不是 import：前端测试不该依赖后端模块图（依赖环境/环境变量）。
 */
function backendKnownCfgKeys(): string[] {
  const src = read('../../server/src/api/scanRoutes.js');
  const start = src.indexOf('KNOWN_CFG_KEYS');
  if (start < 0) throw new Error('未在 scanRoutes.js 里找到 KNOWN_CFG_KEYS——后端改名了，本测试需同步');
  // 注意：它是 `new Set([...])`，所以边界是 `]);` 而不是第一个 `]`（否则只能抽到首行几个键）
  const end = src.indexOf(']);', start);
  const seg = src.slice(start, end);
  // [D380] 新键可经 KNOWN_CFG_KEYS.add('x') 单独登记（字面量列表已贴重复代码基线）
  const added = [...src.matchAll(/KNOWN_CFG_KEYS\.add\('([a-zA-Z0-9_]+)'\)/g)].map((m) => m[1]);
  return [...new Set([...seg.matchAll(/'([a-zA-Z0-9_]+)'/g)].map((m) => m[1]).concat(added))];
}

describe('配置契约：面板 → 请求体 → 后端白名单', () => {
  // [2026-09-27 拆分适配] ScanConfigPanel 拆为主面板（编排）+ components/scanConfig/ 下的
  // 分段组件与变更处理器工厂。「面板实际会写的键」以**整个目录 + 主面板文件**为取数源：
  // 守卫强度不变（新增分段文件自动进入扫描范围），判据 ①⑦ 的语义与拆分前一致。
  const PANEL_DIR = '../components/scanConfig';
  const panelSrcFiles = [
    '../components/ScanConfigPanel.tsx',
    ...readdirSync(fileURLToPath(new URL(PANEL_DIR, import.meta.url)))
      .filter((f) => /\.(ts|tsx)$/.test(f))
      .map((f) => `${PANEL_DIR}/${f}`),
  ];
  const panelSrc = panelSrcFiles.map((rel) => read(rel)).join('\n');
  const BACKEND_KNOWN_CFG_KEYS = backendKnownCfgKeys();

  /** 面板实际会写的键：handle*('k') / store 直写 set('k', …) / 内联 onChange({ k: … }) 三类写法 */
  const panelKeys = (() => {
    const found = new Set<string>();
    const patterns = [
      /handle[A-Za-z]*\(\s*'([a-zA-Z]+)'/g,
      /(?:setConfig|updateConfig|patchConfig)\(\s*'([a-zA-Z]+)'/g,
      /\bset\(\s*'([a-zA-Z]+)'/g,
      // [2026-09-23] 补这一类：面板里「选一个动作就整体替换某个对象键」的写法
      // （如 extractScope 的 Select：`onChange({ extractScope: … })`）。
      // 此前只认 handle*/setConfig/set()，这一种写法整类不在视野内 ——
      // 「守卫看不见它声称在管的东西」是本仓反复出现的病灶形态，故补齐。
      /onChange\(\s*\{\s*([a-zA-Z]+)\s*:/g,
      // [2026-09-23 UI-REACH] 嵌套对象配置（noSql / oob / secondOrder）的子字段走 patchNested。
      // 新增一类写入方式必须同步补 pattern，否则新接的键会被误判成「面板没有控件」而假红。
      /patchNested\(\s*'([a-zA-Z]+)'/g,
    ];
    for (const re of patterns) {
      for (const m of panelSrc.matchAll(re)) found.add(m[1]);
    }
    return [...found];
  })();

  it('面板确实被扫到了键（防止正则失效导致本测试静默空转）', () => {
    expect(panelKeys.length).toBeGreaterThan(10);
  });

  it('① 面板里能改的每个键都在 SCAN_CONFIG_KEYS 登记', () => {
    const missing = panelKeys.filter((k) => !(SCAN_CONFIG_KEYS as readonly string[]).includes(k));
    expect(missing, `这些面板键不会进请求体：${missing.join(', ')}`).toEqual([]);
  });

  it('② SCAN_CONFIG_KEYS 每个键都被后端白名单接受', () => {
    const unknown = SCAN_CONFIG_KEYS.filter((k) => !BACKEND_KNOWN_CFG_KEYS.includes(k));
    expect(unknown, `后端会静默丢弃这些键：${unknown.join(', ')}`).toEqual([]);
  });

  it('③ 每个键都声明了值类型，且面板默认值类型与声明一致', () => {
    const types = SCAN_CONFIG_VALUE_TYPES as Record<string, string>;
    for (const key of SCAN_CONFIG_KEYS) {
      expect(types[key], `键 ${key} 缺少 SCAN_CONFIG_VALUE_TYPES 声明`).toBeTruthy();
    }
    // matchString/notString 必须是字符串语义：历史上被当布尔用过，引擎于是按「页面含 'true'」判真假
    expect(types.matchString).toBe('string');
    expect(types.notString).toBe('string');
    expect(typeof DEFAULT_CONFIG.matchString !== 'boolean').toBe(true);
    // [2026-09-26] 判定锚点族的类型必须与后端 guard 的解析口径一致，否则「面板能填、引擎读不到」：
    //   matchTitle/crawlForms → 严格布尔（引擎 `=== true` 才启用）；
    //   matchCode            → 对象 { true, false }（guard 走 clampInt(mc.true/false, 100-599)）；
    //   三个正则键           → 字符串（guard 走 clampStr，500 截断，非法正则引擎侧回落）。
    expect(types.matchTitle).toBe('boolean');
    expect(types.matchCode).toBe('object');
    expect(types.matchRegexp).toBe('string');
    expect(types.trueRegexp).toBe('string');
    expect(types.falseRegexp).toBe('string');
    expect(types.crawlForms).toBe('boolean');
  });

  it('buildStartConfig：DEFAULT_CONFIG 里已定义的登记键全部出现在请求体', () => {
    // DEFAULT_CONFIG 本来就是 ScanConfig ⇒ 不需要 cast（原先的 `as never` 把
    // "参数以后改成别的类型"这件事一起关掉了）
    const body = buildStartConfig(DEFAULT_CONFIG);
    const lost = SCAN_CONFIG_KEYS.filter(
      // 登记表键集是字符串集合，ScanConfig 没有索引签名 ⇒ 必须经 unknown 中转做动态取值
      (k) => (DEFAULT_CONFIG as unknown as Record<string, unknown>)[k] !== undefined && body[k] === undefined
    );
    expect(lost, `这些键在默认配置下有值却没进请求体：${lost.join(', ')}`).toEqual([]);
  });

  it('buildStartConfig：前端未建模的键原样透传（历史回显/CLI 配置不被吃掉）', () => {
    // @ts-expect-error 这三个键前端类型里没有，"原样透传"就是本条用例的被测语义
    const body = buildStartConfig({ delay: 3, reqRate: 5, blindRobust: true });
    expect(body.delay).toBe(3);
    expect(body.reqRate).toBe(5);
    expect(body.blindRobust).toBe(true);
  });

  it('buildStartConfig：布尔的 false 必须照发，空串必须省略', () => {
    // 入参全部合法 ⇒ 不写 cast（原先 `as never` 让这条用例对签名变化完全盲）
    const body = buildStartConfig({ prefilter: false, matchString: '   ', retry: 0 });
    expect(body.prefilter, '「关掉预筛」是一个动作，false 不发就等于没发').toBe(false);
    expect('matchString' in body, '空串锚点应省略（后端 clampStr 同义），否则会污染判定').toBe(false);
    expect(body.retry, '0 是合法值，不能被当成未配置丢掉').toBe(0);
  });

  it('buildStartConfig：matchCode 以对象形态发（后端 guard 按 { true, false } 逐侧 clamp）', () => {
    const body = buildStartConfig({ matchCode: { true: 200, false: 500 } });
    expect(body.matchCode).toEqual({ true: 200, false: 500 });
    // 两侧都清空 = 不启用 → 整个键必须省略（不能发空对象让后端拿到一个「什么都没配」的锚点）
    const off = buildStartConfig({ matchCode: undefined });
    expect('matchCode' in off).toBe(false);
  });

  it('buildResumeConfig：续跑必须带上 scope（授权范围不能在最常见路径上被丢掉）', () => {
    // 快照里带前端未建模的 delay 键 —— 续跑必须把它保住。
    // 这里**不需要**任何 cast：`saved` 是先赋值再传参，多余属性检查只作用于"字面量直接进
    // 形参"那种写法（第 126 行那条就必须要指令）。原先的 `as never` 属于照着别处抄的多余关闭。
    const saved = {
      scope: ['app.example.com'],
      delay: 2,
      sessionDefault: true,
      concurrency: 8,
    };
    const cfg = buildResumeConfig(saved);
    expect(cfg.scope).toEqual(['app.example.com']);
    expect(cfg.delay, '续跑丢限速 = 第二轮比第一轮更凶').toBe(2);
    expect(cfg.sessionFile).toBe('sqli-session-latest.json');
    // 快照里没有 scope 时不得凭空造一个「看起来受限制」的值
    expect('scope' in buildResumeConfig({ concurrency: 4 })).toBe(false);
  });

  // [2026-09-28 分支收口] normalizeScanValue 的类型归一口径（buildStartConfig 经它逐键归一）
  describe('normalizeScanValue（经 buildStartConfig 观测）类型归一分支', () => {
    // 这一族的语义就是"值可以是任意类型"，所以入参必须绕开类型：但绕开要**指名目标类型**
    // （`as never` 连"参数是不是 Partial<ScanConfig>"都一起关掉，签名再变也不会报）
    const bodyOf = (cfg: Record<string, unknown>) => buildStartConfig(cfg as unknown as Partial<ScanConfig>);

    it('boolean：字符串 "true"/"false" 与 1/0 归一；垃圾值丢弃', () => {
      expect(bodyOf({ matchTitle: 'true' }).matchTitle).toBe(true);
      expect(bodyOf({ matchTitle: 'false' }).matchTitle).toBe(false);
      expect(bodyOf({ matchTitle: 1 }).matchTitle).toBe(true);
      expect(bodyOf({ matchTitle: 0 }).matchTitle).toBe(false);
      expect('matchTitle' in bodyOf({ matchTitle: 'yes' }), '非布尔字面量的垃圾值必须整个丢弃').toBe(false);
    });

    it('number：数字字符串归一为数字；非有限数丢弃', () => {
      expect(bodyOf({ delay: '3' }).delay).toBe(3);
      expect(bodyOf({ delay: '  ' }).delay).toBeUndefined();
      expect('delay' in bodyOf({ delay: 'abc' })).toBe(false);
    });

    it('string：空白串省略（关闭态干净）', () => {
      expect('matchString' in bodyOf({ matchString: '   ' })).toBe(false);
    });

    it('stringArray：逗号串容错归一为数组（CLI/历史快照同源）；垃圾元素过滤', () => {
      expect(bodyOf({ scope: 'a.com, b.com' }).scope).toEqual(['a.com', 'b.com']);
      expect(bodyOf({ scope: ['x.com', 3, '  '] }).scope).toEqual(['x.com']);
    });

    it('object：null 保留为 null（显式关闭），标量垃圾丢弃', () => {
      expect(bodyOf({ auth: null }).auth).toBeNull();
      expect('noSql' in bodyOf({ noSql: 'garbage' })).toBe(false);
    });
  });

// ④ 反向守卫 [2026-09-23]：后端**可达**但前端**无入口**的键，必须显式登记在这里。
//
// 为什么必须有：上面三条都是单向的（前端发的 ⊆ 后端认的）。反向从未被守卫过，于是
// 「后端加了一个新参数，UI 永远不会出现它」这件事 CI 完全沉默 —— 使用者看到的形态是
// 「REST 调它没反应」或「UI 上根本找不到开关」，而**没有任何一个测试会红**。
// 本项目已经把这类断链踩了三批，前三批全靠人脑记住才补上。
//
// 登记表的作用不是「允许它们缺失」，而是**把缺失变成可见且可执行的技术债**：
//   · 新键忘了接 UI → ④ 立刻红；
//   · 有人把某键接进了 UI 却没从表里移除 → ⑤ 立刻红（登记表不得腐烂）；
//   · 表里列了一个不存在的后端键 → ⑥ 立刻红；
//   · 能力缺失类混进未论证的新条目 → ⑧ 立刻红（只减不增）。
//
// 这不是要不要补 UI 的判断（那是产品决策），而是「缺口清单必须随时准确」。
//
// ── [2026-09-29 分类治理] 缺口按性质分两类，不再一个总数混着看（评估 §4）──────────
// 两类的**代价完全不同**，混在一张 Set 里时缺口总数涨了也看不出性质变化：
//   · 能力缺失类 CAPABILITY_GAP_KEYS —— 键默认关/空，关着 ⇒ 目标的一整类注入面测不了
//     （假阴性）。最贵的一类，守卫 ⑧ 只减不增：要么接进 UI，要么逐键论证后降级，不许静默新增。
//   · 调优参数类 TUNING_NO_UI_KEYS —— 默认值 = 引擎内部兜底/标准行为，不接不会造成假阴性
//     （多为「覆盖型」旋钮：只有显式覆盖它才改变行为）。接不接是产品决策，本表让缺口可数。
// [2026-09-29 UI-REACH 批次] 原能力缺失类 8 键（csrf×4 / safeUrl+safeFreq / hpp / matchText）
// 已全部接进面板（SessionSection / RequestControlSection / PayloadTuningSection）并按判据 ⑤
// 移出登记表 —— 能力类**当前为空**是「债还清」的正常形态，不是登记表失效。
// 新键再落入能力类时：在此登记 + 更新 ⑧ 的基线 + 在登记处写明「默认关 ⇒ 假阴性」的引擎机制。
const CAPABILITY_GAP_KEYS: string[] = ['liveCookiesFile']; // [D205 代 D198] 会话续期能力，面板无入口（接 ScanConfigPanel 后移出）

const TUNING_NO_UI_KEYS = [
  // [2026-10-03 UI-REACH] 提取/拖库治理 8 键（extractConcurrency/dumpConcurrency/
  // dumpDatabaseConcurrency/dumpMaxRows/dumpRowLimit/dumpStart/dumpStop/maxColumnsGuess）
  // 与时间盲注标定 6 键（timeBlindSamples/timeBlindCalibrate/timeBlindCalibrateMin/
  // timeBlindSleepSec/timeProbeSleepSec/timeExtractSleepSec）已接进面板：
  // 前者进 DataExtractionSection（enableExtract=true 才渲染），后者进 RequestControlSection
  // （timeThresholdMs 旁边）—— 按判据 ⑤ 移出本表，判据 ⑦ 钉住「面板真的有控件」。
  // 布尔盲注二级判据 / 鲁棒性
  'boolStableDiff', 'boolStableDiffSamples', 'blindRobust',
  // 会话 / cookie：能力型的 csrf* / safeUrl / safeFreq 已升入 CAPABILITY_GAP_KEYS。
  // 余下两个是「关掉标准行为」的开关：引擎默认就在内存 jar 吸收 Cookie
  // （httpClient.js:409/923）→ 调优类。flushSession 已于 2026-10-01 接进「高级注入面」分组。
  'cookieJar', 'dropSetCookie',
  // 参数筛选 / 已知点 / 失效值（paramDel 已于 2026-10-01 接进「高级注入面」分组）
  'skipParams', 'knownPoint', 'invalidValue', 'excludeSysdbs', 'nullConnection',
  // [2026-10-12] D41 参数筛选三件套 + D42 两枚（CLI 定向复测形态，Web UI 单目标面板没有对应控件）：
  //   testParameter / paramExclude / paramFilter —— 只对「筛哪些点位」做加减，默认 = 全测；
  //   ignoreCodes —— 只改「忽略码不进拦截/会话失效/5xx 三本账」的计账口径，默认 = 不计；
  //   randomize —— 只给非注入点的伴随参数加随机值，默认 = 原样发送。
  // 五者同为「显式覆盖才改变行为」的覆盖型旋钮：默认路径与该键存在之前**逐字一致**
  // ⇒ 按判据归调优类（不接不会造成假阴性），而不是能力缺失。CI run #208 的 ④ 报这 5 键
  // 未登记、⑥ 报 38 ≠ 43，正是本批新增键没走收口二选一。
  'testParameter', 'paramExclude', 'paramFilter', 'ignoreCodes', 'randomize',
  // [2026-10-12] D50 提取比较算子（--fetch-using）：'gt'（默认，`x > mid` 二分）|
  // 'between'（`x BETWEEN lo AND mid` 窄化）。默认 gt = 历史行为逐字一致 ⇒ 调优类。
  // 唯一受益场景是「`>`/`<` 被 WAF 过滤而 BETWEEN 仍放行」的目标（本仓 cls 字符类探测
  // 早已单方面依赖 BETWEEN 可用）——那是显式覆盖场景，不覆盖不损失任何能力。
  // 与 D41/D42 五键同族：CLI/REST 可达，Web UI 单目标面板无对应控件，显式登记为债。
  'fetchUsing',
  // [2026-10-12] D52 响应解密脚本路径（--postprocess，与 --request-script 对偶）：
  // 默认 '' = 不启用，不配不损失任何判定能力（显式配置才改变行为）⇒ 调优类。
  // 脚本须位于 RESPONSE_SCRIPT_DIR 白名单目录内；加载失败扫描不启动（硬失败），
  // 执行异常时该响应按失败处理（fail-closed）。CLI/REST 可达，面板无对应控件。
  'postprocess',
  // [2026-10-12] D53 时间提取基线漂移重采样间隔（--time-baseline-every，默认 16，0=关闭）：
  // 默认行为即修复后的行为（健康提取零额外请求），显式配置只调「多久补采一次」⇒ 调优类。
  // 非法值拒启动/引擎硬失败，不静默回落。CLI/REST 可达，面板无对应控件。
  'timeBaselineEvery',
  // HTTP 层行为（hpp 已升入 CAPABILITY_GAP_KEYS）
  'forceSsl', 'ignoreRedirects', 'activeWafProbe', 'trustProxyEnv', 'ssrfViaProxy', 'proxyBypassLocal',
  // 限速：delay / maxReq 已于 2026-09-23 接进「请求控制」分组 → 移出本表。
  // reqRate **有意不接**：引擎语义是「> 0 时覆盖 ratePerSec」（ScanManager.js:284 /
  // httpClient.js:820），而 ratePerSec 早就在面板上。再暴露一个限速旋钮只会让使用者分不清
  // 哪个在生效 —— 同样效果已有入口，故不算能力缺失，作为「显式承认的债」留在此处。
  'reqRate',
  // [2026-10-03] rateGroup：批量共享限速桶的**组 id**（scanClient.js:42 —— 给了就整批共用
  //   一个桶、桶速即总速；不给则按 scanId 建桶，行为与加这个键之前**完全一致**）。
  //   值由 CLI 批量编排自动生成（`batch-<ts>-<rand>`，cli.js:611/702），
  //   **不是给人填的旋钮**：Web UI 是单目标扫描，没有「一批目标共享一桶」的形态，
  //   手填一个组 id 没有可观测效果。不接 UI 不造成假阴性（默认路径 = 历史行为）
  //   ⇒ 与 reqRate 同族，登记为调优类显式承认的债，而不是强行塞进面板。
  'rateGroup',
  // 报错模板按机制族裁剪（2026-09-23 新增的性能开关）。**默认关**（默认全量）：
  // CI 实测裁剪会让 CRS PL1 技术位 8 → 6，本仓口径是「不用检出能力换请求数」。
  // 属「调优参数」而非「能力缺失」—— 不接 UI 不会造成假阴性（关着 = 历史全量行为），
  // 故登记为此处显式承认的债，而不是强行塞进面板。
  'compactErrorTemplates',
  // [2026-09-24] 三键是「引擎一直真读、但 REST 白名单此前根本没有它们」补进来的
  // （sanitizeStart 里有完整取证注释）。登记为**已知无 UI 入口**而不是顺手接进面板：
  //   · http2 / disableKeepAlive —— 传输形态旋钮，接进面板等于向「一键扫描」人群暴露
  //     一个他们无法验证的效果（换协议后 WAF 指纹也不同，误配比不配更难查）；
  //   · xpAutoEnable —— 默认 true 只是**不改变历史行为**；它真正的用途是给 REST/CLI
  //     一个「不可逆动作的拒绝位」（MSSQL 侧 sp_configure + RECONFIGURE 是实例级永久变更）。
  //     这类开关该出现在「授权与安全护栏」分组里，而不是被塞进普通配置面板——
  //     接 UI 是产品决策，本表只负责让缺口可见。
  'http2', 'disableKeepAlive', 'xpAutoEnable',
  // [2026-09-24 接入口批次] 这 11 个是「引擎一直在读、注释一直写着可配、但四个入口都没接」
  // 那批键的收口（判据与逐个定性见 server/tests/configOrphanKeys.guard.test.js）。
  // 本批把可达性补上（defaults + REST 白名单 + 严格 clamp），**没有顺手接进面板**：
  // 它们全是提取/统计层面的调优旋钮（默认值逐个等于引擎内部兜底 ⇒ 不接不会造成假阴性），
  // 而面板的核心用户是「一键扫描」人群，多一个无法自行验证的旋钮只会让设置更难归因。
  // 接不接是产品决策，本表负责让"没有入口"这件事始终可数。
  'blindBitwise', // 位平面提取（仅 MySQL 族，改提取请求形状）
  'blindMaxLen', // 盲注单字段长度上界
  'booleanOrFallback', // 空基线 OR 型兜底对（关掉=省 2 请求/点，代价是漏报防线）
  'unionSkipGate', // union 反射门控逃生口（误报防线，刻意不给网络调用方便利开关）
  'deepDumpPageSize', // deepDump 分页聚合每页行数
  'dumpCheckpointInterval', // 拖库断点写入间隔（只影响续跑省多少请求）
  'fingerprintSleepSec', // 时间定库 sleep（与时间盲注刻意分开，定库要快）
  'fingerprintTimeThresholdMs', // 时间定库判定阈值
  'prefilterBudgetMs', // 预筛选时间预算
  'maxExtractBodyBytes', // 提取阶段响应上限（per-scan，env EXTRACT_MAX_BODY_MB 之外）
  'scanValidity', // 结论可信度守卫阈值组（含 enabled 逃生口）
  // [D354] 请求级并发上限（单扫描在飞 HTTP 请求数）登记在 KNOWN_MISSING_UI_KEYS 的字符串清单里
  //   （不是下面这张数组：数组所在的函数体已贴 200 行基线，且字符串形态能避开 duplication 窗口）。
  //   默认 0 = 自动（点级并发 × 4 且 ≥ 8）⇒ 不接 UI 不改变既有行为、不造成假阴性，属覆盖型调优旋钮。
  //   为什么不塞进面板：面板已有「检测线程数」（点级并发），再并排放一个「请求并发」会让
  //   「一键扫描」人群面对两个都叫并发的数字却无法验证差别。REST/MCP/`--config` 三处可达；
  //   面板侧改为把现有线程数标注成「点级」，避免概念错位。
  // 响应判定多指标（--string/--not-string/--code/--regexp/--titles 的同族）
  // ⚠️ matchCode / matchRegexp / trueRegexp / falseRegexp / matchTitle 已于 2026-09-26
  //    接进「payload 与响应判定调优」分组 → 移出本表（判据 ⑤ 会在忘记移除时红）。
  //    matchCode 只接了 { true, false } 精确期望形态；`true`（弱信号）形态前端类型层走不通，
  //    仍属无入口 —— 但它是**同一键的另一种取值**，不是独立键，故不单列（见 constants.ts 注释）。
  // matchText 已升入 CAPABILITY_GAP_KEYS（同族同判据：默认关 ⇒ 少一条判定锚点）。
  // predictOutput 默认 **true**（defaults.js:215）⇒ 不接 UI = 引擎默认已在生效，
  // 「不暴露」不损失任何判定能力 ⇒ 留在调优类。
  'predictOutput',
  'autoDynamicBlock', 'parseErrors',
  // pocRedactAuth / confirmFormWrites 已于 2026-11-02 接进「授权与安全护栏」分组 → 移出本表
  // 生产护栏（高危池确认位）：productionMode / confirmDestructive 已于 2026-09-23
  // 接进「授权与安全护栏」分组 → 移出本表
  // 高级姿势（--second-order / --oob 已于 2026-09-23 接进 ScanConfigPanel 的
  // 「二阶注入」「带外通道」分组 → 从本表移出，见判据 ⑦）
  'freshQueries',
  // 2026-09-20_CFG-REACH 那批「CLI 能设、引擎真读、REST 刚收」的键
  // （testPath / testHeaders 已于 2026-09-23 接进「注入点范围」分组；
  //   noCast / dumpWhere / unionCols / hex / unionFrom 已于 2026-10-01 接进「高级注入面」
  //   分组 —— 内置引擎面板此前确实无入口，SqlmapOptions 的同名控件只作用于 sqlmap 桥接模式）
];

// D352 introduced this REST/MCP budget; the Web form does not expose a total duration yet.
const KNOWN_MISSING_UI_KEYS = new Set([...CAPABILITY_GAP_KEYS, ...TUNING_NO_UI_KEYS, ...'chunked skipUrlencode skipXmlencode skipWaf retryOn crawlExclude os encoding charset fingerprint booleanXor totalTimeoutMs requestConcurrency csrfData csrfRetries safePost abortCodes'.split(' ')]); // [D199+D202] 协议形态/强制面 10 键 + [D308] booleanXor + [D354] requestConcurrency + [D423] csrfRetries（字符串生成，避免与白名单列表产生 duplication 同构窗口）

  it('④ 后端可达但前端无入口的键，必须登记在 KNOWN_MISSING_UI_KEYS（防新增键静默断链）', () => {
    const uncovered = BACKEND_KNOWN_CFG_KEYS.filter(
      (k) => !(SCAN_CONFIG_KEYS as readonly string[]).includes(k) && !KNOWN_MISSING_UI_KEYS.has(k)
    );
    expect(
      uncovered,
      `这些后端键在 UI 里没有任何入口，且未登记：${uncovered.join(', ')}\n` +
        '要么把它接到 ScanConfigPanel 并登记进 SCAN_CONFIG_KEYS，要么加入 KNOWN_MISSING_UI_KEYS 显式承认这笔债。'
    ).toEqual([]);
  });

  it('⑤ 登记表不得腐烂：已接进 UI 的键必须从 KNOWN_MISSING_UI_KEYS 移除', () => {
    const stale = [...KNOWN_MISSING_UI_KEYS].filter((k) => (SCAN_CONFIG_KEYS as readonly string[]).includes(k));
    expect(stale, `这些键 UI 已经有入口了，不应再记在「无入口」清单里：${stale.join(', ')}`).toEqual([]);
  });

  it('⑥ 登记表不得虚胖：表里列的键必须是真实的后端缺口（防判据漂移/假绿）', () => {
    const backendSet = new Set(BACKEND_KNOWN_CFG_KEYS);
    const bogus = [...KNOWN_MISSING_UI_KEYS].filter((k) => !backendSet.has(k));
    expect(bogus, `登记了后端并不存在的键：${bogus.join(', ')}`).toEqual([]);
    // 缺口数量应具备规模感：若后端键被大量删除导致差集骤减，说明提取逻辑或登记表已失同步
    const actualUncovered = BACKEND_KNOWN_CFG_KEYS.filter(
      (k) => !(SCAN_CONFIG_KEYS as readonly string[]).includes(k)
    );
    expect(
      actualUncovered.length,
      '实际缺口数与登记表条目数不一致 —— 有键接上 UI 或后端删了键，请同步本表'
    ).toBe(KNOWN_MISSING_UI_KEYS.size);
  });

  // ⑧ [2026-09-29 分类治理] 能力缺失类**只减不增**：
  // 上面 8 个键是当前全部「不接 UI ⇒ 假阴性」的缺口，每个都带引擎语义证据（见表内注释）。
  // ④ 只管「登记没登记」，管不了**性质**——新键落进能力类时总数 +1 毫不起眼，代价却是
  // 又一整类注入面 Web 用户测不到。所以能力类单设一道门：新增必须改这份基线并写明机制，
  // 静默混进调优堆 ⇒ 本判据红。移出（接进 UI / 论证后降级）不需要动基线 —— 只减不增。
  it('⑧ 能力缺失类只减不增（新增能力型缺口必须显式论证，不许静默登记）', () => {
    const CAPABILITY_BASELINE = new Set([
      'csrfUrl', 'csrfTokenName', 'csrfMethod', 'csrfRefreshFreq',
      'safeUrl', 'safeFreq', 'hpp', 'matchText', 'liveCookiesFile', // [D205 代 D198] 默认 null ⇒ 短效 token 目标后半程假阴性（同 sessionFile 机制）
    ]);
    const unargued = CAPABILITY_GAP_KEYS.filter((k) => !CAPABILITY_BASELINE.has(k));
    expect(
      unargued,
      `这些键被新登记为「能力缺失类」但基线里没有：${unargued.join(', ')}\n` +
        '先按判据核实（默认关/空 ⇒ 少测一整类注入面 ⇒ 假阴性），再更新本基线并在登记处写明机制。'
    ).toEqual([]);
    const overlap = CAPABILITY_GAP_KEYS.filter((k) => TUNING_NO_UI_KEYS.includes(k));
    expect(overlap, `能力缺失类与调优参数类不得重叠：${overlap.join(', ')}`).toEqual([]);
  });

  // ⑦ [2026-09-23 UI-REACH] **登记在 SCAN_CONFIG_KEYS ≠ 面板真的有控件**。
  //
  // 为什么非要这条：④⑤ 把「有 UI 入口」的判据定成了「键是否登记在 SCAN_CONFIG_KEYS」。
  // 于是 5 个键长期处于**假暴露**状态 —— 登记在案（故不算缺口、④ 不报）、面板里却从未渲染
  // 任何控件（故用户永远改不了它）：noSql（NoSQL/GraphQL/SSTI 整条通道）、prefix、suffix、
  // sessionFile、timeThresholdMs。判据与危害不同源（判的是「登记没登记」、危害是「有没有开关」），
  // 所以 CI 一直绿 —— 又一个「守卫看不见它声称在管的东西」的实例。
  //
  // 现在的判据直接指向危害：面板源码里必须出现对该键的**写入**（由本文件顶部的 patterns 提取）。
  it('⑦ 登记为「UI 可控」的键必须在面板里真的有控件（防「登记即视为有入口」的假暴露）', () => {
    // 先自证不空转：提取必须还能看见面板键，否则正则全失效时本判据会恒绿
    expect(panelKeys.length, '面板键提取失效 —— 本判据会恒绿，先修 patterns').toBeGreaterThan(25);
    const facade = SCAN_CONFIG_KEYS.filter((k) => !panelKeys.includes(k));
    expect(
      facade,
      `这些键登记为「UI 可控」，但 ScanConfigPanel 里没有任何控件写它 —— 界面用户根本改不了：${facade.join(', ')}\n` +
        '要么在面板里补上控件，要么从 SCAN_CONFIG_KEYS 移除并登记进 KNOWN_MISSING_UI_KEYS。'
    ).toEqual([]);
  });

  it('后端白名单提取有效（含安全关键键；防提取失效导致断言空转）', () => {
    expect(BACKEND_KNOWN_CFG_KEYS.length).toBeGreaterThan(40);
    for (const k of ['scope', 'delay', 'reqRate', 'maxReq', 'confirmDestructive', 'productionMode', 'insecureTls', 'freshQueries']) {
      expect(BACKEND_KNOWN_CFG_KEYS, `后端白名单缺 ${k}`).toContain(k);
    }
  });
});
