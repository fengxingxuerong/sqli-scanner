// ============================================================================
// scan/detect.js —— 检测调度 + WAF 自适应重跑（原 scanRunner.runScanLoop 阶段 2 + 3.4）
//
// 从 runScanLoop 封边（2026-09-12 状态收拢）。**纯搬移，行为不变**：
//   · 输入 = run（cfg/ctxBase/guard/pointsToScan/rawClient/s/session/target/validity/validityEnabled）
//   · 输出 = 检测产物对象（foundByPoint/blockPolicy/blockAdaptiveInfo/dbms/extracted/
//     fullyTestedPoints/oobUnavailable/stackedSelected/wafAgg + scheduler）
// 37 个散变量中仅这 9+1 个跨段，其余中间变量全部留在本函数内部 —— 封边后内部重构自由。
// scheduler 通过 run.schedulerRef 回写：db-guard 的 onTrip 闭包延迟读取它（时序安全）。
// ============================================================================
import * as eventBus from '../../core/eventBus.js';
import { logger } from '../../core/logger.js';
import { Scheduler } from '../../services/Scheduler.js';
import { oobTunnel } from '../../core/oobTunnel.js';
import { dialectToDbms } from '../DialectSqlBuilder.js';
import { xmlParamNameDetector } from '../detectorSupport/xmlParamName.js';
import { orderByKeyDetector } from '../detectorSupport/orderByKey.js';
import { keyBoolDetector } from '../detectorSupport/keyBool.js';
import { callProcNameDetector } from '../detectorSupport/callProcName.js';
import { verifyTamperChains } from '../../core/waf/chainVerify.js';
import { planFilterAdaptive } from '../../core/waf/filterProbe.js';
import { decideBlockPolicy, isUntrustedVendor } from '../../core/waf/blockPolicy.js';
// [A3-2026-09-25] 通道降级编排：把逐词拦截画像翻译成「哪些通道还值得跑」。
import { planChannels } from '../../core/waf/channelPolicy.js';
import { coveredTokens } from '../../core/waf/blockProfile.js';
import { OPERATOR_SWAP_CHAINS, FILTER_BYPASS_CHAINS, MYSQL_DBMS_CHAINS, ENCODING_FALLBACK_CHAINS, ENCODING_FALLBACK_VENDOR } from '../../core/waf/wafRecommend.js';
import { GENERIC_BLOCK_VENDOR } from '../../core/waf/blockSignatures.js';
import { isNetworkFailureError } from '../../core/scanValidityGuard.js';
import { emptyExtractedData } from '../models.js';
import { PAUSE_POLL_MS } from './constants.js';
// [D257] 一阶调度层由编排总图派生（唯一真源）：禁止在本文件另写 FAST/SLOW 数组。
import { FAST_TECHNIQUES, SLOW_TECHNIQUES } from './strategyOrder.js';
// [D257] 统一执行入口：生产检测器走 run()（契约校验），测试替身退回 detect()。
import { runDetector } from '../detectorSupport/detectorContract.js';

/**
 * [D105] XML body 元素名点的前置独立通道：专用算术位移验证器（NameChar 不承载通用载荷，
 * 通用检测器/WAF tamper 对其无意义）。按同一 scheduler 并发/限速跑完后，返回**非 XML** 点
 * 供标准赛道照旧处理——标准赛道的函数体/复杂度保持基线不变（本通道不污染热路径）。
 * 统计口径与标准点一致：inconclusive 记未决（reliable=false），命中写 foundByPoint，
 * 逐点落盘 session，完成后计入 fullyTestedPoints。
 * @param {any[]} points
 * @param {object} deps
 * @returns {Promise<any[]>} 剩余（非 XML 元素名）点
 */
async function runXmlNamePrePass(points, deps) {
  const isXmlName = (p) => p.location === 'paramName' && p.carrier === 'xml';
  const xmlPoints = points.filter(isXmlName);
  if (!xmlPoints.length) return points;
  const rest = points.filter((p) => !isXmlName(p));
  // 布尔差分族未被选中 ⇒ 该面不测（元素名拼接只有布尔差分通道能表达；union/error 无对应载荷族）
  if (!deps.selectedTechs.includes('boolean')) return rest;
  await deps.scheduler.run(xmlPoints, (point) => runOneXmlNamePoint(point, deps), 0);
  return rest;
}

/**
 * [D257] 把统一执行器（detector.run）的结论落到注入点与可信度守卫。
 *
 * 抽成单源的直接原因：XML 元素名 / ORDER BY 键名 / 多键拼接三条补充探针此前各写
 * 一份「inconclusive ⇒ addNetworkErrorPoint + netErr + unverifiedReason」，与主循环
 * 那份是同一语义的第 4 份拷贝。拷贝的代价不是重复，而是**漏改**：主循环补了
 * 「未结论不得算阴性」，补充探针没补，报告里就会出现「测过且无洞」的假阴性面。
 *
 * @param {object} point 注入点（原地写 netErr / unverifiedReason）
 * @param {{unverified: boolean, reason: string}} outcome executeDetector 返回值
 * @param {object|null} validity 可信度守卫
 * @param {boolean} validityEnabled 守卫是否启用
 * @returns {object} outcome（便于链式使用）
 */
function applyOutcomeToPoint(point, outcome, validity, validityEnabled) {
  if (!outcome.unverified) return outcome;
  if (validityEnabled && validity) validity.addNetworkErrorPoint(point.id);
  point.netErr = true;
  point.unverifiedReason = outcome.reason || '响应不可用';
  return outcome;
}

/**
 * 单个 XML 元素名点的验证与记账（与标准点同口径：未决/命中/落盘/完成集）。
 * @param {any} point
 * @param {object} deps
 */
async function runOneXmlNamePoint(point, deps) {
  const { ctxBase, target, s, guard, session, validity, validityEnabled, scanId } = deps;
  if (s.cancelled || guard.shouldAbort) return;
  if (session && session.perPoint[point.id] && session.perPoint[point.id].status === 'done') return;
  eventBus.emit(scanId, 'point_testing', { pointId: point.id, technique: 'boolean', param: point.param, location: point.location });
  const ctx = { ...ctxBase, target, point, dbms: point.dbms || null };
  const found = await detectXmlPoint(point, ctx, validity, validityEnabled);
  await recordXmlPoint(point, ctx, found, deps);
}

/**
 * XML 元素名点的验证（未决记账在调用侧；命中则返回单元素 found 数组）。
 * @returns {Promise<Array<{technique:string,result:any}>>}
 */
async function detectXmlPoint(point, ctx, validity, validityEnabled) {
  try {
    const outcome = await runDetector(xmlParamNameDetector, ctx);
    applyOutcomeToPoint(point, outcome, validity, validityEnabled);
    if (outcome.vulnerable) return [{ technique: 'boolean', result: outcome.result }];
  } catch (e) {
    // 与检测器失败同口径：非网络异常按「该探针对本点不适用」处理（判负仍可接受）
    logger.warn(`XML 元素名探针失败（按未命中处理）：${e.message}`);
  }
  return [];
}

/** 首个命中的墙钟耗时；无 startedAt 的测试桩返回 0，不伪造时间。 */
function firstFindingElapsedMs(report) {
  const startedMs = Date.parse(report?.startedAt || '');
  // 真实扫描由 createReport 写入 startedAt；测试桩没有该字段时记 0，不伪造时间。
  return Number.isFinite(startedMs) ? Math.max(0, Date.now() - startedMs) : 0;
}

function emitFirstFinding(scanId, point, found, elapsedMs) {
  const f = found[0];
  eventBus.emit(scanId, 'first_finding', {
    pointId: point?.id || null,
    param: point?.param || null,
    location: point?.location || null,
    technique: f?.technique || null,
    elapsedMs,
  });
}

/**
 * [2026-12-24] 首个命中即时通知。
 *
 * `detection_found` 仍在聚合阶段发（风险口径/去重/计数都不动），这里只补一条
 * `first_finding`，让 CLI/前端在扫描途中就能看到"已经有货"，不必等全量收尾。
 * 只发一次：`s._firstFindingEmitted`；同时把首个命中的墙钟耗时写进 report.summary，
 * 供速度基线与报告复盘使用。
 * @param {any} s 扫描状态（ScanManager.scans 的条目，含 report）
 * @param {string} scanId 扫描 id
 * @param {any} point 命中注入点
 * @param {Array} found 本点命中列表
 */
function markFirstFinding(s, scanId, point, found) {
  if (!s || s._firstFindingEmitted) return;
  if (!Array.isArray(found) || found.length === 0) return;
  s._firstFindingEmitted = true;
  const rep = s.report || null;
  const elapsedMs = firstFindingElapsedMs(rep);
  if (rep) {
    rep.summary = rep.summary || {};
    rep.summary.firstFindingAt = new Date().toISOString();
    rep.summary.firstFindingMs = elapsedMs;
  }
  emitFirstFinding(scanId, point, found, elapsedMs);
}

/**
 * 带「首个命中」通知的 foundByPoint：包一层 set，避免把通知写进每个检测大函数
 * （detectPhase / WAF 重跑箭头都是复杂度基线内的存量函数，不能为了通知再加分支）。
 * @param {any} s 扫描状态
 * @param {string} scanId 扫描 id
 * @returns {Map} 与普通 Map 同形
 */
function createFoundMap(s, scanId) {
  const map = new Map();
  const set = map.set.bind(map);
  map.set = (id, entry) => {
    const r = set(id, entry);
    markFirstFinding(s, scanId, entry?.point, entry?.found);
    return r;
  };
  return map;
}

/**
 * XML 元素名点记账（与标准点同口径：foundByPoint / 逐点落盘 / fullyTestedPoints）。
 */
async function recordXmlPoint(point, ctx, found, deps) {
  const { foundByPoint, fullyTestedPoints, session } = deps;
  if (found.length) foundByPoint.set(point.id, { point, ctx, found });
  if (session) {
    await session
      .savePointResult(point.id, { found: found.map((f) => ({ technique: f.technique, result: f.result })) })
      .catch(() => null);
  }
  fullyTestedPoints.add(point.id);
}

/**
 * [P1 2026-09-09] OOB 带外接收端启动（仅 oob 被选中且显式 enabled）。失败返回原因串
 * （报告收尾写入 summary.oobUnavailable），成功/未启用返回 null。
 * @param {string[]} selectedTechs
 * @param {any} oobCfg
 * @returns {Promise<string|null>}
 */
export async function startOobIfNeeded(selectedTechs, oobCfg) {
  // [D108] 背景哨兵（oob.background.enabled）也要求隧道就绪：它是一条**独立的收尾投放面**，
  // 不依赖 techniques 含 oob（risk=1 会剔除 oob —— 那正是哨兵要补的盲区）。
  const bgOn = !!(oobCfg && oobCfg.background && oobCfg.background.enabled === true);
  if (!bgOn && (!selectedTechs.includes('oob') || !oobCfg || !oobCfg.enabled)) return null;
  try {
    await oobTunnel.start(oobCfg);
    return null;
  } catch (e) {
    const msg = String(e?.message || e);
    logger.warn(`OOB 隧道启动失败，oob 检测将不可用：${msg}`);
    return msg;
  }
}

/**
 * [D106] 参数名点 ORDER BY 固定后缀形态补测（P1-2）。只针对标准赛道**零命中**的非 XML
 * 参数名点（已命中的点不重复探测、绝不覆盖既有结论）：布尔/UNION 在此形态全盲（常量排序
 * 无真假分化 / UNION 语法不可表达），序数差分是唯一可观察通道。
 * @param {any[]} points
 * @param {object} deps
 */
async function runOrderByKeyPostPass(points, deps) {
  if (!deps.selectedTechs.includes('boolean')) return; // 布尔差分族未选中 ⇒ 该面不测
  const cands = points.filter(
    (p) => p.location === 'paramName' && p.carrier !== 'xml' && !deps.foundByPoint.has(p.id)
  );
  if (!cands.length) return;
  await deps.scheduler.run(cands, (point) => runOneOrderByKey(point, deps), 0);
}

/**
 * 单个参数名点的 ORDER BY 序数探针与记账（只有零命中候选会走到这里，写入不覆盖既有条目）。
 * @param {any} point
 * @param {object} deps
 */
/**
 * [D303 2026-11-19] 值位 `{call <值>}` 后链：标准四通道 + 参数名后链都零命中的**值位**点，
 * 追加一次 CALL 表达式求值探针。
 *
 * 为什么：D284 的 callProcName 只覆盖「键名进 `{call }`」（paramName 位）。Benchmark 官方真值里
 * 大量是 `getParameterMap().get("类名")` / `getParameterValues("类名")` 取值 → `{call <值>}`，
 * 注入点在值位 ⇒ 标准四通道对 `{call <语法错误>}` 全盲（与基线同形）、旧门控又跳过值位 ⇒
 * 真机 0/12 检出（2026-11-19 实测 BenchmarkTest00510/00760/01379 等）。
 *
 * 请求预算：只对零命中点 × 值位，每个候选 +3~4 请求（echo×2 + 对照，或 eval-err + 对照）。
 * 受 `error` 技术位门控（本检测器归 error 族），与 orderByKey 的 `boolean` 门控同风格。
 * @param {any[]} points 全量注入点
 * @param {object} deps 检测依赖（与 runOrderByKeyPostPass 同构）
 */
async function runCallExprValuePostPass(points, deps) {
  if (!deps.selectedTechs.includes('error')) return; // 报错/求值族未选中 ⇒ 该面不测
  const cands = points.filter(
    (p) => p.location !== 'paramName' && p.location !== 'xmlName' && !deps.foundByPoint.has(p.id)
  );
  if (!cands.length) return;
  await deps.scheduler.run(cands, (point) => runOneCallExprValue(point, deps), 0);
}

/**
 * [D303] 标准赛道零命中后的两段后链（保持 detectPhase 函数体行数不增）：
 * ① 参数名点 ORDER BY 序数（D106）→ keyBool → CALL 键名位（D284）；
 * ② 值位点 CALL 表达式位（D303）。
 * @param {any[]} points 全量注入点
 * @param {object} deps 检测依赖
 */
async function runDetectPostPasses(points, deps) {
  await runOrderByKeyPostPass(points, deps);
  await runCallExprValuePostPass(points, deps);
}

/**
 * 单个值位点的 CALL 表达式探针与记账（只有零命中候选会走到这里，写入不覆盖既有条目）。
 * @param {any} point 值位注入点
 * @param {object} deps 检测依赖
 */
async function runOneCallExprValue(point, deps) {
  const { ctxBase, target, s, guard, session, validity, validityEnabled, foundByPoint, scanId } = deps;
  if (s.cancelled || guard.shouldAbort) return;
  if (session && session.perPoint[point.id] && session.perPoint[point.id].status === 'done') return;
  eventBus.emit(scanId, 'point_testing', { pointId: point.id, technique: 'error', param: point.param, location: point.location });
  const ctx = { ...ctxBase, target, point, dbms: point.dbms || null };
  const found = await detectCallProcNamePoint(point, ctx, validity, validityEnabled);
  if (!found.length) return;
  foundByPoint.set(point.id, { point, ctx, found });
  if (session) {
    await session
      .savePointResult(point.id, { found: found.map((f) => ({ technique: f.technique, result: f.result })) })
      .catch(() => null);
  }
}

async function runOneOrderByKey(point, deps) {
  const { ctxBase, target, s, guard, session, validity, validityEnabled, foundByPoint, scanId } = deps;
  if (s.cancelled || guard.shouldAbort) return;
  if (session && session.perPoint[point.id] && session.perPoint[point.id].status === 'done') return;
  eventBus.emit(scanId, 'point_testing', { pointId: point.id, technique: 'boolean', param: point.param, location: point.location });
  const ctx = { ...ctxBase, target, point, dbms: point.dbms || null };
  const found = await detectOrderByKeyPoint(point, ctx, validity, validityEnabled);
  // [D169/D173/D174→D284] 键名点零命中后的专用形态后链（多键拼接 → CALL 表达式位）
  if (!found.length) found.push(...(await runParamNamePostChain(point, ctx, validity, validityEnabled)));
  if (!found.length) return;
  foundByPoint.set(point.id, { point, ctx, found });
  if (session) {
    await session
      .savePointResult(point.id, { found: found.map((f) => ({ technique: f.technique, result: f.result })) })
      .catch(() => null);
  }
}

/**
 * 参数名点 ORDER BY 序数探针的验证与未决记账。
 * @returns {Promise<Array<{technique:string,result:any}>>}
 */
async function detectOrderByKeyPoint(point, ctx, validity, validityEnabled) {
  try {
    const outcome = await runDetector(orderByKeyDetector, ctx);
    applyOutcomeToPoint(point, outcome, validity, validityEnabled);
    if (outcome.vulnerable) return [{ technique: 'boolean', result: outcome.result }];
  } catch (e) {
    // 与检测器失败同口径：非网络异常按「该探针对本点不适用」处理（判负仍可接受）
    logger.warn(`ORDER BY 键名探针失败（按未命中处理）：${e.message}`);
  }
  return [];
}

/**
 * [D169 2026-10-26 立，D173 扩到 query 载体] 多键拼接形态（键名进 WHERE 布尔位置）的验证与记账。
 *
 * 与 orderByKey 互补：后者打 ORDER BY 位置（`{k}, 1-- -` 序数差分），这里打
 * `WHERE {k} = ? AND ...` 这种把**键名**（表单字段名 / URL 参数名）拼进布尔表达式的构造。
 * 实测在盲档（错误被吞成 0 行）上，通用布尔通道的 `{k} AND 1=1-- -` 因 varchar 列名被当 0
 * 而恒无分化——必须换成自洽布尔式 + 行注释才有信号（详见 detectorSupport/keyBool.js）。
 * @param {any} point
 * @param {object} ctx
 * @param {object} validity
 * @param {boolean} validityEnabled
 * @returns {Promise<Array<{technique:string,result:any}>>}
 */
async function detectKeyBoolPoint(point, ctx, validity, validityEnabled) {
  try {
    const outcome = await runDetector(keyBoolDetector, ctx);
    applyOutcomeToPoint(point, outcome, validity, validityEnabled);
    if (outcome.vulnerable) return [{ technique: 'boolean', result: outcome.result }];
  } catch (e) {
    logger.warn(`多键拼接键名探针失败（按未命中处理）：${e.message}`);
  }
  return [];
}

/**
 * 键名点零命中后的「专用形态」后链（[D169/D173/D174] 多键拼接 → [D284] CALL 表达式位）。
 * 载体口径统一 form/query/json（XML 元素名受 NameChar 约束，两条判据都不接）；
 * 命中即收口，后一步只在前面全部零命中时执行。
 * @param {any} point
 * @param {object} ctx
 * @param {object} validity
 * @param {boolean} validityEnabled
 * @returns {Promise<Array<{technique:string,result:any}>>}
 */
async function runParamNamePostChain(point, ctx, validity, validityEnabled) {
  const keyCarrier = point.carrier === 'form' || point.carrier === 'query' || point.carrier === 'json';
  if (!keyCarrier) return [];
  const found = await detectKeyBoolPoint(point, ctx, validity, validityEnabled);
  if (found.length) return found;
  return detectCallProcNamePoint(point, ctx, validity, validityEnabled);
}

/**
 * [D284 2026-11-11] `{call <名>}` / CALL 表达式位形态（键名进过程名/求值位）的验证与记账。
 *
 * 与 orderByKey/keyBool 互补的第三步：Benchmark D116 单列的 4 条 callProcedure 真值
 * 注入点是存储过程名（`{call " + param + "}`），值位载荷只会语法错误、与基线错误同形
 * ⇒ 标准四通道全盲。判据走「表达式求值」专用通道（随机标记回显 + 1/0 求值错误差分），
 * 详见 detectorSupport/callProcName.js（真机取证记录在其文件头）。
 * @param {any} point
 * @param {object} ctx
 * @param {object} validity
 * @param {boolean} validityEnabled
 * @returns {Promise<Array<{technique:string,result:any}>>}
 */
async function detectCallProcNamePoint(point, ctx, validity, validityEnabled) {
  try {
    const outcome = await runDetector(callProcNameDetector, ctx);
    applyOutcomeToPoint(point, outcome, validity, validityEnabled);
    if (outcome.vulnerable) return [{ technique: 'error', result: outcome.result }];
  } catch (e) {
    logger.warn(`CALL 表达式位键名探针失败（按未命中处理）：${e.message}`);
  }
  return [];
}

/**
 * @param {object} run 扫描运行期上下文
 * @returns {Promise<object>} 检测产物（挂回 run 供下游阶段消费）
 */

/**
 * [D123 2026-10-21] 点级拦截归因：把「本点发请求期间出现过拦截」写在注入点上。
 *
 * 为什么需要独立函数：主调度回调（`<arrow@225>`）已有 80 的圈复杂度基线且只许持平/下降，
 * 把这段判断内联进去会立刻抬高基线、被 complexityGuard.wiring 打红。抽出来既守基线，
 * 也让判据可被单测直接钉住（`unverifiedSurfaces.test.js` 的判据 A 依赖该字段）。
 *
 * 语义：`blockHitsBefore` 是本点开测前的全局累计拦截数，收尾取差值 ⇒ 仅本点归因。
 * 只记事实，是否算「未验证」由 `unverifiedSurfaces.js` 决定（两处判据不混）。
 *
 * @param {object} point 注入点（原地写入 blockedRequests / unverifiedReason）
 * @param {number} blockHitsBefore 开测前快照
 * @param {object|null} validity 可信度守卫
 * @param {boolean} validityEnabled 守卫是否启用
 * @returns {number} 本点被拦的请求数（0 表示没观察到拦截）
 */
function attributePointBlocks(point, blockHitsBefore, validity, validityEnabled) {
  if (!point) return 0;
  const now = validityEnabled && validity ? Number(validity.blockHits || 0) : 0;
  const delta = now - Number(blockHitsBefore || 0);
  if (delta > 0) {
    point.blockedRequests = delta;
    if (!point.unverifiedReason) point.unverifiedReason = 'WAF/守卫拦截（请求被拦，注入值可能从未送达）';
  }
  return delta > 0 ? delta : 0;
}

/**
 * [D123] 本点开测前的拦截计数快照（与 attributePointBlocks 配对）。
 * 单独成函数的原因：`<arrow@…>` 调度回调的圈复杂基线只许持平/下降，
 * 内联 `validityEnabled && validity ? … : 0` 一次加 3 个分支点。
 * @param {object|null} validity 可信度守卫
 * @param {boolean} validityEnabled 守卫是否启用
 * @returns {number}
 */
function blockHitsSnapshot(validity, validityEnabled) {
  return validityEnabled && validity ? Number(validity.blockHits || 0) : 0;
}

/**
 * [D381] 播报注入点内阶段进度（只报阶段/技术名/命中数，不带请求与响应正文）。
 * 目的：让前端「实时活动」能说清「现在具体在干嘛」（探测闭合前缀 / 定库 / 快速层 /
 * 慢速层 / WAF 重跑 / 本点完成），而不用每包一条事件刷屏。
 * @param {string} scanId
 * @param {any} point
 * @param {string} stage
 * @param {object} [extra]
 */
function emitPointStage(scanId, point, stage, extra = {}) {
  const techs = extra.techniques;
  const emptyLayer = (stage === 'fast' || stage === 'slow') && Array.isArray(techs) && techs.length === 0;
  if (emptyLayer) return; // 该层没有选中任何检测技术：不播报空阶段（避免 UI 显示「慢速层（无）」）
  eventBus.emit(scanId, 'point_stage', {
    pointId: point.id,
    param: point.param,
    location: point.location,
    stage,
    ...extra,
  });
}

export async function detectPhase(run) {
  const { cfg, ctxBase, guard, pointsToScan, rawClient, s, scanId, session, sm, target, validity, validityEnabled } = run;


    // 2) 调度每个注入点（并发池 + 令牌桶限速 + 重试）
    eventBus.emit(scanId, 'scan_phase', { phase: 'detecting', message: `正在检测 ${pointsToScan.length} 个注入点…` });
    const scheduler = new Scheduler(target.config.concurrency, target.config.ratePerSec);
    run.schedulerRef = scheduler; // [熔断] 绑定守卫的降并发目标
    // pointId -> { point, ctx, found:[{technique, result}] }
    const foundByPoint = createFoundMap(s, scanId);
    // [P0-FIX 2026-09-08] 完整跑完检测循环的点（供可信度守卫计算 inconclusivePoints：
    // 熔断中止时未入本集合的计划点即为「没测完」，不能当成「测了且无漏洞」）
    const fullyTestedPoints = new Set();
    const extracted = emptyExtractedData();
    // WAF 指纹聚合（跨注入点去重，按 vendor 保留最高置信度）；识别数据来自指纹基线，零额外发包
    const wafAgg = new Map();
    // [P0-FIX 2026-09-10] 拦截驱动重跑的落盘快照（函数级声明，确保尾部汇总处可见）
    let blockAdaptiveInfo = null;
    // 指纹共享缓存（按目标 key，存 Promise）：同目标多注入点只跑一次指纹，省 8-9 请求/点
    const fpCache = new Map();
    let dbms = null;
    // [P1-FIX 2026-09-05] 解析出的 DBMS 版本（{major,minor,raw} | null），供 ctx/payload 过滤消费
    let dbmsVersion = null;
    // WAF 重跑共享基线：指纹阶段抓取的 baseline 响应（status/headers/body）供 retry 复用
    /**
     * 跨检测器共享的基线响应（指纹阶段零额外发包抓取）。
     * 标注 any 而非结构化联合类型：实测 `{...}|null` 在 checkJs 下会被推断成 null，
     * 导致 `sharedBaseline?.status` 报 never；此处本就是跨模块弱类型透传对象。
     * @type {any}
     */
    let sharedBaseline = null;
    const selectedTechs = sm._selectedTechs(target.config);
    const stackedSelected = selectedTechs.includes('stacked');

    // OOB 带外接收端：仅当 oob 被选中且显式 enabled 时启动（默认关闭，避免意外出站带外）
    const oobCfg = target.config.oob;
    // [P1 2026-09-09] OOB 启动失败 → 记录原因，报告收尾写入 summary.oobUnavailable
    // （此前只 warn，交付报告看不到「oob 没测成」，time/oob 场景会被误读成「无带外」）
    const oobUnavailable = await startOobIfNeeded(selectedTechs, oobCfg);

    // [D105] XML body 元素名点：NameChar 不承载通用布尔/UNION 载荷 ⇒ 专用算术位移验证器在
    // **标准赛道之前**独立跑（同一 scheduler 并发/限速），返回其余点照旧走通用流程。
    const stdPoints = await runXmlNamePrePass(pointsToScan, { scheduler, ctxBase, target, selectedTechs, s, guard, session, validity, validityEnabled, foundByPoint, fullyTestedPoints, scanId });
    await scheduler.run(stdPoints, async (point) => {
      if (s.cancelled) return;
      // [熔断] 目标库已进入不可恢复状态：剩余点直接跳过。
      // 库已损坏时基线被污染，继续测只会产出脏结果并持续伤害目标。
      if (guard.shouldAbort) {
        if (!guard._abortLogged) {
          guard._abortLogged = true;
          logger.error(`[db-guard] 目标数据库连续报致命错误 ${guard.fatalHits} 次，已中止本次扫描以避免持续伤害`);
          eventBus.emit(scanId, 'db_health_abort', { fatalId: guard.lastFatal?.id, fatalHits: guard.fatalHits });
        }
        return;
      }
      // [P0-FIX 2026-09-08] 可信度守卫熔断：目标已连续无有效响应（挂掉/不可达），
      // 继续投放 payload 只会把「测不通」积累成更多虚假阴性。剩余点逐个记入
      // inconclusivePoints（与「未测」区分），报告层据此拒绝「无漏洞」结论。
      if (validity.shouldAbort) {
        validity.addInconclusive(point && point.id);
        if (!validity._abortLogged) {
          validity._abortLogged = true;
          const v = validity.summary();
          logger.error(`[validity-guard] ${v.reason}——已中止剩余注入点检测，结论不可信`);
          eventBus.emit(scanId, 'scan_validity_abort', { ...v, scanId });
        }
        return;
      }
      // [P1-FIX 2026-09-08] 目标回了 Retry-After 就先等再开下一个点：被限流时继续猛打只会把
      // 封禁时间拉长（且会污染后续点的基线，把「本可测」变成「测不准」）。一次 Retry-After 只退避
      // 一次（consume 取完即清），上限 30s；无 Retry-After 时零开销（行为与历史一致）。
      const backoffMs = typeof validity.consumeBackoffMs === 'function' ? validity.consumeBackoffMs() : 0;
      if (backoffMs > 0) {
        logger.info(`[validity-guard] 目标要求退避，本点暂停 ${backoffMs}ms（Retry-After）`);
        eventBus.emit(scanId, 'scan_validity_backoff', { waitMs: backoffMs, pointId: point?.id });
        const deadline = Date.now() + backoffMs;
        while (Date.now() < deadline && !s.cancelled && !s.paused) {
          await new Promise((resolve) => setTimeout(resolve, Math.min(200, deadline - Date.now())));
        }
        if (s.cancelled) return;
      }
      // [P0-FIX] 暂停等待：扫描暂停时在点边界阻塞（不终止请求、不回收上下文），
      // 等待 resume 或 stop。轮询间隔 PAUSE_POLL_MS，避免忙等。
      while (s.paused && !s.cancelled) {
        await new Promise((resolve) => setTimeout(resolve, PAUSE_POLL_MS));
      }
      if (s.cancelled) return;
      // resume 模式：已完成点跳过（节省请求，恢复历史扫描进度）
      if (session && session.perPoint[point.id] && session.perPoint[point.id].status === 'done') {
        eventBus.emit(scanId, 'point_skipped', { pointId: point.id, reason: 'resume-done' });
        return;
      }

      // [⑳] direct 模式：从驱动 dialect 直接映射 DBMS，作为指纹识别 fallback。
      // DirectConnector 不走 HTTP，响应头识别必然失败 → 原先死回退 MySQL。
      // 现在优先从 driver.dialect 映射正确 DBMS，指纹识别仍跑（猜列数/baseline），但 dbms=null 时回落到 dialect。
      let dialectDbms = null;
      if (target.mode === 'direct' && rawClient && typeof rawClient.getDialect === 'function') {
        try {
          const dialect = await rawClient.getDialect();
          if (dialect) {
            dialectDbms = dialectToDbms(dialect);
            if (dialectDbms) {
              point.dbms = dialectDbms;
              dbms = dialectDbms;
            }
          }
        } catch { /* dialect 获取失败，留给指纹识别处理 */ }
      }
      // [Phase6-FIX] 仅当一阶技术被选中时才执行指纹识别/boundary 探测——
      // 二阶-only 扫描无需指纹/boundary，且这些步骤会向存储点发 ORDER BY payload，
      // 污染二阶靶场的 stored value，导致二阶检测器 baseline 已含报错而判定失败。
      const _hasFirstOrder = selectedTechs.some(t => ['union', 'error', 'boolean', 'time', 'stacked', 'inline'].includes(t));

      // [CRS-FIX 2026-09-10] 闭合上下文探测**必须在指纹之前**。
      // 原顺序（先指纹、后 boundary）是列数猜测错误的根因：
      //   指纹的 ORDER BY 二分探针若无闭合前缀，在字符串型注入点上整条 ORDER BY 落在引号内
      //   → SQL 永远合法 → 二分永不收敛 → 列数猜到 maxCols 上限（实测 /str、/like、/blind 猜成 50）
      //   → 该错值经 _colGuessCache 共享给 UnionDetector → UNION 全线 50 列空转（每条都
      //     "different number of columns"）→ 这四个场景 union 技术位恒 0。
      // 提前后指纹与 UnionDetector 用同一套闭合前缀，列数一致，缓存共享才成立。
      // 请求数不变（原本每个点也只探测一次），仅顺序调整。
      if (_hasFirstOrder && point.boundary == null && !point.boundaryProbed) {
        point.boundaryProbed = true; emitPointStage(scanId, point, 'boundary');
        try {
          // 用构造函数名查找 UnionDetector（避免依赖 detectors[0] 构造顺序）
          const unionDetector = sm.detectors.find(d => d.constructor.name === 'UnionDetector' || d.constructor.name === 'Detector');
          if (!unionDetector) throw new Error('未找到 UnionDetector');
          // 此处 detectedDbms 尚未算出（TDZ），只能用 direct 模式的 dialect 映射结果
          point.boundary = await unionDetector.probeBoundary({
            ...ctxBase,
            target,
            point,
            dbms: dialectDbms || point.dbms,
          });
        } catch {
          point.boundary = '';
        }
      }

      // [sqlmap 对标] --dbms：用户显式指定 DBMS 时跳过指纹识别（省 8-9 请求/点 + 语义确定），
      // 直接按指定库构造 payload/提取语句。指纹阶段仅在不指定时运行。
      const forcedDbms = (cfg.dbms && String(cfg.dbms).trim()) || null;
      // 指纹识别（返回 { dbms, baseline }，baseline 供 WAF 识别复用）。
      // 同目标多注入点共享：首点跑完整指纹（8-9 请求），后续点命中缓存零额外指纹请求。
      let fpResult = null;
      if (_hasFirstOrder && !forcedDbms) {
        emitPointStage(scanId, point, 'fingerprint'); fpResult = await sm._fingerprintCached(fpCache, ctxBase, target, point);
      }
      let detectedDbms = forcedDbms || (fpResult && fpResult.dbms);
      // [⑳] 指纹识别未命中时，回落到 direct 模式 dialect 映射的 DBMS（避免死回退 MySQL）
      if (!detectedDbms) detectedDbms = dialectDbms;
      // [P1-1] 保存 baseline 供 WAF 重跑复用（fpResult.baseline 零额外发包抓取的基线响应）
      if (fpResult && fpResult.baseline) sharedBaseline = fpResult.baseline;
      if (detectedDbms) {
        point.dbms = detectedDbms;
        dbms = detectedDbms;
      }
      // [P1-FIX 2026-09-05] 版本流转：指纹解析出的版本挂到 ctx（点级共享），供
      // payloadRegistry 版本过滤与 extractionMaps 版本分支消费（未知版本为 null）
      if (fpResult && fpResult.version) {
        point.dbmsVersion = fpResult.version;
        dbmsVersion = fpResult.version;
      }
      // WAF 指纹识别：复用指纹阶段已抓取的基线响应（status/headers/body），零额外发包。
      // [D199 对标 sqlmap --skip-waf] 显式跳过**识别阶段**（已知目标挂 WAF、或只想省掉
      // 主动探测请求时）。只跳过识别，不跳过检测中的拦截判定与自适应重跑：wafAgg 为空
      // 与「识别没命中」同语义，走无画像默认行为，不降低检出能力（对标底账 40 项之一）。
      const wafCands = wafCandidates(sm, cfg, fpResult);
      for (const c of wafCands) {
        const prev = wafAgg.get(c.vendor);
        if (!prev || c.confidence > prev.confidence) wafAgg.set(c.vendor, c);
      }
      // [sqlmap 对标] 主动 WAF 探测：被动识别无果且 config.activeWafProbe 开启时，
      // 主动发送多向量探测请求观察拦截行为以识别厂商。仅 direct 模式外触发。
      if (shouldActiveWafProbe(cfg, wafCands, target)) {
        try {
          const probeResult = await sm.wafIdentifier.activeProbe(target, ctxBase.httpClient);
          if (probeResult.detected) {
            const vendor = probeResult.vendor || 'unknown';
            // [D44] evidence 透传结构化差分信号（向量被拦/连接级阻断/Server 头漂移），
            // 不再一律写 'active probe' —— 报告里「为什么认定有拦截器」必须可复核。
            wafAgg.set(vendor, {
              vendor,
              confidence: probeResult.confidence,
              evidence: probeResult.evidence || 'active probe',
            });
            logger.info(
              `主动 WAF 探测命中：${vendor}（confidence=${probeResult.confidence}${probeResult.evidence ? `；${probeResult.evidence}` : ''}）`
            );
          }
        } catch (e) {
          logger.warn(`主动 WAF 探测失败：${e.message}`);
        }
      }
      // 注：闭合上下文探测已上移至指纹之前（见 [CRS-FIX 2026-09-10]），此处不再重复。

      const ctx = {
        ...ctxBase,
        target,
        point,
        dbms: detectedDbms || point.dbms,
        // [P1-FIX 2026-09-05] 版本随 ctx 下发（点级，跨检测器/提取器共享）
        dbmsVersion: point.dbmsVersion || dbmsVersion || null,
        // 同点共享基线：后续检测器/提取器可消费此字段复用，避免各自重测 baseline
        baseline: (fpResult && fpResult.baseline) || null,
        extractor: sm.extractor,
        // scanId 透传给 Extractor：盲注常见值缓存（predictOutput）按 scanId+target 维度隔离
        scanId,
        // [Feature 4] session 透传给 Extractor：dumpData 行级断点续传
        session: session || null,
      };

      // 检测器调度：分两层并行，兼顾「经典技术快速抢断省请求」与「慢速采样(time/stacked/oob)并行提速」。
      // 层1 快速回显/布尔层：union / error / boolean / inline —— 这些命中即典型注入，命中后（stacked 未选时）无需再跑慢速层，省请求。
      // 层2 慢速采样层：time / stacked / oob —— 各自需多次采样或独立确认，彼此无依赖，层内并行（墙钟≈单检测器耗时而非累加）。
      // 仅当 stacked 也被选中时，即使层1命中仍跑层2（确保末位 stacked 能独立确认）。
      // 注意：runLayer 仅执行 FAST/SLOW 数组内的技术；任何新加的 SQLi 技术必须加入二者之一，否则不会被调度（inline 即如此接入）。
      const FAST = FAST_TECHNIQUES;
      const SLOW = SLOW_TECHNIQUES;
      const active = sm.activeDetectors(target.config);
      const runLayer = async (techniques, stageName) => {
        const inLayer = active.filter((d) => techniques.includes(d.technique)); emitPointStage(scanId, point, stageName, { techniques: inLayer.map((d) => d.technique) });
        const results = await Promise.all(
          inLayer.map(async (detector) => {
            eventBus.emit(scanId, 'point_testing', { pointId: point.id, technique: detector.technique, param: point.param, location: point.location });
            try {
              const result = (await runDetector(detector, ctx)).result; // [D257] 统一执行入口：契约与不变量在 run() 内校验
              // [P0-FIX 2026-09-09] 检测器自报「本点未得出有效结论」（对照对全部不可用）时，
              // 该点计入未决：reliable=false + 报告拒绝下「无漏洞」结论。
              if (result && result.inconclusive) {
                if (validityEnabled) validity.addNetworkErrorPoint(point.id);
                point.netErr = true;
                point.unverifiedReason = String(result.inconclusiveReason || '响应不可用');
              }
              return { technique: detector.technique, result, vulnerable: !!result?.vulnerable };
            } catch (e) {
              // [P0-FIX 2026-09-09] 区分「检测器报错」的两类语义：
              //   ① 网络层失败（连接被拒/超时/代理不可用）→ 请求没到目标或没回来，
              //      不能记成「已检测、无漏洞」（过去正是这么吞的，是假阴性主因）；
              //   ② 其它异常（payload 构造/解析/断言）→ 该检测器对该点不适用，判负仍可接受。
              const netFail = isNetworkFailureError(e);
              logger.warn(
                `检测器 ${detector.technique} 失败（${netFail ? '网络层，该点结论不可信' : '非网络，按未命中处理'}）：${e.message}`
              );
              return { technique: detector.technique, result: null, vulnerable: false, netFail };
            }
          })
        );
        // 全层皆因网络失败 → 该点「未测成」，记入未决（报告 reliable=false，不再写成安全结论）
        if (inLayer.length > 0 && results.length === inLayer.length && results.every((r) => r.netFail)) {
          if (validityEnabled) validity.addNetworkErrorPoint(point.id);
          point.netErr = true;
          logger.warn(`注入点 ${point.id} 全部检测器因网络层失败退出，标记为未决（不计入阴性结论）`);
        }
        return results.filter((r) => r.vulnerable);
      };

      const found = [], blockHitsBefore = blockHitsSnapshot(validity, validityEnabled); // [D123] 本点拦截快照
      // 层1：快速层并行
      const fastHits = await runLayer(FAST, 'fast');
      found.push(...fastHits);
      const fastConfirmed = fastHits.length > 0;
      // 是否还需跑慢速层：未命中、或 stacked 被选中（需独立确认）→ 跑层2；否则省去慢速层请求
      const needSlow = !fastConfirmed || stackedSelected;
      if (needSlow && !s.cancelled) {
        const slowHits = await runLayer(SLOW, 'slow');
        found.push(...slowHits);
      }
      if (found.length) foundByPoint.set(point.id, { point, ctx, found });
      // 单点检测+提取完成后落盘（增量持久化，支持断点续拉）。
      // 必须 await：savePointResult 内部是异步写盘，若 fire-and-forget，扫描完成后
      // 写盘可能仍在进行——测试/调用方在扫描结束后清理会话文件会被迟到的写盘重新创建
      // （曾导致 phase3.sessionDefault 测试偶发竞态失败）。
      if (session) await session.savePointResult(point.id, { found: found.map((f) => ({ technique: f.technique, result: f.result })) }).catch(() => null);
      attributePointBlocks(point, blockHitsBefore, validity, validityEnabled); fullyTestedPoints.add(point.id); emitPointStage(scanId, point, 'done', { found: found.length, techniques: found.map((f) => f.technique) });
    }, 0); // [MERGED: perf] retry=0：单请求重试归 HttpClient 统一负责，避免双重放大为 (retry+1)² 次物理请求
    // [D106] 参数名点 ORDER BY 固定后缀形态补测（P1-2）：标准赛道零命中的**非 XML** 参数名
    // 点追加序数差分探针（`{k}, 1-- -` 有效 vs `{k}, 9999-- -` 序数越界）。
    await runDetectPostPasses(pointsToScan, { scheduler, ctxBase, target, selectedTechs, s, guard, session, validity, validityEnabled, foundByPoint, scanId });

    // 3.4) WAF 自动 tamper 重跑（P1-D5）：识别到高置信 WAF 且用户未显式配置 tamper 时，
    // 对「未命中点」套用 wafRecommend 推荐链重跑快速层（union/error/boolean），受节流控制。
    // 不覆盖用户显式选择；仅在默认配置下自动兜底，提升 WAF 目标召回。
    // [MERGED: engine ★FIX-3] 统一经 shouldAutoRetry 门控（原实现忽略了
    // defaults.wafEvasion.autoRetry=false 的默认开关，WafIdentifier.shouldAutoRetry 成死代码）。
    const wafVendorsPre = [...wafAgg.values()].sort((a, b) => b.confidence - a.confidence);
    // [P1-FIX 2026-09-08] 拦截处置策略：把「识别到 WAF」从前端提示变成有据可依的发包决策。
    // 复用指纹阶段已抓的 baseline（零额外发包）；未配置 scope/未命中拦截页时 action='none'，
    // 行为与历史一致。'unknown' 兜底结论由 blockPolicy 一票否决（不把形态变更交给一个不知是谁的结论）。
    /** @type {any} */
    let blockPolicy = { action: 'none', tamperHint: [], backoffMs: null, reason: '未启用策略' };
    try {
      blockPolicy = decideBlockPolicy({
        genericBlock: wafAgg.get(GENERIC_BLOCK_VENDOR) || null,
        namedVendor: wafVendorsPre.find((v) => v.vendor !== GENERIC_BLOCK_VENDOR) || null,
        status: sharedBaseline?.status ?? null,
        headers: sharedBaseline?.headers ?? null,
        config: target.config,
      });
    } catch (e) {
      logger.warn(`拦截策略计算失败（保持当前发包形态）：${e.message}`);
    }
    if (blockPolicy.action !== 'none') {
      logger.info(`[waf-policy] ${blockPolicy.action}：${blockPolicy.reason}`);
      eventBus.emit(scanId, 'waf_block_policy', {
        action: blockPolicy.action,
        backoffMs: blockPolicy.backoffMs,
        tamperHint: blockPolicy.tamperHint,
        reason: blockPolicy.reason,
      });
    }
    const autoRetryEnabled = sm.wafIdentifier.shouldAutoRetry
      ? sm.wafIdentifier.shouldAutoRetry(wafVendorsPre, target.config)
      : wafVendorsPre.some((v) => v.confidence >= 0.8); // 兼容未注入桩的构造
    // [P1-FIX 2026-09-08] 重跑候选选择：
    //  · 保留原「高置信厂商签名」路径；
    //  · 新增：无高置信签名但策略给出 preferTamper（只有通用拦截证据，自建 WAF/CDN 透传规
    //    则很常见）时也采纳——原实现只认 confidence>=0.8，用户即使开了 autoRetry 也永远不触发；
    //  · 两条路径都经 isUntrustedVendor 过滤，'unknown' 不得触发重跑。
    // 总开关仍是 defaults.wafEvasion.autoRetry=false（默认关，零回归）。
    let highConfWaf = null;
    if (autoRetryEnabled) {
      const trusted = wafVendorsPre.filter((v) => !isUntrustedVendor(v.vendor));
      highConfWaf =
        trusted.find((v) => v.confidence >= 0.8) ||
        (blockPolicy.action === 'preferTamper' || blockPolicy.action === 'pause' ? trusted[0] || null : null);
    }
    // [P0-FIX 2026-09-10 实战实测] 拦截证据驱动的重跑（不依赖 WAF 厂商指纹）
    // 背景：真实站点的「基线响应」永远是干净的——只有带 payload 的请求才被拦，所以
    // WafIdentifier 被动识别率天然为 0，条件 `highConfWaf` 永不成立，autoRetry 形同虚设。
    // 实测（e2e/pentest-lab/waf403）：默认/autoRetry/5 组变形链全部 0 检出，而手工套
    // symboliclogical（OR→||、AND→&&）一次命中 boolean。
    // 判据改为「本次扫描实际出现了拦截响应」：blockHits > 0 且仍有未命中点 → 换算子族重跑。
    const validitySnap = validity?.summary?.() || null;
    const blockHits = Number(validitySnap?.counts?.blockHits ?? 0);
    const adaptiveOnBlock = target.config?.wafEvasion?.adaptiveOnBlock !== false;
    // 判据只看「实际拦截次数」：blockPolicy 依赖基线/WAF 识别结果，而真实站点基线干净时
    // blockPolicy.action 恒为 'none'（本次实测靶场即如此），故不能作为触发条件。
    // [P0-FIX 2026-09-10] 用户已显式配置 tamper 链时不自作主张（对齐 blockPolicy 的
    // 「不覆盖人工接管」语义）：否则人工挂链的 A/B 口径会被自适应重跑污染，
    // 实测表现为 off/on 两档互相串味（off 也涨、on 反降）。
    const userTamperConfigured = !!(target.config?.wafEvasion?.tamper?.enabled);
    const blockAdaptive =
      !highConfWaf && adaptiveOnBlock && !userTamperConfigured && blockHits > 0;
    if (blockAdaptive) {
      blockAdaptiveInfo = {
        triggered: true,
        blockHits,
        chains: OPERATOR_SWAP_CHAINS.map((c) => [...c]),
        note: '未识别到 WAF 厂商但出现拦截响应，已用算子替换族重跑未命中点',
      };
      logger.info(
        `[waf-adaptive] 检出 ${blockHits} 次拦截响应但未识别到 WAF 厂商（基线干净属常态）→ 换算子族重跑未命中点`
      );
      eventBus.emit(scanId, 'waf_block_policy', {
        action: 'adaptiveTamper',
        blockHits,
        tamperHint: OPERATOR_SWAP_CHAINS[0],
        reason: '拦截证据驱动：换算子族（OR→|| / AND→&& / =→RLIKE）重跑',
      });
    }
    // [P1-FIX 2026-09-10 + D337 2026-11-27] 关键词「静默过滤」型绕过重跑。
    // 旧路径要求已有 error 命中；D211 排除引用探错后，bl 这类真实过滤会漏掉 error 命中，
    // 因而永不触发。现由 planFilterAdaptive 在 error-only 证据缺失时，用「原始探针 5xx +
    // 双写真假探针稳定显著不同」补足证据，再复用同一插入式双写链重跑快速层。
    // 5xx 计数注意：SQL 语法错误引出的 500 会被守卫归类到 `injection5xx`（含注入特征），
    // 不计入 `serverErr`——只判 serverErr 会漏掉本次过滤场景，故两者都看。
    const fiveXx =
      Number(validitySnap?.counts?.serverErr ?? 0) + Number(validitySnap?.counts?.injection5xx ?? 0);
    const filterPlan = await planFilterAdaptive({
      enabled: adaptiveOnBlock && target.config?.wafEvasion?.filterAdaptive === true && !blockAdaptive && !userTamperConfigured,
      fiveXx, points: pointsToScan, foundByPoint,
      httpClient: sm.getScanClient(scanId, target), target, config: target.config || {}, strictEvidence: process.env.SQLI_FILTER_EVIDENCE !== 'legacy', // [A/B 2026-12-27] 默认严格证据；legacy 退回旧口径
    });
    const filterAdaptive = filterPlan.triggered;
    if (filterAdaptive) {
      blockAdaptiveInfo = {
        triggered: true,
        mode: 'filterBypass',
        errorOnlyPoints: filterPlan.errorOnlyPoints.length,
        probePoint: filterPlan.probePoint?.id ?? null,
        evidence: filterPlan.evidence,
        chains: FILTER_BYPASS_CHAINS.map((c) => [...c]),
        note: '静默过滤证据成立：error-only 或双写真假探针稳定显著不同，已用插入式双写链重跑',
      };
      logger.info(
        `[filter-adaptive] errorOnlyPoints=${filterPlan.errorOnlyPoints.length} probePoint=${filterPlan.probePoint?.id ?? '-'} → 套插入式双写链重跑`
      );
      eventBus.emit(scanId, 'waf_block_policy', {
        action: 'filterBypass',
        tamperHint: FILTER_BYPASS_CHAINS[0],
        reason: '静默过滤证据驱动：插入式双写（AND→ANANDD）+ 注释符换 # 重跑',
      });
    }
    // [P0-FIX 2026-09-08] 目标已被判不可达时不再重跑 WAF 规避（对死目标刷整轮请求无意义）
    if ((highConfWaf || blockAdaptive || filterAdaptive) && !s.cancelled && !validity.shouldAbort) {
      const suggestions = sm.wafRecommend(wafVendorsPre);
      // [P0-FIX 2026-09-10] 拦截驱动路径：不看厂商映射表，直接用算子替换候选链
      // （关键词级黑名单改编码/注释无效，换算子才有效，见 wafRecommend.OPERATOR_SWAP_CHAINS）
      if (blockAdaptive) {
        suggestions.length = 0;
        // [批次 D5 2026-10-05] DBMS 感知链选择：指纹确认 MySQL 时，真机打穿链
        // （unionvaluesrow 系，modsec-live #162 链对拍 2/19，通用链真机 0/19）前置进候选；
        // 非 MySQL / 指纹未命中 ⇒ 不加（VALUES ROW 在其它引擎上是语法错误）。
        if (dbms === 'MySQL') {
          for (const plugins of MYSQL_DBMS_CHAINS) {
            suggestions.push({ vendor: GENERIC_BLOCK_VENDOR, plugins: [...plugins] });
          }
        }
        for (const plugins of ENCODING_FALLBACK_CHAINS) {
          // [D19 2026-10-09] 编码兜底（双重 URL 编码）—— DBMS 无关，故放在 MySQL 分支**之外**。
          // 它的位置 + `TAMPER_COVERS` 的口径修正（整串编码 ⇒ 覆盖全部被拦 token）合起来保证：
          // 画像拦关键词时它的 hit 最高、`rankChainsByProfile` 会把它排到静态链第 1 ⇒ 稳进名额。
          // [D20] vendor 用专门的标记值（而非 GENERIC_BLOCK_VENDOR），好让 chainVerify 认出它并
          // **显式保底** —— 不能只靠"它恰好排第 1"（D18 就是靠排序巧合，一改池子就失效）。
          suggestions.push({ vendor: ENCODING_FALLBACK_VENDOR, plugins: [...plugins] });
        }
        for (const plugins of OPERATOR_SWAP_CHAINS) {
          suggestions.push({ vendor: GENERIC_BLOCK_VENDOR, plugins: [...plugins] });
        }
      }
      // [P1-FIX 2026-09-10] 静默过滤路径：用插入式双写链（非算子替换——关键词是被删而非被拦）
      if (filterAdaptive) {
        suggestions.length = 0;
        for (const plugins of FILTER_BYPASS_CHAINS) {
          suggestions.push({ vendor: GENERIC_BLOCK_VENDOR, plugins: [...plugins] });
        }
      }
      // [P1-FIX 2026-09-08] 只有通用拦截证据（未识别厂商）时 wafRecommend 的 _default 链为空数组，
      // 原实现会静默不重跑（识别到了 WAF 但什也不做）。用 blockPolicy 的推荐链补上（同源判据）。
      if (suggestions.length === 0 && blockPolicy.tamperHint?.length) {
        suggestions.push({ vendor: GENERIC_BLOCK_VENDOR, plugins: [...blockPolicy.tamperHint] });
      }
      // [P1-FIX 2026-09-08] 限流/过载退避：目标回了 Retry-After 还立刻重跑整轮，等于自请封 IP。
      if ((blockPolicy.backoffMs ?? 0) > 0) {
        const waitMs = Math.min(30000, blockPolicy.backoffMs);
        logger.info(`[waf-policy] 目标限流，重跑前退避 ${waitMs}ms（Retry-After）`);
        const deadline = Date.now() + waitMs;
        while (Date.now() < deadline && !s.cancelled && !validity.shouldAbort) {
          await new Promise((r) => setTimeout(r, Math.min(200, deadline - Date.now())));
        }
        // [P1 2026-09-09] 容量退避后动态降并发（对标文档「只退一个点边界，不降 ratePerSec」缺口）：
        // 目标刚回过限流/过载，退避结束立刻恢复到原并发等于再次加压。复用 db-guard 的
        // schedulerRef.concurrency=1 模式（不碰令牌桶，零回归面），本轮剩余重跑保持低并发，
        // 避免「退避 → 高并发 → 又退避」的抖动循环。
        if (run.schedulerRef) {
          run.schedulerRef.concurrency = 1;
          run.schedulerRef.baseConcurrency = 1;
          logger.warn(`[waf-policy] 容量退避后并发已降至 1（目标限流/过载，本轮剩余重跑低并发）`);
          eventBus.emit(scanId, 'waf_block_policy', { action: 'slowdown', concurrency: 1 });
        }
      }
      // [P1-FIX 2026-09-05] 链动态验证（从"猜链"到"验链"）：候选链逐条发轻量探针实测是否被拦截，
      // 取首条放行的链；全部被拦则跳过重跑（省掉注定失败的整轮检测请求）。
      // 验证异常 → 保守回退 suggestions[0]（对齐旧行为，验证器故障不削弱重跑）。
      let plugins = null;
      // [A3-2026-09-25] 逐词拦截画像（验链顺路产出的 `blocked`，零额外请求）。
      // 它是通道降级编排的唯一输入；拿不到（未走画像分支）时为空数组 → 不决策。
      /** @type {string[]} */
      let blockedTokens = [];
      // 过滤路径优先用「error-only 点」做链验证对象（探针行为最贴近重跑目标）
      const verifyPoint = filterPlan.probePoint
        || pointsToScan.find((p) => !foundByPoint.has(p.id)) || pointsToScan[0];
      if (verifyPoint && suggestions.length) {
        const verifyResult = await verifyTamperChains({
          httpClient: sm.getScanClient(scanId, target),
          target,
          point: verifyPoint,
          chains: suggestions,
          config: target.config || {},
        });
        plugins = verifyResult?.plugins ?? null;
        blockedTokens = Array.isArray(verifyResult?.blocked) ? verifyResult.blocked : [];
      } else {
        plugins = suggestions[0] && suggestions[0].plugins;
      }
      // [P1-FIX 2026-09-10] 过滤路径不走「验链」结论：chainVerify 的拦截判据含
      // 「响应体缩水至基线 50% 以下 = 软拦截」，而过滤场景下 payload 一旦生效，结果集
      // 本就变空/变短（0 行结果页），必被误判为「仍被拦」→ 全部链判失败 → 跳过重跑。
      // 该路径直接采用首选链（非拦截型场景，验链启发式不适用）。
      if (filterAdaptive && (!plugins || !plugins.length)) {
        plugins = FILTER_BYPASS_CHAINS[0];
        logger.info('[filter-adaptive] 链验证对过滤场景不适用（结果集变空被误判软拦截）→ 直接采用首选链');
      }
      if (plugins && plugins.length) {
        const retryConfig = {
          ...target.config,
          wafEvasion: {
            ...(target.config.wafEvasion || {}),
            tamper: { enabled: true, plugins: [...plugins], intensity: 'medium' },
          },
        };
        const retryCtxBase = { httpClient: sm.getScanClient(scanId, target), config: retryConfig };
        // [P1-FIX 2026-09-10] 静默过滤路径的重跑对象是「error-only 点」——它们已被判为「已命中」，
        // 用「未命中点」筛选会把它们全部排除（这正是首版 filterAdaptive 触发了却零增益的原因）。
        // [P0-FIX 2026-09-10] 拦截驱动重跑的候选必须包含「已命中但快速层技术位不全」的点：
        // 主轮在 CRS 下常见结果是只命中 boolean（union 被 942300 拦），这些点已被判「已命中」
        // → 用「未命中点」筛选会把它们全部排除 → union 面永远补不上（实测 num/blind 卡在 8/10）。
        const fastBitCount = (pid) =>
          ((foundByPoint.get(pid)?.found) || []).filter((f) =>
            ['union', 'error', 'boolean'].includes(f.technique)
          ).length;
        const retryPoints = filterAdaptive
          ? filterPlan.retryPoints
          // [D105] XML 元素名点不参与 tamper 重跑：tamper 载荷同样含空格/注释符，元素名承载不了，
          // 重跑只会被合法性守卫回退成原报文白耗请求。
          : pointsToScan.filter((p) =>
              !(p.location === 'paramName' && p.carrier === 'xml')
              && (!foundByPoint.has(p.id) || fastBitCount(p.id) < 2)
            );
        if (retryPoints.length) {
          logger.info(
            `${highConfWaf ? `WAF 识别（${highConfWaf.vendor}）` : '拦截证据（未识别厂商）'}，自动套 tamper [${plugins.join(',')}] 重跑 ${retryPoints.length} 个未命中点（快速层）`
          );
          await scheduler.run(retryPoints, async (point) => {
            if (s.cancelled) return;
            const rctx = {
              ...retryCtxBase,
              target,
              point,
              dbms: retryDbms(point, dbms, filterPlan),
              // [P1-FIX 2026-09-10] 与主流程 ctx 对齐：缺 dbmsVersion/scanId/session 会让重跑
              // 走与主轮不同的 payload 筛选与盲注缓存路径（过滤场景曾因此不命中）
              dbmsVersion: point.dbmsVersion || dbmsVersion || null,
              scanId,
              session: session || null,
              extractor: sm.extractor,
              // [P1-1] WAF 重跑携带 baseline，防检测器重复基线请求；
              // [P1-FIX 2026-09-10] 例外：静默过滤路径不携带——该路径下 payload 形态被 tamper
              // 大改（双写+注释符），复用主轮原始基线会让「真值≈基线」判定失配，需检测器自行重采样。
              // [P0-FIX 2026-09-10] 自适应重跑同样不携带主轮 baseline：主轮基线是「未套 tamper」
              // 形态，重跑 payload 套了 tamper 后形态已变，复用会让「真值≈基线」判定失配
              // （实测：携带时 CRS 场景 str/like 重跑 0 命中；不携带时命中 union+boolean）。
              ...(filterAdaptive || blockAdaptive ? {} : { baseline: sharedBaseline }),
            };
            const fastAll = sm.activeDetectors(retryConfig).filter((d) =>
              ['union', 'error', 'boolean'].includes(d.technique)
            );
            const fast = selectRetryTechniques({ fastAll, plugins, blockedTokens, target, scanId }); emitPointStage(scanId, point, 'adaptive-retry', { techniques: fast.map((d) => d.technique) });
            // [P0-FIX 2026-09-10 实战实测] 重跑前重探闭合前缀（boundary）。
            // 根因：主轮的 boundary 探测 payload **不带 tamper**，在 CRS 下被 942460 拦光 →
            // probeBoundary 回退空串 → 重跑时探针变成无闭合形态（`alice AND 1=1#` 落进字符串字面量
            // → 真假双双空结果 → similar=true → 门控失败 → union 恒 0）。
            // 实测证据：gate 插桩 `boundary="" truePayload="alice AND 1=1#" trueLen=138 falseLen=138`。
            // 重跑已带 tamper（`#` 形态可过 CRS），故重探即可拿到正确的 `'`。
            if (blockAdaptive || filterAdaptive) {
              // prober 从**全集**找：重探闭合前缀是给后面所有通道用的前置修正，
              // 不该因为某个通道被降级就找不到探测器（降级只影响谁跑，不影响前置修正）。
              const prober = fastAll.find((d) => typeof d.probeBoundary === 'function');
              if (prober) {
                try {
                  const b = await prober.probeBoundary({ ...rctx, point });
                  if (typeof b === 'string' && b !== point.boundary) {
                    logger.info(`[waf-adaptive] 重探闭合前缀：${JSON.stringify(point.boundary || '')} → ${JSON.stringify(b)}`);
                    point.boundary = b;
                  }
                } catch (e) {
                  logger.warn(`重探闭合前缀失败（沿用主轮结果）：${e.message}`);
                }
              }
            }
            const results = await Promise.all(
              fast.map(async (detector) => {
                eventBus.emit(scanId, 'point_testing', { pointId: point.id, technique: detector.technique, tamperRetry: true, param: point.param, location: point.location });
                try {
                  const result = await detector.detect(rctx);
                  return { technique: detector.technique, result, vulnerable: !!result?.vulnerable };
                } catch (e) {
                  logger.warn(`WAF 重跑检测器 ${detector.technique} 失败：${e.message}`);
                  return { technique: detector.technique, result: null, vulnerable: false };
                }
              })
            );
            const hits = results.filter((r) => r.vulnerable);
            if (hits.length) {
              // [P1-FIX 2026-09-10] error-only 点重跑：原实现直接 set 会**覆盖**已有的 error 命中，
              // 导致「补了 boolean 却丢了 error」。改为按技术去重合并保留。
              const prev = foundByPoint.get(point.id);
              if (prev) {
                const merged = [...prev.found];
                for (const h of hits) {
                  if (!merged.some((x) => x.technique === h.technique)) merged.push(h);
                }
                foundByPoint.set(point.id, { point, ctx: prev.ctx || rctx, found: merged });
              } else {
                foundByPoint.set(point.id, { point, ctx: rctx, found: hits });
              }
            }
          }, 0); // [MERGED: perf] retry=0：同主循环，单请求重试归 HttpClient
        }
      }
    }


  return {
    foundByPoint,
    extracted,
    dbms,
    dbmsVersion,
    blockPolicy,
    blockAdaptiveInfo,
    stackedSelected,
    fullyTestedPoints,
    oobUnavailable,
    wafAgg,
  };
}

/** @param {any} point @param {string|null} detectedDbms @param {any} filterPlan @returns {string|null} */
function retryDbms(point, detectedDbms, filterPlan) {
  if (point.dbms || detectedDbms) return point.dbms || detectedDbms || null;
  // # 注释只有实测通过双写真假差分后才作为重跑语法提示，不改报告的 DBMS 结论。
  return filterPlan?.triggered ? filterPlan.evidence?.dbmsHint || null : null;
}

/** @param {{fastAll:any[],plugins:string[],blockedTokens:string[],target:any,scanId:string}} options @returns {any[]} */
function selectRetryTechniques({ fastAll, plugins, blockedTokens, target, scanId }) {
  // 无画像不决策；降级后空集必须回退全集，未知技术由 planChannels 保留。
  if (target.config?.wafEvasion?.channelDegrade === false || !blockedTokens.length || !fastAll.length) return fastAll;
  const plan = planChannels({
    techniques: fastAll.map((d) => d.technique),
    blocked: blockedTokens,
    covered: coveredTokens(plugins),
  });
  if (!plan.skipped.length || !plan.run.length) return fastAll;
  const skipSet = new Set(plan.skipped.map((x) => x.technique));
  logger.info(
    `[channel-degrade] 画像被拦 [${blockedTokens.join(',')}] → 跳过通道 [${plan.skipped
      .map((x) => `${x.technique}(${x.deadTokens.join('|')})`)
      .join(', ')}]，重跑仅执行 [${plan.run.join(', ')}]`
  );
  eventBus.emit(scanId, 'waf_channel_degrade', {
    blocked: blockedTokens,
    skipped: plan.skipped.map((x) => ({ technique: x.technique, deadTokens: x.deadTokens })),
    run: plan.run,
  });
  return fastAll.filter((d) => !skipSet.has(d.technique));
}

/**
 * [D199 对标 sqlmap --skip-waf] WAF 识别阶段（被动指纹 / 主动探测）的总闸。
 * 抽成模块级纯判据的原因：detectPhase 与内部 scheduler 回调的圈复杂度都贴着
 * 「只许持平或变浅」的基线，把两个 skipWaf 条件直接写进热路径会各顶破 2 圈。
 * 语义边界：只跳过识别，不跳过检测中的拦截判定与自适应重跑。
 * @param {object} sm ScanManager（wafIdentifier 可注入）
 * @param {object} cfg 扫描配置
 * @param {object|null} fpResult 指纹阶段结果（复用其 baseline，零额外发包）
 * @returns {Array<object>} WAF 候选
 */
function wafCandidates(sm, cfg, fpResult) {
  if (cfg.skipWaf === true) return [];
  return sm.wafIdentifier.identify((fpResult && fpResult.baseline) || {});
}

/**
 * 是否需要主动 WAF 探测：被动识别无果 + 未显式跳过识别 + 开关打开 + 非直连模式。
 * @returns {boolean}
 */
function shouldActiveWafProbe(cfg, wafCands, target) {
  return wafCands.length === 0 && cfg.skipWaf !== true
    && cfg.activeWafProbe === true && target.mode !== 'direct';
}


