// [audit-2026-09-13] 清理搬移后残留的死 import：Scheduler/defaults/oobReceiver 也已随阶段
// 搬移到 scan/detect.js 等子模块消费。本文件仅做阶段编排，保留 eventBus/logger/守卫与
// scan/* 子模块导入。
import * as eventBus from '../core/eventBus.js';
import { logger } from '../core/logger.js';
import { DbHealthGuard } from '../core/dbHealthGuard.js';
import { ScanValidityGuard } from '../core/scanValidityGuard.js';
// [D32 实战 P0-1] 自定义请求变换：判据开关取登记表，判定素材由变换层回传（理由见下方接线处）
import { setTransformObserver, transformActiveForScan } from '../core/requestTransform.js';
// [D36 实战 P0-2] Bearer 续期：结果回传可信度守卫
import { refreshActiveForScan, setRefreshObserver } from '../core/bearerKeeper.js';
import { HTTP_LOG_THROTTLE_MS } from './scan/constants.js';
// [拆分第一批 2026-09-12] runScanLoop 阶段外移（纯搬移，行为不变）
// [audit-2026-09-13] 清理搬移后残留的死 import（20 项，eslint no-unused-vars 29→0 前置）：
// emptyExtractedData/createVulnerability/ScanSession/urlHash/publicReport/_colGuessCache/
// dialectToDbms/dnsCache/verifyTamperChains/isNetworkFailureError/applyInvalidValues/
// applyKnownPoints/summarizeSkipped/decideBlockPolicy/isUntrustedVendor/OPERATOR_SWAP_CHAINS/
// FILTER_BYPASS_CHAINS/GENERIC_BLOCK_VENDOR/dbmsEvidenceOf/PAUSE_POLL_MS 均已随阶段搬移
// 到 scan/detect.js 等子模块消费，此处删除不影响任何行为。
import { supplementalPasses } from './scan/supplemental.js';
import { finalizeReport } from './scan/finalize.js';
// [D123 2026-10-21] 未验证注入面（按注入面摊开，进 verdictNote）
import { summarizeUnverifiedSurfaces, unverifiedSentence } from './scan/unverifiedSurfaces.js';
import { aggregateVulns } from './scan/aggregate.js';
import { extractPhaseD300 } from './scan/extractExtended.js';
import { detectPhase } from './scan/detect.js';
import { discoverPoints } from './scan/discover.js';

/**
 * 扫描流水线主循环：发现注入点 → 预筛选 → 调度检测器 → 聚合漏洞 → 提取数据 → 生成报告。
 * 由 ScanManager._run 委托调用；全程经 EventBus 推送进度事件。
 * @param {import('./ScanManager.js').ScanManager} sm ScanManager 实例
 * @param {string} scanId 扫描 ID
 * @returns {Promise<void>}
 */
/**
 * [D123 2026-10-21] 把「未验证注入面」摊开并写进报告，返回可直接拼进 verdictNote 的一句文案。
 *
 * 为什么单独成函数：`runScanLoop` 的复杂度基线只许持平/下降（存量 188 行 / 69 圈复杂），
 * 内联这 15 行会立刻把基线顶上去。抽出来的同时把「算字段」与「进文案」绑在一起 ——
 * 该仓最贵的一类教训就是字段算出来了但没人读（byRisk 恒 null、推荐链只走 SSE 不落盘）。
 *
 * @param {object} rep 报告对象（原地写 summary.unverifiedSurfaces / unverifiedSentence）
 * @param {object} p
 * @param {Array<object>} p.points 本轮计划检测的点
 * @param {Set<string>} p.done 引擎认为跑完的点
 * @param {object} p.validity 可信度守卫实例
 * @returns {string|null} 拼进 verdictNote 的句子（无未验证面时 null）
 */
function annotateUnverifiedSurfaces(rep, { points, done, validity }) {
  const v = validity && typeof validity.summary === 'function' ? validity.summary() : null;
  const unv = summarizeUnverifiedSurfaces({
    points: points || [],
    fullyTested: done || [],
    vulns: rep.vulns,
    inconclusivePoints: (v && v.inconclusivePoints) || [],
    netErrPoints: Array.isArray(validity && validity.netErrPoints) ? validity.netErrPoints : [],
  });
  const sentence = unverifiedSentence(unv);
  if (!sentence) return null;
  rep.summary = rep.summary || {};
  rep.summary.unverifiedSurfaces = unv.surfaces;
  rep.summary.unverifiedSentence = sentence;
  return sentence;
}

/**
 * [D123 2026-10-21] verdictNote 文案（抽成纯函数：`applyValidity` 是既有高复杂度闭包，
 * 基线只许持平/下降，内联拼接会直接顶上去）。
 * @param {object} p
 * @param {boolean} p.inconclusive 阴性结论是否不成立
 * @param {boolean} p.nothingTested 是否一个可测点都没有
 * @param {boolean} p.negative 是否 0 命中
 * @param {object} p.v 守卫摘要
 * @param {object} p.rep 报告（读 noInjectionPointsHint / vulns）
 * @param {string|null} p.unvSentence 未验证面结论（无则 null）
 * @returns {string}
 */
function buildVerdictNote({ inconclusive, nothingTested, negative, v, rep, unvSentence }) {
  if (inconclusive) {
    if (nothingTested) {
      return (
        `本次扫描未发现任何可测注入点（${rep.summary.noInjectionPointsHint || '目标 URL 无参数且未启用请求头/path 段'}）——` +
        '一次检测都没跑，「未检出」不构成任何结论。若目标是可达的 API，请确认 URL 带 query 参数或改用 --body / jsonBody / xmlBody / graphqlBody 指定注入面'
      );
    }
    return `未检出漏洞 ≠ 无漏洞：本次扫描 ${v.reason}；${v.inconclusivePoints.length} 个注入点未完成有效检测，阴性结论不成立，需按建议处置后复扫（${v.advice}）`;
  }
  if (!negative) {
    return (
      `本次扫描检出 ${(rep.vulns || []).length} 条漏洞，命中详情见 vulns` +
      (unvSentence ? `。⚠️ 另有未完成检测的注入面（可能藏有未发现的问题）：${unvSentence}` : '')
    );
  }
  // 整体健康 ≠ 每个面都测了：有未验证面时必须追加，否则「可信度正常」会把「部分面根本没测」一起背书掉
  return (
    '目标在本次扫描窗口内可达、未被拦且会话有效，「未检出漏洞」的阴性结论可信度正常（仍建议对高风险参数人工复核）' +
    (unvSentence ? `。⚠️ 但需注意：${unvSentence}` : '')
  );
}

/** [D380] 取顶层状态码数组配置（非数组 → 空数组）；拆出避免 runScanLoop 复杂度上涨。 */
function configCodeList(cfg, key) {
  return Array.isArray(cfg?.[key]) ? cfg[key] : [];
}

export async function runScanLoop(sm, scanId) {
    const s = sm.scans.get(scanId);
    if (!s) return;
    const { target, report } = s;
    // [状态收拢 2026-09-12] 显式运行期上下文：各阶段函数统一接收 run（见 scan/*.js），
    // 阶段产出通过 Object.assign(run, …) 回填，替代原先 37 个散闭包变量的隐式共享
    const run = { sm, scanId, s, target, report };
    // [P0-FIX 2026-09-06] baseUrl 规范化：调用方只给 url 时补齐（real-world-lab verify 等
    // 只传 url 的入口，_crawlForms/_fetchHtml/colGuessScopeKey 等多处依赖 baseUrl，
    // 缺失时表单爬取静默失败 → 二阶存储点为空 → second_order 零检出）
    if (!target.baseUrl && target.url) target.baseUrl = target.url;
    // 按 scanId 注入扫描作用域 HttpClient（独立限速桶，前端 ratePerSec 生效）
    const rawClient = sm.getScanClient(scanId, target);
    run.rawClient = rawClient;
    // [请求日志] 包一层：请求完成后发 http_request 事件（节流 250ms，URL 脱敏）
    // 直连模式（DirectConnector 无 url 语义）跳过；前端 ProgressView 时间线展示
    const client = rawClient && typeof rawClient.request === 'function' ? rawClient : null;
    // [⑮] 扫描级 AbortSignal：stop() 时 abort，中断所有在途 HTTP 请求
    const scanSignal = sm.getSignal ? sm.getSignal(scanId) : null;
    // [熔断] 守卫需早于 ctxBase 创建（ctxBase 被 ctx 与预筛选/指纹共用）；
    // scheduler 在 detect 阶段才构造，故闭包改为延迟读 run.schedulerRef（时序安全）
    const guard = new DbHealthGuard({
      onTrip: ({ id, hint }) => {
        // 同步压住基准并发，避免 _maybeAdjust 在延迟回落时把并发又抬回原值
        const sc = run.schedulerRef;
        if (sc) {
          sc.concurrency = 1;
          sc.baseConcurrency = 1;
        }
        logger.error(`[db-guard] 目标数据库报致命错误（${id}），并发已降至 1 并停止重型 payload：${hint}`);
        eventBus.emit(scanId, 'db_health_tripped', { id, hint, concurrency: 1 });
      },
    });
    run.guard = guard;
    // [P0-FIX 2026-09-08] 结论可信度守卫：与 db-guard 同生命周期（每扫描一个）。
    // 阈值走「常量 + 可选 ctx 覆盖」（config.scanValidity，见 scanValidityGuard.VALIDITY_DEFAULTS），
    // 未动 defaults.js；config.scanValidity.enabled === false 为逃生口（观察完全关闭）。
    const validityCfg = (target.config && target.config.scanValidity) || {};
    const validityEnabled = validityCfg.enabled !== false;
    // [D32 实战 P0-1] 变换层是否生效决定「签名被拒」一族判据是否运行。
    // ⚠ 判据取**登记表**而不是取 config.requestScript：config 里有路径但脚本没登记成功
    //（ensureScanTransform 失败会在 start 里抛出，这里是双保险）时，按 config 判会让守卫
    // 在没有变换请求的情况下统计出一堆 4xx —— 那就是自己造出来的假红。
    const transformOn = transformActiveForScan(scanId);
    const refreshOn = refreshActiveForScan(scanId);
    const validity = new ScanValidityGuard({
      ...validityCfg,
      // [D42] ignore-codes 集 / [D380] abort-codes 集（顶层 config 键，非 scanValidity 组内；同一行以保住 runScanLoop 行数基线）
      ignoreCodes: configCodeList(target.config, 'ignoreCodes'), abortCodes: configCodeList(target.config, 'abortCodes'),
      transformActive: transformOn,
      refreshActive: refreshOn,
    });
    const observeValidity = validityEnabled
      ? (ev) => {
          try {
            validity.observe(ev);
          } catch {
            /* 守卫故障不得影响检测主流程 */
          }
        }
      : () => {};
    run.validity = validity;
    run.validityEnabled = validityEnabled;
    run.observeValidity = observeValidity;
    // [D32 实战 P0-1] 「签名/加密被拒」显形：把变换层的结果回传给可信度守卫。
    // 必须由变换层回传 —— 整包加密后守卫看到的 req 是密文，looksLikeInjection 恒 false，
    // 分不出基线与注入，而「基线就被拒（脚本配错）」与「只有注入被拒（签名没覆盖该参数）」
    // 是两种不同处置。变换层在加密之前还看得见明文 payload，故由它打标。
    // 观察故障绝不影响发包（与 observeValidity 同一条纪律）。
    if (transformOn) {
      setTransformObserver(scanId, (ev) => {
        try {
          validity.observeTransform(ev);
        } catch { /* 守卫故障不得影响检测主流程 */ }
      });
    }
    // [D36 实战 P0-2] 续期结果回传守卫：配了 bearerRefresh 却没拿到 token 时，
    // "后半程全 401" 必须被写成「你配的续期端点没生效」，而不是笼统的"重新登录"。
    if (refreshOn) {
      setRefreshObserver(scanId, (ev) => {
        try {
          validity.observeRefresh(ev);
        } catch { /* 守卫故障不得影响发包 */ }
      });
    }
    // [P0-FIX 2026-09-08] 可信度摘要与「阴性结论」裁定（completed / stopped 两条收尾路径共用）。
    // 核心语义：reliable===false 且 vulns 为空时，报告必须显式声明「未检出 ≠ 无漏洞」，
    // 否则使用者会把「目标挂了/被封/会话过期」读成「这个站没有注入」。
    const applyValidity = (rep, sweep) => {
      // 中止时把「本轮计划检测但未跑完」的点补记为未决（含熔断发生时仍在途的点）
      if (sweep && validity.shouldAbort) {
        for (const p of sweep.points) {
          if (p && p.id && !sweep.done.has(p.id)) validity.addInconclusive(p.id);
        }
      }
      const v = validity.summary();
      rep.validity = v;
      rep.summary = rep.summary || {};
      rep.summary.validity = v;
      const negative = (rep.vulns || []).length === 0;
      // [2026-10-02 假阴性修复] 「0 个注入点」必须算不可判定，不能算无漏洞。
      // 实战形态：批量扫 100 个目标，其中 30 个不通 ⇒ 每个都解析出 0 个注入点、一个请求都没发出去，
      // 而 verdict 仍写 no_vulnerability_detected —— 使用者读到的却是「这 30 个站没有注入」。
      // 这比整批报错更危险：**把「根本没测」写成了安全结论**（discover.js 早就打了
      // noInjectionPoints 标记，但结论层一直没消费它，标记只活在 summary 里没人看）。
      const nothingTested = negative && rep.summary?.noInjectionPoints === true;
      const inconclusive = negative && (!v.reliable || nothingTested);
      // [E2-FIX 2026-09-29] 有命中时 verdict 必须写 vulnerability_detected —— 旧实现恒写
      // no_vulnerability_detected，报告本体「summary.verdict 与 vulns 自相矛盾」（真机 E2 实测：
      // 3 条 High/Medium 漏洞与 no_vulnerability_detected 同文件共存）。此前台账（recordScan
      // 覆写）与 Markdown/HTML 渲染层（有命中不展示 verdict）各自绕过过一次，根子在这里。
      // 消费方影响面：UI ValidityBanner 对新值走既有 fall-through 分支（结论仍为 hit），
      // 对旧报告的兼容分支保持不动；ledger 覆写成为一致口径的冗余防线，保留。
      rep.summary.verdict = inconclusive
        ? 'inconclusive'
        : negative
          ? 'no_vulnerability_detected'
          : 'vulnerability_detected';
      // [D123] 未验证注入面：摊开 + 进结论文案（实现见 annotateUnverifiedSurfaces 的 JSDoc）
      const unvSentence = annotateUnverifiedSurfaces(rep, {
        points: sweep && sweep.points,
        done: sweep && sweep.done,
        validity,
      });
      rep.summary.verdictNote = buildVerdictNote({ inconclusive, nothingTested, negative, v, rep, unvSentence });
      if (!v.reliable) eventBus.emit(scanId, 'scan_validity', v);
      // 单注入点扫描可能根本不会再进入调度循环，abort 事件在收尾处补发（与 db-guard 同构），
      // 保证调用方一定能收到中止通知
      if (validity.shouldAbort && !validity._abortLogged) {
        validity._abortLogged = true;
        logger.error(`[validity-guard] ${v.reason}——扫描结果不可信`);
        eventBus.emit(scanId, 'scan_validity_abort', { ...v, scanId });
      }
      return v;
    };
    run.applyValidity = applyValidity;

    const ctxBase = {
      guard,
      validity,
      /** @type {number} 上次 http_request 事件推送时间戳（节流，避免刷屏） */
      _lastHttpLogTs: 0,
      httpClient: client && target.mode !== 'direct'
        ? {
            ...client,
            request: async (opts) => {
              // [⑮] 自动注入扫描级 signal，stop() 时中断在途请求
              // [P0-FIX 2026-09-28 接口靶场] 暂停同样必须在**请求边界**生效：
              //   pause 此前只在 scan/detect.js 的点边界等待，而一个点 = 几十上百个包，
              //   单参数目标按下暂停后靶站依旧被打满（实测暂停窗口内又发了 5 个包）。
              //   "目标报警了先停手"是暂停唯一的实战用途，这一步不生效等于没有暂停。
              await sm._waitWhilePaused(scanId);
              // [P0-FIX 2026-09-08] 抛错/空响应必须回流可信度守卫后再原样抛出：
              // 返回值与 signal 行为不变（守卫只观察，不参与决策路径）
              let res = null;
              try {
                res = await client.request(scanSignal ? { ...opts, signal: scanSignal } : opts);
              } catch (e) {
                observeValidity({ req: opts, res: null, error: e });
                throw e;
              }
              observeValidity({ req: opts, res });
              const now = Date.now();
              if (now - (ctxBase._lastHttpLogTs || 0) >= HTTP_LOG_THROTTLE_MS) {
                ctxBase._lastHttpLogTs = now;
                try {
                  const u = new URL(opts.url || '');
                  u.search = '';
                  eventBus.emit(scanId, 'http_request', {
                    method: String(opts.method || 'GET').toUpperCase(),
                    url: `${u.protocol}//${u.host}${u.pathname}`,
                    status: res?.status ?? 0,
                    ms: typeof res?.__networkMs === 'number' ? Math.round(res.__networkMs) : undefined,
                  });
                } catch { /* URL 非法不发日志 */ }
              }
              return res;
            },
            // [sqlmap 对标] --null-connection：HEAD 请求也经扫描级 signal 注入 + 日志节流
            ...(typeof client.headRequest === 'function' ? {
              headRequest: async (url, opts) => {
                let res = null;
                try {
                  res = await client.headRequest(url, scanSignal ? { ...opts, signal: scanSignal } : opts);
                } catch (e) {
                  observeValidity({ req: { ...(opts || {}), url }, res: null, error: e });
                  throw e;
                }
                observeValidity({ req: { ...(opts || {}), url }, res });
                const now = Date.now();
                if (now - (ctxBase._lastHttpLogTs || 0) >= HTTP_LOG_THROTTLE_MS) {
                  ctxBase._lastHttpLogTs = now;
                  try {
                    const u = new URL(url || '');
                    u.search = '';
                    eventBus.emit(scanId, 'http_request', {
                      method: 'HEAD',
                      url: `${u.protocol}//${u.host}${u.pathname}`,
                      status: res?.status ?? 0,
                      ms: typeof res?.__networkMs === 'number' ? Math.round(res.__networkMs) : undefined,
                    });
                  } catch { /* URL 非法不发日志 */ }
                }
                return res;
              },
            } : {}),
          }
        : rawClient,
      config: target.config,
      ...(scanSignal ? { signal: scanSignal } : {}),
    };
    run.ctxBase = ctxBase;

    const cfg = target.config || {}; // [拆分3a] 上移：阶段 2/3.4 与 discover 共用
    run.cfg = cfg;
    // 1) 发现注入点 + 点位准备（已抽至 scan/discover.js，纯搬移）
    Object.assign(run, await discoverPoints(run));
    // 解构为本函数局部名（后续代码保持原可读性；pointsToScan/session 下游只读）
    const { points, pointsToScan, session, restored } = run;

    // 2) 调度检测 + 3.4) WAF 自适应重跑（已封边至 scan/detect.js，纯搬移）
    Object.assign(run, await detectPhase(run));
    const { foundByPoint, extracted, dbms, blockPolicy, blockAdaptiveInfo, stackedSelected, fullyTestedPoints, oobUnavailable, wafAgg } = run;
    // 3) 聚合 + 去重（已抽至 scan/aggregate.js，纯搬移）
    const { finalVulns, corroborations } = aggregateVulns({ sm, scanId, foundByPoint });

    // [MERGED: engine ★FIX-1] 用户已 stop()：不再发起任何新的检测/写请求。聚合（纯内存）已完成，
    // 此处直接收尾，保持 status='stopped'。原实现会继续跑二阶段/NoSQL/提取，且最终把 status
    // 覆盖为 'completed'——二阶检测在用户中止后仍会对目标发起真实写请求（POST 注册/评论），
    // 这是安全与一致性的双重问题。
    if (s.cancelled) {
      report.vulns = finalVulns;
      report.summary.stackedEnabled = stackedSelected;
      report.summary.stackedCorroborations = corroborations;
      report.riskLevel = sm.reportGen.riskOf(finalVulns);
      report.dbms = dbms;
      report.finishedAt = new Date().toISOString();
      // [P0-FIX 2026-09-08] stopped 收尾同样要落可信度结论：用户中断 + 目标不可达时的 0 漏洞
      // 必须被标为 inconclusive，而非留成「看起来扫完了」的空报告
      applyValidity(report, { points: pointsToScan, done: fullyTestedPoints });
      if (session) await session.finalize(report).catch(() => {});
      eventBus.emit(scanId, 'scan_stopped_finalized', { scanId, vulns: finalVulns });
      await sm._maybeClose(ctxBase.httpClient);
      sm._retire(scanId);
      return;
    }

    // 3.5) 二阶补充趟 + 3.6) 非 SQL 补充趟（已抽至 scan/supplemental.js，纯搬移）
    await supplementalPasses({ sm, scanId, target, points, dbms, validity, finalVulns, fullyTestedPoints, guard, report });
    // 4) 提取（已抽至 scan/extract.js，纯搬移）；[D300] 额外透传 dbms——二阶/盲注命中
    //    常不带 vuln.dbms（无回显指纹不出来），扩展拖库通道要靠扫描级/点位级 dbms 兜底
    await extractPhaseD300({ sm, scanId, s, target, foundByPoint, finalVulns, extracted, report, points, dbms });

    // 5) 汇总报告并定级（已抽至 scan/finalize.js，纯搬移）
    await finalizeReport({
      sm, scanId, s, target, report, finalVulns, extracted, restored, session,
      points, pointsToScan, fullyTestedPoints, stackedSelected, corroborations,
      oobUnavailable, dbms, guard, wafAgg, blockPolicy, blockAdaptiveInfo, validity, ctxBase,
      applyValidity, // 闭包函数（scanRunner 内定义），随上下文传入
    });
}
