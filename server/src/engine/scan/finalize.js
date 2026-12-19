// ============================================================================
// scan/finalize.js —— 扫描收尾：汇总报告并定级（原 scanRunner.runScanLoop 阶段 5）
//
// 从 1148 行的 runScanLoop 中搬出（2026-09-12 拆分第一批）。**纯搬移，行为不变**：
// 代码逐行等价，只是把闭包变量改成从 run 上下文解构。搬移时未做任何逻辑改动——
// 若需修改行为，请单独提交（否则报告 diff 的行为等价性验证会失去意义）。
//
// 职责：漏洞汇总 → 报告字段与 summary 标注 → 守卫状态落盘 → 会话 finalize → 收尾事件。
// ============================================================================
import * as eventBus from '../../core/eventBus.js';
import { logger } from '../../core/logger.js';
import { createVulnerability, countBy } from '../models.js';
import { summarizeSkipped } from '../scanHelpers.js';
import { dbmsEvidenceOf } from '../dbmsEvidence.js';
// [D202] 报告级指纹汇总（只汇总已采集信号，不主动探测）
import { buildFingerprint } from './summaryFingerprint.js';
// [D318] publicReport 导入已移除：终态事件瘦身后不再携带报告本体，
// 报告改走 GET /scan/:id/report（与重连对账同端点）；⑭ 断言同步收窄。
// [D181] 只读安全配置审计（对标 sqlmap --audit）
import { auditPhase } from './auditPhase.js';
// [2026-09-17] 漏洞条目上下文回填（受影响参数 / 规范化漏洞类型）
import { attachVulnContext } from '../vulnEnrich.js';

/**
 * [D181] 报告收尾的可选附加阶段（审计 / 会话落盘 / 事件 / 回收）：
 * 从 `finalizeReport` 抽出，理由同本文件头——那是个卡在行数硬上限上的存量函数，
 * 每加一个「顺手也要做」的步骤就得抬基线，而基线只许持平或变浅。
 * @param {object} run 扫描运行期上下文
 * @returns {Promise<void>}
 */
async function finalizeSideEffects(run) {
  const { sm, scanId, s, target, report, session, ctxBase, pointsToScan, wafAgg, dbms } = run;
  // [D202] --fingerprint：默认关，开启才把已采集信号汇总进 summary（零额外请求），
  // 必须在 session.finalize 之前写，保证 report.json / SSE / 会话快照同一份事实。
  if (target.config?.fingerprint === true) {
    report.summary.fingerprint = buildFingerprint({ report, pointsToScan, wafAgg, config: target.config, dbms });
  }
  // [D181] 只读安全配置审计（opt-in，仅直连）：赶在会话落盘之前，
  // 这样 report.json / manifest / 会话快照拿到的是同一份事实。
  // 直连模式下 ctxBase.httpClient 就是 DirectConnector，故统一从这里取。
  await auditPhase({ rawClient: ctxBase && ctxBase.httpClient, target, report });
  // 会话落盘收尾（resume 模式可用同一 sessionFile 续跑/复核）：必须先 finalize 落盘完成，再置 completed，
  // 避免 resume 端在 status=completed 后、落盘前抢读到一个 vulns 为空的半成品会话。
  if (session) await session.finalize(report).catch(() => {});
  s.status = 'completed';
  // [D318] 终态事件瘦身（P1-4 载荷段）：此前整个 publicReport(report)（可达几 MB）进
  // SSE 事件 ⇒ 每订阅者序列化 + 500 条回放缓冲持有全报告引用 + 前端 300 条滑窗重复持有。
  // 瘦身后只带终态元数据，报告本体走 GET /scan/:id/report（与 P1-3 重连对账路径同一端点，
  // 两条路径数据源统一）。脱敏语义反而升级：事件结构上不再携带任何 target 字段，
  // 凭据无法进入 SSE 通道（此前是「置空脱敏」，现在是「结构不带」）。
  eventBus.emit(scanId, 'scan_completed', {
    scanId,
    engine: 'builtin',
    status: 'completed',
    finishedAt: report.finishedAt,
    riskLevel: report.riskLevel,
    vulnCount: Array.isArray(report.vulns) ? report.vulns.length : 0,
  });
  await sm._maybeClose(ctxBase.httpClient);
  // completed 路径回收扫描上下文（TTL 到期清 scans + eventBus + 限速桶）
  sm._retire(scanId);
}

/**
 * [D418] 报告级 DBMS 兜底：指纹/直连未定库时（dbms 为空），从注入点已归因的库证据回填，
 * 避免报告头写「未知数据库」而漏洞卡片却写 MySQL/ClickHouse 的自相矛盾。
 * 独立成函数以守住 finalizeReport 的行数/圈复杂度基线。
 */
function resolveReportDbms(dbms, points) {
  if (dbms) return dbms;
  const hit = Array.isArray(points) ? points.find((p) => p && p.dbms) : null;
  return hit ? hit.dbms : null;
}

/**
 * @param {object} run 扫描运行期上下文（见 scanRunner.js）
 * @returns {Promise<void>}
 */
export async function finalizeReport(run) {
  const {
    sm, scanId, target, report, finalVulns, extracted, restored, session,
    points, pointsToScan, fullyTestedPoints, stackedSelected, corroborations,
    oobUnavailable, dbms, guard, wafAgg, blockPolicy, blockAdaptiveInfo, validity,
  } = run;

  report.vulns = finalVulns;
  // resume 模式：合并历史会话已落盘的命中（已完成点本次被跳过不重测，但结论须保留在报告中）
  if (restored) {
    for (const v of restored.vulns) {
      if (!report.vulns.some((x) => x.pointId === v.pointId && x.technique === v.technique)) {
        report.vulns.push(createVulnerability(v.pointId, v.technique, 'Medium', [], `[resume] 历史会话命中`, null));
      }
    }
  }
  // [2026-09-17] 漏洞条目上下文回填（交付物「受影响参数」一等字段）：
  // 把注入点的 param/location 与受影响 URL/method 复制到每条漏洞上，并补规范化漏洞类型
  // （CWE/OWASP）。此前 vuln 只有 pointId —— 一个内部 hash，报告读者无法自解「哪个参数中招」。
  // 在此处（而非仅报告导出层）落盘，是为了让 JSON 报告 / SSE / 前端全部拿到同一份字段。
  // attachVulnContext 是纯函数浅拷贝；对已含字段的条目幂等，resume 合并来的历史条目同样受益。
  report.vulns = attachVulnContext(report).vulns;
  report.data = target.config.enableExtract ? extracted : null;
  // [P0-FIX] resume 模式：合并历史会话已落盘的提取数据（拖库断点续跑不丢已拉数据）。
  // 已完成点本次跳过不重提取，但历史库/表/列/行结论须合并回报告，保证数据证据链完整。
  if (restored && restored.extracted) {
    report.data = sm._mergeExtractedForResume(report.data, restored.extracted);
  }
  // [P0-FIX] 增量落盘：提取数据写入会话（供下次 resume 合并），落盘失败不阻断主流程
  if (session) {
    try { session.extracted = report.data; await session.setExtracted(report.data); } catch { /* 落盘失败不阻断 */ }
  }
  report.summary.stackedEnabled = stackedSelected;
  report.summary.stackedCorroborations = corroborations;
  // [P1 2026-09-09] 跳过点汇总进报告摘要：点级 skipReason 已有（prefilter/static/input_validation），
  // 但汇总层看不到比例——交付报告必须回答「有多少点没测、为什么没测」，否则「没测」像「测了且无漏洞」。
  try {
    const skipped = summarizeSkipped(points);
    if (skipped) {
      report.summary = report.summary || {};
      report.summary.skippedPoints = skipped;
    }
  } catch { /* 汇总失败不影响扫描 */ }
  // [P1 2026-09-09] OOB 不可用标注：oob 被选中但接收端启动失败时，报告必须显式说明
  // （否则 time/oob 场景的「无带外」会被误读成「无漏洞」）
  if (oobUnavailable) {
    report.summary = report.summary || {};
    report.summary.oobUnavailable = { reason: oobUnavailable };
  }
  const hasData = sm._hasData(extracted);
  report.riskLevel = hasData ? 'Critical' : sm.reportGen.riskOf(finalVulns);
  report.dbms = resolveReportDbms(dbms, pointsToScan);
  report.finishedAt = new Date().toISOString();
  // [熔断] 目标库健康状态落报告：扫出问题时必须让使用者看见「目标可能已被影响」
  const health = guard.summary();
  if (health) {
    report.dbHealth = health;
    report.summary = report.summary || {};
    report.summary.dbHealth = health;
    // 单注入点扫描不会进入「下一注入点」分支，abort 事件在收尾处补发，
    // 保证前端/调用方一定能收到中止通知
    if (health.aborted && !guard._abortLogged) {
      guard._abortLogged = true;
      logger.error(`[db-guard] 目标数据库连续报致命错误 ${guard.fatalHits} 次，扫描结果不可信（基线已污染）`);
      eventBus.emit(scanId, 'db_health_abort', { fatalId: health.fatalId, fatalHits: guard.fatalHits });
    }
  }
  // [P0-FIX 2026-09-08] 扫描结论可信度落报告（report.validity / report.summary.validity）
  // 并裁定阴性结论 verdict；status!=='ok' 时额外 emit scan_validity（前端 Banner / 428 门控消费）
  run.applyValidity(report, { points: pointsToScan, done: fullyTestedPoints });
  // WAF 规避标注：任一规避开关开启时，在报告摘要中记录（便于结果复现）
  const we = target.config && target.config.wafEvasion;
  if (we && (we.randomUA || we.jitterMs > 0 || we.obfuscate || (we.tamper && we.tamper.enabled))) {
    report.summary = report.summary || {};
    report.summary.wafEvasion = {
      randomUA: !!we.randomUA,
      jitterMs: Number(we.jitterMs) || 0,
      obfuscate: !!we.obfuscate,
      // tamper 链式组合标注（enabled/plugins 有序/intensity 仅审计）
      tamper: {
        enabled: !!(we.tamper && we.tamper.enabled),
        plugins: Array.isArray(we.tamper && we.tamper.plugins) ? [...we.tamper.plugins] : [],
        intensity: (we.tamper && we.tamper.intensity) || 'medium',
      },
    };
  }
  // WAF 指纹识别汇总：识别到 WAF 时发射 waf_detected 事件并在报告中记录（零额外发包）
  const wafVendors = [...wafAgg.values()].sort((a, b) => b.confidence - a.confidence);
  if (wafVendors.length > 0) {
    const suggestions = sm.wafRecommend(wafVendors);
    eventBus.emit(scanId, 'waf_detected', { vendors: wafVendors, suggestions });
    report.summary = report.summary || {};
    report.summary.wafDetected = wafVendors;
    // [2026-10-03] 推荐 tamper 链此前**只走 SSE**（eventBus），不落盘 ⇒ 历史/导出的报告
    // （JSON/md/html/csv/sarif）永远看不到「识别到 WAF 后建议用哪条链重跑」，实时流一过就没了。
    // 现落盘为结构化数据，交付层（reportDelivery 的 waf 段）据此渲染。
    // vendor 可能来自响应头/正文（目标可控）⇒ 渲染侧按不可信输入转义（mdCell / esc）。
    const chains = (Array.isArray(suggestions) ? suggestions : [])
      .map((s) => ({
        vendor: String((s && s.vendor) || ''),
        plugins: Array.isArray(s && s.plugins) ? s.plugins.map(String) : [],
      }))
      .filter((s) => s.plugins.length > 0);
    if (chains.length) report.summary.wafSuggestedChains = chains;
  }
  // [P1-FIX 2026-09-10] 方言验证等级落盘：把「这个数据库我验证到什么程度」写进报告本体，
  // 交付时客户/复核人能自行判断结论可信度，而不是只存在于 README（实测发现报告层完全没有该声明）。
  // 取值按各点识别出的 dbms 汇总（多点可能识别出不同库，保守取最低等级）。
  report.summary = report.summary || {};
  try {
    const levels = pointsToScan
      .map((p) => dbmsEvidenceOf(p.dbms))
      .filter((e) => e.dbms);
    if (levels.length) {
      const rank = { verified: 2, partial: 1, 'template-only': 0 };
      const worst = levels.reduce((a, b) => (rank[b.level] < rank[a.level] ? b : a), levels[0]);
      report.summary.dbmsEvidence = {
        dbms: worst.dbms,
        level: worst.level,
        levelText: worst.levelText,
        evidence: worst.evidence,
        caveat: worst.caveat,
        all: [...new Set(levels.map((e) => `${e.dbms}:${e.level}`))],
      };
    }
  } catch (e) {
    logger.warn(`方言验证等级写入失败（不影响报告主体）：${e.message}`);
  }
  // [D202] --fingerprint 的汇总在 finalizeSideEffects 内落地（finalizeReport 贴行数/圈复杂度基线，
  // 新增一行判定就会顶破 —— 按职责放进已抽出的「可选附加阶段」）。
  // [P0-FIX 2026-09-10] 拦截处置策略落盘：前端/报告要能说清「本次被压制了什么、用了什么链重跑」
  report.summary.blockPolicy = {
    action: blockPolicy?.action ?? 'none',
    reason: blockPolicy?.reason ?? null,
    tamperHint: Array.isArray(blockPolicy?.tamperHint) ? [...blockPolicy.tamperHint] : [],
    backoffMs: blockPolicy?.backoffMs ?? null,
  };
  // [D123] 「未验证注入面」的逐面摊开在 applyValidity 内计算（scanRunner.js）——
  // 必须在裁定 verdict 的同一处算，否则字段算出来了 verdictNote 仍不引用它，
  // 又会变成「有字段没人读」的老形态。
  // [P0-FIX 2026-09-12] 报告一致性：blockPolicy 由 decideBlockPolicy 依「厂商识别 + wafEvasion 配置」
  // 生成，不看本次实际发生的拦截与自适应重跑，于是会出现自相矛盾的交付物——实测 waf 场景报告里
  // blockPolicy.action='none'（理由「无拦截证据」），而 summary.wafAdaptive.triggered=true、
  // validity.status='blocked'（拦截 8 次），PoC 里的 payload 已经是自适应换链后的 `1 && 1=1`。
  // 客户只读 blockPolicy 会误判「目标没有 WAF 拦截」。此处用实际证据校正，保持单一事实来源。
  if (blockAdaptiveInfo?.triggered && report.summary.blockPolicy.action === 'none') {
    report.summary.blockPolicy = {
      action: blockAdaptiveInfo.mode === 'filterBypass' ? 'filterBypass' : 'adaptiveTamper',
      // 标签必须与取值的语义对齐：filterBypass 形态只有 errorOnlyPoints（error 命中但数据面
      // 全 miss 的点数），写成 blockHits 会让报告出现「blockHits=2」而日志里根本没有 2 次拦截。
      reason:
        `本次实际出现拦截响应（${
          blockAdaptiveInfo.blockHits != null
            ? `blockHits=${blockAdaptiveInfo.blockHits}`
            : `errorOnlyPoints=${blockAdaptiveInfo.errorOnlyPoints ?? '?'}`
        }）` +
        `并已自动换链重跑：${JSON.stringify(blockAdaptiveInfo.chains?.[0] || [])}`,
      tamperHint: Array.isArray(blockAdaptiveInfo.chains?.[0]) ? [...blockAdaptiveInfo.chains[0]] : [],
      backoffMs: report.summary.blockPolicy.backoffMs,
    };
  }
  if (blockAdaptiveInfo) report.summary.wafAdaptive = blockAdaptiveInfo;
  // 有效性守卫已判 blocked（拦截占比超阈值）时，同样不得对外声称「无拦截证据」
  const valStatus = (validity && typeof validity.summary === 'function' ? validity.summary() : null)?.status;
  if (valStatus === 'blocked' && report.summary.blockPolicy.action === 'none') {
    report.summary.blockPolicy.action = 'none_but_blocked';
    report.summary.blockPolicy.reason =
      '本次请求被大量拦截（validity.status=blocked），未执行自适应重跑（可能无未命中点可补）；结论可信度受抑制，详见 summary.validity';
  }
  // [P0-FIX 2026-09-25] `summary.byRisk` / `byTechnique` 此前**只在并行的 `ReportGenerator.build()`
  // 里算过**，而产品实际走的是 `createReport` → 本函数那条路 —— 于是机读清单
  // （`scripts/one-click-scan.mjs` 取 `report.summary?.byRisk || null`）**恒为 null**。
  // 实测产物 reports/127.0.0.1-2026-09-17T13-51-34/manifest.json：findings 三条
  // （High/Medium 齐全），清单里 byRisk/byTechnique 却是 null，而同一层的 totalPoints/totalVulns
  // 有值 —— 读的人会以为"这份扫描没有风险分布可言"。
  // 计数放在报告本体而不是清单里现算：报告 JSON、REST /report、前端与 manifest 才共用同一份事实。
  report.summary.byRisk = countBy(report.vulns, 'riskLevel');
  report.summary.byTechnique = countBy(report.vulns, 'technique');
  // 收尾副作用（审计 / 会话落盘 / 事件 / 回收）见 finalizeSideEffects
  await finalizeSideEffects(run);
}
