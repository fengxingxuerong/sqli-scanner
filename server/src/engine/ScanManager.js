import { nanoid } from 'nanoid';
import { TargetParser } from './TargetParser.js';
// [编排总图] 检测器实例与顺序统一由 strategyOrder.js 生成（单一事实源）
import { STRATEGY_ORDER } from './scan/strategyOrder.js';
import { AppError, ErrorCode } from '../core/errors.js';
import { DBFingerprinter } from './DBFingerprinter.js';
import { Extractor } from './Extractor.js';
import { Exploiter } from './Exploiter.js';
import { ColumnTypeEnumerator } from './ColumnTypeEnumerator.js';
import { WafIdentifier } from '../core/waf/WafIdentifier.js';
import { recommend } from '../core/waf/wafRecommend.js';
import { ReportGenerator } from '../services/ReportGenerator.js';
import { createTarget, createReport } from './models.js';
// [P0-FIX 2026-09-09] 生产护栏：扫描级高危池策略通过 AsyncLocalStorage 下发给 selectPayloads
import { runWithDestructivePolicy } from './payloadRegistry.js';
import * as eventBus from '../core/eventBus.js';
import { httpClient } from '../core/httpClient.js';
import { logger } from '../core/logger.js';
// [P0-SEC 2026-09-08] 扫描级 scope 登记：放在 ScanManager 而不是只放在 REST 路由里——
// CLI（server/bin/cli.js）与测试/复用型调用不进路由，只放路由会造成「Web 有范围约束、
// CLI 没有」的双标（而 CLI 才是渗透现场的主入口）。
import { parseScope, registerScanScope } from '../core/scopeGuard.js';
// [D32 实战 P0-1] 自定义请求变换（签名/加密参数）扩展点；回收挂在 lifecycle._disposeScan
import { ensureScanTransform } from '../core/requestTransform.js';
// [D52] 自定义响应解密（--postprocess，与请求变换对偶）；回收同样挂在 lifecycle._disposeScan
import { ensureResponseTransform } from '../core/responseTransform.js';

/**
 * [D356-4] 外部 scanId 形状/重复校验（抽出来只为让 start 的行数回到基线）。
 * @param {string} scanId
 * @param {Map<string, any>} scans
 * @returns {void}
 */
function assertScanIdAvailable(scanId, scans) {
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(scanId) || scans.has(scanId)) {
    throw new AppError(ErrorCode.SCAN_ID_INVALID, `scanId 非法或已存在：${scanId}`);
  }
}

/**
 * [D253] 执行失败写进报告摘要（纯函数）。抽到模块级：ScanManager.start 的复杂度/行数
 * 基线只许持平或下降，不能在 catch 里塞对象展开与 ?? 分支。
 * @param {object} report 扫描报告
 * @param {object} err 引擎异常
 * @returns {object} 新的 summary
 */
function summaryWithExecutionError(report, err) {
  return {
    ...(report?.summary || {}),
    executionError: { code: err?.code ?? null, message: String(err?.message || err) },
  };
}

/**
 * [D253] 标记扫描失败：状态 + 终态时间 + 报告里的失败原因（后者供 CLI 判 exit 1）。
 * @param {object} s 扫描状态
 * @param {object} err 引擎异常
 */
function markScanFailed(s, err) {
  // [D352] 总超时已定性：保留 SCAN_TIMEOUT 归因、finishedAt 保持 null。
  // 超时 abort 会让在途请求抛 AbortError 并走到这里；若在此覆盖成 AbortError + 回写
  // finishedAt，调用方就再也分不清"总超时没跑完"与"目标主动断连后跑完了"。
  if (s && s._totalTimeoutFired) return;
  s.status = 'error';
  s.report.finishedAt = new Date().toISOString();
  s.report.summary = summaryWithExecutionError(s.report, err);
}

/**
 * [D352] 武装扫描总超时（副作用集中在此，守 start 的复杂度基线）。
 *
 * 背景（AGT-02）：MCP 的 timeoutMs 曾被直接写进 config.timeoutMs —— 那是**单请求**超时，
 * 于是"整场扫描最多跑 N 毫秒"其实没有任何一层执行过，长跑扫描没有硬上限。
 * 现在总超时独立成 config.totalTimeoutMs（0/缺省=不限），由这里到点 abort 扫描级在途请求，
 * 并把归因写进 summary.executionError（code=SCAN_TIMEOUT, retryable=true）。
 *
 * 刻意**不写 finishedAt**：总超时意味着"没跑完"，而 finishedAt 是"已完成"的时间戳；
 * 回写它会让下游（交付件 / CLI exit 判定）把半程扫描当成完整结论。
 * @param {object} manager ScanManager 实例
 * @param {string} scanId 扫描 id
 * @param {object} s scans 条目
 * @returns {object|null} 定时器（未配置总超时则为 null）
 */
/**
 * 把一条"本次被抑制/变换/续期"的约束追加进 report.summary.constraints。
 * requestScript / postprocess / bearerRefresh 三处原本各写一遍同样的 4 行，去重后
 * ScanManager.start 也回到基线下（存量长函数只许持平或变浅）。
 * @param {object} report 扫描报告
 * @param {string} line 约束说明
 */
function pushConstraint(report, line) {
  report.summary = report.summary || {};
  const list = Array.isArray(report.summary.constraints) ? report.summary.constraints : [];
  list.push(line);
  report.summary.constraints = list;
}

function armTotalTimeout(manager, scanId, s) {
  const totalMs = Number(s?.target?.config?.totalTimeoutMs);
  if (!Number.isFinite(totalMs) || totalMs <= 0) return null;
  const timer = setTimeout(() => {
    const cur = manager.scans.get(scanId);
    if (!cur || TERMINAL_STATUSES.includes(cur.status)) return;
    const message = `扫描总超时（totalTimeoutMs=${totalMs}ms）：已中断在途请求，本次结论不完整`;
    cur._totalTimeoutFired = true;
    cur.status = 'error';
    cur.report.summary = {
      ...(cur.report.summary || {}),
      executionError: { code: 'SCAN_TIMEOUT', message, retryable: true },
    };
    try { cur.abortController?.abort(); } catch { /* 已 abort 或不存在 */ }
    eventBus.emit(scanId, 'scan_error', { code: 'SCAN_TIMEOUT', message });
  }, totalMs);
  // 不因这个定时器拖住进程退出（CLI 一次性调用跑完即退）
  timer.unref?.();
  s.totalTimeoutTimer = timer;
  return timer;
}

// [D36 实战 P0-2] Bearer/Token 自动续期（回收同样挂在 lifecycle._disposeScan）
import { normalizeRefreshConfig, registerScanRefresh } from '../core/bearerKeeper.js';
import { runScanLoop } from './scanRunner.js';
import { renderReportExport } from './reportExport.js';
import { extractAll, extractByScope } from './extractScope.js';
// [大文件拆分 2026-09-20] 注入点预过滤家族（~390 行、9 个方法）外移至 scan/prefilter.js。
// 该簇内部耦合极低（6 个方法完全不引用 this），唯一的实例依赖 _mapPool 改为
// **依赖注入**（下方 this._prefilterDeps），不外传 this。类内保留同名薄委托，
// 故 discover.js 与既有测试的调用点零影响。
import {
  staticSentinel,
  normalizeForStatic,
  normEcho,
  prefilterSimilar,
  timeProbeValues,
  probeBaselineRttMs,
  skipStaticPoints,
  prefilterPoints,
  validationGuardedSkipPoints,
} from './scan/prefilter.js';

// [P2] 纯函数工具集已拆分到 scanHelpers.js，此处 re-export 保持向后兼容
export { urlHash, SYS_DBS, publicTarget, publicReport } from './scanHelpers.js';
import { mapPool, mergeExtracted, mergeExtractedForResume, hasData, publicTarget } from './scanHelpers.js';

// 扫描状态机的终态集合（stop/pause 与路由层共用一份，不要在两处各列一遍数组）
export const TERMINAL_STATUSES = ['completed', 'stopped', 'error'];

// [五期拆分 2026-10-01] 类体只剩构造器、start/stop/pause/resume、报告面（status/getReport/
// exportReport）、_run 与预过滤/提取薄委托；客户端工厂（scanClient）、指纹缓存（fingerprint）、
// 暂停与回收（lifecycle）、技术位选择（techniqueSelect）、补充趟（supplemental）、能力抑制
// 汇总（capabilityConstraints）物理搬移到 ./scan/*（函数体逐行原样，由 ScanManager.prototype
// 挂载，this 语义不变）—— scanRunner/extractScope/discover 经实例成员的调用面与 30 个测试
// 文件的导入面完全不变。
import {
  _wrapWithSignal, _waitWhilePaused, _retire, _disposeScan, _evictIfOverLimit,
} from './scan/lifecycle.js';
import { getConnector, _maybeClose, getScanClient } from './scan/scanClient.js';
import { _fingerprintCached } from './scan/fingerprint.js';
import { _selectedTechs, activeDetectors } from './scan/techniqueSelect.js';
import { _runSecondOrder, _runNoSql } from './scan/supplementalRuns.js';
import { collectCapabilityConstraints } from './scan/capabilityConstraints.js';
export { collectCapabilityConstraints };

/** 上下文回收窗口（毫秒）：非法值/未设置一律回落 30s，不设 0（0=立即回收会让报告永远读不到） */
function _envRetireTtl() {
  const n = Number(process.env.SCAN_RETIRE_TTL_MS);
  return Number.isFinite(n) && n >= 1000 ? Math.round(n) : 30000;
}

/**
 * [P1-PERF 2026-11-02] 深冻结终态报告快照：缓存对象是**共享只读视图**，
 * 任何原地写入都应在调用方先 clone（getReport 的 mutable 选项）。
 * @param {any} node
 * @returns {any}
 */
function deepFreeze(node) {
  if (node == null || typeof node !== 'object') return node;
  if (Object.isFrozen(node)) return node;
  Object.freeze(node);
  for (const v of Object.values(node)) deepFreeze(v);
  return node;
}

// 扫描管理器（门面模式）：对外暴露 start/stop/getReport/exportReport，
// 内部串起「发现→指纹→四检测器→提取→构造报告」，全程经 EventBus 推送进度。
export class ScanManager {
  /**
   * @param {object} [opts]
   * @param {any} [opts.wafIdentifier] 测试注入：WAF 指纹识别器
   * @param {any} [opts.wafRecommend] 测试注入：tamper 推荐器
   * @param {number} [opts.retireTtlMs] 扫描上下文回收 TTL（默认 30s）
   * @param {number} [opts.maxScans] scans Map 上限（默认 100）
   */
  constructor({ wafIdentifier, wafRecommend, retireTtlMs, maxScans } = {}) {
    this.httpClient = httpClient; // 统一 HttpClient（便于测试时注入 mock）
    this.parser = new TargetParser(this.httpClient);
    // 扫描上下文回收（P0-R1）：completed/stopped/error 后置 retiredAt，TTL 到期清 scans 条目
    // [2026-09-28 接口靶场] 可经 SCAN_RETIRE_TTL_MS 配置：此前写死 30s，
    //   意味着"扫完半小时再回来取报告"在接口层必然失败（台账回补上之后至少还能读，
    //   但内存里那份的可见窗口完全不能调，长会议/夜班场景没法按现场节奏放宽）。
    this.retireTtlMs = retireTtlMs ?? _envRetireTtl();
    this.maxScans = maxScans ?? 100; // scans Map 上限，超限淘汰最旧扫描
    this._scanClients = new Map(); // scanId -> 扫描作用域 HttpClient 视图（按 scanId 独立限速桶）
    // [编排总图] 实例与顺序全由 STRATEGY_ORDER 生成，不再手写 new 列表。
    // 与改动前逐字等价：6 个 primary + 末尾 push 的 inline，另两个 supplemental 独立实例。
    // `new (entry.Detector)()` 必须带括号：写成 `new byTech(t).Detector()` 会被解析成
    // `(new byTech(t)).Detector()`，把查找函数当构造函数（探针实测 TypeError）。
    // 表是常量，条目存在性由 arch-guard ④ 守住；兜底用 AppError 而非裸 Error，
    // 既不顶破 error-contract 基线，也让 checkJs 收窄 find() 的 undefined。
    const detectorOf = (t) => {
      const entry = STRATEGY_ORDER.find((e) => e.technique === t);
      if (!entry) throw new AppError(ErrorCode.UNKNOWN, `[编排总图] 缺少技术位 ${t}`);
      return new (entry.Detector)();
    };
    this.detectors = STRATEGY_ORDER.filter((e) => e.phase === 'primary').map((e) => new (e.Detector)());
    // 二阶注入 / 非 SQL：补充趟，不参与一阶 per-point 循环（phase: supplemental）。
    this.secondOrderDetector = detectorOf('second_order');
    this.noSqlDetector = detectorOf('nosql');
    // 内联查询（对标 sqlmap Q）：opt-in，注册进一阶主调度但默认 techniques 不含它。
    this.inlineDetector = detectorOf('inline');
    this.detectors.push(this.inlineDetector);
    this.fp = new DBFingerprinter();
    // WAF 指纹识别 + 推荐（可注入桩，默认使用真实实现；识别复用指纹基线，零额外发包）
    this.wafIdentifier = wafIdentifier || new WafIdentifier();
    this.wafRecommend = wafRecommend || recommend;
    this.extractor = new Extractor();
    this.exploiter = new Exploiter(this.extractor); // 利用能力（含堆叠深度提取 fallback）
    this.colTypeEnum = new ColumnTypeEnumerator();
    this.extractor.setColumnTypeEnumerator(this.colTypeEnum);
    this._colTypeCache = new Map(); // db.table -> 列类型数组，避免重复枚举相同表
    this.reportGen = new ReportGenerator();
    // scanId -> { target, report, status, cancelled }
    this.scans = new Map();
  }

  /**
   * 启动扫描（异步执行，立即返回 scanId）。
   * [D356-4] 可选外部 scanId：REST 路由先 claim 账本/配额，再把这个 id 交给引擎，
   * 保证「账本里的任务」与「真正执行的扫描」是同一个 id，不会出现两份身份。
   * @param {object} input 目标输入
   * @param {{scanId?: string}} [opts]
   * @returns {Promise<string>} scanId
   */
  async start(input, opts = {}) {
    const target = createTarget(input);
    const scanId = opts.scanId || nanoid(12);
    assertScanIdAvailable(scanId, this.scans);
    const report = createReport(scanId, target);
    // [P0-FIX 2026-09-09] 把「本次被抑制的能力」写进报告：抑制本身是对的，**不可见才是问题**。
    // 否则使用者只能靠猜「risk=3 到底投了没有」，而交付文档里一句「已按最高风险等级测试」
    // 就是错的——这类不实陈述在复盘里是要命的。
    try {
      report.summary = report.summary || {};
      report.summary.constraints = collectCapabilityConstraints(target.config, target);
    } catch { /* 约束标注失败不影响扫描 */ }
    // 授权范围登记（未配置 scope 时为 no-op，零行为变化）：HttpClient 在每一跳重定向前取用。
    try {
      registerScanScope(scanId, parseScope(target.config && target.config.scope));
    } catch { /* 登记失败不阻断扫描（入口侧已校过一次） */ }
    // [D32 实战 P0-1] 自定义请求变换（签名/加密参数）。**失败即不启动扫描**（await 抛出）：
    // 与 customPayloads 同口径 —— 静默忽略脚本会让使用者以为自定义签名生效了，
    // 然后在目标上跑一整轮全被拒的请求，最后产出一份「未检出」。
    // 登记成功后必须把「用了脚本」写进 summary.constraints：报告里的 PoC curl
    // **没有**重算签名，直接复制必然失败，这句不写就是不实交付。
    const xform = await ensureScanTransform(scanId, target.config);
    if (xform) {
      pushConstraint(
        report,
        `本次扫描/检测阶段的每条出站请求都经过自定义变换脚本 ${xform.file}` +
          `（sha256=${xform.sha256.slice(0, 16)}…，含保活/CSRF 取页/登录这些非注入请求；` +
          '注入点发现阶段的爬虫请求不经此层）：报告中的 PoC curl 未重算签名，' +
          '直接复制会因签名/加密不匹配而失败，复现必须带同一脚本重放',
      );
    }
    // [D52] 自定义响应解密（--postprocess，与 requestScript 对偶）。**失败即不启动扫描**
    // （await 抛出）—— 与 requestScript/customPayloads 同口径：「收了路径却没加载成功」
    // 若降级继续，产出的是整轮密文比对的静默假阴性。登记成功后同样写进
    // summary.constraints：报告判读基于解密后的响应体，这句不写就是不实交付。
    const pp = await ensureResponseTransform(scanId, target.config);
    if (pp) {
      pushConstraint(
        report,
        `本次扫描/检测阶段比较的每条响应体都经过自定义解密脚本 ${pp.file}` +
          `（sha256=${pp.sha256.slice(0, 16)}…，含保活/CSRF 取页/登录这些非注入请求；` +
          '注入点发现阶段的爬虫请求不经此层）：检测/提取判据作用于解密后的明文，' +
          '脚本执行失败时该响应按失败处理（宁漏不误），不会用密文继续比对',
      );
    }
    // [D36 实战 P0-2] Bearer/Token 自动续期登记（形状非法 ⇒ 扫描不启动）。
    // 注册必须在这里而不是 getScanClient：视图按 scanId 缓存，等到建视图时才校验就晚了 ——
    // 而"配了续期端点却配错"若降级继续，症状与前半程正常、后半程全 401 的静默假阴性一模一样。
    {
      const br = target.config && target.config.bearerRefresh;
      if (br) {
        const norm = normalizeRefreshConfig(br);
        registerScanRefresh(scanId, norm);
        report.summary = report.summary || {};
        const list2 = Array.isArray(report.summary.constraints) ? report.summary.constraints : [];
        list2.push(
          `本次启用 Bearer 自动续期：${norm.url}` +
          `（tokenField=${norm.tokenField || '自动探测'}${norm.refreshToken ? '' : '，刷新凭据取自会话 Cookie'}）` +
          '；续期失败时报告会把「未检出」降级为不可信，不会把 401 半程写成无漏洞',
        );
        report.summary.constraints = list2;
      }
    }
    const scanState = { target, report, status: 'running', cancelled: false, createdAt: Date.now(), abortController: new AbortController(), redactPasswords: !!input.redactPasswords };
    this.scans.set(scanId, scanState);
    // [D352] 整场扫描总超时（config.totalTimeoutMs，0/缺省=不限）：到点中断并留 SCAN_TIMEOUT 归因
    armTotalTimeout(this, scanId, scanState);
    eventBus.create(scanId);
    // [MERGED: security] 事件脱敏：SSE 不再携带 target 凭据（auth/cookie/header）
    eventBus.emit(scanId, 'scan_started', { scanId, target: publicTarget(target) });
    // scans Map 容量上限：超限淘汰最旧扫描（防本地 DoS 长跑内存膨胀）
    this._evictIfOverLimit();

    // 异步执行扫描流水线，避免阻塞 HTTP 响应
    this._run(scanId).catch((err) => {
      logger.error(`扫描 ${scanId} 异常：${err.message}`);
      eventBus.emit(scanId, 'scan_error', { code: err.code, message: err.message });
      const s = this.scans.get(scanId);
      // [D253] 失败原因必须进报告：CLI/一键扫描据此 exit 1，否则参数配置错误会变成 0 洞交付件
      if (s) markScanFailed(s, err);
      // 错误路径同样回收扫描上下文（30s TTL）
      this._retire(scanId);
    });

    return scanId;
  }

  // 停止扫描（返回布尔；"为什么停不了"由 status() 给出，路由层据此区分三种情形）
  // [P0-FIX 2026-09-28 接口靶场] 终态扫描不再被改写成 'stopped'：
  //   旧实现对**已完成**的扫描也返回 true 并把 status 覆盖成 'stopped' —— 一次正常跑完的
  //   扫描在报告里变成"被人停了"，交付时这句假陈述会误导复盘（"是谁中断的？"）。
  stop(scanId) {
    const s = this.scans.get(scanId);
    if (!s) return false;
    if (TERMINAL_STATUSES.includes(s.status)) return false; // 已结束：不改状态、不重复回收
    s.cancelled = true;
    s.paused = false; // 清除暂停态
    s.status = 'stopped';
    // [⑮] 中断在途 HTTP 请求：abort() 触发所有传入 signal 的 axios/undici 请求
    // 抛出 AbortError，不再等待超时或响应返回。与 s.cancelled 协作：
    //   abort → 中断当前在途请求（立即生效）
    //   cancelled → 阻止新请求发出（点边界轮询检查）
    try { s.abortController?.abort(); } catch { /* 已 abort 或不存在 */ }
    eventBus.emit(scanId, 'scan_stopped', { scanId });
    // stopped 路径回收扫描上下文
    this._retire(scanId);
    return true;
  }

  // [⑮] 获取扫描级 AbortSignal，供 httpClient wrapper 注入到每个请求
  getSignal(scanId) {
    return this.scans.get(scanId)?.abortController?.signal || null;
  }

  // [P0-FIX] 暂停扫描：设置 paused 标志（扫描循环在点边界检查并等待），
  // 不回收上下文、不终止请求。仅 running 状态可暂停。
  pause(scanId) {
    const s = this.scans.get(scanId);
    if (!s || s.status !== 'running') return false;
    if (s.paused) return true; // 已暂停则幂等
    s.paused = true;
    s.status = 'paused';
    eventBus.emit(scanId, 'scan_paused', { scanId });
    return true;
  }

  // 恢复暂停的扫描：清除 paused 标志，回到 running。
  resume(scanId) {
    const s = this.scans.get(scanId);
    if (!s || s.status !== 'paused') return false;
    s.paused = false;
    s.status = 'running';
    eventBus.emit(scanId, 'scan_resumed', { scanId });
    return true;
  }

  // 获取实时报告（返回深拷贝，防 running 时序列化撕裂）
  /**
   * 扫描运行态（HTTP 层的可观测面）。
   *
   * 为什么必须有这个方法：`getReport()` 返回的是**报告快照**，而"扫描在不在跑、
   * 有没有暂停"记在 scans 条目上、不在报告里 —— 于是 REST 客户端只能靠一条 SSE
   * 长连接推断状态（断了就完全看不到）。pause/resume 的接口返回 `paused:true`
   * 也只证明路由收到了，不证明状态机真的动了。sqlmap 那侧的 /report 早就带
   * `status`，内置引擎对齐这个契约。
   * @param {string} scanId
   * @returns {{scanId:string,status:string,paused:boolean,retired:boolean,startedAt:?string,finishedAt:?string,points:number,vulns:number,dbms:?string,elapsedMs:number}|null}
   */
  status(scanId) {
    const s = this.scans.get(scanId);
    if (!s) return null;
    const rep = s.report || {};
    const startedAtMs = rep.startedAt ? Date.parse(String(rep.startedAt)) : NaN;
    const finishedAtMs = rep.finishedAt ? Date.parse(String(rep.finishedAt)) : NaN;
    return {
      scanId,
      status: s.status,
      paused: Boolean(s.paused),
      retired: Boolean(s._retired),
      startedAt: rep.startedAt || null,
      finishedAt: rep.finishedAt || null,
      points: (rep.points || []).length,
      vulns: (rep.vulns || []).length,
      dbms: rep.dbms || null,
      elapsedMs: Number.isFinite(startedAtMs) ? Math.max(0, (Number.isFinite(finishedAtMs) ? finishedAtMs : Date.now()) - startedAtMs) : 0,
    };
  }

  /**
   * 取报告快照。
   *
   * [P1-PERF 2026-11-02] 终态报告已不可变：首次读取时结构化克隆一次并**深冻结**缓存，
   * 后续调用直接复用（版本=status+finishedAt；终态不会再变）。避免每次 API/SSE 读取
   * 都对几 MB 报告做 structuredClone。
   *
   * 运行中仍每次克隆（报告还在增长，缓存会给出过期视图）；`mutable:true` 强制克隆，
   * 给需要回写的调用方（CLI 的 --repro-check）用，避免冻结对象被原地修改。
   * @param {string} scanId
   * @param {{mutable?:boolean}} [opts]
   * @returns {object|null}
   */
  getReport(scanId, opts = {}) {
    const s = this.scans.get(scanId);
    if (!s || !s.report) return null;
    const terminal = TERMINAL_STATUSES.includes(s.status);
    const version = `${s.status}|${s.report.finishedAt || ''}`;
    if (terminal && !opts.mutable && s._reportSnapshot && s._reportSnapshotVersion === version) {
      return s._reportSnapshot;
    }
    const clone = () => {
      try {
        return structuredClone(s.report);
      } catch {
        // structuredClone 不可用时回退 JSON 序列化
        return JSON.parse(JSON.stringify(s.report));
      }
    };
    const snap = clone();
    if (terminal && !opts.mutable) {
      deepFreeze(snap);
      s._reportSnapshot = snap;
      s._reportSnapshotVersion = version;
      return snap;
    }
    return snap;
  }

  // 导出报告（json / html / csv / markdown / db-json / sarif）
  // reportArg：允许把"台账里读回来的报告"喂进同一条渲染路径。
  //   为什么需要参数而不是在路由里再写一个 switch：两种来源各自渲染一次，
  //   就会出现"内存里的报告能导出、台账里那份少一个格式"的漂移（本仓反复出现的那族）。
  exportReport(scanId, format = 'json', reportArg = undefined, opts = {}) {
    const s = this.scans.get(scanId);
    const report = reportArg !== undefined ? reportArg : s && s.report;
    if (!report) return null;
    // [D356-2] 渲染逻辑抽到 reportExport.js：Worker 进程模式（扫描在子进程）也用同一份，
    // 避免「内存报告能导出的格式、Worker 报告少一个」的漂移。
    return renderReportExport(report, format, this.reportGen, Boolean(s && s.redactPasswords), opts);
  }

  // 扫描流水线
  async _run(scanId) {
    // [P0-FIX 2026-09-09] 把生产护栏策略放进本次扫描的异步上下文：所有经 selectPayloads 的筛选
    // 自动读到，不需要每个检测器手工透传（又一个「某个阶段漏一个键」的坑位就此消失）。
    const s = this.scans.get(scanId);
    const cfg = (s && s.target && s.target.config) || {};
    return runWithDestructivePolicy(
      {
        productionMode: cfg.productionMode !== false,
        confirmDestructive: cfg.confirmDestructive === true,
      },
      () => runScanLoop(this, scanId)
    );
  }

  // [B-perf] skip-static 参数预筛选（对标 sqlmap --skip-static，opt-in）：
  // 返回「需完整检测」的点集合；被判静态（同值重复 / 哨兵探测无差异）的点被过滤。
  // 两层判定（均保守，宁可多测不漏检）：
  //   a) 同值去重：原始值完全相同的参数只测第一个（零请求成本；检测结论对同值参数等价）。
  //   b) 哨兵探测：仅剩单点时跳过（无跨点预算可省）；多点时对每点发 1 次哨兵请求
  //      （值改为明显不同的哨兵值），与「原始值基线」比对——状态码、正文长度、规范化正文
  //      全部一致且哨兵值未回显在响应中 → 判定静态参数；任一维度有差异 / 任一请求失败
  //      → 保守保留做完整检测。
  // 基线按「请求方法 + URL」缓存共享：同页面的多参数目标只发 1 次基线（form 点不同 action
  // 各自基线），总成本 ≈ 去重后点数 + 1 请求。不修改注入点对象、不改变报告 point 列表。
  // 精确标记点（precisionMarked，用户显式 * 指定）不参与任何跳过。
  // ===== [大文件拆分 2026-09-20] 注入点预过滤家族：实现已外移至 scan/prefilter.js =====
  // 下方 9 个方法保留**同名薄委托**：discover.js 与既有测试的调用点零影响。
  // 唯一的实例依赖 _mapPool 经 _prefilterDeps 注入，模块侧不接触 this。
  //
  // 为什么这一簇能安全外移（对比 scan/detect.js 那次评估）：6 个方法完全不引用 this，
  // 其余只簇内互调 —— 不是那种「靠 37 个散变量跨阶段通信」的高耦合段。
  // 保守红线（外移后逐字保留）：任一探测失败/超时/不可判定 → 保留该点做完整检测。

  /** 预过滤模块的依赖注入点（getter 使 _mapPool 被替换时仍取最新实现） */
  get _prefilterDeps() {
    return { mapPool: this._mapPool.bind(this) };
  }

  // [B-perf] skip-static 参数预筛选（对标 sqlmap --skip-static，opt-in）：
  // 返回「需完整检测」的点集合；被判静态（同值重复 / 哨兵探测无差异）的点被过滤。
  // 两层判定（均保守，宁可多测不漏检）：
  //   a) 同值去重：原始值完全相同的参数只测第一个（零请求成本；检测结论对同值参数等价）。
  //   b) 哨兵探测：仅剩单点时跳过（无跨点预算可省）；多点时对每点发 1 次哨兵请求
  //      （值改为明显不同的哨兵值），与「原始值基线」比对——状态码、正文长度、规范化正文
  //      全部一致且哨兵值未回显在响应中 → 判定静态参数；任一维度有差异 / 任一请求失败
  //      → 保守保留做完整检测。
  // 基线按「请求方法 + URL」缓存共享：同页面的多参数目标只发 1 次基线（form 点不同 action
  // 各自基线），总成本 ≈ 去重后点数 + 1 请求。不修改注入点对象、不改变报告 point 列表。
  // 精确标记点（precisionMarked，用户显式 * 指定）不参与任何跳过。
  async _skipStaticPoints(ctxBase, target, points) {
    return skipStaticPoints(this._prefilterDeps, ctxBase, target, points);
  }

  // 哨兵值构造：数字 +1001（1→1002）、非数字字符串加 _sst 后缀（abc→abc_sst）
  _staticSentinel(orig) {
    return staticSentinel(orig);
  }

  // 静态判定用正文规范化：仅折叠连续空白并去首尾（时间戳/CSRF 等任何其它差异都视为动态）
  _normalizeForStatic(body) {
    return normalizeForStatic(body);
  }

  // P2-P1 参数预筛选：对每个注入点发 3 个廉价探测（基线 + 单引号报错 + 时间向量，点内并行），
  // 返回「需完整检测」的点；明显无注入迹象的点被过滤（省完整检测的指纹/检测器请求，约 50-75%）。
  // 完整保守策略与预算推导见 scan/prefilter.js 的 prefilterPoints。
  async _prefilterPoints(ctxBase, target, points) {
    return prefilterPoints(this._prefilterDeps, ctxBase, target, points);
  }

  // [P1-FIX 2026-09-05] 基线 RTT 实测（预筛选共享 1 次）：注入原值的单次请求耗时。
  // 失败/超时返回 null（调用方跳过预筛）。2s 上限防不可达目标拖慢流水线。
  async _probeBaselineRttMs(httpClient, prefilterCtx, target, samplePoint) {
    return probeBaselineRttMs(httpClient, prefilterCtx, target, samplePoint);
  }

  // [P1-FIX 2026-09-05] 时间探针按 dbms 选族（含 [CTX-FIX 2026-09-18] 数值上下文变体）
  _timeProbeValues(dbms, sleepSec) {
    return timeProbeValues(dbms, sleepSec);
  }

  // [P1-PERF 2026-09-08 实战批次] 输入校验型目标的「可证安全跳过」判定（单参数目标专用）
  async _validationGuardedSkipPoints(ctxBase, target, points) {
    return validationGuardedSkipPoints(this._prefilterDeps, ctxBase, target, points);
  }

  // [P1-PERF 2026-09-08] 回显剥离：把本次注入值（原样 / URL 编码 / HTML 实体）从正文剔掉后再比对
  _normEcho(body, value) {
    return normEcho(body, value);
  }

  // 预筛选相似判定（状态码一致 + 长度差在容差内 + 最长公共前缀 ≥ 85%）
  _prefilterSimilar(baseBody, baseStatus, body, status) {
    return prefilterSimilar(baseBody, baseStatus, body, status);
  }

  // 完整拖库（库→表→列→数据）
  // extractScope 存在时（CLI --dbs/--tables/--columns/--dump/--current-db/--current-user/--count）
  // 走 _extractByScope 定向枚举；否则保留既有全量拖库逻辑（零回归）。
  async _extract(scanId, ctx) {
    return extractAll(this, scanId, ctx);
  }

  // [P2] 委托 scanHelpers.mapPool
  async _mapPool(items, fn, concurrency) {
    return mapPool(items, fn, concurrency);
  }

  // [P2] 委托 scanHelpers.mergeExtracted
  _mergeExtracted(target, src) {
    return mergeExtracted(target, src);
  }

  // [P2] 委托 scanHelpers.mergeExtractedForResume
  _mergeExtractedForResume(current, restored) {
    return mergeExtractedForResume(current, restored);
  }

  // [P2] 委托 scanHelpers.hasData
  _hasData(data) {
    return hasData(data);
  }

  // 枚举模式提取（对标 sqlmap --dbs/--tables/--columns/--dump/--current-db/--current-user/--count）。
  // extractScope = { mode, dbs?, tables?, cols?, excludeSysdbs? }
  //   dbs/tables 为数组；cols 为逗号串或数组；excludeSysdbs 默认 true。
  // 返回与 emptyExtractedData 同结构的对象（含 mode 专用字段 currentDb/currentUser/counts）。
  async _extractByScope(scanId, ctx, scope) {
    return extractByScope(this, scanId, ctx, scope);
  }
}

// —— 五期拆分（2026-10-01）：搬移的方法在原型上按原名挂载（与原类方法同调用风格，this 语义不变）——
ScanManager.prototype._wrapWithSignal = _wrapWithSignal;
ScanManager.prototype._waitWhilePaused = _waitWhilePaused;
ScanManager.prototype._retire = _retire;
ScanManager.prototype._disposeScan = _disposeScan;
ScanManager.prototype._evictIfOverLimit = _evictIfOverLimit;
ScanManager.prototype.getConnector = getConnector;
ScanManager.prototype._maybeClose = _maybeClose;
ScanManager.prototype.getScanClient = getScanClient;
ScanManager.prototype._fingerprintCached = _fingerprintCached;
ScanManager.prototype._selectedTechs = _selectedTechs;
ScanManager.prototype.activeDetectors = activeDetectors;
ScanManager.prototype._runSecondOrder = _runSecondOrder;
ScanManager.prototype._runNoSql = _runNoSql;

export default ScanManager;
