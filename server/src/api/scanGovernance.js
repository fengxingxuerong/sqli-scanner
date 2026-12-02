// =====================================================================
// scanGovernance.js —— 扫描并发额度 + 扫描终结副作用回收
//
// [大文件拆分 2026-09-21] 从 api/scanRoutes.js 抽出（原 719–768 行）。
//
// 为什么这簇能安全外移：
//   · 唯一的模块级状态是 `activeScanCount`（本模块自持，不与被拆文件共享）；
//   · `trackScanTerminal` 的 bus / sm 都是**参数传入**，不闭包捕获外部变量；
//   · 外部依赖仅 `releaseScanScope`（core/scopeGuard.js，叶子模块）。
//
// 这簇管的是「资源不泄漏」两件事：
//   ① 并发额度：超过 MAX_SCAN_API_CONCURRENT 直接拒绝（acquireScanSlot 返回 null）；
//   ② 终结回收：扫描完成/出错/停止三种终结事件都要**幂等地**释放额度 + 注销 scope。
//      漏一处就会额度只增不减（跑满后 API 永久 429）或 scope Map 无界增长。
//
// ⚠ `_scanGovernance` 是**测试钩子**（tests/securityGovernance.test.js 从
// scanRoutes.js import 它）。搬走后由 scanRoutes.js re-export，导出的是**同一个
// 对象引用**，故测试读写的仍是本模块这份状态 —— 语义不变。
// =====================================================================
import { releaseScanScope } from '../core/scopeGuard.js';
// [D355] 落盘改走异步队列：同步版在 REST 进程里是一次 100ms+ 长条（期间 SSE/轮询全停摆）
import { recordScanAsync } from '../services/scanLedger.js';
import { enqueueLedgerWrite } from '../services/ledgerQueue.js';
import { logger } from '../core/logger.js';
import { recordJobStart, recordJobBeat, recordJobPause, recordJobFinish } from '../services/jobStore.js';

// 并发扫描上限（环境变量可覆盖；非法值回落 8）
const MAX_SCAN_API_CONCURRENT = (() => {
  const n = Number(process.env.MAX_SCAN_API_CONCURRENT);
  return Number.isInteger(n) && n >= 1 ? n : 8;
})();

// 当前活跃扫描数。只在本模块内被 acquireSlot / release / resetForTest 修改。
let activeScanCount = 0;

/**
 * 申请一个扫描并发额度。
 *
 * @returns {(() => void)|null} 释放函数（幂等，重复调用无副作用）；
 *   额度已满返回 null —— 调用方应据此拒绝请求（429 一类）。
 */
export function acquireScanSlot() {
  if (activeScanCount >= MAX_SCAN_API_CONCURRENT) return null;
  activeScanCount++;
  let released = false;
  return () => {
    if (!released) {
      released = true;
      activeScanCount = Math.max(0, activeScanCount - 1);
    }
  };
}

/**
 * [D356] 心跳节流：SSE 事件可能每秒多条，账本只按 2s 一条记。
 * 为什么需要心跳：崩溃恢复靠 owner 识别（重启换 bootId），心跳是给"同 owner 但卡死"留的
 * 第二道观测（D356-4 多 Worker 租约到期会用它）。
 * @type {Map<string, number>}
 */
const lastBeatAt = new Map();
const BEAT_INTERVAL_MS = 2000;

/**
 * 记录一次任务心跳（节流后）。
 * @param {string} scanId
 * @returns {void}
 */
function beatJob(scanId) {
  const now = Date.now();
  if (now - (lastBeatAt.get(scanId) || 0) < BEAT_INTERVAL_MS) return;
  lastBeatAt.set(scanId, now);
  try {
    recordJobBeat(scanId);
  } catch {
    /* 心跳写不进不影响扫描 */
  }
}

/**
 * 终态映射：事件类型/ScanManager 状态 → 任务账本状态。
 * @param {string} [hint]
 * @returns {'completed'|'error'|'stopped'}
 */
function jobStatusOf(hint) {
  if (hint === 'scan_error') return 'error';
  if (hint === 'scan_stopped') return 'stopped';
  if (hint === 'error') return 'error';
  if (hint === 'stopped' || hint === 'paused') return 'stopped';
  return 'completed';
}

/**
 * [D356] 把终态事件的 message 一并写进账本；其它字段由 jobStore 截断/脱敏。
 * @param {unknown} [message]
 * @returns {string|undefined}
 */
function jobErrorOf(message) {
  return message ? String(message).slice(0, 500) : undefined;
}

/**
 * 监听扫描终结事件，触发「回收 scope + 释放额度」。
 *
 * 三种终结事件都要覆盖：scan_completed / scan_error / scan_stopped。
 * 另外处理「订阅前就已终结」的竞态：订阅完成的瞬间去查一次状态，已终结则立即收尾
 * （否则该扫描的额度永远不释放）。
 *
 * `finish()` 用 done 标志保证幂等 —— 事件可能重复到达（bus 重放/多订阅），
 * 重复释放会把 activeScanCount 减成负数（额度凭空多出来）。
 *
 * @param {object} sm ScanManager（读 scans.get(scanId).status）
 * @param {object} bus eventBus（bus.create(scanId) 拿发射器）
 * @param {string} scanId 扫描 id
 * @param {() => void} release acquireScanSlot 返回的释放函数
 * @param {{jobStarted?: boolean}} [opts] jobStarted=true 表示路由已 claim 过账本
 * @returns {void}
 */
/** [D356] 终态事件判定（抽出来避免 trackScanTerminal 的圈复杂度贴上限）。 */
function isTerminalEvent(evt) {
  const t = evt && evt.type;
  return t === 'scan_completed' || t === 'scan_error' || t === 'scan_stopped';
}

/**
 * [D356] 登记任务开始；账本失败不影响扫描。
 * [D356-4] 路由已经通过 `claimJob()` 写过 start 时，不能重复写第二条（否则 last-write-wins
 * 会把 target/lease 覆盖成另一份，jobId 也可能被误判成新认领）。
 * @param {object} sm
 * @param {string} scanId
 * @param {boolean} alreadyStarted
 * @returns {void}
 */
function beginJob(sm, scanId, alreadyStarted) {
  if (alreadyStarted) return;
  try {
    const s0 = sm.scans.get(scanId);
    recordJobStart({ jobId: scanId, target: s0?.target?.url || s0?.target?.baseUrl });
  } catch (e) {
    logger.warn(`任务账本登记失败（不影响扫描，${scanId}）：${e?.message || e}`);
  }
}

/** [D356] 任务收尾；账本失败不影响扫描。 */
function endJob(scanId, hint, message) {
  try {
    recordJobFinish({ jobId: scanId, status: jobStatusOf(hint), error: jobErrorOf(message) });
  } catch (e) {
    logger.warn(`任务账本收尾失败（不影响扫描，${scanId}）：${e?.message || e}`);
  }
}

export function trackScanTerminal(sm, bus, scanId, release, opts = {}) {
  const em = bus.create(scanId);
  let done = false;
  // [D356] 任务账本：内存里的 scans 重启即丢，落一份 start/beat/finish 才能在重启后回答
  // "上次跑到哪"。目标只记 origin+path（jobStore.safeTarget 会剥掉 userinfo）。
  beginJob(sm, scanId, Boolean(opts.jobStarted));
  const finish = (hint, message) => {
    if (done) return;
    done = true;
    lastBeatAt.delete(scanId);
    endJob(scanId, hint, message);
    em.off('event', onEvent);
    // [P0-SEC 2026-09-08] 扫描终结即回收 scope 登记（避免同 id 复用、也防 Map 无界增长）
    releaseScanScope(scanId);
    release();
  };
  const onEvent = (evt) => {
    if (!evt) return;
    beatJob(scanId);
    if (evt.type === 'scan_paused') recordJobPause(scanId, true);
    else if (evt.type === 'scan_resumed') recordJobPause(scanId, false);
    if (!isTerminalEvent(evt)) return;
    persistScan(sm, scanId, evt.type);
    finish(evt.type, evt.payload?.message);
  };
  em.on('event', onEvent);
  // 竞态：订阅前就已终结的扫描不会再来事件，这里补一次状态检查
  const s = sm.scans.get(scanId);
  if (s && (s.status === 'completed' || s.status === 'error')) finish(s.status);
}

/**
 * 扫描终结 → 落台账（server/data/ledger/<scanId>/）。
 *
 * 为什么挂在终结事件上：`ScanManager` 在扫描完成后 30s 就回收上下文（_retire），
 * 而台账是**唯一**能把"我到底扫了什么、结果如何"留在服务端的东西。
 * 此前它只有 CLI 与一键扫描在写，REST/桌面侧一条都不落 ⇒ Web 的历史页其实是浏览器
 * localStorage（换机器/清缓存/服务重启即丢），`GET /api/scan/:id/report` 过 30 秒必失败。
 * scanLedger.recordScan 的既有口径在此复用，不另起一套落盘格式。
 *
 * 失败处理：台账写不进（只读盘/权限）不能影响扫描本身与终结回收 —— 只 warn 一条。
 * 关闭方式：SCAN_LEDGER=0（默认开）。
 * [D355] 落盘走 ledgerQueue 的**串行异步队列**（recordScanAsync）：
 *   · setImmediate 只是把任务挪出事件推送路径，同步版 recordScan 仍会在真正执行时
 *     把事件循环按住 100ms+（实测 20MB：脱敏 37 + 序列化 43 + 写盘 28）；
 *   · 异步版把写盘交给线程池，并在脱敏/序列化之间让出一拍；队列保证多次终结的顺序，
 *     并把失败/丢弃计入 /api/health 的 `ledger.queue`（写盘失败可观测）。
 */
function persistScan(sm, scanId, kind) {
  if (process.env.SCAN_LEDGER === '0') return;
  if (kind === 'scan_error') return; // 出错扫描没有可交付结论，不污染台账
  setImmediate(async () => {
    let withPoc;
    try {
      const live = await sm.getReport(scanId);
      if (!live) return;
      const rg = sm.reportGen;
      // recordScan 明确要求传 attachPoc 之后的形态（poc 是惰性挂载且不改原对象），
      // 直接把原始 report 传进去会得到 0 个 poc 文件 —— 这条口径见 scanLedger 头注释。
      withPoc = typeof rg?.attachPoc === 'function' ? rg.attachPoc(live) : live;
    } catch (e) {
      logger.warn(`扫描 ${scanId} 台账快照失败（不影响扫描结果）：${e.message}`);
      return;
    }
    const rg = sm.reportGen;
    // HTML/Markdown 渲染放在队列任务内：同样是大字符串构建，放进 setImmediate
    // 只会把它提前按在终结路径上，队列内执行才能与落盘一起排进后台。
    enqueueLedgerWrite(scanId, () => recordScanAsync(withPoc, {
      // 不传 docs.json：让 recordScan 落**原始报告**（与 CLI 的口径一致，见 bin/cli.js:569）。
      // rg.toJSON() 是导出形态（_forExport 会截断 + 脱敏 target），存它会导致
      // "台账回读的报告"与"内存里的报告"两种形状 —— 同一条 /scan/:id/report
      // 会因扫描新旧程度返回不同结构，客户端必然踩到。
      html: typeof rg?.toHTML === 'function' ? rg.toHTML(withPoc) : undefined,
      markdown: typeof rg?.toMarkdown === 'function' ? rg.toMarkdown(withPoc) : undefined,
    }));
  });
}

/**
 * 测试钩子：暴露并发上限与当前活跃数，并提供 reset。
 *
 * `activeScanCount` 用 getter 暴露 —— 不能用常量快照，否则测试读到的永远是 0。
 */
export const _scanGovernance = {
  maxConcurrent: MAX_SCAN_API_CONCURRENT,
  get activeScanCount() {
    return activeScanCount;
  },
  resetForTest() {
    activeScanCount = 0;
    lastBeatAt.clear();
  },
};
