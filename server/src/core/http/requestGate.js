// ============================================================================
// requestGate.js —— 请求级并发信号量（D354）
//
// 为什么必须有这一层：配置里的 `concurrency` 一直只约束**注入点**级并发
// （Scheduler.run 的 worker 数），而单个注入点内部多个检测器用 Promise.all 并行、
// 检测器内部又各有采样并发 —— 真实在飞 HTTP 请求可以是
// `concurrency × 检测器数 × 采样并发`，既高于使用者对「并发 4」的理解，也高于
// Agent 连接池的预算。本模块把「同时在飞的请求数」收敛成一条可配置、可观测的上限：
//
//   · 每扫描上限 requestConcurrency（0/未传 = 自动，见 autoPerScanLimit）
//   · 全局上限（默认跟随 AGENT_MAX_SOCKETS，即连接池本身的容量）
//
// 关键不变量（server/tests/requestGate.*.test.js 钉住）：
//   1. 任意时刻在飞数 ≤ 全局上限，且每个 scanId 的在飞数 ≤ 该扫描上限；
//   2. 上限之外**排队而非丢弃**，且排队不阻塞其它扫描（扫描 A 打满额度时 B 仍能拿槽）；
//   3. 等待者可被 AbortSignal 立即唤醒 —— 停止扫描不能卡在排队里。
//
// ⚠ 只是「上限」，不是「保底」：槽位空了就放行，不改变任何既有调度顺序。
// ⚠ 只在 HttpClient.request 这一层取槽：重定向逐跳、401 认证重放都在同一槽内串行完成，
//   所以不会出现「父请求持槽等子请求」的自锁（子请求不会反过来再取一次槽）。
// ============================================================================
import { logger } from '../logger.js';

/** 未挂 scanId 的请求共用的桶键（例如手工探活）；仍受全局上限约束。 */
export const UNSCOPED_KEY = '__unscoped__';

/** 自动推算的单扫描请求并发上限：点级并发 × 每点并行检测器数（FAST 层 4 个），不低于 8。 */
export function autoPerScanLimit(concurrency) {
  const c = Number.isFinite(concurrency) && concurrency > 0 ? concurrency : 4;
  return Math.max(Math.round(c * 4), 8);
}

/**
 * 解析单扫描请求并发：显式配置优先，0/非法 → 自动推导。
 * @param {unknown} explicit config.requestConcurrency
 * @param {number} concurrency config.concurrency
 * @returns {number} 正整数
 */
export function resolvePerScanLimit(explicit, concurrency) {
  const n = Number(explicit);
  if (Number.isFinite(n) && n > 0) return Math.max(1, Math.round(n));
  return autoPerScanLimit(concurrency);
}

/**
 * 全局请求上限：显式环境变量优先（≥1），否则跟随连接池容量。
 * @param {number} agentMaxSockets 连接池上限
 * @param {NodeJS.ProcessEnv} [env]
 * @returns {number}
 */
export function resolveGlobalLimit(agentMaxSockets, env = process.env) {
  const raw = Number(env.REQUEST_MAX_INFLIGHT);
  if (Number.isFinite(raw) && raw >= 1) return Math.round(raw);
  const a = Number(agentMaxSockets);
  return Number.isFinite(a) && a >= 1 ? Math.round(a) : 32;
}

/** 排队被取消时的错误（与 HttpClient 的停止语义同码，上层按既有网络失败路径处理）。 */
function abortedError() {
  const err = /** @type {NodeJS.ErrnoException} */ (new Error('请求排队已取消（扫描停止或中止）'));
  err.name = 'AbortError';
  err.code = 'ERR_CANCELED';
  return err;
}

export class RequestGate {
  /**
   * @param {object} [opts]
   * @param {number} [opts.globalLimit] 全局在飞上限
   * @param {number} [opts.perScanLimit] 默认单扫描上限（未被 acquire 显式值覆盖时）
   */
  constructor({ globalLimit = 32, perScanLimit = 8 } = {}) {
    this.globalLimit = Math.max(1, Math.round(Number(globalLimit) || 32));
    this.defaultPerScanLimit = Math.max(1, Math.round(Number(perScanLimit) || 8));
    this._inFlight = 0;
    this._peak = 0;
    /** @type {Array<{key:string, st:object, resolve:Function, reject:Function, signal:?AbortSignal, onAbort:?Function}>} */
    this._waiters = [];
    /** @type {Map<string, {inFlight:number, limit:number, peak:number, retired:boolean}>} */
    this._scans = new Map();
  }

  /**
   * 取槽。返回 release（幂等：重复调用只释放一次）。
   * @param {string} [scanId] 扫描 id（缺省归入 __unscoped__ 桶）
   * @param {number} [limit] 该扫描上限（未传沿用 defaultPerScanLimit）
   * @param {AbortSignal} [signal] 中止信号：排队中被 abort 立即拒绝
   * @returns {Promise<() => void>}
   */
  async acquire(scanId, limit, signal) {
    if (signal && signal.aborted) throw abortedError();
    const key = scanId ? String(scanId) : UNSCOPED_KEY;
    const st = this._stateFor(key, limit);
    if (this._canTake(st)) {
      this._take(st);
      return this._releaser(key);
    }
    return new Promise((resolve, reject) => {
      /** @type {{key:string, st:object, resolve:Function, reject:Function, signal:(AbortSignal|null), onAbort:(null|(() => void))}} */
      const waiter = { key, st, resolve, reject, signal: signal || null, onAbort: null };
      if (waiter.signal) {
        waiter.onAbort = () => {
          const i = this._waiters.indexOf(waiter);
          if (i >= 0) this._waiters.splice(i, 1);
          reject(abortedError());
        };
        waiter.signal.addEventListener('abort', waiter.onAbort, { once: true });
      }
      this._waiters.push(waiter);
    });
  }

  /** 扫描退役：唤醒并拒绝该扫描的排队者，条目在最后一个槽归还后删除（防长驻进程泄漏）。 */
  forget(scanId) {
    if (!scanId) return;
    const key = String(scanId);
    const st = this._scans.get(key);
    if (!st) return;
    st.retired = true;
    const kept = [];
    for (const w of this._waiters) {
      if (w.key === key) {
        this._detach(w);
        w.reject(abortedError());
      } else {
        kept.push(w);
      }
    }
    this._waiters = kept;
    if (st.inFlight <= 0) this._scans.delete(key);
  }

  /** 观测面（/api/health 与探针读取）：只放计数，不放目标/URL。 */
  stats() {
    const scans = [];
    for (const [scanId, st] of this._scans) {
      scans.push({ scanId, inFlight: st.inFlight, limit: st.limit });
    }
    scans.sort((a, b) => b.inFlight - a.inFlight);
    return {
      globalLimit: this.globalLimit,
      inFlight: this._inFlight,
      peakInFlight: this._peak,
      queued: this._waiters.length,
      scans: scans.slice(0, 20),
    };
  }

  /** 复位统计（只给测试用：验证「峰值」判据前后端同源）。 */
  resetStats() {
    this._peak = this._inFlight;
  }

  /** @private */
  _stateFor(key, limit) {
    let st = this._scans.get(key);
    if (!st) {
      st = { inFlight: 0, limit: this.defaultPerScanLimit, peak: 0, retired: false };
      this._scans.set(key, st);
    }
    if (Number.isFinite(limit) && limit > 0) st.limit = Math.max(1, Math.round(limit));
    return st;
  }

  /** @private */
  _canTake(st) {
    return this._inFlight < this.globalLimit && st.inFlight < st.limit;
  }

  /** @private */
  _take(st) {
    this._inFlight += 1;
    st.inFlight += 1;
    st.peak = Math.max(st.peak, st.inFlight);
    if (this._inFlight > this._peak) this._peak = this._inFlight;
  }

  /** @private 幂等释放：先还额度再唤醒等待者，让被唤醒者立刻能看到真实余量。 */
  _releaser(key) {
    let done = false;
    return () => {
      if (done) return;
      done = true;
      this._inFlight = Math.max(0, this._inFlight - 1);
      const st = this._scans.get(key);
      if (st) {
        st.inFlight = Math.max(0, st.inFlight - 1);
        if (st.retired && st.inFlight <= 0) this._scans.delete(key);
      }
      this._drain();
    };
  }

  /**
   * @private 按到达顺序放行：跳过额度已满的扫描（不让 A 打满把 B 顶住），
   * 其余保持相对次序 —— 手写 FIFO，不用全局串行队列。
   */
  _drain() {
    if (!this._waiters.length) return;
    const pending = this._waiters;
    const remain = [];
    for (const w of pending) {
      if (this._inFlight < this.globalLimit && w.st.inFlight < w.st.limit) {
        this._take(w.st);
        this._detach(w);
        w.resolve(this._releaser(w.key));
      } else {
        remain.push(w);
      }
    }
    this._waiters = remain;
  }

  /** @private */
  _detach(w) {
    if (w.signal && w.onAbort) {
      try {
        w.signal.removeEventListener('abort', w.onAbort);
      } catch {
        /* 部分 AbortSignal 实现不支持移除，忽略即可（回调本身已幂等） */
      }
    }
  }
}

/**
 * 进程内单例工厂：HttpClient 每个实例持有一个（测试各自隔离），
 * 生产只有 `httpClient` 单例，因此全局上限就是进程级上限。
 * @param {number} agentMaxSockets 连接池容量
 * @param {number} perScanLimit 默认单扫描上限
 * @returns {RequestGate}
 */
export function createRequestGate(agentMaxSockets, perScanLimit) {
  const gate = new RequestGate({
    globalLimit: resolveGlobalLimit(agentMaxSockets),
    perScanLimit,
  });
  logger.debug(`[D354] 请求级信号量：全局上限 ${gate.globalLimit}，单扫描默认 ${gate.defaultPerScanLimit}`);
  return gate;
}

export default RequestGate;
