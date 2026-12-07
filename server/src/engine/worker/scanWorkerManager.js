// ============================================================================
// scanWorkerManager.js —— [D356-2] 扫描 Worker 的父进程代理
//
// 对外尽量保持 ScanManager 的门面：start / status / getReport / exportReport / stop /
// pause / resume + scans Map。差别只有两点（调用方必须 await）：
//   · getReport / exportReport / stop / pause / resume 变成 Promise；
//   · 报告不在本进程内存里，按需向 Worker 取（终态取一次即缓存，之后直接用缓存）。
//
// 为什么一次扫描一个子进程：
//   · 崩溃隔离：一个扫描把引擎搞挂（OOM/段错误/死循环被 kill）不会带走 API；
//   · 状态隔离：scanId/上下文/HTTP 会话天然不串台；
//   · 代价是每扫描一次进程启动（实测 ~100ms 量级），相对扫描本身可忽略。
// 崩溃语义：子进程非正常退出且任务未终态 → 发 scan_error（code 9001）→ scanGovernance
// 收尾 job（error）+ 释放并发槽 ⇒ **不会永久 running**（验收第 2 条）。
//
// 边界（本子项明确不做）：
//   · 不继承扫描进程的 Cookie/会话：getScanClient 不在代理上暴露，按 scanId 利用会退回
//     全局 HttpClient（body 显式传 headers 可绕过）；D356-4 再谈会话桥。
//   · 不做多 Worker 调度/租约：这里一任务一进程，重复执行的防护属 D356-4。
// ============================================================================
import { fork } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import * as eventBus from '../../core/eventBus.js';
import { logger } from '../../core/logger.js';
import { AppError, ErrorCode } from '../../core/errors.js';
import { ReportGenerator } from '../../services/ReportGenerator.js';
import { releaseScanScope } from '../../core/scopeGuard.js';
import { renderReportExport } from '../reportExport.js';

const WORKER_PATH = fileURLToPath(new URL('./scanWorkerMain.js', import.meta.url));
const TERMINAL_TYPES = { scan_completed: 'completed', scan_error: 'error', scan_stopped: 'stopped' };
const RPC_TIMEOUT_MS = 20000;
const START_TIMEOUT_MS = 60000;
const REPORT_TIMEOUT_MS = 60000;

/**
 * 子进程环境：去掉 API 凭据（引擎不需要，且这个进程不监听任何端口）。
 * @returns {NodeJS.ProcessEnv}
 */
function childEnv() {
  /** @type {NodeJS.ProcessEnv} */
  const env = { ...process.env, SQLI_SCAN_WORKER: '0' };
  delete env.SCAN_API_TOKEN;
  delete env.SCAN_API_TOKEN_FILE;
  return env;
}

/**
 * 把 Worker 返回的错误码字符串映射回本仓 ErrorCode。
 * @param {unknown} code
 * @returns {number}
 */
function errorCodeOf(code) {
  const n = Number(code);
  if (Number.isInteger(n)) return n;
  return ErrorCode[String(code)] ?? ErrorCode.UNKNOWN;
}

/**
 * 目标元信息（父进程侧镜像用；不做二次校验，入参已过路由的 sanitizeStart）。
 * @param {any} input
 * @returns {object}
 */
function targetOf(input) {
  return {
    url: input?.url || null,
    baseUrl: input?.url || null,
    method: input?.method || 'GET',
    config: input?.config || {},
  };
}

export class ScanWorkerManager {
  /**
   * @param {{workerPath?: string, rpcTimeoutMs?: number, retireTtlMs?: number, maxScans?: number}} [opts]
   */
  constructor({ workerPath = WORKER_PATH, rpcTimeoutMs = RPC_TIMEOUT_MS, retireTtlMs, maxScans = 100 } = {}) {
    this.scans = new Map();
    this.reportGen = new ReportGenerator();
    this.workerPath = workerPath;
    this.rpcTimeoutMs = rpcTimeoutMs;
    const ttl = Number(retireTtlMs ?? process.env.SCAN_RETIRE_TTL_MS);
    this.retireTtlMs = Number.isFinite(ttl) && ttl > 0 ? Math.round(ttl) : 30000;
    this.maxScans = maxScans;
    this._workers = new Map(); // scanId -> record
  }

  /**
   * 启动扫描：spawn 一个 Worker 进程，等它把 scanId 回过来。
   * [D356-4] 可选外部 scanId（REST 路由 claim 账本后传入）；不传则由 Worker 生成。
   * @param {object} input 已 sanitize 的启动入参
   * @param {{scanId?: string}} [opts]
   * @returns {Promise<string>}
   */
  async start(input, opts = {}) {
    if (opts.scanId && this.scans.has(opts.scanId)) {
      throw new AppError(ErrorCode.SCAN_ID_INVALID, `scanId 已存在：${opts.scanId}`);
    }
    const rec = this._spawn();
    // 镜像要等 started 回来才知道 scanId（不传外部 id 时由 Worker 生成），而 Worker
    // 紧跟 started 就发 scan_started + status —— 两条消息谁先被处理不保证。启动窗口内
    // 先缓冲、镜像建好后按序回放，否则 scan_started 会被 _onEvent 当「无镜像」永久丢弃
    //（SSE 回放也补不回来，事件压根没进 eventBus）。
    rec.starting = true;
    try {
      await rec.ready;
      const res = await this._request(rec, 'start', { input, scanId: opts.scanId }, START_TIMEOUT_MS);
      const scanId = res.scanId;
      rec.scanId = scanId;
      this._workers.set(scanId, rec);
      this.scans.set(scanId, this._newMirror(scanId, input));
      this._evictIfOverLimit();
      this._replayEarly(rec);
      // 极端竞态：子进程在 started 之后、镜像建好之前就退出 —— 补一次崩溃收尾，别留 running。
      if (rec.exitInfo) this._onExit(rec, rec.exitInfo.code, rec.exitInfo.signal);
      return scanId;
    } catch (e) {
      rec.starting = false;
      rec.early = [];
      this._kill(rec);
      throw e instanceof AppError ? e : new AppError(ErrorCode.UNKNOWN, `扫描 Worker 启动失败：${e?.message || e}`);
    }
  }

  /**
   * 轻量运行态（同步，读 Worker 主动推送的镜像）。
   * @param {string} scanId
   * @returns {object|null}
   */
  status(scanId) {
    const s = this.scans.get(scanId);
    return s ? { ...s.statusData, status: s.status } : null;
  }

  /**
   * 取报告快照（终态缓存；运行中走 RPC）。
   * @param {string} scanId
   * @param {{mutable?: boolean}} [opts]
   * @returns {Promise<object|null>}
   */
  async getReport(scanId, opts = {}) {
    const s = this.scans.get(scanId);
    if (!s) return null;
    if (s.reportFinal) return s.reportFinal;
    if (s.reportPromise) return s.reportPromise;
    const rec = this._workers.get(scanId);
    if (!rec) return s.report || null;
    try {
      const res = await this._request(rec, 'report', { scanId, opts }, REPORT_TIMEOUT_MS);
      return res.report;
    } catch {
      return null;
    }
  }

  /**
   * 导出报告（渲染在父进程做，与 Worker 共用 reportExport.js）。
   * @param {string} scanId
   * @param {string} [format]
   * @param {object} [reportArg]
   * @param {{redactPasswords?: boolean, noTruncate?: boolean}} [opts]
   * @returns {Promise<string|null>}
   */
  async exportReport(scanId, format = 'json', reportArg = undefined, opts = {}) {
    const report = reportArg !== undefined ? reportArg : await this.getReport(scanId);
    if (!report) return null;
    const s = this.scans.get(scanId);
    return renderReportExport(report, format, this.reportGen, Boolean(s && s.redactPasswords), opts);
  }

  /** @param {string} scanId @returns {Promise<boolean>} */
  async stop(scanId) { return this._control(scanId, 'stop'); }

  /** @param {string} scanId @returns {Promise<boolean>} */
  async pause(scanId) { return this._control(scanId, 'pause'); }

  /** @param {string} scanId @returns {Promise<boolean>} */
  async resume(scanId) { return this._control(scanId, 'resume'); }

  /**
   * 停掉所有 Worker（服务关闭/测试收尾用）。
   * @returns {void}
   */
  close() {
    for (const rec of this._workers.values()) this._kill(rec);
    this._workers.clear();
  }

  /**
   * @param {string} scanId
   * @param {string} op
   * @returns {Promise<boolean>}
   */
  async _control(scanId, op) {
    const rec = this._workers.get(scanId);
    if (!rec) return false;
    try {
      const res = await this._request(rec, op, { scanId }, this.rpcTimeoutMs);
      return res.value === true;
    } catch {
      return false;
    }
  }

  /**
   * @param {string} scanId
   * @param {object} input
   * @returns {object}
   */
  _newMirror(scanId, input) {
    return {
      scanId,
      target: targetOf(input),
      report: null,
      reportFinal: null,
      reportPromise: null,
      status: 'running',
      paused: false,
      createdAt: Date.now(),
      redactPasswords: Boolean(input && input.redactPasswords),
      statusData: {
        scanId, status: 'running', paused: false, retired: false,
        startedAt: null, finishedAt: null, points: 0, vulns: 0, dbms: null, elapsedMs: 0,
      },
    };
  }

  /**
   * spawn 一个 Worker 并挂上消息/退出处理。
   * @returns {any}
   */
  _spawn() {
    const child = fork(this.workerPath, [], {
      serialization: 'advanced',
      stdio: ['ignore', 'pipe', 'pipe', 'ipc'],
      env: childEnv(),
    });
    const rec = { child, pid: null, scanId: null, seq: 0, pending: new Map(), terminal: false, closed: false, starting: false, early: [] };
    rec.ready = new Promise((resolve, reject) => {
      rec.readyResolve = resolve;
      rec.readyReject = reject;
    });
    child.on('message', (msg) => this._onMessage(rec, msg));
    child.on('exit', (code, signal) => this._onExit(rec, code, signal));
    child.on('error', (e) => {
      rec.readyReject?.(new AppError(ErrorCode.UNKNOWN, `扫描 Worker 进程错误：${e.message}`));
    });
    child.stderr?.on('data', (d) => logger.warn(`扫描 Worker[${rec.pid || '?'}]：${String(d).trim()}`));
    return rec;
  }

  /**
   * @param {any} rec
   * @param {any} msg
   * @returns {void}
   */
  _onMessage(rec, msg) {
    if (!msg || typeof msg.t !== 'string') return;
    if (msg.t === 'ready') {
      rec.pid = msg.pid;
      rec.readyResolve?.();
      return;
    }
    if (msg.t === 'event') return this._onEvent(rec, msg);
    if (msg.t === 'status') return this._applyStatus(rec, msg.scanId, msg.st);
    if (msg.t === 'started') return this._resolve(rec, msg);
    if (msg.t === 'report' || msg.t === 'result' || msg.t === 'status:reply') return this._resolve(rec, msg);
    if (msg.t === 'error') {
      const p = rec.pending.get(msg.reqId);
      if (!p) return;
      rec.pending.delete(msg.reqId);
      clearTimeout(p.timer);
      p.reject(new AppError(errorCodeOf(msg.code), msg.message || '扫描 Worker 返回错误'));
      return;
    }
    if (msg.t === 'bye') rec.closed = true;
  }

  /** @param {any} rec @param {any} msg @returns {void} */
  _resolve(rec, msg) {
    const p = rec.pending.get(msg.reqId);
    if (!p) return;
    rec.pending.delete(msg.reqId);
    clearTimeout(p.timer);
    p.resolve(msg);
  }

  /**
   * 引擎事件 → eventBus（SSE/治理/台账都靠它，与进程内模式完全同一条总线）。
   * @param {any} rec
   * @param {any} msg
   * @returns {void}
   */
  _onEvent(rec, msg) {
    const { scanId, type, payload } = msg;
    const s = this.scans.get(scanId);
    if (!s) {
      // 启动窗口内镜像还没建：缓冲待回放（见 start）。窗口外无镜像 = 已回收，照旧丢弃，
      // 不让迟到事件在 rec 上无限堆积。
      if (rec.starting) rec.early.push({ t: 'event', msg });
      return;
    }
    const mapped = TERMINAL_TYPES[type];
    if (mapped) {
      s.status = mapped;
      rec.terminal = true;
      // 先发起报告快照（治理的 persistScan 马上会来取，复用同一个 Promise，避免 10MB 取两遍）
      s.reportPromise = this._absorbReport(rec, scanId);
    }
    eventBus.create(scanId);
    eventBus.emit(scanId, type, payload);
  }

  /**
   * 镜像建好后回放启动窗口内缓冲的事件/status（原序），并关闭缓冲窗口。
   * @param {any} rec
   * @returns {void}
   */
  _replayEarly(rec) {
    const early = rec.early;
    rec.early = [];
    rec.starting = false;
    for (const item of early) {
      if (item.t === 'event') this._onEvent(rec, item.msg);
      else this._applyStatus(rec, item.scanId, item.st);
    }
  }

  /**
   * 终态时取一次报告并缓存；随后回收子进程（报告是纯 JSON，不需要引擎还活着）。
   * @param {any} rec
   * @param {string} scanId
   * @returns {Promise<object|null>}
   */
  async _absorbReport(rec, scanId) {
    try {
      const res = await this._request(rec, 'report', { scanId, opts: {} }, REPORT_TIMEOUT_MS);
      const s = this.scans.get(scanId);
      if (s) { s.reportFinal = res.report; s.report = res.report; s.statusData = { ...s.statusData, status: s.status }; }
      return res.report;
    } catch (e) {
      logger.warn(`扫描 ${scanId} 终态报告快照失败：${e?.message || e}`);
      return null;
    } finally {
      setTimeout(() => this._kill(rec), 1000).unref?.();
      this._retire(scanId);
    }
  }

  /**
   * 终态后按 TTL 回收镜像（与 ScanManager 的 30s 上下文回收同口径；报告已进台账，
   * `/scan/:id/report` 会回落台账）。
   * @param {string} scanId
   * @returns {void}
   */
  _retire(scanId) {
    const s = this.scans.get(scanId);
    if (!s || s._retireTimer) return;
    s._retireTimer = setTimeout(() => this._dispose(scanId), this.retireTtlMs);
    s._retireTimer.unref?.();
  }

  /**
   * @param {string} scanId
   * @returns {void}
   */
  _dispose(scanId) {
    const rec = this._workers.get(scanId);
    if (rec) this._kill(rec);
    this._workers.delete(scanId);
    this.scans.delete(scanId);
    try { releaseScanScope(scanId); } catch { /* 未登记过 */ }
  }

  /**
   * 容量上限：超限时淘汰最旧的**非运行中**扫描（与 ScanManager 同口径，只是把
   * 「清理上下文」换成「杀 Worker + 删镜像」）。
   * @returns {void}
   */
  _evictIfOverLimit() {
    if (this.scans.size <= this.maxScans) return;
    let victim = null;
    let oldest = Infinity;
    for (const [id, s] of this.scans) {
      if (s.status === 'running' || s.status === 'paused') continue;
      const ts = s.createdAt || 0;
      if (ts < oldest) { oldest = ts; victim = id; }
    }
    if (victim) this._dispose(victim);
  }

  /**
   * @param {any} rec
   * @param {string} scanId
   * @param {any} st
   * @returns {void}
   */
  _applyStatus(rec, scanId, st) {
    if (!st) return;
    const s = this.scans.get(scanId);
    if (!s) {
      // 与 _onEvent 同口径：启动窗口内缓冲、回放时与事件保持原有先后。
      if (rec.starting) rec.early.push({ t: 'status', scanId, st });
      return;
    }
    s.paused = Boolean(st.paused);
    if (!['completed', 'error', 'stopped'].includes(s.status)) s.status = st.status || s.status;
    s.statusData = st;
    // /api/scans 只读 s.report 的计数与 target；运行中给一个轻量镜像（稀疏数组只占 length）。
    if (!s.reportFinal) {
      s.report = {
        target: s.target,
        startedAt: st.startedAt,
        finishedAt: st.finishedAt,
        points: new Array(Number(st.points) || 0),
        vulns: new Array(Number(st.vulns) || 0),
        dbms: st.dbms,
        summary: {},
      };
    }
  }

  /**
   * @param {any} rec
   * @param {number|null} code
   * @param {string|null} signal
   * @returns {void}
   */
  _onExit(rec, code, signal) {
    rec.exitInfo = rec.exitInfo || { code, signal };
    for (const [, p] of rec.pending) {
      clearTimeout(p.timer);
      p.reject(new AppError(ErrorCode.UNKNOWN, `扫描 Worker 已退出（code=${code} signal=${signal || '-'}）`));
    }
    rec.pending.clear();
    if (rec.closed || !rec.scanId) return;
    const s = this.scans.get(rec.scanId);
    if (!s) return; // 镜像还没建好：start() 建完后按 rec.exitInfo 补一次收尾
    rec.closed = true;
    if (rec.terminal) return;
    s.status = 'error';
    s.statusData = { ...s.statusData, status: 'error' };
    logger.error(`扫描 Worker 异常退出（scanId=${rec.scanId} pid=${rec.pid} code=${code} signal=${signal || '-'}）`);
    eventBus.emit(rec.scanId, 'scan_error', {
      code: ErrorCode.UNKNOWN,
      message: `扫描 Worker 异常退出（pid=${rec.pid}, code=${code}${signal ? `, signal=${signal}` : ''}）`,
    });
    this._retire(rec.scanId);
  }

  /**
   * @param {any} rec
   * @param {string} op
   * @param {object} payload
   * @param {number} timeoutMs
   * @returns {Promise<any>}
   */
  _request(rec, op, payload, timeoutMs) {
    if (rec.closed) return Promise.reject(new AppError(ErrorCode.UNKNOWN, '扫描 Worker 已退出'));
    const reqId = ++rec.seq;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        rec.pending.delete(reqId);
        reject(new AppError(ErrorCode.UNKNOWN, `扫描 Worker RPC 超时（${op}）`));
      }, timeoutMs);
      timer.unref?.();
      rec.pending.set(reqId, { resolve, reject, timer });
      try {
        rec.child.send({ t: op, reqId, ...payload });
      } catch (e) {
        rec.pending.delete(reqId);
        clearTimeout(timer);
        reject(new AppError(ErrorCode.UNKNOWN, `扫描 Worker 消息发送失败：${e.message}`));
      }
    });
  }

  /**
   * @param {any} rec
   * @returns {void}
   */
  _kill(rec) {
    if (!rec || rec.closed) return;
    rec.closed = true;
    try { rec.child.kill('SIGKILL'); } catch { /* 已退出 */ }
  }
}

