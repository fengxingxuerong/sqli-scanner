// ============================================================================
// scanWorkerMain.js —— [D356-2] 扫描执行 Worker（独立子进程）
//
// 只做一件事：在本进程里持有一个 ScanManager，按父进程的 RPC 启动/停止/暂停/取报告，
// 把引擎事件原样转回父进程。父进程（scanWorkerManager.js）负责对外 API 契约。
//
// 隔离边界：
//   · 引擎、目标响应解析、报告对象都在这个进程里；API 进程只拿快照。
//   · 这个进程被 kill 时 API 不受影响；父进程据 exit 事件把任务收尾为 error（不永久 running）。
//   · 一次扫描一个进程（孤儿/串台/内存互相污染都不存在），代价是每扫描一次进程启动开销。
//
// 协议（父 → 子）：{t:'start'|'report'|'status'|'stop'|'pause'|'resume'|'shutdown', reqId?, ...}
// 协议（子 → 父）：{t:'started'|'event'|'status'|'report'|'result'|'error'|'ready', ...}
// ============================================================================
import { ScanManager, publicTarget } from '../ScanManager.js';
import * as eventBus from '../../core/eventBus.js';
import { logger } from '../../core/logger.js';

const manager = new ScanManager();
let wiredScanId = null;

/**
 * 向父进程发消息；父进程已断开时静默丢弃（进程正在退出）。
 * @param {object} msg
 * @returns {void}
 */
function send(msg) {
  if (!process.connected) return;
  try {
    process.send?.(msg);
  } catch {
    /* 父进程已退出 */
  }
}

/**
 * 推送当前扫描的轻量状态（KB 级；父进程的 status() 镜像用它，避免每次轮询走 RPC）。
 * @param {string} scanId
 * @returns {void}
 */
function pushStatus(scanId) {
  const st = manager.status(scanId);
  if (st) send({ t: 'status', scanId, st });
}

/**
 * 把引擎事件转回父进程，并在每个事件后跟一条状态快照。
 * @param {string} scanId
 * @returns {void}
 */
function wireEvents(scanId) {
  if (wiredScanId) return;
  wiredScanId = scanId;
  eventBus.create(scanId).on('event', (evt) => {
    send({ t: 'event', scanId, type: evt.type, payload: evt.payload });
    pushStatus(scanId);
  });
}

/**
 * 启动扫描：先回 started（父进程据此建镜像），再补发 scan_started（引擎在 start 内部
 * 已经发过一次，但那时本进程还没挂上转发器）。
 * @param {{reqId:number, input:object, scanId?:string}} msg
 * @returns {Promise<void>}
 */
async function handleStart(msg) {
  const scanId = await manager.start(msg.input, { scanId: msg.scanId });
  send({ t: 'started', reqId: msg.reqId, scanId, pid: process.pid });
  wireEvents(scanId);
  const s = manager.scans.get(scanId);
  send({ t: 'event', scanId, type: 'scan_started', payload: { scanId, target: publicTarget(s?.target) } });
  pushStatus(scanId);
}

/**
 * 处理一条父进程 RPC。
 * @param {any} msg
 * @returns {Promise<void>}
 */
async function handle(msg) {
  if (!msg || typeof msg.t !== 'string') return;
  if (msg.t === 'start') return handleStart(msg);
  if (msg.t === 'report') {
    const report = manager.getReport(msg.scanId, msg.opts || {});
    if (!report) return send({ t: 'error', reqId: msg.reqId, code: 'SCAN_NOT_FOUND', message: '扫描不存在或上下文已回收' });
    return send({ t: 'report', reqId: msg.reqId, report });
  }
  if (msg.t === 'status') return send({ t: 'status:reply', reqId: msg.reqId, st: manager.status(msg.scanId) });
  if (msg.t === 'stop' || msg.t === 'pause' || msg.t === 'resume') {
    return send({ t: 'result', reqId: msg.reqId, value: manager[msg.t](msg.scanId) });
  }
  if (msg.t === 'shutdown') {
    send({ t: 'bye' });
    return process.exit(0);
  }
}

process.on('message', (msg) => {
  const m = /** @type {any} */ (msg);
  handle(m).catch((e) => {
    send({ t: 'error', reqId: m && m.reqId, code: e?.code || 'UNKNOWN', message: String(e?.message || e) });
  });
});

// 父进程死了就退出，别留下一个还在向目标发包的孤儿扫描进程。
process.on('disconnect', () => process.exit(0));
process.on('uncaughtException', (e) => {
  logger.error(`扫描 Worker 未捕获异常：${e?.stack || e}`);
  process.exit(1);
});

send({ t: 'ready', pid: process.pid });
