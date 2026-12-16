// ============================================================================
// parentWatchdog.js —— 桌面 sidecar 孤儿进程看门狗
//
// 背景：桌面壳（Tauri）正常退出时会 kill sidecar；但壳崩溃 / 被任务管理器强杀时
// kill 不会执行，sqli-engine.exe 会成为孤儿进程继续监听端口并持有台账。
// 下次启动时壳发现 4567 被占会换随机端口再拉一个新引擎，孤儿一直残留（还可能
// 在旧台账上继续写）。壳在 spawn 时把自身 pid 经 SQLI_PARENT_PID 递下来，
// 引擎侧定时检查父进程是否还活着，父进程消失即触发优雅关闭。
//
// 设计约束：
//   · 未设置 / 非法 SQLI_PARENT_PID ⇒ 完全 no-op（CLI / 服务端 / 测试不受影响）；
//   · 只做「父进程消失 ⇒ 退出」单向判定，不因父进程忙/无响应误杀；
//   · 定时器 unref：不阻止进程在其它路径正常退出。
// ============================================================================
import { logger } from './logger.js';

/** 默认检查间隔（毫秒）；SQLI_PARENT_WATCH_MS 可覆盖（测试用短间隔）。 */
const DEFAULT_WATCH_INTERVAL_MS = 5000;

/**
 * 进程是否存活。pid 非正整数时返回 true（无法判定 ⇒ 不误杀）。
 * @param {unknown} pid
 * @returns {boolean}
 */
export function isProcessAlive(pid) {
  const n = Number(pid);
  if (!Number.isInteger(n) || n <= 0) return true;
  try {
    process.kill(n, 0);
    return true;
  } catch (e) {
    // EPERM = 进程存在但无权限发信号（仍算活着）；ESRCH = 不存在
    return /** @type {any} */ (e)?.code === 'EPERM';
  }
}

/**
 * 启动父进程看门狗。
 * @param {{pid?: string|number, intervalMs?: string|number, onExit?: (pid:number)=>void}} [opts]
 * @returns {() => void} 停止函数（无看门狗时为 no-op）
 */
export function startParentWatchdog(opts = {}) {
  const rawPid = opts.pid ?? process.env.SQLI_PARENT_PID;
  const parentPid = Number(rawPid);
  const onExit = opts.onExit;
  if (!Number.isInteger(parentPid) || parentPid <= 0 || typeof onExit !== 'function') {
    return () => {};
  }
  const rawInterval = Number(opts.intervalMs ?? process.env.SQLI_PARENT_WATCH_MS);
  const every = Number.isFinite(rawInterval) && rawInterval > 0 ? rawInterval : DEFAULT_WATCH_INTERVAL_MS;
  let stopped = false;
  const timer = setInterval(() => {
    if (stopped || isProcessAlive(parentPid)) return;
    stopped = true;
    clearInterval(timer);
    try {
      logger.warn(`父进程 ${parentPid} 已退出，sidecar 自行收尾退出`);
    } catch {
      /* 日志不可用时也必须继续触发退出 */
    }
    onExit(parentPid);
  }, every);
  if (typeof timer.unref === 'function') timer.unref();
  return () => {
    stopped = true;
    clearInterval(timer);
  };
}

export default startParentWatchdog;
