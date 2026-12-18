// 变更点：
//  P0-1：SSE 命名空间改按「启动时引擎快照」判定（scanEngine ?? engine），deps 移除 engine ——
//        扫描中途切换 UI 引擎不再重建订阅 / 清空事件流 / 指错命名空间。
//  P1-3：手动接管重连 —— onerror 关闭当前连接并指数退避重开（1s/2s/4s/8s/8s，上限 5 次）；
//        onopen 标记重连成功并「拉报告对账」（断线期间可能错过终态事件，按报告终态补写）；
//        超限置 status=error 并追加一条 scan_error 事件提示（仅当仍处于 running 时）。
//  P1-4：改用选择器订阅（仅订阅稳定 action 引用，不订阅 engine/status 等变化值），
//        避免 ScanPage 随每个 SSE 事件整树重渲染。
//  P1-5：sqlmap 完成态异步拉报告前捕获 scanId 快照，写入前校验仍处于同一会话，
//        避免旧扫描报告污染新会话（store.scanId 为空时视为无会话、放行，兼容测试直呼 Hook）。
//  P2-SSE：断线重连续传 —— 记录服务端事件 seq 游标，重开连接时带 lastEventId 参数，
//        服务端按环形回放缓冲补发断线窗口内错过的事件（消除进度/时间线空洞）；
//        「扫描不存在或已结束」型 scan_error 先拉报告对账再定状态（已完成扫描不再被误标 error）。

import { useEffect } from 'react';
import { useScanStore } from '../store/scanStore';
import { apiClient, getApiBase, getApiToken } from '../shared/apiClient';
import type { ScanEvent, SqlmapReportData, MethodType, ReportModel, ScanStatus } from '../shared/types';
import { ErrorCode } from '../shared/types';
import { wrapSqlmapReport } from './useScan';
import i18n from '../i18n';

// P1-3：重连退避上限（连续失败次数；每次成功连接后归零）
const MAX_RETRIES = 5;

// [P0-FIX 2026-10-06] 判定「这次连接算不算成功」的稳定期阈值（毫秒）。
//
// 原实现在 onopen 里**无条件** `retryCount = 0`。这在「先断线、后恢复」时是对的，
// 但服务端「接受连接后立刻断开」时会失效 —— 会话已回收、后端不再持有该扫描时
// `/scan/:id/events` 很可能就是这个形态。此时每次尝试都是
// onopen（归零）→ onerror（retryCount=1）⇒ **永远达不到 MAX_RETRIES**：
//
//     实测状态机（现状逻辑，观察 60 次尝试）：仍在重连，从不终止
//     ⇒ 无限重连、UI 永久停在 running、**没有任何报错**
//
// 而这恰恰是最需要报错的那种故障。
//
// 修法：连接**稳定存活 STABLE_MS 后**才把计数归零。短暂抖动（< 阈值）
// 不清零，退避照常累加 ⇒ 第 6 次必定置 error 并提示用户。
// 阈值取 3s：既跨得过一次网络抖动（典型 < 1s），又短到不会让真正的长连接
// 被误判为失败（扫描进度事件持续流入，不存在 3s 静默）。
const STABLE_OPEN_MS = 3000;

// [D402] 终态会话：扫描已结束（completed / stopped / error）。
// 回到扫描页时若仍按 scanId 重开 SSE，服务端对已回收的会话回推 scan_error(2001「扫描不存在或已结束」)，
// 这条噪音被当成真实错误追加进事件流 —— 真机实测：已完成扫描冒出「错误 2 个」，
// 总耗时从 11.2s 被拉到 5m57s（耗时按首末事件时间戳算，噪音事件把末戳推到重连时刻）。
const TERMINAL_STATUS: ScanStatus[] = ['completed', 'stopped', 'error'];

function isTerminalStatus(status: ScanStatus | string | null | undefined): boolean {
  return TERMINAL_STATUS.includes(status as ScanStatus);
}

// 「扫描不存在或已结束」型错误：优先用后端 code（SCAN_NOT_FOUND=2001），兼容旧后端回退字符串匹配。
function isScanNotFound(data: ScanEvent): boolean {
  const payload = data.payload as { message?: string; code?: number } | undefined;
  if (!payload) return false;
  return payload.code === ErrorCode.SCAN_NOT_FOUND || (!payload.code && /不存在|已结束/.test(payload.message ?? ''));
}

// 终态会话收到的「扫描不存在或已结束」是订阅噪音而非扫描错误，不入事件流。
function isTerminalNoise(data: ScanEvent): boolean {
  return data.type === 'scan_error' && isScanNotFound(data) && isTerminalStatus(useScanStore.getState().status);
}

// [D318] 终态报告处理提升到模块顶层：此前 builtin/sqlmap 两条异步闭包内联在 onmessage 中，
// 其 token 被逐层计入外层函数（complexity-guard 按范围统计嵌套闭包），
// 使 useEvents/useEffect/open/onmessage 四层同时超基线（8 项违规）。
// 提升后 onmessage 只负责分发，报告拉取/会话闸门/落库各自成函数。
type ReportActions = Pick<
  ReturnType<typeof useScanStore.getState>,
  'setReport' | 'saveScanToHistory'
>;

// 会话闸门：store.scanId 为空（无会话/测试直呼）视为放行；非空且不等于本次 scanId
// （已启动新扫描）则丢弃旧扫描的迟到写入，避免旧报告污染新会话。
function isCurrentScan(scanId: string): boolean {
  const cur = useScanStore.getState().scanId;
  return !cur || cur === scanId;
}

// builtin 终态：[D318] SSE 事件已瘦身（不再携带报告本体），报告本体经 REST 拉取，
// 与 P1-3 重连对账同一端点、同一数据源；拉取失败不阻塞收尾（状态已由事件置 completed）。
async function fetchAndStoreBuiltinReport(scanId: string, { setReport, saveScanToHistory }: ReportActions): Promise<void> {
  try {
    const report = await apiClient.get<ReportModel>(`/scan/${scanId}/report`);
    if (!isCurrentScan(scanId)) return;
    setReport(report);
    // 扫描完成：持久化完整报告快照到本地历史库（支持离线回溯）
    saveScanToHistory(report);
  } catch {
    // 报告拉取失败：不阻塞收尾，前端仍保有实时事件流视图
  }
}

// sqlmap 终态：拉取最终报告（日志 + 命中漏洞）包装落库，使高级模式可回溯/可导出。
// sqlmap 报告不含目标信息，从 scan_started 事件载荷里取目标 URL/方法。
async function fetchAndStoreSqlmapReport(scanId: string, { setReport, saveScanToHistory }: ReportActions): Promise<void> {
  try {
    const raw = await apiClient.get<Partial<SqlmapReportData>>(`/sqlmap/${scanId}/report`);
    const started = useScanStore.getState().events.find((e) => e.type === 'scan_started');
    const t = (started?.payload as { target?: { url?: string; method?: MethodType } } | undefined)?.target;
    const wrapped = wrapSqlmapReport(scanId, raw, { targetUrl: t?.url, method: t?.method });
    if (!isCurrentScan(scanId)) return;
    setReport(wrapped);
    saveScanToHistory(wrapped);
  } catch {
    // 报告拉取失败：不阻塞收尾，前端仍保有实时日志视图
  }
}

// 订阅会话依赖的 store 稳定 action 引用（zustand create() 创建一次后引用恒定）。
// 集中成一个对象传入顶层 subscribeScanEvents：避免 Hook 主体为取闭包而内联整个会话状态机。
interface EventsActions {
  addEvent: ReturnType<typeof useScanStore.getState>['addEvent'];
  setStatus: ReturnType<typeof useScanStore.getState>['setStatus'];
  setReport: ReturnType<typeof useScanStore.getState>['setReport'];
  clearEvents: ReturnType<typeof useScanStore.getState>['clearEvents'];
  setWafSuggestion: ReturnType<typeof useScanStore.getState>['setWafSuggestion'];
  clearWafSuggestion: ReturnType<typeof useScanStore.getState>['clearWafSuggestion'];
  saveScanToHistory: ReturnType<typeof useScanStore.getState>['saveScanToHistory'];
}

// SSE 订阅 Hook：订阅指定扫描的实时进度事件并写入 store
export function useEvents(scanId: string | null) {
  // P1-4：仅订阅稳定 action 引用（zustand create() 创建一次后引用恒定，选择器不触发重渲染）
  const addEvent = useScanStore((s) => s.addEvent);
  const setStatus = useScanStore((s) => s.setStatus);
  const setReport = useScanStore((s) => s.setReport);
  const clearEvents = useScanStore((s) => s.clearEvents);
  const setWafSuggestion = useScanStore((s) => s.setWafSuggestion);
  const clearWafSuggestion = useScanStore((s) => s.clearWafSuggestion);
  const saveScanToHistory = useScanStore((s) => s.saveScanToHistory);

  // [D318] 会话状态机整体移到顶层 subscribeScanEvents：
  // complexity-guard 按「有效行数+圈复杂度」特征把匿名函数认回基线（非行号），
  // 内联巨型 effect 会让 reconcile/open/onmessage 被外层吞并、无法认领基线 → 误报超硬上限。
  // Hook 主体只负责取 action 引用 + 挂载/卸载，会话逻辑独立成可测函数。
  useEffect(() => {
    if (!scanId) return;
    return subscribeScanEvents(scanId, {
      addEvent, setStatus, setReport, clearEvents,
      setWafSuggestion, clearWafSuggestion, saveScanToHistory,
    });
  }, [scanId, addEvent, setStatus, setReport, clearEvents, saveScanToHistory, setWafSuggestion, clearWafSuggestion]);
}

// 建立 SSE 订阅会话（独立于 React 生命周期，便于单测与复杂度拆分）。
// 返回清理函数：关闭连接、清退避/稳定定时器。
function subscribeScanEvents(scanId: string, actions: EventsActions): () => void {
  const { addEvent, setStatus, setReport, clearEvents, setWafSuggestion, clearWafSuggestion, saveScanToHistory } = actions;
  {
    // [P0-FIX] 同会话重挂载（扫描进行中切走页面再返回，路由懒加载卸载→重挂载）不清空进度：
    // 原实现无条件 clearEvents() + clearWafSuggestion()，返回后进度条归零、已测点数丢失，
    // 且重连从 lastSeq=0 重放造成时间线重复行。仅当「新会话 / 无事件 / 事件属于其它会话」才清空
    // （events[0].scanId 归属判断覆盖「store.scanId 已切新值但事件流仍是旧扫描」的时序）。
    const cur0 = useScanStore.getState();
    const sameSession =
      cur0.scanId === scanId &&
      cur0.events.length > 0 &&
      cur0.events[0].scanId === scanId;
    if (!sameSession) {
      clearEvents();
      clearWafSuggestion(); // 新扫描开始，清空上一次 WAF 建议
    }
    // [D402] 同会话且已终态：不再重开 SSE（服务端只会回推「扫描不存在或已结束」噪音）
    if (sameSession && isTerminalStatus(cur0.status)) return () => undefined;

    // P0-1：命名空间按「启动时引擎快照」判定。
    // scanEngine 由 startSession 原子写入（与 scanId 同时变化，故无需进 deps，效果内
    // 经 getState() 读取即可拿到订阅时刻的快照）；scanEngine 为 null（测试直呼/旧路径）
    // 时回退当前 UI 选择 engine。
    const st0 = useScanStore.getState();
    const nsEngine = st0.scanEngine ?? st0.engine;
    const ns = nsEngine === 'sqlmap' ? 'sqlmap' : 'scan';
    // 与 apiClient 同源取 token（运行期注入优先，其次 env / localStorage）：
    // 旧实现在这里手抄了一份「env → localStorage」，漏掉运行期 runtimeToken ——
    // localStorage 不可用时 SSE 不带 token 被 401，而普通请求正常。
    const token = getApiToken();

    let disposed = false;
    let es: EventSource | null = null;
    let backoffTimer: number | null = null;
    let stableTimer: number | null = null;
    let retryCount = 0;
    let firstOpen = true;
    // P2-SSE：已收到的最大事件序号（跨重连保留），0 表示从头订阅
    // [P0-FIX] 同会话重挂载时从 store 已有事件恢复游标，避免服务端整段回放重复入列
    let lastSeq = sameSession
      ? cur0.events.reduce((m, e) => (typeof e.seq === 'number' && e.seq > m ? e.seq : m), 0)
      : 0;

    // P1-3：重连成功后拉报告对账 —— 断线期间可能错过终态事件（scan_completed 等），
    // 若报告已终态（builtin: finishedAt 非空；sqlmap: status !== running）则补写终态，
    // 避免 UI 永久停在「扫描中」。
    // M10：并发闸门 —— 快速连断连时可能同时触发多次 reconcile，避免同一 scanId 双写终态
    let reconciling = false;
    const reconcile = async () => {
      if (reconciling) return;
      reconciling = true;
      try {
        const st = useScanStore.getState();
        if (st.scanId && st.scanId !== scanId) return; // 会话已切换，丢弃
        const engine = st.scanEngine ?? st.engine;
        if (engine === 'sqlmap') {
          const raw = await apiClient.get<Partial<SqlmapReportData>>(`/sqlmap/${scanId}/report`);
          const status = raw?.status;
          if (status && status !== 'running') {
            const started = useScanStore.getState().events.find((e) => e.type === 'scan_started');
            const t = (started?.payload as { target?: { url?: string; method?: MethodType } } | undefined)?.target;
            const wrapped = wrapSqlmapReport(scanId, raw, { targetUrl: t?.url, method: t?.method });
            const cur = useScanStore.getState();
            if (cur.scanId && cur.scanId !== scanId) return;
            if (cur.status === 'running') {
              setReport(wrapped);
              saveScanToHistory(wrapped);
              setStatus(
                status === 'error' ? 'error' : status === 'stopped' || status === 'killed' ? 'stopped' : 'completed'
              );
            }
          }
        } else {
          const r = await apiClient.get<ReportModel>(`/scan/${scanId}/report`);
          const cur = useScanStore.getState();
          if (cur.scanId && cur.scanId !== scanId) return;
          if (r?.finishedAt && cur.status === 'running') {
            setReport(r);
            saveScanToHistory(r);
            setStatus('completed');
          }
        }
      } catch {
        // 报告拉取失败（会话已回收 / 后端未就绪）：静默，由重连超限逻辑兜底
      } finally {
        reconciling = false;
      }
    };

    // [D318] 消息处理提升为具名函数（subscribeScanEvents 作用域）：
    // 不再内联在 open 里，避免 open 把 onmessage 的分支全吞进自身复杂度。
    function handleMessage(current: EventSource, ev: MessageEvent) {
      let data: ScanEvent;
      try {
        data = JSON.parse(ev.data) as ScanEvent;
      } catch {
        return; // 坏载荷跳过，不中断连接
      }
      // P2-SSE：推进重连游标（服务端为每条事件附带单调递增 seq）
      if (typeof (data as { seq?: number }).seq === 'number' && Number.isFinite((data as { seq?: number }).seq)) {
        lastSeq = Math.max(lastSeq, (data as { seq?: number }).seq as number);
      }
      if (!isTerminalNoise(data)) addEvent(data);

      // WAF 指纹识别结果（识别到 WAF 时）：写入 store 供扫描页展示推荐组合（仅推荐，不自动套用）
      if (data.type === 'waf_detected' && data.payload) {
        setWafSuggestion(data.payload);
      }

      if (data.type === 'scan_completed') {
        setStatus('completed');
        // [D318] 报告拉取/落库已提升到顶层 fetchAndStore*Report（会话闸门同款）；
        // 拉取失败不阻塞收尾（状态已置 completed），重连对账/历史详情仍可补。
        if (nsEngine === 'builtin') {
          void fetchAndStoreBuiltinReport(scanId, { setReport, saveScanToHistory });
        } else if (nsEngine === 'sqlmap') {
          void fetchAndStoreSqlmapReport(scanId, { setReport, saveScanToHistory });
        }
        current.close();
      } else if (data.type === 'scan_stopped') {
        setStatus('stopped');
        current.close();
      } else if (data.type === 'scan_paused') {
        // [P0-FIX] 扫描暂停：更新状态但不关闭 SSE（等待恢复）
        setStatus('paused');
      } else if (data.type === 'scan_resumed') {
        setStatus('running');
      } else if (data.type === 'scan_error') {
        handleScanError(current, data);
      }
    }

    // scan_error：P2-SSE（M9）命名空间被回收（终态 TTL 后 dispose）时后端推「扫描不存在或已结束」，
    // 已完成的扫描不应显示为错误态 —— 先拉报告对账，仅当报告不可得且仍处 running 时才置 error。
    // 优先用后端携带的 code 判断（SCAN_NOT_FOUND=2001），兼容旧后端无 code 时回退字符串匹配。
    function handleScanError(current: EventSource, data: ScanEvent) {
      const isNotFound = isScanNotFound(data);
      if (isNotFound) {
        void reconcile().then(() => {
          const cur = useScanStore.getState();
          if (cur.scanId && cur.scanId !== scanId) return;
          if (cur.status === 'running') setStatus('error');
        });
      } else {
        setStatus('error');
      }
      current.close();
    }

    const open = () => {
      if (disposed) return;
      // P2-SSE：每次（重）开连接按当前游标构建 URL ——
      // token 走 query（EventSource 无法设自定义头），lastEventId 供服务端回放断线窗口内错过的事件
      const qs: string[] = [];
      if (token) qs.push(`token=${encodeURIComponent(token)}`);
      // [D383] 首次订阅也必须带 lastEventId（0 = 从头回放）：POST /scan/start 返回与
      // EventSource 握手之间存在竞态，无注入点/秒级完成的扫描会在订阅建立前就 emit
      // scan_completed——旧实现 lastSeq=0 时省略该参数，服务端按「无游标」不回放，
      // 前端永远停在 running，下个目标被「运行中守卫」锁死（真机复现：扫 8090 首页后
      // 按钮卡在「停止扫描」、输入框禁用）。带 0 后服务端按 seq>0 回放全部缓冲，
      // 含终态则回放完直接收尾；重连沿用推进后的 lastSeq 不重复。
      qs.push(`lastEventId=${lastSeq}`);
      // [P2-FIX] 实例引用保护：onerror/onopen 回调按 current 判定归属，
      // 浏览器对已关闭实例补发的迟到 error 不会误关/误处理当前连接（防双连接/重复计数）。
      // [桌面版断链修复] 必须走 getApiBase()：桌面 sidecar 端口不固定（4567 被占则随机），
      // 运行期值只存在于 getApiBase() 里，拼编译期常量会让进度流永远连不上。
      const current = new EventSource(`${getApiBase()}/${ns}/${scanId}/events${qs.length ? `?${qs.join('&')}` : ''}`);
      es = current;

      current.onopen = () => {
        if (es !== current) return; // 已被替换/关闭
        // [P0-FIX 2026-10-06] 不在这里无条件归零 —— 等连接稳定存活 STABLE_OPEN_MS
        // 再归零（见文件头说明）。若这次连接随即断开，稳定定时器会被 onerror 清掉，
        // retryCount 照常累加，于是「连上又断」的形态也能在第 6 次终止。
        if (stableTimer !== null) {
          window.clearTimeout(stableTimer);
          stableTimer = null;
        }
        stableTimer = window.setTimeout(() => {
          stableTimer = null;
          if (es === current) retryCount = 0; // 稳定连接确实成立
        }, STABLE_OPEN_MS);
        if (!firstOpen) {
          // 非首次打开 = 重连成功：对账，可能补回断线期间错过的终态
          void reconcile();
        }
        firstOpen = false;
      };

      current.onmessage = (ev) => handleMessage(current, ev);

      current.onerror = () => handleError(current);
    };

    // P1-3：手动接管重连（浏览器默认自动重连无次数上限、无退避控制）。
    // 收到错误即关闭当前连接（阻止浏览器内置重连），指数退避后重开；
    // 连续失败超过 MAX_RETRIES 次 → 置 status=error 并追加提示事件。
    function handleError(current: EventSource) {
      if (es !== current) return; // 旧实例的迟到回调（当前连接已被替换/关闭），忽略
      es?.close();
      es = null;
      // [P0-FIX] 这次连接没能稳定存活 ⇒ 取消待归零的定时器，让 retryCount 继续累加
      if (stableTimer !== null) {
        window.clearTimeout(stableTimer);
        stableTimer = null;
      }
      retryCount += 1;
      if (retryCount > MAX_RETRIES) {
        const cur = useScanStore.getState();
        if (cur.scanId && cur.scanId !== scanId) return; // 会话已切换，不再兜底
        if (cur.status === 'running') {
          setStatus('error');
          addEvent({
            type: 'scan_error',
            scanId,
            ts: new Date().toISOString(),
            payload: {
              message: i18n.t('common.sseReconnectFailed', { max: MAX_RETRIES }),
            },
          } as ScanEvent);
        }
        return;
      }
      const delay = Math.min(1000 * 2 ** (retryCount - 1), 8000); // 1s/2s/4s/8s/8s
      backoffTimer = window.setTimeout(open, delay);
    }

    open();

    return () => {
      disposed = true;
      es?.close();
      if (backoffTimer !== null) {
        window.clearTimeout(backoffTimer);
        backoffTimer = null;
      }
      // [P0-FIX] 同理清理稳定期定时器：组件卸载后它再触发就成了一次无主写入
      if (stableTimer !== null) {
        window.clearTimeout(stableTimer);
        stableTimer = null;
      }
    };
  }
}
