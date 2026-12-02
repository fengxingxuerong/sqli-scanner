// 测试替身：模拟 scanWorkerMain 的协议（不跑真引擎），用于验证父进程代理的状态机。
// 固定 scanId，便于测试在 start 之前就订阅事件总线。
const SCAN_ID = process.env.FAKE_SCAN_ID || 'worker-fake-1';
let activeId = SCAN_ID;
let reportReads = 0;

function send(msg) {
  if (process.connected) process.send?.(msg);
}

function status(status = 'running', extra = {}, id = activeId) {
  return {
    scanId: id, status, paused: false, retired: false,
    startedAt: '2026-12-02T00:00:00.000Z', finishedAt: null,
    points: 1, vulns: 0, dbms: null, elapsedMs: 10, ...extra,
  };
}

function report() {
  reportReads++;
  const bigBytes = Number(process.env.FAKE_REPORT_BYTES || 0);
  return {
    scanId: activeId,
    target: { baseUrl: 'http://example.com/item?id=1', method: 'GET' },
    startedAt: '2026-12-02T00:00:00.000Z',
    finishedAt: null,
    points: [{ id: 'p1', location: 'query', param: 'id', originalValue: '1' }],
    vulns: [],
    summary: { verdict: 'no_vulnerability_detected' },
    __reportReads: reportReads,
    ...(bigBytes > 0 ? { big: 'x'.repeat(bigBytes) } : {}),
  };
}

process.on('message', (msg) => {
  if (!msg || typeof msg.t !== 'string') return;
  if (msg.t === 'start') {
    activeId = msg.scanId || SCAN_ID;
    send({ t: 'started', reqId: msg.reqId, scanId: activeId, pid: process.pid });
    send({ t: 'event', scanId: activeId, type: 'scan_started', payload: { scanId: activeId } });
    send({ t: 'status', scanId: activeId, st: status('running') });
    return;
  }
  if (msg.t === 'report') {
    if (process.env.FAKE_REPORT_HANG === '1') return; // 不回复 → 触发 RPC 超时
    return send({ t: 'report', reqId: msg.reqId, report: report() });
  }
  if (msg.t === 'status') return send({ t: 'status:reply', reqId: msg.reqId, st: status('running') });
  if (msg.t === 'stop') {
    send({ t: 'event', scanId: activeId, type: 'scan_stopped', payload: { scanId: activeId } });
    send({ t: 'status', scanId: activeId, st: status('stopped', { finishedAt: '2026-12-02T00:00:05.000Z' }) });
    return send({ t: 'result', reqId: msg.reqId, value: true });
  }
  if (msg.t === 'pause' || msg.t === 'resume') return send({ t: 'result', reqId: msg.reqId, value: true });
  if (msg.t === 'finish') {
    send({ t: 'event', scanId: activeId, type: 'scan_completed', payload: { scanId: activeId } });
    send({ t: 'status', scanId: activeId, st: status('completed', { finishedAt: '2026-12-02T00:00:09.000Z' }) });
    return;
  }
  if (msg.t === 'crash') process.exit(7);
  if (msg.t === 'shutdown') process.exit(0);
});

send({ t: 'ready', pid: process.pid });
