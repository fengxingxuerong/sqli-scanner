// ============================================================================
// 任务账本压缩：把 jobs.jsonl 里「终态且过期」的任务整段丢掉，并把心跳压到最后一拍
// ============================================================================
// 为什么单独成模块：jobStore.js 已经在 649 行、有文件锁/租约/幂等键三套语义，压缩是
// **离线维护**动作（脚本调用），不该混进扫描热路径。这里只做纯字符串变换，落盘与加锁
// 交给 scripts/jobs-compact.mjs。
//
// 保留规则（可回放成同样的任务表）：
//   · 非终态任务：整段保留（start / pause / 每拍 beat / 暂无 finish）
//   · 终态任务：start + 全部 pause + **最后一拍** beat + finish；其余 beat 丢掉
//   · 终态且 finish 早于 cutoff：整段丢掉（幂等键绑定也随之失效，调用方需知情）
//   · 坏行/半行：丢掉并计数（与 readJobs 的容错口径一致）
// 事件顺序保持原文件顺序，避免重放时 beat 跑到 start 前面。
// ============================================================================

const DEFAULT_TERMINAL_MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000;

/** @param {string} line @returns {any|null} */
function parseLine(line) {
  if (!line.trim()) return null;
  try {
    return JSON.parse(line);
  } catch {
    return null;
  }
}

/** @param {any[]} events @returns {{finishAt:number|null,lastBeat:number,keep:Set<number>}} */
function planJob(events) {
  let finishAt = null;
  let lastBeat = -1;
  const keep = new Set();
  events.forEach((ev, i) => {
    if (ev.t === 'finish') {
      finishAt = Number.isFinite(Date.parse(ev.at)) ? Date.parse(ev.at) : finishAt;
      keep.add(i);
    } else if (ev.t === 'beat') {
      lastBeat = i;
    } else {
      keep.add(i); // start / pause / 未知类型都保留，未知类型交给重放侧忽略
    }
  });
  if (lastBeat >= 0) keep.add(lastBeat);
  return { finishAt, lastBeat, keep };
}

/**
 * 压缩任务账本原文。
 * @param {string} raw 账本全文（jobs.jsonl 内容）
 * @param {{now?:number, terminalMaxAgeMs?:number}} [options]
 * @returns {{text:string, stats:{linesBefore:number,linesAfter:number,jobsKept:number,jobsDropped:number,beatsRemoved:number,badLines:number}}}
 */
export function compactJobEvents(raw, options = {}) {
  const now = options.now ?? Date.now();
  const maxAge = options.terminalMaxAgeMs ?? DEFAULT_TERMINAL_MAX_AGE_MS;
  const lines = String(raw ?? '').split('\n');
  /** @type {Map<string, {idx:number[], events:any[]}>} */
  const jobs = new Map();
  const bad = [];
  lines.forEach((line, idx) => {
    if (!line.trim()) return;
    const ev = parseLine(line);
    if (!ev || typeof ev.jobId !== 'string') {
      bad.push(idx);
      return;
    }
    const slot = jobs.get(ev.jobId) || { idx: [], events: [] };
    slot.idx.push(idx);
    slot.events.push(ev);
    jobs.set(ev.jobId, slot);
  });

  /** @type {Set<number>} */
  const keepLine = new Set();
  let jobsKept = 0;
  let jobsDropped = 0;
  let beatsRemoved = 0;
  for (const slot of jobs.values()) {
    const { finishAt, keep } = planJob(slot.events);
    if (finishAt !== null && now - finishAt > maxAge) {
      jobsDropped += 1;
      continue;
    }
    jobsKept += 1;
    /** @param {any} ev @param {number} i @returns {void} */
    slot.events.forEach((ev, i) => {
      if (keep.has(i)) {
        keepLine.add(slot.idx[i]);
        return;
      }
      if (ev.t === 'beat') beatsRemoved += 1;
    });
  }

  const out = lines.filter(/** @param {string} line @param {number} idx @returns {boolean} */ (line, idx) => keepLine.has(idx));
  const text = out.length ? `${out.join('\n')}\n` : '';
  return {
    text,
    stats: {
      linesBefore: lines.filter((l) => l.trim()).length,
      linesAfter: out.length,
      jobsKept,
      jobsDropped,
      beatsRemoved,
      badLines: bad.length,
    },
  };
}

export default compactJobEvents;

