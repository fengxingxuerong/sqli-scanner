// ============================================================================
// evidenceLevel.js —— 发现级证据充分性分级（D367）
// ============================================================================
// 为什么要独立成模块：
//   对标 Burp AT「证据优先」——每条发现要标注「疑似 / 已确认 / 已证明」，
//   且只有带**服务端侧证据**的才能标「已证明」。本仓已有三样原料：
//     · PoC（vuln.poc，可复放的请求）
//     · 复现判定（vuln.repro.status，重放 N 次是否一致）
//     · 定库证据（summary.dbmsEvidence.level，方言是否在真引擎验过）
//   此前它们散落在报告不同节，消费方（报告/MCP/SARIF）各自解读 ⇒ 同一条发现
//   在三处可能给出不同强度的话术。本模块把三样原料汇总成一个**保守**等级。
//
// 口径（宁可低估，不可高估）：
//   proven    —— 已证明：repro=reproduced + 有可执行 PoC + 方言真引擎验证 +
//                有服务端侧数据证据（report.data 非空或 vuln.extracted 非空）。
//                四项缺一不可；任何一项缺失都不许说「已证明」。
//   confirmed —— 已确认：有可执行 PoC（默认检出且能给出复放请求）。
//   suspected —— 疑似：无 PoC，或 repro 判定为 single_hit/unreplayable，
//                或结论可信度为 false（会话失效/签名拒绝等）。
//   ⚠ repro.status='reproduced' 只表示两次响应一致，**不等于漏洞仍存在**——
//     所以「已证明」还要求真引擎方言 + 服务端数据，不是靠重放一致就升级。
//
// 纯函数、零 IO、永不抛异常（证据分级是增益项，不能让报告生成失败）。
// ============================================================================

/** 可执行 PoC：必须有 curl 或 url 之一（只带 payload 不算可复放） */
const pocOf = (v) => (v?.poc?.curl || v?.poc?.url) ? v.poc : null;

/** 服务端数据证据：报告已提取数据 / 条目自带 extracted 或 dataRead */
const dataEvidenceOf = (v, r) => Boolean(r?.data) || Boolean(v?.extracted) || Boolean(v?.dataRead);

/** 从 vuln / report 抽出四项证据原料（单一取数点，分级函数只做判定） */
function evidenceFacts(vuln, report) {
  const v = vuln && typeof vuln === 'object' ? vuln : {};
  const r = report && typeof report === 'object' ? report : {};
  return {
    poc: pocOf(v),
    repro: v.repro?.status || null,
    dbmsLevel: r.summary?.dbmsEvidence?.level || null,
    reliable: r.summary?.validity?.reliable !== false,
    data: dataEvidenceOf(v, r),
  };
}

/** 已证明的四项门槛（全是 &&，抽成谓词便于单测逐项反证） */
const isProven = (f) => Boolean(f.reliable && f.poc && f.repro === 'reproduced'
  && f.dbmsLevel === 'verified' && f.data);

/** 未达已证明时，逐项说明缺什么（消费方要把 reasons 一起披露，不许只给等级） */
function missingReasons(f) {
  const out = [];
  if (!f.reliable) out.push('结论可信度为 false（会话失效 / 签名拒绝等）');
  if (!f.poc) out.push('无可执行 PoC');
  if (f.repro && f.repro !== 'reproduced') out.push(`复现判定=${f.repro}`);
  if (f.repro !== 'reproduced') out.push('未满足「重放一致 + 真引擎 + 服务端数据」的已证明门槛');
  else {
    if (f.dbmsLevel !== 'verified') out.push(`方言验证等级=${f.dbmsLevel || '未知'}（非真引擎）`);
    if (!f.data) out.push('无服务端侧数据证据（未读出数据）');
  }
  return out;
}

/** 已确认 / 疑似分界：有 PoC 且结论可信且复现未明确失败 */
const isConfirmed = (f) => Boolean(f.poc && f.reliable && f.repro !== 'single_hit' && f.repro !== 'unreplayable');

/**
 * 单条发现的证据等级。
 * @param {object} vuln 漏洞条目（enrich 后，含 poc/repro/extracted）
 * @param {object} [report] 报告（取 summary.dbmsEvidence.level / summary.validity.reliable / data）
 * @returns {{level:'proven'|'confirmed'|'suspected', reasons:string[], detail:object}}
 */
export function evidenceLevelOf(vuln, report) {
  const f = evidenceFacts(vuln, report);
  const detail = { poc: Boolean(f.poc), repro: f.repro, dbmsLevel: f.dbmsLevel, data: f.data };
  if (isProven(f)) {
    return {
      level: 'proven',
      reasons: ['PoC 可复放', '重放一致', '方言真引擎验证', '有服务端侧数据证据'],
      detail,
    };
  }
  return {
    level: isConfirmed(f) ? 'confirmed' : 'suspected',
    reasons: missingReasons(f),
    detail,
  };
}

/** 人读文案（报告/MCP 共用，避免三处各写一份） */
export const EVIDENCE_LEVEL_TEXT = {
  proven: { zh: '已证明', en: 'proven' },
  confirmed: { zh: '已确认', en: 'confirmed' },
  suspected: { zh: '疑似', en: 'suspected' },
};

export default evidenceLevelOf;
