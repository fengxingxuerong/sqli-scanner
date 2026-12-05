// ============================================================================
// patch/ReportGenerator.js —— 安全加固版报告生成器
// 基于 server/src/services/ReportGenerator.js 修改，修复项：
//   [P1-1] 导出前剥离 target 中的认证/代理等敏感配置（config.auth / cookieParams /
//          headerParams），避免 JSON 报告分享/落盘泄露目标站凭据
//   [P2-7] CSV 单元格公式注入转义（= + - @ \t \r 前缀加 ' 前缀）
//   [P0-FIX 2026-09-08] 可复现 PoC 证据链：导出时惰性给每条 vuln 挂 vuln.poc
//          （method/url/headers/body/curl/raw/note/payload/generatedAt），markdown 与
//          html 各新增「复现方式」小节；同时补上报告链接面的两处加固：
//          esc() 数字实体转义引号（PoC 要落进属性位）、safeHref/renderUrlLink 只放行
//          http(s) 且内网地址不可点击（报告在浏览器打开，点一下就是 SSRF）。
//          只增字段、只增小节：既有函数签名与既有输出行保持原样，调用方零感知。
// 其余逻辑与原文件一致（HTML 转义已存在且正确，原样保留）。
// ============================================================================

import { truncateLong } from '../core/logger.js';
// [大文件拆分 2026-09-21] PoC 证据链（生成 + 归一化 + md/html 渲染）外移至 reportPoC.js；
// buildPocEvidence 随之移走 —— 本文件已无直接调用点。
// HTML 渲染原语（esc/safeHref/renderUrlLink/isInternalHost）外移至 reportHtml.js，
// 并在下方 re-export 保住既有 import 路径。
import {
  attachPoc,
  pocEntries,
  pocMarkdown,
  pocHtml,
  pointById,
  pocRedactedForExport,
} from './reportPoC.js';
// [D-REDACT 2026-10-12] 统一脱敏管道（spec 5.3.1）：全格式导出前必经 redactReport。
import { redactReport, redactPointsForDisk } from './reportRedaction.js';
// [2026-09-17] 交付缺口修复：vuln 只有内部 pointId hash，报告读者无法自解「哪个参数中招」。
// attachVulnContext 兜底给漏洞条目补 param/location/url/method/vulnType（幂等浅拷贝），
// 使「受影响参数」与「漏洞类型(CWE/OWASP)」成为报告的自包含字段——
// 对引擎新产出的报告是冗余安全网（finalize 已写入），对历史快照/外部构造报告是唯一来源。
import { attachVulnContext } from '../engine/vulnEnrich.js';
// 风险/技术分布的计数口径（与 finalize 写 summary.byRisk/byTechnique 同一实现）
import { countBy } from '../engine/models.js';
import { vulnTypeOf } from './vulnTaxonomy.js';
// [D367] SARIF properties 带发现级证据充分性（与 MCP get_findings 同源）
import { evidenceLevelOf } from './evidenceLevel.js';
// [D125] 人工裁决展示（状态中文名/备注）；渲染层只读，不写存储。
import { triageStatusText, triageNoteText } from './findingTriage.js';
// [2026-09-13] 交付层：元信息/执行摘要/WAF 交战/修复建议+CVSS（markdown/html/csv 共用单一取数源）
import { buildDelivery } from './reportDelivery.js';
// [E3 2026-09-22] 攻击路径叙事：从入口 → 注入点 → 可用通道 → 数据获取 → 影响定性的链路。
// HTML 侧用**内联 SVG**（自包含、断网/打印可读）；markdown 侧 mermaid + 步骤列表双轨。
import { attackPathHtml, attackPathMarkdown } from './reportAttackPath.js';

// 导出时单条证据/说明的最大长度（原逻辑不变）
const EVIDENCE_MAX = 4000;

/**
 * [D125] 人工裁决的汇总句（Markdown/HTML 共用，避免两种格式各写一套文案）。
 * @param {object|null|undefined} summary
 * @returns {string} 无裁决数据时返回空串
 */
function triageSummaryText(summary) {
  const t = summary && summary.triage;
  if (!t || !t.total) return '';
  return `人工裁决：已确认 ${t.confirmed} / 误报 ${t.falsePositive} / 接受风险 ${t.acceptedRisk} / 待确认 ${t.open}`;
}

/**
 * [D125] SARIF 侧的人工裁决映射：误报作为 external suppression，其余保留为 properties。
 * @param {object} v
 * @returns {{suppressions: Array<object>|undefined, triage: {status:string, note:string}}}
 */
function triageSarif(v) {
  const status = (v && v.triage && v.triage.status) || 'open';
  const note = triageNoteText(v);
  return {
    suppressions: status === 'false_positive'
      ? [{ kind: 'external', justification: note || '人工标记为误报' }]
      : undefined,
    triage: { status, note },
  };
}

/**
 * [D125] CSV 单条漏洞行（抽离以守 toCSV 的行数/复杂度基线）。
 * @param {object} v 漏洞
 * @param {Map<string, object>} cvssOf pointId|technique → CVSS
 * @param {Map<string, string[]>} remOf pointId|technique → 修复动作
 * @returns {string} 已转义并用逗号拼接的一行
 */
function csvVulnRow(v, cvssOf, remOf, delim = ',') {
  const key = `${v.pointId}|${v.technique}`;
  const cvss = cvssOf.get(key);
  const rem = (remOf.get(key) || []).join(' / ');
  const t = (v && v.vulnType) || vulnTypeOf(v && v.technique);
  const req = v.url ? `${v.method || 'GET'} ${v.url}` : '';
  return [
    v.id,
    v.pointId,
    affectedParamText(v),
    t.nameZh,
    t.cwe,
    t.owasp,
    v.technique,
    v.dbms || '',
    v.riskLevel,
    cvss ? `${cvss.score} ${cvss.vector}` : '',
    req,
    rem.replace(/[\r\n,]/g, ' '),
    triageStatusText(v.triage && v.triage.status),
    triageNoteText(v).replace(/[\r\n,]/g, ' '),
    (v.description || '').replace(/[\r\n,]/g, ' '),
  ]
    .map((c) => csvSafeCell(c))
    .join(delim);
}

/**
 * [D125] SARIF result 的 properties（抽离以守 toSARIF 的行数/复杂度基线）。
 * @param {object} v 漏洞
 * @param {object} point 注入点
 * @param {object} vt 漏洞类型
 * @param {object} r 报告
 * @param {{status:string, note:string}} triage 裁决视图
 * @returns {object}
 */
function sarifPropertiesOf(v, point, vt, r, triage) {
  // [D367] 证据充分性 + OWASP 双编号（平台分诊时按证据强度排序，而不是只看 riskLevel）
  const ev = evidenceLevelOf(v, r);
  return {
    dbms: v.dbms || null,
    affectedParam: (v && v.param) || point.param || null,
    location: (v && v.location) || point.location || null,
    vulnType: vt.nameEn,
    cwe: vt.cwe || null,
    owasp: vt.owasp || null,
    owasp2025: vt.owasp2025 || null,
    // API Sec 2023 无 Injection 类别 ⇒ 只给 2019 版并标版本，不伪造 2023。
    apiSec2019: vt.apiSec2019 || null,
    evidenceLevel: ev.level,
    evidenceReasons: ev.reasons,
    payloads: (v.payloads || []).slice(0, 5),
    method: r.target?.method || 'GET',
    triage,
  };
}

/**
 * [D125] HTML 单条漏洞行（抽离以守 toHTML 的行数基线）。
 * @param {object} v 漏洞
 * @param {object} d buildDelivery 产物
 * @param {(s: unknown) => string} escape HTML 转义函数
 * @returns {string}
 */
function htmlVulnRow(v, d, escape) {
  const it = d.remediation.perVuln.find((x) => x.pointId === v.pointId && x.technique === v.technique);
  const cvss = it ? `${it.cvss.score} ${it.cvss.severity}` : '-';
  return `<tr>
        <td>${escape(v.pointId)}</td>
        <td>${escape(affectedParamText(v))}</td>
        <td>${escape(vulnTypeText(v))}</td>
        <td>${escape(v.technique)}</td>
        <td>${escape(v.dbms || '-')}</td>
        <td class="${escape(String(v.riskLevel || 'low').toLowerCase())}">${escape(v.riskLevel)}</td>
        <td>${escape(cvss)}</td>
        <td>${escape(triageStatusText(v.triage && v.triage.status))}</td>
        <td>${escape(triageNoteText(v))}</td>
        <td>${escape(v.description || '')}</td>
      </tr>`;
}

/**
 * [D125] HTML 人工裁决汇总句（无裁决数据时返回空串）。
 * @param {object|null|undefined} summary
 * @param {(s: unknown) => string} escape HTML 转义函数
 * @returns {string}
 */
function triageSummaryHtml(summary, escape) {
  const text = triageSummaryText(summary);
  return text ? `<p class="meta">${escape(text)}</p>` : '';
}

// ============================================================================
// [P0-FIX 2026-09-08] 报告侧安全渲染原语（PoC 要塞进 <pre> 与属性位，故单独成组）
// ============================================================================

// [大文件拆分 2026-09-21] HTML 渲染原语（esc / isInternalHost / safeHref /
// renderUrlLink）已外移至 services/reportHtml.js —— 单独成叶子模块是为了**打破循环依赖**：
// reportPoC.js 要用 esc/renderUrlLink，而本文件又要 import reportPoC.js。
// 下方 re-export 保证既有 `import { esc, safeHref, ... } from './ReportGenerator.js'`
// 继续可用（tests/poc.evidence.test.js:15 依赖这条路径，不可删）。
import { esc, isInternalHost, mdCell, mdCode, mdText, REPORT_CSP_META, safeHref, renderUrlLink } from './reportHtml.js';
export { esc, isInternalHost, mdCell, mdCode, mdText, REPORT_CSP_META, safeHref, renderUrlLink };
// [拆分 2026-10-03] 章节渲染外移至 services/reportSections.js（纯搬移 + 新增凭据风险章节）。
// 这些函数只依赖入参（buildDelivery 的产物 d / report）与转义原语，**从不读 this 的其它状态**，
// 搬成自由函数后依赖方向单向、可独立测试；本文件只留「取数 + 编排 + 表格骨架」。
import {
  conclusionMarkdown,
  conclusionHtml,
  metaMarkdown,
  execMarkdown,
  remediationMarkdown,
  wafMarkdown,
  deliveryHtml,
  remediationHtml,
  wafHtml,
  credentialRiskMarkdown,
  credentialRiskHtml,
  auditMarkdown,
  auditHtml,
} from './reportSections.js';

// [2026-09-13] 顶层小助手：漏洞表行里的 CVSS 单元格文本（score + vector，同源 reportDelivery）
function cvssOfVuln(v, d) {
  const it = d.remediation.perVuln.find((x) => x.pointId === v.pointId && x.technique === v.technique);
  return it ? `${it.cvss.score}（${it.cvss.vector}）` : '-';
}

// [2026-09-17] 漏洞类型单元格文本：规范化中文类型名 + CWE 编号。
// 单一取数源（vulnTaxonomy），markdown / html / csv 三侧共用——避免三处各写一份映射而漂移。
// 条目缺 vulnType 时按 technique 现算（历史快照兜底），仍缺则走词表兜底类型，不产出空格。
function vulnTypeText(v) {
  const t = (v && v.vulnType) || vulnTypeOf(v && v.technique);
  return `${t.nameZh} · ${t.cwe}`;
}

// [2026-09-17] 受影响参数单元格文本：优先取回填的 affectedParam（含位置说明），
// 退化时打印参数名本身，再退化标记为未记录——报告里不得出现空单元格被读成「无影响」。
function affectedParamText(v) {
  if (!v) return '（未记录）';
  if (v.affectedParam) return v.affectedParam;
  if (v.param) return `${v.param} · ${v.locationText || v.location || '未知位置'}`;
  return '（未记录参数名）';
}

// Markdown 围栏：内容里可能出现反引号（payload 常含 ` 与 ```），围栏长度必须严格大于
// 正文中最长的反引号串，否则 PoC 会提前闭合围栏、把后续报告内容变成正文。
// [大文件拆分 2026-09-21] confirmedPayload / POC_CACHE / pocCacheKey / pocCacheSet
// 已随 attachPoc 一并移至 services/reportPoC.js —— 它们**只被 attachPoc 使用**，
// 搬走后缓存语义完全不变（仍是模块级单例 Map，同一份报告多次导出命中同一份 PoC）。
// ⚠ 缓存键必须**不含对象引用、不含时间**（见 [FIX 2026-09-18 发布前 flaky]）：
// 一旦改回 WeakMap(键 = vuln 对象)，「同一份报告两次导出逐字节一致」会再次挂。

// [2026-09-17] 漏洞上下文增强结果的缓存（WeakMap，键=调用方传入的原始 report）。
// 为什么必须缓存而不是每次现算：
//   ① 报告渲染是多次取数（_forExport 与 buildDelivery 各取一次），不缓存则每次得到**不同的**
//      vuln 对象副本——POC_CACHE 与 DELIVERY_CACHE 的键随之漂移，两个缓存全部失效，
//      报告每次重算（含 poc.generatedAt），「同报告多次导出逐字节一致」的既有契约被破坏；
//   ② 同一份报告在交互式界面里会被反复导出/预览，缓存让增强成本只付一次。
// 值随原始 report 一起回收，不常驻内存。
const ENRICH_CACHE = new WeakMap();

// [P1-1] 导出前脱敏 target：剥离认证凭据与代理配置，只保留展示字段
// （baseUrl/method/bodyParams 等）。返回浅拷贝，不污染内存中的 report。
function sanitizeTargetForExport(target) {
  if (!target || typeof target !== 'object') return target;
  const out = { ...target };
  if (out.config && typeof out.config === 'object') {
    const { auth, proxy, ...rest } = out.config;
    out.config = {
      ...rest,
      auth: null, // 凭据不导出：仅保留「曾配置过」的展示需要时可用布尔标注
      proxy: null,
    };
  }
  delete out.cookieParams; // 目标会话 cookie 不导出
  delete out.headerParams; // 目标自定义头（可能含 Authorization）不导出
  if (out.db && typeof out.db === 'object') {
    const masked = { ...out.db };
    if (masked.connectionString) masked.connectionString = '***'; // 直连模式的连接串打码
    // [2026-10-01] 补 db.password：分项直连配置（host/user/password 形态）此前只掩连接串，
    // 口令原文随导出报告外发 —— 与 connectionString 同一敏感级，必须同口径打码。
    if (masked.password) masked.password = '***';
    out.db = masked;
  }
  return out;
}

// [2026-10-01] 「查看」口径的脱敏（/scan/:id 与 /scan/:id/report 用）：
// 此前这两个端点返回**未脱敏**的原 report —— config.auth（Basic 凭据）/ proxy（可含口令）/
// db.connectionString / db.password 原文随响应外发，而导出路径早就打码 ⇒ 同一份报告两条口径，
// 更松的那条恰是前端每次打开报告都调的。
// 与导出口径的差异：cookieParams / headerParams **不掩** —— 前端 VulnDetail 要用它们渲染
// PoC curl，且 attachPoc 生成的 poc 字段本就含同一份值，掩 target 不掩 poc 是安全表演。
// 真敏感且 UI 不消费的（auth/proxy/db.*）在此同源打码。
function sanitizeTargetForView(target) {
  if (!target || typeof target !== 'object') return target;
  const out = { ...target };
  if (out.config && typeof out.config === 'object') {
    const { auth, proxy, ...rest } = out.config;
    out.config = { ...rest, auth: null, proxy: null };
  }
  if (out.db && typeof out.db === 'object') {
    const masked = { ...out.db };
    if (masked.connectionString) masked.connectionString = '***';
    if (masked.password) masked.password = '***';
    out.db = masked;
  }
  return out;
}

// [P2-7] CSV 单元格转义：引号翻倍 + 公式前缀防护
// FORMULA_PREFIX_RE 三处同源（本文件 / engine/dumpFormat.js / src/shared/dumpExport.ts），
// 由 src/tests/csvFormulaParity.test.ts 从三份源码里抽字面量比对，改动任一侧即红。
const FORMULA_PREFIX_RE = /^[=+\-@\t\r]/;

function csvSafeCell(v) {
  let s = v === null || v === undefined ? '' : String(v);
  // 公式注入防护：以 = + - @ \t \r 开头的单元格加 ' 前缀（Excel/WPS 不再按公式解析）
  if (FORMULA_PREFIX_RE.test(s)) s = `'${s}`;
  return `"${s.replace(/"/g, '""')}"`;
}

// 「整行只有一列」的区块标题行专用（如 `## 表名`）：这类行**不经 csvSafeCell**，
// 所以名字里的 \r \n 会凭空造出新行、逗号会把后半段切成新单元格 —— 两种都是
// 「公式前缀出现在行/单元格首」的可达路径（`a,=1+1` → 第 2 列就是 `=1+1`）。
// 口径与本文件既有的 rem/description 处理一致（:283-284 同样是压平 [\r\n,]）。
function flattenCell(v) {
  return String(v ?? '').replace(/[\r\n,]+/g, ' ').trim();
}

// 报告生成器：汇总 ReportModel、风险定级、JSON/HTML 导出
export class ReportGenerator {
  /** @internal 仅供 ScanManager 内部调用（含测试直接构造 ReportModel 的用例） */
  build(scanId, target, points, vulns, data) {
    const riskLevel = this.riskOf(vulns, data);
    return {
      scanId,
      target,
      startedAt: new Date().toISOString(),
      finishedAt: new Date().toISOString(),
      dbms: [...new Set(vulns.map((v) => v.dbms).filter(Boolean))].join(', ') || null,
      points,
      vulns,
      data: data || null,
      riskLevel,
      summary: {
        totalPoints: points.length,
        totalVulns: vulns.length,
        byTechnique: this._countBy(vulns, 'technique'),
        byRisk: this._countBy(vulns, 'riskLevel'),
      },
    };
  }

  riskOf(vulns, data) {
    if (data && this._hasData(data)) return 'Critical';
    if (vulns.some((v) => v.technique === 'stacked')) return 'Critical';
    if (
      vulns.some(
        (v) => v.technique === 'union' || v.technique === 'error' || v.technique === 'second_order'
      )
    ) {
      return 'High';
    }
    if (vulns.some((v) => v.technique === 'boolean' || v.technique === 'time')) {
      return 'Medium';
    }
    if (vulns.some((v) => v.technique === 'oob')) {
      return 'Medium';
    }
    if (vulns.length > 0) return 'Low';
    return 'Low';
  }

  _hasData(data) {
    return !!(
      (data.databases && data.databases.length) ||
      (data.tables && Object.keys(data.tables).length) ||
      (data.rows && Object.keys(data.rows).length)
    );
  }

  // 计数口径与产品报告路径（engine/scan/finalize 写 summary.byRisk/byTechnique）**同源**：
  // 两边各写一份就是本仓反复出事的"同一件事两处实现"，故统一走 models.countBy。
  _countBy(arr, key) {
    return countBy(arr, key);
  }

  _truncate(report, noTruncate = false) {
    if (!report || !Array.isArray(report.vulns)) return report;
    // [D243 对标 sqlmap --no-truncate] 取证场景：长 payload / 长响应不该被 EVIDENCE_MAX 截掉。
    // 只影响导出渲染，不改变内存里的报告（引擎与台账口径不变）。
    // 返回浅拷贝而不是原对象：`_noTruncate` 是渲染开关，后续要能安全地从产物里剥掉，
    // 而终态报告是共享只读快照（P1-PERF），不能在上面 delete。
    if (noTruncate) return { ...report };
    const vulns = report.vulns.map((v) => {
      const out = { ...v };
      for (const key of ['evidence', 'description']) {
        out[key] = truncateLong(out[key], EVIDENCE_MAX);
      }
      return out;
    });
    return { ...report, vulns };
  }

  // [P0-FIX 2026-09-08] 惰性生成 PoC 证据：只在导出报告时计算，检测流程零侵入。
  // 顺序敏感——必须在 sanitizeTargetForExport 之前跑：PoC 要还原「扫描时真实发出的请求」，
  // 会话 Cookie / 自定义头缺一就无法复现登录后注入；脱敏只作用于 target 字段本身。
  // 返回浅拷贝（{ ...v, poc }），不写回调用方内存中的 report/vuln 对象，ScanManager 快照不受污染。
  /**
   * [P1-UX 2026-09-08] 对外只读入口：给「查看报告」接口挂上 PoC 证据（与导出同源、同缓存）。
   * 纯函数式返回浅拷贝，不写回 ScanManager 内存里的报告对象。
   * @param {object} report
   * @returns {object}
   */
  attachPoc(report) {
    return this._attachPoc(report);
  }

  // 「查看」口径脱敏（/scan/:id 与 /scan/:id/report 共用，见模块级 sanitizeTargetForView 注释）
  sanitizeForView(report) {
    if (!report || typeof report !== 'object') return report;
    return { ...report, target: sanitizeTargetForView(report.target) };
  }

  // [大文件拆分 2026-09-21] 实现已移至 services/reportPoC.js#attachPoc。
  // 本方法原本就不引用 this（只用模块级缓存 + pocBuilder），故是纯搬移。
  _attachPoc(report) {
    return attachPoc(report);
  }  // [P1-1] 导出统一脱敏：先挂 PoC（缓存键是原始 vuln 对象，故须在截断拷贝前），
  // 再截断证据，最后剥离 target 凭据
  // [2026-09-17] 漏洞上下文增强（带缓存，保证同一份报告多次取数拿到同一个对象）。
  // 纯只读：返回浅拷贝，不写回调用方内存中的 report。
  _enrich(report) {
    if (!report || typeof report !== 'object') return report;
    const hit = ENRICH_CACHE.get(report);
    if (hit) return hit;
    const out = attachVulnContext(report);
    ENRICH_CACHE.set(report, out);
    return out;
  }

  // [2026-09-17] 交付缺口修复：增强顺序敏感——attachVulnContext 必须放在 _attachPoc 之后。
  // _attachPoc 用**原始 vuln 对象**作 POC_CACHE 的键；若先增强，缓存键会变成每次导出新建的
  // 拷贝对象，缓存恒不命中 → poc.generatedAt 每次重算 → 「同一份报告两次渲染逐字节一致」被破坏
  // （cli.format 的 md/markdown 等价断言与 poc.evidence 的确定性用例锁此行为）。
  // 兜底对象：引擎产出的报告已由 finalize 回填，这里只为历史快照/外部构造的报告补齐
  // 「受影响参数 / 漏洞类型」字段，是幂等操作（已有字段不覆盖）。
  _forExport(report, redactOpts) {
    // [D243] `_noTruncate` 由 API/CLI 层以浅拷贝注入（同 `_redactOpts` 的口径），
    // 读出来即从产物里删掉 —— 它是渲染开关，不该出现在导出报告里。
    const noTruncate = report?._noTruncate === true;
    const base = this._truncate(this._attachPoc(this._enrich(report)), noTruncate);
    // [D-REDACT 2026-10-12] 统一脱敏管道：opts 缺省时零行为变化（spec 5.3.1 规则 1）。
    // redactOpts 可由调用方显式传，或由 report._redactOpts 携带（API 层注入，不改 to* 签名）。
    const opts = redactOpts || report?._redactOpts;
    let r = base;
    if (opts) {
      r = redactReport(r, opts);
      delete r._redactOpts;
    }
    if (!r.target) {
      const o = { ...r };
      delete o._noTruncate;
      delete o._csvDelimiter;
      return o;
    }
    const out = { ...r, target: sanitizeTargetForExport(r.target) };
    delete out._noTruncate;
    delete out._csvDelimiter;
    // Cookie/Header 注入点的 originalValue 是凭据，导出报告与台账同口径打码。
    if (Array.isArray(out.points)) out.points = redactPointsForDisk(out.points);
    return out;
  }

  // 导出 JSON（P1-1：target 已脱敏）
  toJSON(report) {
    return JSON.stringify(this._forExport(report), null, 2);
  }

  // 导出 CSV（P1-U3）：漏洞表 + 拖库数据两档，BOM 头 + [P2-7] 公式注入转义
  // [2026-09-13] 交付化：补 CVSS 与修复建议列（口径与 markdown/html 同源）
  toCSV(report) {
    const r = this._forExport(report);
    // [D245 对标 sqlmap --csv-del] 分隔符可配（Excel 本地化场景常用分号/制表符）。
    // 只影响拼接字符；单元格内的逗号清洗保持不变（CSV 安全性优先于信息保真）。
    const delim = report?._csvDelimiter || ',';
    const d = buildDelivery(this._enrich(report));
    const cvssOf = new Map(d.remediation.perVuln.map((it) => [`${it.pointId}|${it.technique}`, it.cvss]));
    const remOf = new Map(d.remediation.perVuln.map((it) => [`${it.pointId}|${it.technique}`, it.actions]));
    const lines = [];
    // [2026-09-17] 交付缺口修复：新增受影响参数/漏洞类型/CWE/OWASP/受影响请求五列，
    // 原列（漏洞ID/注入点/技术/数据库/风险/CVSS/修复建议/说明）全部保留且相对顺序不变。
    lines.push(['漏洞ID', '注入点', '受影响参数', '漏洞类型', 'CWE', 'OWASP', '技术', '数据库', '风险', 'CVSS', '受影响请求', '修复建议', '裁决', '裁决备注', '说明'].join(delim));
    for (const v of r.vulns || []) lines.push(csvVulnRow(v, cvssOf, remOf, delim));
    const rows = r.data?.rows || {};
    if (Object.keys(rows).length) {
      lines.push('');
      lines.push('# 拖库数据');
      for (const [table, arr] of Object.entries(rows)) {
        if (!arr || !arr.length) continue;
        const cols = Object.keys(arr[0]);
        lines.push('');
        // 表名/列名同样是**目标库可控数据**（来自 information_schema），不是本工具的常量：
        // [2026-09-24 修] ① 区块标题行原样内插表名 —— 名字里带 \n 就能凭空注入一行，
        //   而那一行以 `=` 开头时就是一个公式单元格（`-4+2` 求值成 -2 已实测）；
        // ② 列头此前**完全没有过 csvSafeCell**，是全仓最后一处无守卫的 CSV 出口
        //   （前端同源导出 src/shared/dumpExport.ts 早就 `cols.map(csvCell)` 了）。
        // 换行/回车先压成空格再判公式前缀：`csvSafeCell` 只在**行首**生效，
        // 被 \n 拆出来的后半段它管不到，必须由这里先把行结构钉住。
        lines.push(`## ${flattenCell(table)}`);
        lines.push(cols.map((c) => csvSafeCell(c)).join(delim));
        for (const obj of arr) {
          lines.push(cols.map((c) => csvSafeCell(obj[c] ?? '')).join(delim));
        }
      }
    }
    return '\uFEFF' + lines.join('\n');
  }

  // 导出「仅拖库数据」JSON（db-json）：库/表/列/行裸数据，不含报告包装。
  // [2026-10-12 优化空间勘查 §A3] 该格式此前只有 ScanManager.exportReport 内联一份
  // （`JSON.stringify(report.data)`），CLI 与 MCP 的 format 枚举都没有它 ⇒ CLI 用户
  // 传 --format db-json 会静默回退 JSON（"传了没生效"）。收敛为本方法单一实现，
  // ScanManager / CLI / MCP 三处共用；语义与 REST FORMAT_EXT 一致（扩展名 db.json）。
  toDBJSON(report) {
    return JSON.stringify(report?.data ?? null);
  }

  // 导出 Markdown（原逻辑不变，仅 target 脱敏由 _forExport 覆盖）
  // [2026-09-13] 交付化（只增小节）：报告元信息/执行摘要/修复建议/WAF 交战 + 漏洞表 CVSS 列
  // [批次 9 2026-09-15] SARIF 2.1.0 导出：对接 GitHub Security / DefectDojo / 甲方安全平台。
  // 每个漏洞一个 result；规则按 technique 注册（一个 technique 一条 rule，全扫描复用）。
  // 严重度映射：critical/high→error, medium→warning, low/info→note。
  toSARIF(report) {
    const r = this._forExport(report);
    const vulns = Array.isArray(r.vulns) ? r.vulns : [];
    const sevRank = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
    const rules = [];
    const ruleIds = new Set();
    const results = [];
    for (const v of vulns) {
      const technique = String(v.technique || 'sql-injection');
      const ruleId = 'SQLI-' + technique.toUpperCase().replace(/[^A-Z0-9]/g, '-');
      // [2026-09-17] 规则侧带上规范化类型与 CWE/OWASP：GitHub Security / DefectDojo 会直接
      // 用 CWE 做告警归类与去重，这里给不出编号就只能落到「未分类」。
      const vt = (v && v.vulnType) || vulnTypeOf(technique);
      if (!ruleIds.has(ruleId)) {
        ruleIds.add(ruleId);
        rules.push({
          id: ruleId,
          name: { text: vt.nameEn },
          shortDescription: { text: vt.nameEn },
          fullDescription: { text: vt.descZh + '（' + vt.cwe + '，OWASP ' + vt.owasp + '）' },
          helpUri: 'https://cwe.mitre.org/data/definitions/' + String(vt.cwe).replace(/[^0-9]/g, '') + '.html',
          defaultConfiguration: { level: 'warning' },
          properties: { cwe: vt.cwe, owasp: vt.owasp, technique },
        });
      }
      // 字段名必须认**引擎真正产出的那个**：漏洞模型写的是 `riskLevel`（models.js:263），
      // 全仓 server/src 里没有任何一处给 vuln 赋 `severity` —— 原来读 `v.severity` 使这行
      // 恒取默认 'high'，SARIF 里每条 finding 都是 error（真实产物
      // reports/127.0.0.1-2026-09-17T13-51-34/report.sarif：3 条 vuln，riskLevel
      // High/High/Medium，导出的 level 却全是 error）。消费方按 error 做分诊就会把
      // Medium 当严重项处理。
      const sev = String(v.riskLevel || 'high').toLowerCase();
      const level = (sevRank[sev] ?? 3) >= 3 ? 'error' : (sevRank[sev] ?? 3) >= 2 ? 'warning' : 'note';
      const point = (r.points || []).find((p) => p.id === v.pointId) || {};
      // 同理：注入点上的地址叫 `actionUrl`（models.js:138），target 上的叫 `baseUrl`
      // （vulnEnrich.js），富化后的漏洞自己带 `url`。原来读 `point.url || r.target?.url`
      // 两个都不存在 ⇒ 同一份真实产物里 uri 全成 "/"，SARIF 消费方拿不到受影响地址。
      const url = v.url || point.actionUrl || r.target?.baseUrl || '';
      const uri = (() => { try { return new URL(url).pathname + (new URL(url).search || ''); } catch { return url; } })();
      const tr = triageSarif(v);
      results.push({
        ruleId,
        ruleIndex: rules.findIndex((x) => x.id === ruleId),
        level,
        message: { text: '[' + technique + '] ' + (v.evidence || '').slice(0, 400) },
        locations: [{
          physicalLocation: {
            artifactLocation: { uri: uri || '/' },
          },
          // 逻辑位置携带参数名与请求信息（SARIF logicalLocations 供平台聚合）。
          // [2026-09-17] 优先取漏洞条目回填的 param（自包含），退化为从 points 现查。
          logicalLocations: [{ name: (v && v.param) || point.param || 'unknown', kind: 'resource' }],
        }],
        // [D125] findingKey 跨扫描稳定（scanPointId 每次重生成，只能定位本次扫描）
        partialFingerprints: { scanPointId: v.pointId || '', findingKey: v.findingKey || '' },
        // [D125] 人工标记误报 ⇒ SARIF external suppression；裁决本身进 properties 供平台读取
        suppressions: tr.suppressions,
        // [2026-09-17] 交付字段：受影响参数/位置/漏洞类型（平台侧无需回查原始报告即可分派）
        properties: sarifPropertiesOf(v, point, vt, r, tr.triage),
      });
    }
    return JSON.stringify({
      $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
      version: '2.1.0',
      runs: [{
        tool: {
          driver: {
            name: 'sqli-scanner',
            informationUri: 'https://owasp.org/www-community/attacks/SQL_Injection',
            rules,
          },
        },
        // [实战分析 P0-2 2026-10-02] 跳过点统计进 SARIF：GitHub Security/DefectDojo 的使用者
        // 同样需要知道「有多少点没测」（否则 0 结果会被读成 0 风险）。run.properties 是
        // SARIF 2.1.0 的标准扩展位，旧报告无该字段时省略，不污染 schema。
        ...(r.summary && r.summary.skippedPoints && Number.isFinite(r.summary.skippedPoints.total) && r.summary.skippedPoints.total > 0
          ? { properties: { skippedPoints: r.summary.skippedPoints } }
          : {}),
        results,
      }],
    }, null, 2);
  }

  toMarkdown(report) {
    const r = this._forExport(report);
    const d = buildDelivery(this._enrich(report));
    const md = [];
    md.push(`# SQL 注入检测报告`);
    md.push('');
    md.push(`- 扫描ID：\`${report.scanId}\``);
    md.push(`- 目标：\`${report.target?.baseUrl || '-'}\``);
    md.push(`- 风险等级：**${report.riskLevel}**`);
    md.push(`- 数据库：${report.dbms || '-'}`);
    md.push(`- 注入点：${(report.points || []).length} · 漏洞：${(r.vulns || []).length}`);
    md.push('');
    md.push(...metaMarkdown(d));
    md.push(...execMarkdown(d));
    // [P0-FIX 2026-09-09] 结论可信度 + 本次抑制项（报告会被转出去，这两条不写就是默认「全测了且结论可靠」）
    md.push(...conclusionMarkdown(report));
    // [E3 2026-09-22] 攻击路径段：**与 HTML 侧同序**（结论可信度之后、漏洞清单之前）——
    // 读者先拿到全局链路，再进明细表逐条核对；两种格式的叙事顺序必须一致，
    // 否则同一份报告换个格式导出，读者看到的"故事走向"就变了。
    md.push(...this._attackPathMarkdown(r));
    md.push('## 漏洞清单');
    md.push('');
    // [2026-09-17] 交付缺口修复：新增「受影响参数」「漏洞类型」两列（其余列原样保留，不做信息削减）。
    // 此前只有内部 pointId hash 与 technique，收报告的人无法自解「哪个参数中招、这是什么漏洞」。
    md.push('| 注入点 | 受影响参数 | 漏洞类型 | 技术 | 数据库 | 风险 | CVSS | 裁决 | 裁决备注 | 说明 |');
    md.push('|---|---|---|---|---|---|---|---|---|---|');
    for (const v of r.vulns || []) {
      const cvss = cvssOfVuln(v, d);
      md.push(
        `| ${mdCell(v.pointId)} | ${mdCell(affectedParamText(v))} | ${mdCell(vulnTypeText(v))} | ${mdCell(v.technique)} | ${mdCell(v.dbms || '-')} | ${mdCell(v.riskLevel)} | ${mdCell(cvss)} | ${mdCell(triageStatusText(v.triage && v.triage.status))} | ${mdCell(triageNoteText(v))} | ${mdCell(v.description)} |`
      );
    }
    if (!(r.vulns || []).length) md.push('| - | - | - | - | - | - | - | - | - | 未发现漏洞 |');
    md.push('');
    const triageLine = triageSummaryText(r.summary);
    if (triageLine) md.push(`> ${triageLine}`, '');
    // [--passwords 升级] 凭据风险与漏洞清单同属「发现」，排在修复建议之前（md/html 严格同序）。
    // 取 `r.data`（_forExport 的产物，data 字段原样保留）；无 --passwords 结果时该函数返回 []。
    md.push(...credentialRiskMarkdown(r.data?.passwordAnalysis));
    // [D181] 只读安全配置审计（未开启 --audit 时整段不渲染；开了但没跑成只写一行原因）
    md.push(...auditMarkdown(r.audit));
    md.push(...remediationMarkdown(d));
    md.push('## Payload 示例');
    md.push('');
    const payloads = (r.vulns || []).flatMap((v) => v.payloads || []);
    if (payloads.length) {
      // 手写一对反引号 = payload 里任意一个 ` 就把围栏提前闭合（HTML 侧同一份数据走
      // esc 后放进 <pre>，是安全的；markdown 侧此前没有对应守卫）。围栏交给 mdCode。
      for (const p of payloads) md.push(`- ${mdCode(p)}`);
    } else {
      md.push('- 无');
    }
    // [P0-FIX 2026-09-08] 复现方式：payload 字符串 → 可直接粘进终端的 curl + 可落盘导入的原始报文
    md.push(...this._pocMarkdown(r));
    md.push(...wafMarkdown(d));
    return md.join('\n');
  }

  // [P0-FIX 2026-09-08] Markdown「复现方式」小节（只增小节，不改上面任何一行）
  _pocMarkdown(r) {
    return pocMarkdown(r);
  }  // [P0-FIX 2026-09-08] HTML「复现方式」小节：curl 一行 + <details> 折叠原始报文
  _pocHtml(r) {
    return pocHtml(r);
  }

  // [E3 2026-09-22] 「攻击路径」小节（纯只读派生，数据全来自既有 report，不新增探测）。
  // 层级只按报告里真实存在的证据推进（无 data.rows 就停在「已证实可注入」），止步时显式写明边界。
  _attackPathMarkdown(report) {
    return attackPathMarkdown(report);
  }

  _attackPathHtml(report) {
    return attackPathHtml(report);
  }  // PoC 条目归一化：markdown / html 共用同一取数与标题规则，避免两侧漂移
  // [goal 批次 A-1] payloads 逐条展开：每个漏洞的每条 payload 各生成一条可复放 PoC
  //（主命中 = payloads[0]，与既有单条行为兼容；其余为同点补充 payload，均标注来源）。
  // buildPocEvidence 按每条 payload 重算请求形态，满足「可逐条手工复放验证」的交付口径。
  _pocEntries(r) {
    return pocEntries(r);
  }  // [goal 批次 A-1] 按注入点 id 取 point（换 payload 重算 PoC 需要 point 的位置/形态）
  _pointById(r, pointId) {
    return pointById(r, pointId);
  }  // [goal 批次 A-1] 导出脱敏口径，[2026-09-17 FIX] 与 _attachPoc 统一为同源判据。
  // 原实现在导出路径下**恒返回 true**：target 已被 sanitizeTargetForExport 剥掉
  // cookieParams/headerParams，`'cookieParams' in target` 永远为 false，于是走到最后一行 true。
  // 后果是同一次交付里两条 PoC 自相矛盾——主命中 PoC 带真实会话凭据（可复制即跑），
  // 补充 payload PoC 的 Cookie 却被替换成占位符（复制过去跑不通，等于交了条废证据）。
  // 现口径：跟随 config.pocRedactAuth（与主命中 PoC 的既定设计一致，默认关——
  // PoC 的价值就在「复制即跑」；报告要外发时显式开该开关，主命中与补充 payload 一并脱敏）。
  _pocRedactedForExport(r) {
    return pocRedactedForExport(r);
  }  // 导出 HTML（原逻辑不变：所有用户可控字段均已 _escape 转义，P3 已核验）
  // [2026-09-13] 交付化（只增小节）：报告元信息/执行摘要卡、漏洞表 CVSS 列、修复建议、WAF 交战
  toHTML(report) {
    const r = this._forExport(report);
    const d = buildDelivery(this._enrich(report));
    const rows = (r.vulns || []).map((v) => htmlVulnRow(v, d, (s) => this._escape(s))).join('');
    const payloads = (r.vulns || [])
      .flatMap((v) => v.payloads || [])
      .map((p) => '• ' + this._escape(p))
      .join('\n');
    // [P0-FIX 2026-09-08] 复现方式小节（只增不改上面既有行）
    const pocSection = this._pocHtml(r);
    // HTML 转义原语（章节渲染外移后由调用方注入，避免 reportSections 反过来依赖本类）
    const escHtml = (s) => this._escape(String(s));
    const conclusionSection = conclusionHtml(report, escHtml);
    const deliverySection = deliveryHtml(d, escHtml);
    // [D181] 附带发现两卡（凭据风险 + 只读安全配置审计）合成一行：toHTML 已卡在行数硬上限，
    // 基线只许持平或变浅，故不再各占一行。语义与顺序不变（漏洞清单之后、修复建议之前）。
    const extraFindings = `${credentialRiskHtml(r.data?.passwordAnalysis, escHtml)}${auditHtml(r.audit, escHtml)}`;
    const remediationSection = remediationHtml(d, escHtml);
    const wafSection = wafHtml(d, escHtml);
    // [E3 2026-09-22] 攻击路径段：插在执行摘要之后、漏洞清单之前 —— 读者先拿到全局链路，
    // 再进明细表逐条核对（与 toMarkdown 的顺序保持一致，避免两种格式的叙事顺序漂移）。
    const attackPathSection = this._attackPathHtml(report);

    return `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
      <title>SQL 注入检测报告 ${report.scanId}</title>
      ${REPORT_CSP_META}
      <style>
  /* —— Fathom Information Design (preset 04) —— 数据墨青 / 冷静中性 / 语义风险色 */
  :root{
    --ink:#1c2430;          /* 近黑蓝正文 */
    --muted:#5a6b7d;        /* 次级灰蓝 */
    --faint:#93a1ae;
    --paper:#f4f6f8;        /* 冷纸底 */
    --card:#ffffff;
    --hairline:#d7dee5;
    --hairline-strong:#b8c4ce;
    --data:#0f5e6b;         /* 数据墨青（主色） */
    --data-soft:#e3eff1;
    --risk-critical:#8c1d2f;--risk-high:#b3451f;--risk-medium:#9a6d0b;--risk-low:#5f6f5f;
    --mono:"Cascadia Code","JetBrains Mono",Consolas,ui-monospace,monospace;
  }
  body{font-family:"Segoe UI","Microsoft YaHei",sans-serif;margin:0;color:var(--ink);
       background:var(--paper);line-height:1.6;font-size:14px}
  .wrap{max-width:1060px;margin:0 auto;padding:28px 40px 60px}
  h1{font-size:24px;font-weight:600;letter-spacing:.01em;margin:6px 0 4px;color:var(--ink)}
  h2{font-size:16px;font-weight:600;margin:34px 0 10px;padding-bottom:6px;
     border-bottom:1px solid var(--hairline-strong);color:var(--ink)}
  h3{font-size:14px;font-weight:600;margin:12px 0 4px}
  .kicker{font-family:var(--mono);font-size:11px;letter-spacing:.14em;text-transform:uppercase;
          color:var(--data);margin-bottom:2px}
  .meta{color:var(--muted);font-size:12.5px}
  table{border-collapse:collapse;width:100%;margin:10px 0 6px;background:var(--card);
        border:1px solid var(--hairline-strong);font-size:13px}
  th,td{border-bottom:1px solid var(--hairline);padding:7px 10px;text-align:left;vertical-align:top}
  th{font-family:var(--mono);font-size:10.5px;letter-spacing:.08em;text-transform:uppercase;
     color:var(--muted);background:#eef2f5;border-bottom:1px solid var(--hairline-strong)}
  tr:last-child td{border-bottom:none}
  code{font-family:var(--mono);font-size:12.5px;background:var(--data-soft);
       border:1px solid var(--hairline);padding:0 4px}
  pre{background:#10222a;color:#cfe3e8;padding:12px 14px;border-radius:4px;
      white-space:pre-wrap;word-break:break-all;font-family:var(--mono);font-size:12.5px}
  .critical{color:var(--risk-critical);font-weight:700}
  .high{color:var(--risk-high);font-weight:600}
  .medium{color:var(--risk-medium)} .low{color:var(--risk-low)}
  .card{background:var(--card);border:1px solid var(--hairline-strong);border-radius:6px;
        padding:14px 18px;margin:14px 0}
  .grid{display:grid;grid-template-columns:repeat(4,1fr);gap:1px;background:var(--hairline);
        border:1px solid var(--hairline-strong);margin:14px 0}
  .grid>div{background:var(--card);padding:12px 16px}
  .grid .num{font-family:var(--mono);font-size:22px;font-weight:600;color:var(--data)}
  .grid .lbl{font-size:11.5px;color:var(--muted)}
  .footer{margin-top:40px;padding-top:14px;border-top:1px solid var(--hairline-strong);
          color:var(--faint);font-size:11.5px;font-family:var(--mono)}
  .poc{border:1px solid var(--hairline);border-radius:6px;padding:4px 14px 12px;
       margin:14px 0;background:var(--card)}
  .poc h3{margin:12px 0 6px}
  .verdict{border-left:4px solid var(--risk-medium);background:#fbf7ec;padding:8px 16px 12px;
           margin:16px 0;border-radius:4px}
  .verdict.bad{border-left-color:var(--risk-critical);background:#fdf3f2}
  .verdict h2{border-bottom:none;margin:6px 0 4px;font-size:15px}
  .verdict ul{margin:4px 0 4px 18px;padding:0;font-size:13px;color:#6a5a20}
  details{margin:8px 0}summary{cursor:pointer;font-size:12.5px;color:var(--muted)}
  pre.curl{background:#10222a;color:#cfe3e8}
  .sari-badge{font-family:var(--mono);font-size:10px;color:var(--faint)}
  @media print{ body{background:#fff} .wrap{padding:0} .card,.poc{break-inside:avoid} }
  </style>
</head>
<body>
      <div class="wrap">
      <div class="kicker">SQL Injection Assessment · Evidence-Grade Report</div>
      <h1>SQL 注入检测报告</h1>
      <p class="meta">扫描ID：${this._escape(report.scanId)} · 风险等级：<b>${this._escape(report.riskLevel)}</b> · 数据库：${this._escape(report.dbms || '-')}</p>
      <p class="meta">目标：${renderUrlLink(report.target?.baseUrl)} · 注入点：${(report.points || []).length} · 漏洞：${(report.vulns || []).length}</p>
      ${deliverySection}
      ${conclusionSection}
      ${attackPathSection}
      <h2>漏洞清单</h2>
      <table><thead><tr><th>注入点</th><th>受影响参数</th><th>漏洞类型</th><th>技术</th><th>数据库</th><th>风险</th><th>CVSS</th><th>裁决</th><th>裁决备注</th><th>说明</th></tr></thead>
      <tbody>${rows || '<tr><td colspan="10">未发现漏洞</td></tr>'}</tbody></table>
      ${triageSummaryHtml(report.summary, (s) => this._escape(s))}
      ${extraFindings}
      ${remediationSection}
      <h2>Payload 示例</h2>
      <pre>${payloads || '无'}</pre>
      <h2>复现方式（PoC）</h2>
      ${pocSection}
      ${wafSection}
      <footer class="footer">本报告仅供授权安全测试使用。未获授权对任何系统进行扫描、测试或数据提取均可能违反法律法规，请勿用于非法用途。</footer>
      </div></body></html>`;
  }

  _escape(s) {
    return String(s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }
}

export default ReportGenerator;
