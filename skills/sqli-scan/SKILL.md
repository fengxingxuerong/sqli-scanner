---
name: sqli-scan
description: 在已获授权的目标上做 SQL 注入检测并直接产出交付型漏洞报告（Markdown/HTML/JSON/SARIF），并可复测既有发现。当用户给出具体目标、声明已获授权、要求在授权范围内测 SQL 注入或为 CI 出报告时使用；不用于目标发现、批量探测或未授权扫描。
---

# SQL 注入检测（仅授权范围）

本技能把一个**检测引擎**接到对话里。它擅长的是：在**用户明确给出的目标**上跑完 9 条注入通道、
给出每条发现的 PoC 与受影响参数、把结论落成可进 CI 的报告。它不擅长也不做目标发现。

## 什么时候用，什么时候拒绝

用：

- 用户给出**具体目标**（一个 URL、一个请求文件、一个主机），并声明自己已获授权测试；
- 用户要复测某个参数/某条既有发现，或要一份能贴进工单/CI 的报告。

拒绝（直接说明原因，不要绕）：

- 「帮我找一些有注入的站」「扫一下这个网段」「批量测一批域名」——**只扫用户明确给出的目标**，
  不做目标发现，也不接搜索引擎/批量清单来源；
- 用户没有给出授权声明时，先问清楚授权范围与目标清单，再决定是否开扫。

## 推荐流程

1. **`preflight`** —— 零 payload 侦察：可达性 + 注入点发现 + 覆盖缺口（哪些面按当前配置没测）。
   先跑它，既能省请求，也能提前暴露「这个目标压根没参数」这类结论不成立的场景。
2. **`run_scan`** —— 异步启动，返回 `scanId`。高危 payload 池（`risk: 3`）**必须由用户本人同意**，
   你在工具调用里传 `confirmDestructive: true` 前要先问一句；不得替用户代开。
3. **`wait_for_scan`** —— 等扫描到终态或超时；需要看快照时再用 `get_scan_status`。长扫描不要
   在客户端里自己写忙轮询。
4. **`get_findings`** —— 取结论：CWE/CVSS、受影响参数、PoC curl，以及 `verdictNote` 与 `nextSteps`。
5. **`get_report`** —— **扫描到终态后必须调用并直接产出漏洞报告**（见下方「交付要求」）；
   格式支持 `json | markdown | html | csv | sarif | db-json`，人类阅读默认 `markdown` 或 `html`，
   机器/CI 消费用 `json` 或 `sarif`。需要把报告落盘为文件时调用 **`save_report`**（返回 `savedPath`）。
6. 需要收尾/让路：**`stop_scan`** / **`pause_scan`** / **`resume_scan`**；要列历史：**`list_scans`**。

## 12 个工具（与 `server/src/mcp/tools.js` 同源，名字不可改写）

| 工具 | 用途 |
|---|---|
| `preflight` | 零 payload 侦察：可达性 + 注入点 + 覆盖缺口 |
| `run_scan` | 启动扫描（异步，返回 scanId；支持 `budget`、`idempotencyKey`（同机跨进程/重启）、`authProfile`，拖库参数 `dbms`/`unionCols`/`hex`/`knownPoint`/`dumpWhere`/`extractScope`，或用 `request` 导入 Burp/curl 原始请求） |
| `get_scan_status` | 进度与阶段快照 |
| `wait_for_scan` | 等待终态或超时，替代客户端忙轮询 |
| `get_findings` | 结论 + PoC + `nextSteps` |
| `get_report` | 导出 json/markdown/html/csv/sarif/db-json |
| `sqlmap_scan` | 用 sqlmap 引擎同步扫描并返回确认注入点（只开放检测型参数；不拖库/不文件读写/OS Shell；risk=3 必须显式 `confirmDestructive`；默认拒绝回环/私网） |
| `save_report` | 把完整报告写入本机文件并返回 savedPath（默认 reports/mcp，可用 SQLI_MCP_REPORT_DIR 覆盖） |
| `list_scans` | 历史扫描 |
| `stop_scan` / `pause_scan` / `resume_scan` | 收尾 / 让路 / 续跑 |

## 三条硬口径（引用任何结论时必须一起说）

1. **`verdict` = `inconclusive` / `session_expired` ≠ 「没有注入」。** 这表示会话失效、签名被拒、
   或请求被守卫拦下——是**没测成**，不是「测了没洞」。修认证（cookie / auth / refresh-url）后再扫。
2. **`unverifiedSurfaces` 不是「干净」。** 它列出**没能完成有效检测**的注入面（如「HTTP 请求头 2/2」），
   `uncoveredSurfaces` 列出**按当前配置压根没测**的面。引用阴性结论时必须同时声明它们；
   否则就是把「没测」说成了「没洞」。
3. **`risk: 3` 与利用面是两道门，代理不得代答。** 高危 payload 池需要用户同意后传
   `confirmDestructive: true`；利用面（SQL shell / 文件读写 / OS 命令）还需要服务端
   `EXPLOIT_ENABLED=1` 且请求带 `authorized: true`。**不要为了「跑通」自己补这两个开关。**

## 交付要求：接入后直接产出漏洞报告（硬性）

无论通过 MCP 接入智能体宿主，还是通过 REST API 接入，扫描进入终态后**必须直接产出一份
可交付的漏洞报告**；不能只回复「扫完了 / 发现 N 条」或把 findings 列表当报告。有工作区或
文件系统时把报告落盘为 Markdown / HTML 文件（并保留原始报告与证据路径）；无文件系统时在
回复正文给出完整 Markdown 报告。

- **MCP 链路**：`preflight` → `run_scan` → `wait_for_scan` 到终态 → `get_findings` →
  **必须调用 `get_report`** 取原生报告并交付；有文件系统时用 **`save_report`** 把完整报告落盘为
  Markdown / HTML 并回报 `savedPath`。完整 JSON 超 20 万字符窗口时用
  `format=json + section` 与 `nextOffset` 分节读全后再汇总，不得只读第一窗就下结论。
- **REST API 链路**：`POST /api/scan/start` → 轮询 `GET /api/scan/:id/status` 到终态 →
  **必须调用 `GET /api/scan/:id/report/export?format=markdown|html|json`**（或
  `GET /api/scan/:id/report`）取得报告并原样交付，不能停在状态快照或 findings 摘要。
- **报告必须包含**：目标与授权范围、扫描配置、`verdict` / `validity`（含 `verdictNote`）、
  `unverifiedSurfaces` 与 `uncoveredSurfaces`、漏洞清单（技术 / CWE / CVSS / 风险 / 受影响参数与位置）、
  每条发现的 PoC 与 Payload 示例、修复建议、限制与残余风险、原始报告与证据位置（报告文件或 scanId）。
- **失败也要如实交付**：目标不可达、扫描未完成或 `get_report` 失败时，报告须写明失败原因与
  未完成状态，不得输出空报告冒充「0 漏洞通过」；`inconclusive` ≠ 未检出，不得手改或编造数字。

## 交代结论的模板

> 在 `<目标>`（授权范围：`<scope>`）上跑了 `<技术集合>`：`<N>` 条发现（`<等级分布>`），
> 其中 `unverifiedSurfaces`：`<列出>`，`uncoveredSurfaces`：`<列出>`。
> 结论可信度：`<verdict>`；不可信的原因：`<verdictNote>`（若有）。

## 常见错（都是本仓栽过的形态）

- 把 `vulns: []` 直接说成「这个站没有注入」——先看 `verdict` 与两个 surfaces 字段；
- 只测了 query 就说「全面检测」——默认覆盖 query + body，header/cookie/path 需要显式开关；
- 「报告里没写漏洞就算通过」——`manifest.json` 的 `gate` 与 `diff` 才是 CI 判红口径；
- 为了省事把 `--level`/`--risk` 拉满跑生产环境——高危池会产生写库/时延副作用，先确认授权。

## 边界

- 本技能不做目标发现、不做扫描器之间的编排、不替用户判断授权是否成立；
- MCP 入口默认拒绝内网/回环目标，属特性；需要时由用户自己在宿主进程设 `SSRF_ALLOW_PRIVATE=1` 或 CIDR，代理不得代解锁；CLI 默认允许本机靶场，`SSRF_STRICT=1` 可收紧；
- 检测结论的完整边界见仓库 `AGENTS.md` §0、§4.3 与 `docs/user-guide.md`。
