# ReportAI 人在回路边界（D368）

> 适用范围：`server/src/services/ReportAI.js`、`server/src/api/reportAiRoutes.js`、CLI 与桌面端的 AI 报告入口。
> 依据：2026-12-05 优化路线图 §7.2 第 3 条（Burp AT 的「Agents propose. Burp enforces. You decide.」）。

## 1. 硬约束

1. **AI 只解释与复核**：输出是报告正文、审阅注记、边界事实章节，全部作为 `aiReport` 独立产物挂载。
2. **不改写检测结论**：不得新增/删除 `vulns`，不得改写 `technique`、`riskLevel`、`evidenceLevel`、`verdict`、`confidence`、`dbms` 或任何 PoC/证据字段。
3. **不决定测试行为**：AI 不选择目标、scope、注入深度、payload、tamper 或重跑策略；这些由扫描配置与引擎判据决定。
4. **失败不伪造成功**：网关失败/空响应/超时只影响 AI 报告本身，扫描报告照常交付；`reviewNote` 必须如实披露 partial/failed 步骤。

## 2. 代码层面的落点

| 位置 | 事实 |
|---|---|
| `generateAiReport(report)` | 返回 `{success, content, reviewNote, pipeline, boundary, ...}`；无 `vulns` / `summary` / `riskLevel` / `verdict` 字段，输入 `report` 对象不被修改 |
| `reportAiRoutes.js` | AI 结果与扫描报告分字段返回，不把 LLM 文本 spread 回 finding |
| `reportAiFacts.js` | verdict / 未验证面 / 未覆盖面由确定性事实生成，模型不负责判定 |
| 守卫测试 | `server/tests/aiHumanInLoop.guard.test.js`：结构 + 行为双向校验 |

## 3. 外部裁判证据口径

六个外部裁判的每条结论必须同时绑定：环境（OS / Node / 靶场版本）、样本数（真值 / 对照）、落盘证据、复现命令、不能外推的边界。生成器：`scripts/external-judge-manifest.mjs`；产物：`e2e/results/external-judges-manifest.json`，随 CI `acceptance-report` artifact 发布。

未满足上述五项中任一项的声明只能是 `unverified`，不得写入对外结论；`refuted` 声明按 `AGENTS.md` §3.5 的推翻协议处理，不许打补丁绕过。

## 4. 复核步骤

1. 从 Release/CI artifact 取 `acceptance-report.md` 与 `external-judges-manifest.json`。
2. 按清单中的 `reproCommand` 在相同靶场版本复跑；对照 `evidence` 中的样本数与 `caveat` 判断是否同口径。
3. 核对 AI 报告只作为附加产物存在：扫描报告中的 findings 与未开 AI 时逐字段一致。

## 5. 本机验证记录与边界（2026-12-05）

- `scripts/external-judge-manifest.mjs` 在本机质量台账上生成 **6/6 verified**；每条 verdict 都带 evidence / reproCommand / caveat / 落盘证据 SHA256，缺项即降为 unverified 并告警。
- `server/tests/externalJudgeEvidence.guard.test.js` 与 `server/tests/aiHumanInLoop.guard.test.js` 共 **9/9 通过**，含「acceptance 跳过 schedule」与「AI 结果含 vulns」两组反例自证。
- 本机 Docker 未运行，nightly CI 的远端实跑与 artifact 下载尚未验证；清单只说明证据可下载、可复跑，不构成第三方独立复核。未新增未经真机验证的外部靶场声明。
