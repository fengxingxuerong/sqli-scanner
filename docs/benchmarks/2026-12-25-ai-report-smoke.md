# AI 报告链路 · 真网关冒烟（2026-12-25）

一条单测永远覆盖不到的链路：`POST /api/settings/llm` → 扫描 → `POST /api/scan/:id/report/ai` → 真实 LLM。
服务端 20+ 个 `reportAi*` 测试与前端渲染断言全部 mock provider，证明的是「代码按契约走」，
证明不了「真实 provider 认这套契约」。

脚本：`bench/ai-report-smoke.mjs`（`npm run bench:ai:smoke`），**不进 CI**——需要外部网关、真 key、
额度，且单次 25s–125s（推理模型波动），只能作为发版前/接新网关时的人工判据。

## 用法

```powershell
$env:AI_SMOKE_BASE = 'https://<host>/v1/chat/completions'
$env:AI_SMOKE_KEY  = '<key>'
# 模式一（默认）：软校验——故意用默认模型名保存，断言被 400 拦下并列出可用模型
npm run bench:ai:smoke

# 模式二：真模型——存得进 + 能出报告
$env:AI_SMOKE_MODELS = 'analyst=<A>,writer=<B>,reviewer=<C>'
npm run bench:ai:smoke
```

前置：后端 `:4567` 在跑、靶场可访问（默认 `http://127.0.0.1:8140/search?q=1`）。
脚本跑完会**还原**原来的 LLM 设置，不把开发环境留在冒烟网关上；key 只从环境变量来，日志一律掩码。

## 2026-12-25 实测（AMD Token Factory，rc- key，每日免费额度）

| 轮次 | 配置 | 结果 |
| --- | --- | --- |
| A 软校验 | 默认模型名（`deepseek-v4-flash` / `glm-5.2` / `sensenova-6.8-flash-lite`） | **400** `模型名在网关侧不存在…可用模型：Clef、d3、DeepSeek-V4.1-Flash、GLM-5.3-Flash…`，且状态仍「未启用」（回滚生效） |
| B 真模型 | `DeepSeek-V4.1-Flash` / `GLM-5.3-Flash` / `DeepSeek-V4-Flash` | 保存 200、`keyMasked=****aa14`；扫描完成后报告 **HTTP 200 / 114.9s / 12268 字符**，字段含 `usage`、`trace`、`boundary`、`pipeline`、`reviewNote` |

两侧均为 3/3 与 6/6 通过。

## 这一轮真跑捞出的两个真缺陷（已修）

1. **默认模型名在网关侧已下线**：保存时不报错，要等生成报告才 `HTTP 404 model_not_found`。
   → `fix(settings) 保存时软校验 LLM 模型名`（`a55e5021`）：保存后探一次 `/models`，
   保守判据（只有「200 + 非空列表 + 某角色模型不在其中」才算缺失），缺失则回滚 + 400 列出可用模型。
2. **归因判错**：三级降级时把「模型不存在」报成「key 全部冷却中」，用户会去查 key。
   → `fix(report-ai) 归因`（`091fd528`）：新增 `isKeyCooldownError` / `isModelMissingError` /
   `composeAnalystFailure`，主因优先挑真实下游错误。

## 为什么默认模型名没改

默认值是「任意 OpenAI 兼容网关」的通用猜测，具体哪家网关认哪个名字只有网关自己知道。
软校验把这件事变成了**保存时的一次显式失败**，比维护一份会过期的默认清单更可靠；
前端会把 400 的 `message` 原样显示在设置区块内（2026-12-25 浏览器截图 `bench/results/visual/llm-softcheck-1-blocked.png`）。