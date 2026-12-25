# 在 AI 代理宿主里装载 sqli-scanner（D175）

> 目标：把「有能力」变成「装得上」。MCP 工具（[D43] 起就有，现 12 个，含 `sqlmap_scan` 与 `save_report`）最早只写在 `AGENTS.md`
> 的一段 JSON 里——用户得自己抄、自己找入口、自己知道 `mcp` 子命令。本文与三个仓库内文件
> 是这套装载面的唯一真源，一致性由 `npm run agent:check` 守着（版本号、工具名、口径关键词）。
>
> ⚠️ 宿主侧的插件/MCP 配置格式仍在演进：本文给的是**本仓提供的清单形态**；
> 各家读取哪些字段、命令叫什么，以你手上那版宿主的 `--help` / 官方文档为准。
> 清单里任何一项对不上时，先跑 `npm run agent:check` 看是本仓漂移还是宿主版本差异。

## 一、三种装载方式（按侵入性从小到大）

| 方式 | 你需要做什么 | 适合 |
|---|---|---|
| ① 直接跑（零配置） | 宿主里配一条 stdio 命令：`node <repo>/server/bin/cli.js mcp` | 就想试一下；宿主只支持「自定义 MCP 命令」 |
| ② 项目级 `.mcp.json` | 仓库根已有 `.mcp.json`（`mcpServers.sqli-scanner`）；在仓库里打开宿主即可 | 日常在**本仓**里用（Claude Code 的项目级 MCP） |
| ③ 插件 + 技能 | 仓库根已有 `.claude-plugin/plugin.json` + `skills/sqli-scan/SKILL.md`；按宿主方式装载本地插件目录 | 想让代理**知道该怎么用**（先 preflight、三口径、不得代开 risk 3） |

三者的区别只在「谁负责讲用法」：① 只给工具，用法靠模型自己猜；③ 连用法与红线一起给。

## 二、按宿主

### Claude Code（项目级 MCP）

仓库根 `.mcp.json`：

```json
{ "mcpServers": { "sqli-scanner": { "command": "node", "args": ["server/bin/cli.js", "mcp"] } } }
```

在**仓库根**打开 Claude Code，首次会询问是否信任该项目的 MCP 配置。若宿主的工作目录不是仓库根，
把 `server/bin/cli.js` 换成绝对路径（这是最常见的「装上了但连不上」原因）。

### Claude Code（插件 + 技能）

装载本地插件目录的命令随版本变化（`/plugin` 交互菜单或 `--plugin-dir <path>`），以 `claude --help` 为准。
装好后技能名是 `sqli-scan`，它对模型的要求写在 `skills/sqli-scan/SKILL.md` 里，其中三条是硬口径：

1. `verdict=inconclusive / session_expired` **不等于**「没有注入」；
2. 引用阴性结论必须同时声明 `unverifiedSurfaces`（没测成）与 `uncoveredSurfaces`（压根没测）；
3. `risk: 3` 需要用户同意后传 `confirmDestructive: true`；利用面还要服务端 `EXPLOIT_ENABLED=1`
   且请求带 `authorized: true`——**代理不得代开**。

### Cursor / VS Code / 其它 MCP 宿主

拷 `.mcp.json` 里的 `mcpServers` 段到宿主的 MCP 配置文件即可（Cursor 一般是 `.cursor/mcp.json`；
VS Code 的 `mcp.json` 用 `servers` 键且每项多一个 `"type": "stdio"`）。字段差异以宿主文档为准。

## 三、装完先自检（30 秒）

```bash
# 1) 入口活着：应当打印工具清单与服务名
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | node server/bin/cli.js mcp

# 2) 装载面一致：版本号 / 工具名 / 技能口径关键词 / 越界词
npm run agent:check

# 3) 判据自己有牙（改坏任意一项必须红）
npm run agent:check:selftest

# 4) 连接兼容性（D252）：14 个宿主画像真连一次，挂住即红
npm run mcp:compat && npm run mcp:compat:selftest
```

需要不跑 stdio 就生成强类型客户端时，读同一个 schema 出口（D357，公开只读）：

```bash
curl -s http://127.0.0.1:4567/api/mcp/tools
```

返回 `data.tools[]`（`name` / `description` / `inputSchema`），与 `tools/list` 同源，不含目标与凭据。

REST 端点清单读 OpenAPI 3.1 出口（同样公开只读；从真实 Express 路由表生成）：

```bash
curl -s http://127.0.0.1:4567/api/openapi.json
```

`servers` 同时给 `/api`（Web/Vite）与 `/`（Tauri）两个前缀，`paths` 只保留一份规范路径，
避免同一操作出现两份 `operationId`；只承诺方法/路径/路径参数/鉴权/响应类型，字段细节仍以
[docs/api.md](api.md) 为准。

第 1 步的 stdout 必须是**一行一个 JSON**（MCP stdio 分帧）；日志一律走 stderr——
若你的宿主报「解析失败」，先确认没有别的东西往 stdout 打。
第 4 步覆盖协议版本 / id 形态 / 通知习惯 / 资源与提示探测 / CRLF+BOM / 坏输入 / batch /
并发流水，结果落 `logs/mcp-compat/compat-matrix.json`。它是**客户端形态仿真**，
不能替代真机装载（见 §五）。

## 四、红线（装上也不变）

### 已有 MCP 契约（D352 + D357 三批，2026-12-02 本机复核）

- `requestTimeoutMs` 控制单次 HTTP 请求，`totalTimeoutMs` 控制整场扫描；旧 `timeoutMs` 在 MCP 中是总超时别名。两个总超时参数不能给不同值。REST 配置里的 `timeoutMs` 仍是单请求超时，勿混用。
- `wait_for_scan` 等待 `completed/stopped/error/finished` 或超时；`paused` 不是终态，继续等或显式 `resume_scan`。`timedOut=true` 不代表扫描失败。
- `run_scan.budget` 的 `ratePerSec/concurrency/requestConcurrency/totalTimeoutMs` 走真实 `sanitizeStart`；与 top-level 总超时冲突会报 `INVALID_PARAM`。`maxRequests` 尚未实现，工具不暴露。
- `run_scan.idempotencyKey` 在同机跨 MCP 进程/重启范围复用同一 `scanId`；同键换目标报 `INVALID_PARAM`，
  不静默返回旧目标结果。索引落 `server/data/mcp-idempotency/`（键/目标只存 SHA-256），
  跨主机/NFS 不承诺。**两阶段落盘（2026-12-25）**：start 之前先写 `state=starting` 的占用声明（含 pid），
  成功后才改写 `state=ready`。因此中途崩溃不会静默重扫：
  - 归属进程还活着且未过期 ⇒ 回 `ENGINE_BUSY` 且 `retryable: true`，请用**同一个键**稍后重试（换键会真的扫两遍）；
  - 进程已死/已过期 ⇒ 先按声明的 `startedAt` 到台账认领那次可能已启动的扫描（同 URL、5s 容差），
    认到就补成 ready 并 `reused: true`；认不到才重新 start。
  - **幽灵记录兜底**：ready 记录里的 `scanId` 若在内存与台账都查不到，且记录已老过 10 分钟
    （`phantomAfterMs`），才判定「扫描确实没了」并重扫替换，返回里带 `replacedPhantom: true`；
    新鲜记录一律信任——多开一个 MCP 进程时，对方刚 start、台账尚未归档是正常状态，
    这时重扫才是 bug。
- `run_scan.authProfile` / `preflight.authProfile` 支持 `bearer/header/cookie/basic/digest`：前三种进显式请求形态（cookie/header 仍可被识别为注入点），basic/digest 进 `config.auth`（Digest 走挑战-重放）。密码/Token 不回显；非法类型、空 token、头名/值换行在启动前报 `INVALID_PARAM`。
- `run_scan.request` / `preflight.request` 接收 Burp/curl 原始 HTTP 请求：`Host` 补 URL、`Cookie` 拆 cookieParams、`Content-Length` 由传输层重算；表单/multipart 原始 body 原样留给基线，显式 `url/method/body` 优先。`url` 与 `request` 至少给一个。
- `preflight` 使用声明的 method/body/headers/cookie 发送基线请求；POST 不会被替换成 GET。`authProfile` 的 basic/digest 也会带到这条基线。
- 归档状态按台账 `scanId` 回落，`list_scans.recent[].scanId` 保留同一标识。
- `get_findings` 显式传 `offset/limit` 才启用分页（默认页长 50，上限 100）；不传保持全量兼容。
- `get_report` 可传 `section`（仅 JSON）或字符窗口 `offset/limit`。结构化窗口返回 `content/totalChars/nextOffset/truncated`，每窗最多 200000 字符；`nextOffset=null` 表示已读完。不传这些参数保持原始文本响应。
- `save_report`（[D389]）把 `get_report` 同源内容落盘，返回 `{scanId, format, savedPath, reportDir, bytes, chars, savedAt}`；默认目录 `<cwd>/reports/mcp`（`SQLI_MCP_REPORT_DIR` 可覆盖），`fileName` 只允许纯文件名（禁 `/ \ ..`）。
- `run_scan` 拖库参数 `dbms` / `unionCols` / `hex` / `knownPoint` / `dumpWhere` / `extractScope` 经 `sanitizeStart` 透传；`extractScope` 不接受 `blindDump`，盲注拖库须顶层 `blindDump: true` 且用户明确同意。
- 错误包含 `{code, message, retryable}`；`SCAN_TIMEOUT` 表示整场未完成，不能汇报为“未检出”。

复核命令：在 `server/` 下运行 `node --env-file=.env.test --import ./tests/_setup.mjs --test tests/mcp.contract.d352.test.js`，本机 7/7、0 skip；测试使用临时台账与回环 HTTP 夹具。这不是 §五 的真实宿主 GUI 装载记录。

### 交付要求：接入即出漏洞报告（2026-12-17 立规）

- **硬性要求**：无论通过 MCP 接入智能体宿主，还是通过 REST API 接入，扫描进入终态后**必须直接
  产出一份可交付的漏洞报告**（有文件系统时落盘 Markdown / HTML 并保留原始报告与证据路径；
  无文件系统时在回复正文给出完整 Markdown），不能只回状态或 findings 列表。
- **MCP**：`wait_for_scan` 到终态 → `get_findings` → **必须调用 `get_report`**（人类默认
  `markdown` / `html`，机器/CI 用 `json` / `sarif`；JSON 超 20 万字符窗口用 `section` +
  `nextOffset` 分节读全）；有文件系统时用 `save_report` 落盘并附 `savedPath`。
- **REST API**：`GET /api/scan/:id/status` 到终态 → **必须调用**
  `GET /api/scan/:id/report/export?format=markdown|html|json`（或 `/api/scan/:id/report`）交付报告。
- **报告最低内容**：目标与授权范围、扫描配置、`verdict` / `validity`（含 `verdictNote`）、
  `unverifiedSurfaces` 与 `uncoveredSurfaces`、漏洞清单（技术 / CWE / CVSS / 风险 / 受影响参数与位置）、
  每条发现的 PoC 与 Payload 示例、修复建议、限制与残余风险、原始报告与证据位置（文件或 scanId）。
- **失败口径**：目标不可达或扫描未完成时在报告中如实写明失败原因与未完成状态；`inconclusive`
  ≠ 未检出，不得手改或编造数字。完整契约见 [AGENTS.md](../AGENTS.md) §4.3 与
  [skills/sqli-scan/SKILL.md](../skills/sqli-scan/SKILL.md)「交付要求」。

### 授权与结论边界

- 只扫**用户明确给出**的目标；技能里不提供目标发现/批量清单来源，也不接受搜索引擎结果当目标；
- MCP 默认拒绝内网/回环目标（`SSRF_ALLOW_PRIVATE=1` 或 CIDR 才放行），这是特性；CLI 为本机靶场默认允许回环/私网，`SSRF_STRICT=1` 可收紧；
- 高危 payload 池与利用面是**两道人工门**，代理不得替用户答应；
- 代理转述结论时必须带 `verdict` 与两个 surfaces —— 把「没测成」说成「没洞」是本项目最反对的失败形态。

## 五、当前缺口（如实登记，未做）

| 缺口 | 现状 | 下一步 |
|---|---|---|
| 未发布 npm 包 | `package.json` / `server/package.json` 都是 `private: true`；`npx sqli-scanner` 现在拿不到 | **技术侧已就绪（[D182]）**：`files: ["bin/","src/","index.js"]` 让 tarball 从 **27.1 MB → 1.14 MB**，`node scripts/pack-check.mjs` 会打包并解包真跑（`--help` + 离线直连扫描命中 3 条）。剩下的是发版决策（改 `private: false` + `npm publish`） |
| 无公共镜像 | 只有本地 `Dockerfile` / `docker-compose.yml`，没推 GHCR | 与 npm 发布同一批做，二者都属「分发通道」 |
| 协议面宿主矩阵（**D252 已覆盖**） | `npm run mcp:compat` 真 spawn stdio 跑 14 个客户端画像，**14/14**；修前 11/14，实测抓出三处不兼容（空能力面回 error / `id:null` 挂死 / 通知误回响应）并已修 | 回归由收口清单、CI、ci-local、pre-commit 四处守着；证据 `docs/mcp-compat-baseline-11of14.txt` |
| **真机宿主装载仍未实测** | **2/3**：TRAE CN 3.4.38（GUI）与 Claude Code 2.1.228（CLI，MCP 层 Connected）均已真机记录，详见 §六 | 只剩 Cursor；另 Claude Code 的 agent 层需本机模型代理 `127.0.0.1:8899` 起着 |

## 六、真机装载记录

### 2026-12-25 · Claude Code 2.1.228（Windows CLI）· MCP 层 Connected，agent 层受阻

| 项 | 值 |
| --- | --- |
| 宿主 | Claude Code CLI `2.1.228`（`%APPDATA%\npm\claude.cmd`，非 GUI） |
| 装载方式 | `claude mcp add --scope user sqli-scanner node "D:\projects\sqli-scanner\server\bin\cli.js" mcp` |
| 握手结果 | `claude mcp list` → `sqli-scanner: node D:\…\cli.js mcp - √ Connected`（健康检查会真 spawn 并完成 MCP 握手） |
| agent 层 | **受阻**：本机 `~/.claude/settings.json` 把 `ANTHROPIC_BASE_URL` 指向 `http://127.0.0.1:8899`（模型名 `deepseek-v4-flash-0731`），该代理当前没起 → `API Error: Connection refused`。这与 MCP 无关 |

两条真机才知道的事：

1. **项目级 `.mcp.json` 用相对路径时，`claude mcp list` 显示 `⏸ Pending approval`**（需要在交互式 `claude` 里信任一次），
   而 user 作用域 + **绝对路径**可无交互直接 `√ Connected`。同一台机器、同一个服务器，差别只在
   「路径是否绝对 + 作用域是否需信任」。这解释了文档 §二 那句「换成绝对路径是最常见的装不上原因」。
2. 同时存在 user 与 project 两个同名定义时，`mcp list` 会报 `[Conflicting scopes]` 诊断（两个 endpoint 写法不同但指向同一文件）。
   按需二选一：`claude mcp remove sqli-scanner -s user` 或 `-s project`；本次为留下「无交互即可用」的证据，保留了 user 作用域。

### 2026-12-25 · TRAE CN 3.4.38（Windows）· 成功

这不是仿真：宿主是用户机器上真实安装并登录的 Trae，配置通过它的 UI 写入，工具由其自带 agent 实际调用。

| 项 | 值 |
| --- | --- |
| 宿主 | TRAE CN 3.4.38（VS Code 系分支，设置 → MCP → 本地） |
| 配置方式 | MCP 页 → `+ 添加` → **手动配置** → 粘贴下面这段 JSON → 确认 |
| 本机特征 | 仓库路径含中文与全角括号（`C:\Users\Admin（无密码）\…`），`command` 用 PATH 上的 `node`，`args` 用**绝对路径** |
| 握手结果 | 列表出现 `sqli-scanner` 并打绿勾，展开后 **12 个工具全部列出**（`run_scan` / `get_scan_status` / `wait_for_scan` / `get_findings` / `get_report` / `save_report` / `list_scans` / `stop_scan` / `pause_scan` / `resume_scan` / `preflight` / `sqlmap_scan`），描述与 `tools/list` 同源 |
| 真实调用 | 新建任务只让它调 `list_scans`：宿主显示「已调用 1 次 MCP」，14s 后回答「返回了 20 条扫描记录（inFlight 为 0 条，recent 为 20 条）」——正是该工具的 `inFlight/recent` 契约字段 |

```json
{
  "mcpServers": {
    "sqli-scanner": {
      "command": "node",
      "args": ["D:\\projects\\sqli-scanner\\server\\bin\\cli.js", "mcp"]
    }
  }
}
```

**这次真机验证到的两件事**（都是画象仿真测不到的）：中文/全角括号路径下 spawn 正常；
宿主侧对 `tools/list` 的 `description` 是**原样透传**给模型看的，所以描述里的红线（证据口径、默认拒绝回环目标）
会直接影响宿主行为——写描述时要当成产品文案，不是注释。

**仍要注意**：Trae 默认继承系统环境变量，但没有替我们把 `SSRF_ALLOW_PRIVATE` 打开，所以对 `127.0.0.1`
的扫描在宿主里同样会被拒（这是设计如此）；要用宿主扫本机靶场，需要在 `env` 里显式给
`{"SSRF_ALLOW_PRIVATE": "1"}`，并且只对授权目标这么做。
