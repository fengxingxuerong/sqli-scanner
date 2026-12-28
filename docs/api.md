# sqli-scanner REST API 文档

> 引擎默认监听 `127.0.0.1:4567`。所有端点同时挂载在 `/api`（Web 版，Vite 代理）与 `/`（Tauri 版直连）双前缀下，契约完全一致。
> 统一响应包：`{ "code": 0, "data": <任意>, "message": "ok" }`；`code !== 0` 表示业务错误，HTTP 状态码恒为 `200`（业务错误通过 `code` 表达），鉴权失败例外（HTTP `401`）。

---

## 1. 通用约定

- **Content-Type**：请求体为 `application/json`（除导出端点返回裸文本/文件外，所有响应亦为 JSON）。
- **监听地址**：默认 `127.0.0.1`，仅本机可达；容器 / 局域网需显式 `HOST=0.0.0.0`（务必同时配置 `SCAN_API_TOKEN` 与 `ALLOWED_ORIGINS`）。
- **端口**：默认 `4567`，`PORT=xxxx` 覆盖。
- **CORS**：仅放行白名单源（Vite 开发服 + 本机直连 + Tauri 同源），可通过 `ALLOWED_ORIGINS`（逗号分隔）覆盖；无 `Origin` 头（curl / 服务端 / Tauri webview）默认放行。
- **扫描执行模式**：[D356] 设 `SQLI_SCAN_WORKER=1` 时每个扫描在独立子进程执行（崩溃不影响 API，任务会收 `scan_error` 并落 job `error`）。HTTP 契约不变；差异只在服务端内部（报告按需取快照、终态缓存 30s 后回落台账），以及按 `scanId` 利用时不继承扫描会话。

---

## 2. 认证（SCAN_API_TOKEN）

引擎支持**可选** API Token 纵深防御：设置环境变量 `SCAN_API_TOKEN` 后，除「完全只读的公开元数据」外的所有端点（**含扫描报告 / 导出 / SSE 实时流**）均需鉴权。

### 2.1 传递方式（二选一）

| 方式 | 示例 |
|------|------|
| 请求头 `x-api-token` | `x-api-token: <token>` |
| 请求头 `Authorization` | `Authorization: Bearer <token>` |

### 2.2 公开只读路径（无需 token）

| 路径（GET） | 说明 |
|------|------|
| `/health`、`/api/health` | 健康检查。[D236/D358] `data.eventLoop` = 事件循环滞后观测（`{p95Ms, p99Ms, maxMs, samples}`，最近采样窗口，毫秒；CLI/MCP 未启动时全零）——`maxMs` 持续超 100ms 说明有同步长条任务在拖慢 REST/SSE，服务端同时有节流 warn 日志（阈值可用 `EVENT_LOOP_LAG_WARN_MS` 覆盖） |
| `/payloads`、`/api/payloads` | 只读 Payload 模板 |
| `/tampers`、`/api/tampers` | tamper 插件清单 |
| `/exploit/capabilities`、`/api/exploit/capabilities` | 利用能力清单 |
| `/sqlmap/status`、`/api/sqlmap/status` | sqlmap 可用性预检 |
| `/mcp/tools`、`/api/mcp/tools` | [D357] MCP 工具清单 + `inputSchema`（与 stdio `tools/list` 同源；只读、不含目标/凭据，不启动扫描） |
| `/openapi.json`、`/api/openapi.json` | [D357] REST API 的 OpenAPI 3.1 清单（从真实 Express 路由表生成；只读、不含目标/凭据/运行时数据） |

### 2.3 报告 token 护栏（重要）

一旦设置了 `SCAN_API_TOKEN`，以下端点**必须携带 token**，否则返回 `401`：

- `GET /scan/:id/report`、`GET /scan/:id/report/export`、`GET /scan/:id/report/bundle`
- `PATCH /scan/:id/findings/:findingId/triage`
- `GET /sqlmap/:id/report`、`GET /sqlmap/:id/report/bundle`
- `GET /scan/:id/events`、`GET /sqlmap/:id/events`（SSE）
- 所有 `POST` 端点（start / stop / exploit/*）

> 未设置 `SCAN_API_TOKEN` 时以上护栏自动失效（保持本地开发便利），生产 / 局域网部署请务必设置。

---

## 3. 错误码

| code | 含义 |
|------|------|
| 0 | 成功 |
| 401 | 需要 API Token（仅当设置了 `SCAN_API_TOKEN`，且请求未携带） |
| 1001 | `INVALID_TARGET` 无效目标（URL 缺失 / 协议非 http/https） |
| 1002 | `UNSUPPORTED_METHOD` 不支持的请求方法 |
| 1003 | `INVALID_PARAM` 入参非法（JSON 非法 / 配置字段越界 / techniques 非法等） |
| 2001 | `SCAN_NOT_FOUND` 扫描不存在或已结束 |
| 2002 | `ENGINE_BUSY` 引擎忙（并发扫描达上限，默认 8） |
| 3001 | `HTTP_TIMEOUT` HTTP 请求超时 |
| 3002 | `HTTP_ERROR` HTTP 请求错误 |
| 4001 | `DETECT_FAILED` 检测失败 |
| 5001 | `EXTRACT_FAILED` 数据提取失败 |
| 6001 | `OOB_RECEIVER_START_FAILED` OOB 接收端启动失败 |
| 6002 | `OOB_DISABLED` OOB 未启用 / 接收端未启动 |
| 6003 | `TAMPER_INVALID_NAME` tamper 插件缺唯一 name |
| 6004 | `SECOND_ORDER_DISABLED` 二阶注入未开启却调用 |
| 6005 | `EXPLOIT_UNAUTHORIZED` 利用操作未声明 `authorized:true` |
| 6012 | `DETECTOR_CONTRACT_INVALID` 检测器结果违反统一契约（编程错误，正常扫描不应出现） |
| 9001 | `UNKNOWN` 服务器内部错误 / 未知错误 |

---

## 4. 端点清单

### 4.1 健康与元数据（公开只读）

#### `GET /health`

```bash
curl http://127.0.0.1:4567/api/health
```

```json
{
  "code": 0,
  "data": {
    "status": "up",
    "version": "1.1.0",
    "versionSource": "package.json(root)",
    "node": "24.18.0",
    "authEnabled": true,
    "exploitEnabled": false,
    "ratePerSec": 10
  },
  "message": "ok"
}
```

`version` 与 `package.json` 同源（构建期/启动期解析，不再写死字面量）。
字段口径：只放布尔与计数，不放绝对路径/环境变量原文 —— 这条端点是公开只读的。

[D355/D358] `data.ledger.queue` = 台账落盘队列水位：`{pending, inFlight, completed, failed, dropped, failureRate, lastDurationMs, maxDurationMs, lastError}`。
`failed > 0` 或 `dropped > 0` 说明审计在丢（写盘失败 / 队列溢出），必须查盘；[D358] `failureRate` =
`(failed+dropped)/(completed+failed+dropped)`（0..1，分母不含未终结的 pending/inFlight，空队列为 0）。`lastError` 只给类别
（`write-failed` / `queue-overloaded`），原始错误串含路径，只进服务端日志。不暴露 `scanId`。
`lastDurationMs`/`maxDurationMs` 是**入队到落盘完成**的端到端耗时（含排队等待），不是纯写盘耗时。

[D356] `data.jobs` = 心跳过期回收器水位：`{enabled, intervalMs, maxAgeMs, checks, lastRunAt, lastSwept, totalSwept, lastForeignSwept, totalForeignSwept}`。
`enabled=true` 表示当前进程启动了回收器（`server/index.js` 的 `start()`）；`checks` 是轮询次数，
`lastSwept`/`totalSwept` 是收掉的**本进程**过期 `running` 任务数；`lastForeignSwept`/`totalForeignSwept`
是收掉的**别的 owner** 过期租约数。只给计数与阈值，不暴露 `scanId`、目标或路径。
回收语义：`heartbeatAt` 超过 `maxAgeMs`（默认 5 分钟，`SQLI_JOB_STALE_MS` 可调）→ 任务 `error`
（`error=heartbeat-timeout` 或心跳文案）+ 释放并发槽 + `manager.stop()`；`paused` 扫描在 owner
活着时豁免。别的 owner 的 `leaseUntil` 过期则由 reaper 锁内写成 `interrupted` / `lease-expired`，
只释放全局额度、不跨进程停止对方引擎。[D356-4]

#### `GET /mcp/tools`

[D357] MCP 工具清单 + `inputSchema`（公开只读）。返回与 stdio `tools/list` 同源的 `data.tools[]`：
`{ name, description, inputSchema }`，当前 12 个工具；不接收参数、不启动扫描、不含目标或凭据。
适用于 CI、代码生成器、无法先跑 stdio 握手的宿主。

#### `GET /openapi.json`

[D357] REST API 的 OpenAPI 3.1 清单（公开只读）。`servers` 给出 `/api` 与 `/` 两个前缀，
`paths` 只保留一份规范路径（例如 `/scan/{id}/status`），不会把 Tauri 别名重复成两份 operationId。
清单从真实 Express 路由表生成（`server/src/api/openApi.js`），路由增删会同步反映；当前 47 条路径。
请求/响应字段仍以本文档为准，OpenAPI 只承诺方法、路径、路径参数、鉴权与响应类型，不编造字段级 schema。

#### `GET /scans?limit=50&offset=0`

服务端历史清单（**需要 token**：清单含目标 URL 与结论）。数据来自两处合并，同名以内存为准：

- 台账 `data/ledger/`（每次 API 扫描完成/停止时自动登记，`SCAN_LEDGER=0` 关闭）
- 引擎内存里在途/刚结束的扫描

[D413] 分页与计数口径：

- `limit`：本页行数，默认 50，夹在 1..500；`offset`：跳过最新的前 N 条，默认 0（负值/非数字按 0，
  上限 100000）。响应回显 `offset` / `limit`。
- `total`：**全量去重条数** = 台账全量（按 scanId 去重、坏行不计，与 `ledgerSummary().entries` 同口径）
  + 内存中尚未落账的在途扫描数。此前 `total` 等于本页返回行数（台账超 50 条时永远只说 50）。
- 页界按「合并内存行并按时间新→旧排序后」切 `[offset, offset+limit)`，翻页不重不漏。

```json
{
  "code": 0,
  "data": {
    "total": 120,
    "offset": 0,
    "limit": 50,
    "scans": [
      { "scanId": "…", "target": "http://…/item?id=1", "startedAt": "…", "finishedAt": "…",
        "points": 1, "vulns": 1, "dbms": "MySQL", "verdict": "vulnerability_detected",
        "status": "completed", "source": "ledger" }
    ],
    "ledgerRoot": "D:/…/server/data/ledger"
  },
  "message": "ok"
}
```

#### `GET /jobs?limit=50` / `GET /jobs/:id`

[D356] 任务账本（**需要 token**：任务含目标主机）。每次扫描的 `start` / 节流后的 `beat` /
`finish` 追加在 `<data>/jobs.jsonl`，进程重启后仍可查询 —— 这是「API 重启后任务可查询」的落点。

```json
{ "code": 0, "data": { "jobs": [
  { "jobId": "…", "status": "interrupted", "owner": "12345-mf3k-a1b2c3",
    "target": "http://…/item", "startedAt": "…", "updatedAt": "…",
    "heartbeatAt": "…", "endedAt": "…", "error": "owner-gone" } ] }, "message": "ok" }
```

- `status`：`running` / `completed` / `error` / `stopped` / `interrupted`。
- `interrupted` 由两类收尾产生：启动时发现 `owner` pid 已死/无法证明活着；或跨进程 reaper 发现
  `leaseUntil` 过期（`error=lease-expired`）。活着的别的 API 进程不会被启动 sweep 误标。
- `owner` 是每次进程启动生成的 bootId（`<pid>-<time>-<rand>`），所以重启必然不同；pid 部分用于
  启动 sweep 的存活判断。
- `target` 只记 origin+path（剥掉 userinfo 与 query），账本里没有凭据。
- 单个任务不存在 → 404（`2001`）。
- [D356-4] 账本同时是跨进程额度：同一 `scanId` 只能 `claimJob` 一次；全局 `running` 数量由所有
  owner 的账本行派生，`paused` 也占额度。`claimJob` 只解决“同一任务不重复执行”，请求级
  `idempotencyKey` 仍属 D357。

`source` 区分 `live`（引擎内存）与 `ledger`（磁盘台账）。

#### `GET /payloads?dbms=&technique=`

返回只读 Payload 模板；`dbms` + `technique` 同时给出时返回对应模板数组，仅 `dbms` 返回该库全部技术模板，均不传返回全部（含 `fingerprint`）。

#### `GET /tampers`

```json
{ "code": 0, "data": [ { "name": "space2comment", "description": "…" } ], "message": "ok" }
```

#### `GET /exploit/capabilities`

**清单由服务端的接管能力表（`Exploiter` 的 `TAKEOVER_CAPS`）推导**，不再是手抄数组
（2026-09-29 起）—— 手抄一份就会出现「清单说有、动作说没有」，而接口自己正是那份清单，
这类漂移在接口层永远查不出来。

```json
{
  "code": 0,
  "data": {
    "sqlShell": ["MySQL", "PostgreSQL", "SQL Server", "Oracle", "SQLite", "ClickHouse"],
    "fileRead": ["MySQL", "PostgreSQL", "SQL Server", "Oracle"],
    "fileWrite": ["MySQL", "PostgreSQL", "SQL Server"],
    "osShell": ["MySQL", "PostgreSQL", "SQL Server", "Oracle", "SQLite"],
    "matrix": {
      "MySQL": {
        "fileWrite": { "supported": true, "risk": "HIGH", "requiredPriv": "FILE 权限 + secure_file_priv 放行（可写 webshell）" }
      }
    },
    "enabled": true
  },
  "message": "ok"
}
```

- 正向字段（能力 → 支持的 DBMS 列表）只收 `supported: true` 的条目；
- `matrix` 是完整能力表（DBMS → 各能力的 `supported` / `risk` / `requiredPriv` / `note`），
  调用方可据此在 UI 上给出「这条能力要什么权限、有多高危」；
- `enabled` 是 `EXPLOIT_ENABLED` 开关的**当前值**（每次请求现读）。

#### `GET /sqlmap/status`

```json
{ "code": 0, "data": { "available": true, "maxConcurrent": 2 }, "message": "ok" }
```

---

### 4.2 扫描（内置引擎）

#### `POST /scan/start`

启动一次扫描，返回 `{ scanId }`。入参兼容两种形态（均归一化）：

- 文档契约形态：`{ "target": { "url", "method", "bodyParams", "cookieParams", "headerParams" }, "config": {} }`
- 前端扁平形态：`{ "url", "method", "bodyParams", "cookieParams", "headerParams", "config": {} }`

**三种结构化 body 通道**（嵌套结构的注入点只能走这三条，放进 `bodyParams` 会被 `String(v)` 摊成不可注入的畸形值）：

| 入参 | 形态 | 注入点形态 | 说明 |
|---|---|---|---|
| `jsonBody` | JSON 对象（≤10KB） | 叶子点路径，如 `user.id` / `tags.0` | 2026-09-08 起支持，见 `_discoverJsonLeaves` |
| `xmlBody` | XML **字符串**（≤10KB） | 叶子点路径，如 `soap:Envelope.soap:Body.GetUser.id` | 2026-10-01 起支持（对标 ghauri XML·SOAP）。只认「元素 + 文本」形态：注释 / CDATA / DOCTYPE / 正文处理指令一律**整体放弃**（解析失败记 warn 并置 null，不发畸形报文） |
| `graphqlBody` | GraphQL 裸查询**字符串**（≤10KB，`Content-Type: application/graphql` 原文，非 JSON `{query:"…"}` 包裹） | 查询串里的每个双引号字面量一个点（`carrier=graphqlRaw`），param 取参数名（重名 `filter[2]`）或 `literal1` | [D422] 只替换该字面量、查询骨架原样保留；不像 GraphQL 查询串记 warn 并置 null。block string / 未闭合字符串不生点；`variables` 传参请用 `jsonBody` 的 `query` + `variables`（D121 通道）。与 `jsonBody` 同时给时以 `jsonBody` 为准 |

```bash
# GraphQL 裸查询目标（application/graphql）：只换 filter 的字面量，不动查询骨架
curl -X POST http://127.0.0.1:4567/api/scan/start \
  -H 'Content-Type: application/json' \
  -d '{
    "url": "http://target/graphql",
    "method": "POST",
    "graphqlBody": "{ pastes(filter: \"x\") { id title } }",
    "headerParams": { "Content-Type": "application/graphql" },
    "config": { "level": 1 }
  }'
```

```bash
# XML / SOAP 目标：注入点自动取叶子路径，不需要手工标注
curl -X POST http://127.0.0.1:4567/api/scan/start \
  -H 'Content-Type: application/json' \
  -d '{
    "url": "http://target/soap",
    "method": "POST",
    "xmlBody": "<soap:Body><GetUser><id>1</id><name>alice</name></GetUser></soap:Body>",
    "config": { "level": 1 }
  }'
```

```bash
curl -X POST http://127.0.0.1:4567/api/scan/start \
  -H 'Content-Type: application/json' \
  -d '{
    "url": "http://target/page?id=1",
    "method": "GET",
    "bodyParams": {},
    "cookieParams": {},
    "headerParams": {},
    "config": {
      "concurrency": 4,
      "timeoutMs": 10000,
      "retry": 2,
      "timeThresholdMs": 1500,
      "ratePerSec": 3,
      "enableExtract": false,
      "techniques": ["union", "error", "boolean", "time"],
      "proxy": null,
      "auth": { "basic": { "username": "", "password": "" }, "cookie": "", "headers": {} },
      "wafEvasion": { "randomUA": false, "jitterMs": 0, "obfuscate": false, "tamper": { "enabled": false, "plugins": [], "intensity": "medium" } }
    }
  }'
```

**直连模式（对标 sqlmap -d）**：不走 HTTP 请求，直接连数据库执行 SQL。适用于数据库直连场景（内网/本地数据库）。

```bash
curl -X POST http://127.0.0.1:4567/api/scan/start \
  -H 'Content-Type: application/json' \
  -d '{
    "mode": "direct",
    "connectionString": "sqlite:///tmp/test.db",
    "sqlTemplate": "SELECT * FROM users WHERE id={INJECT}",
    "config": {
      "level": 2,
      "risk": 2,
      "enableExtract": true
    }
  }'
```

| 参数 | 类型 | 说明 |
|------|------|------|
| `mode` | `"direct"` | 直连模式标识（有 `db` 或 `connectionString` 时自动识别） |
| `connectionString` | string | 数据库连接串（支持 `mysql://` / `postgres://` / `mssql://` / `oracle://` / `sqlite://`） |
| `db` | object | 替代 `connectionString`：`{ connectionString, driverType, initSql }` |
| `sqlTemplate` | string | SQL 模板，含 `{INJECT}` 标记（引擎替换标记后执行） |
| `driverType` | string | 驱动类型：`memory`（零依赖自检）、`sqljs`/`sqlite`（真实 SQLite，需 sql.js）、`pglite`（真实 PostgreSQL WASM，无需 Docker，`npm install @electric-sql/pglite`）、`mysql`/`postgres`/`mssql`/`oracle`（需注册驱动） |

```json
{ "code": 0, "data": { "scanId": "abc123" }, "message": "ok" }
```

配置字段经白名单 + 边界 clamp 收敛（`concurrency` 1-10、`timeoutMs` 1000-60000、`retry` 0-5、`timeThresholdMs` 100-60000、`level` 1-5、`risk` 1-3、`crawlDepth` 0-3 等），未知字段忽略。

**进阶配置字段**（均已在白名单 `KNOWN_CFG_KEYS` 内，可选）：

| 字段 | 类型/范围 | 说明 |
|------|------|------|
| `level` | 1-5（默认 1） | 检测等级：payload 复杂度 / 边界探测强度 |
| `risk` | 1-3（默认 2） | 风险等级：1 仅 union/error/boolean；2 含 time/stacked/oob；3 额外 OR 变体 |
| `ratePerSec` | number（默认 30） | 请求限速（req/s），0=不限速；按 scanId 独立令牌桶 |
| `concurrency` | 1-10（默认 4） | 并发检测线程数 |
| `retry` | 0-5（默认 3） | 失败重试次数（含指数退避）。[P0-FIX 对标 sqlmap] 2→3；本表此前仍写 2 |
| `timeoutMs` | 1000-60000（默认 30000） | 单请求超时。[P0-FIX 对标 sqlmap] 10s→30s（慢目标上短超时会把正常响应判成失败，并压缩时间盲注判定窗口）；本表此前仍写 10000 |
| `totalTimeoutMs` | 0-86400000（缺省/0 为不限） | 整场扫描上限；超时留下 `SCAN_TIMEOUT` 和未完成结论。与单请求 `timeoutMs` 分开，当前 Web 表单尚无独立入口 |
| `prefix` / `suffix` | string，≤200 字符，默认空 | 注入点原值前 / payload 后拼接（对标 sqlmap `--prefix`/`--suffix`），用于闭合引号/括号 |
| `sessionFile` | 文件名或临时目录路径 | 显式会话文件（白名单校验，拒绝绝对路径/`..`）；下次传同名文件即续跑 |
| `sessionDefault` | bool（默认 false） | 自动落盘 `sqli-session-latest.json`，同 URL 扫描自动 resume（SSE 推 `point_skipped`） |
| `oob` | object | `{ enabled, callbackBase, httpPort(1-65535), timeoutMs(1000-60000), dnsOob(bool), dnsDomain(≤253), dnsPort(1-65535) }`；需 `techniques` 含 `oob` 且 `enabled=true` 才启动接收端（错误码 6001/6002）。`dnsOob=true` 且 `dnsDomain` 非空时，检测器在 HTTP 回调轮未命中后追加 **DNS 外带轮**（生成 `<token>.<dnsDomain>` 触发查询，对标 sqlmap `--dns-domain`）；DNS 端口/域名也可用环境变量 `OOB_DNS_PORT` / `OOB_DNS_DOMAIN` 兜底（REST 配置优先） |
| `crawlDepth` | 0-3（默认 0） | 站内链接爬取深度（对标 sqlmap `--crawl`） |
| `crawlForms` | bool（默认 false） | 解析页面表单生成 body 注入点 |
| `wafEvasion` | object | `{ randomUA, obfuscate, jitterMs(0-5000), tamper: { enabled, plugins[], intensity: low/medium/high } }`；tamper 链按数组顺序应用 |
| `skipStatic` | bool（默认 false） | 对标 sqlmap `--skip-static`：静态参数预筛选（同值去重 + 哨兵探测） |
| `chunked` / `skipUrlencode` / `skipXmlencode` / `skipWaf` | bool（默认 false） | [D199] 协议形态四开关：分块发送 / 注入值不编码 / XML 值不转义 / 跳过 WAF 识别阶段。**只认真布尔**，`1`/`"true"` 会被入口拒绝（引擎按 `=== true` 判定，收下非布尔会造成「REST 收了却不生效」） |
| `retryOn` | string，≤200，合法正则 | [D199] 状态码命中即重试（如 `"408\|429\|50[23]"`），复用 `retry` 余量；入口预编译，非法表达式拒绝启动 |
| `crawlExclude` | string，≤500，合法正则 | [D199] 爬虫 URL 排除正则（如 `"logout\|admin"`）：命中的链接不入队、不取页 |
| `os` | `windows` \| `linux` | [D202] 强制目标 OS：覆盖 UDF 平台与报告指纹标注（命令模板仍按 DBMS 推断） |
| `encoding` | string，≤30，字符集标签 | [D202] 显式页面编码（如 `gbk` / `shift_jis`），覆盖 Content-Type 与 HTML meta 自动探测；解码在两条传输通道同源生效 |
| `charset` | string，≤256，无换行/NUL | [D202] 盲注字节提取的候选字符集（字符按码值合并成区间，最多 8 段） |
| `fingerprint` | bool（默认 false） | [D202] 开启后把已采集信号汇总进 `summary.fingerprint`；不做主动探测，未指定 OS 时字段为 `null` |
| `prefilter` | bool（默认 true） | 参数预筛选（1-2 个廉价探测排除明显无注入点参数，省 50-75% 请求） |
| `autoDynamicBlock` | bool（默认 true） | 对标 sqlmap 动态内容感知：基线两两分块比对标记高频差异块为动态块，后续相似度比对自动排除 |
| `predictOutput` | bool（默认 true） | 对标 sqlmap `--predict-output`：同目标跨点复用常见值二分提取结果 |
| `matchString` | string，≤500 | 对标 sqlmap `--string`：真页面必含文本（锚点判定优先于相似度比对） |
| `notString` | string，≤500 | 对标 sqlmap `--not-string`：假页面必含文本 |
| `matchText` | bool | 对标 sqlmap `--text-only`：剥标签后纯文本不一致即信号 |
| `matchCode` | bool 或 `{true:100-599, false:100-599}` | 对标 sqlmap `--code`：真假状态码不同即信号 |
| `matchRegexp` | string，≤500 | 对标 sqlmap `--regexp`：真响应命中、假不命中即信号 |
| `trueRegexp` / `falseRegexp` | string，≤500 | 分别限定真/假侧需命中的正则 |
| `matchTitle` | bool | 对标 sqlmap `--titles`：真假 `<title>` 不同即信号 |
| `blindRobust` | object | 统计判定分支参数：`{enabled, booleanSamples(1-10), baselineSamples(1-20), timeConfidenceZ(0-5), minStableRatio(0-1), adaptive, concurrency(1-16)}`；详见 `defaults.js` |
| `secondOrder` | object | 二阶注入参数：`{enabled, triggerUrls[], cookieParams, diffJudge}`；[D301] `diffJudge:true`（默认关）= 报错抑制型触发页（ERROR_SIG 签名不可见）的布尔差异判定兜底——探针页/阴性页各复验、归一后两两一致且存在差异才命中（三重防误报，每存储点×触发页多 2 写 3 读） |
| `hex` | bool（默认 false） | [D301] 消费面含枚举+拖库全链：提取标记与模板字面量全 0x 化 ⇒ payload 零引号，`real_escape_string` 全站逃逸目标（如 DVWA sqli medium）拖库可用。仅 MySQL/MariaDB/TiDB 家族，方言不支持 warn + 普通形态诚实空结果 |
| `noSql` | object | 非 SQL 注入补充趟：`{enabled, kinds, concurrency}`；[D203] `kinds` 白名单扩为 `['nosql','graphql','ssti','ldap','xpath']`，`ldap`/`xpath` 走独立探测器但复用同一布尔差异判定与结果聚合 |
| `extractConcurrency` | 1-16（默认 4） | 盲注二分提取并发度 |
| `dumpMaxRows` | 1-50000（默认 50000） | 全量拖库行数上限 |
| `dumpRowLimit` | 1-1000（默认 100） | 单次拖库行数（分页续拉） |
| `dumpConcurrency` | 1-16（默认 4） | 多表拖库并发度 |
| `dumpDatabaseConcurrency` | 1-16（默认 2） | 跨库拖库并发度 |
| `timeBlindSamples` | 3-10（默认 5） | 时间盲注采样次数 |
| `maxColumnsGuess` | 1-100（默认 50） | UNION 列数猜测上限（`defaults.js:104`；本表此前写 10） |
| `useRegistry` | bool（默认 false） | 启用声明式 payload 筛选，对标 sqlmap XML `<test>` 元素；`selectPayloads({ dbms, technique, level, risk, clause, boundary })` 从 672 条声明式条目中筛选匹配 payload |
| `timeBlindCalibrate` | bool（默认 false） | 启用时间盲注标定探针，自动测量目标响应延迟基线 |
| `timeBlindCalibrateMin` | 1-30（默认 1） | 时间盲注标定最小 sleep 秒数 |

> 注：`timeProbeSleepSec` / `timeExtractSleepSec` / `timeBlindSleepSec` 已在 REST 白名单内（2026-09-24 接入），
> 可直接在 `config` 里传；此前"只能改服务端 defaults"的说法已过期。

**授权范围（`config.scope`）**：渗透第一红线，非空即硬拦（不提供"只告警"模式）。支持的条目写法：
`example.com`（含子域）· `=example.com`（仅裸域）· `*.example.com` / `.example.com` · `10.0.0.0/8`（IPv4 CIDR）·
`2001:db8::/32` · `https://a.example.com/portal`（主机 + 路径前缀）· **`127.0.0.1:8140`（主机 + 端口，端口必须相等）**。
带端口的写法是描述本地/内网靶站的自然形式，此前会被整串当主机名而永不匹配。
范围之外 → `code 1004` 且**不发出任何请求**；目标 302 出圈同样被逐跳拦截。

SSRF 与 scope 是两条独立判据：`SSRF_ALLOW_PRIVATE=1`（打内网靶站时用）只豁免回环/私网，
`0.0.0.0/8`、`169.254.0.0/16`（云元数据）、组播/保留段属硬底线，任何 `ALLOW_PRIVATE` 部署都不放行；
确需点名放行某段用 `SSRF_ALLOW_CIDRS`。CLI 默认允许回环/私网，MCP 默认严格；服务端以非回环 `HOST` 部署时也自动启用严格层。

**枚举/拖库（`config.extractScope`）**：对标 sqlmap `--dbs/--tables/--columns/--dump/--current-db/…`
（REST 侧 2026-09-23 才收进白名单）。形状：`{ mode, dbs?, tables?, cols?, keyword?, excludeSysdbs?, blindDump? }`，
`mode` ∈ `dbs|tables|columns|dump|dumpAll|search|schema|users|passwords|currentDb|currentUser|hostname|isDba|privileges|roles|count|commonTables|commonColumns`。
传了合法 `extractScope` 即隐含打开 `enableExtract`（与 CLI `enableExtract: args.dump || enumActive` 同一口径）——
否则接口会回 200 + 空 `report.data`，把"没枚举"说成"库里没东西"。

**[D300] 盲注 opt-in 拖库（`extractScope.blindDump`）**：`true` 时 boolean/time 命中会逐字节提
`current_user()/database()/version()` 标量进拖库数据区。**默认关**——单值上百请求，只在用户明确
同意后开启（与 CLI `--blind-dump`、MCP `run_scan blindDump:true` 同一口径）。允许无 `mode` 单传
（`{ "extractScope": { "blindDump": true } }`）：引擎照走全量拖库分支，二阶命中则自动走
「存储→触发页」拖库扩展通道（无需开关）。

**参数级别与"给了没测"**：`cookieParams` 需 `level≥2`、`headerParams` 需 `level≥3`（或 `testHeaders:true`）
才会被解析成注入点。低 level 下这些参数**不会**被测试，报告 `summary.constraints` 里必须出现
"cookieParams 未被测试（收到 N 个…）"这类说明 —— 静默跳过比报错更贵，因为它产出的是一个看起来正常的阴性报告。

#### `POST /collection/parse`

[D403] 集合解析（**只解析、不发包**）：把 Burp XML / HAR / Postman Collection / OpenAPI(Swagger) / 单个原始 HTTP 报文
归一成目标清单，供桌面端「批量扫描」导入。请求体 `{ "text": "<集合文件全文>" }`。

```json
{ "code": 0, "data": { "format": "har", "total": 1, "truncated": false,
  "items": [ { "method": "GET", "url": "https://t.local/search?q=1", "label": "GET https://t.local/search?q=1",
               "raw": "GET /search?q=1 HTTP/1.1\r\nHost: t.local\r\n\r\n" } ],
  "warnings": [] }, "message": "ok" }
```

- `raw` 是归一化后的**原始报文**：客户端用自己的 `parseRequestFile` 还原 body / cookie / header 表单字段，
  与「单个请求文件导入」保持同一套语义（服务端不再另写一套拆分逻辑）。
- 非 http(s) 目标（按 `label` 里的原始 URL 判）与方法不在 `GET/POST/PUT/PATCH/DELETE` 内的条目会被跳过并点名进 `warnings`。
- 单次最多返回 500 条（超出时 `truncated: true` 并在 `warnings` 里说明）；本端点 body 上限 32mb（HAR 动辄数 MB），其余端点仍是 2mb。
- `text` 缺失 / 为空 / 非字符串 → HTTP 400 + `code 1003`。解析不出目标的文本**不抛错**：回 `items: []` + `warnings` 说明原因。

#### `GET /scan/:id`

**请求文件导入**：前端 TargetForm 提供「从请求文件导入」按钮，支持粘贴或上传 Burp/curl HTTP 请求文本，自动解析 URL、方法、请求头、请求体及 Cookie，无需手动填写；CLI 对应 `-r request.txt`。

#### `GET /scan/:id/status`

[D354] 轻量运行态，**只读状态、不读报告正文** —— 轮询/Agent 等待走这条，KB 级且不随报告大小增长。
载荷就是 `ScanManager.status()` 的字段（外加 `source`）：

```json
{
  "code": 0,
  "data": { "scanId": "abc123", "status": "running", "paused": false, "retired": false,
            "startedAt": "…", "finishedAt": null, "points": 3, "vulns": 1,
            "dbms": "MySQL", "elapsedMs": 4200, "source": "live" },
  "message": "ok"
}
```

上下文已回收时回落台账行（`status="finished"`、`source="ledger"`、`retired=true`）；未知 id 回
`SCAN_NOT_FOUND`（**不回 code:0**，否则调用方会把"不存在"读成"已完成"）。完整报告仍走
`GET /scan/:id` / `GET /scan/:id/report`。

#### `GET /scan/:id`

实时报告快照 + **运行态**。运行态必须与报告同源可见：`ScanManager` 的状态（running/paused/…）
记在扫描条目上而不在报告里，此前这条端点只回报告，于是"在不在跑/有没有暂停"在 HTTP 层
无法观测（只能靠 SSE 长连接），`pause` 的返回就成了自证。

```json
{
  "code": 0,
  "data": {
    "scanId": "abc123",
    "status": "running",
    "source": "live",
    "state": { "scanId": "abc123", "status": "running", "paused": false, "retired": false,
               "startedAt": "…", "finishedAt": null, "points": 1, "vulns": 1, "dbms": "MySQL", "elapsedMs": 4200 },
    "target": {}, "points": [], "vulns": [], "data": null, "riskLevel": "…", "summary": {}
  },
  "message": "ok"
}
```

上下文被回收（完成后 `SCAN_RETIRE_TTL_MS`，默认 30s）之后回读台账，此时 `source="ledger"`、
`state.retired=true`。

#### `GET /scan/:id/events`

SSE 实时进度流，事件结构 `{ type, scanId, ts, payload, seq }`（帧内含 `id:` 行），事件类型见 [§6](#6-sse-事件类型)。
断线重连带 `Last-Event-ID` 时回放游标之后缓冲的事件；终态事件（completed/error/stopped）后服务端主动收尾。首次订阅也须带 `lastEventId=0`（从头回放）——否则秒级完成扫描的 `scan_completed` 可能在握手前已 emit，前端永久停在 running、下一目标无法开始（[D383] 真机修复）。

#### `POST /scan/:id/stop`

```json
{ "code": 0, "data": { "stopped": true, "status": "stopped" }, "message": "ok" }
```

三种情形可区分（与 pause/resume 同一口径）：未知/已回收 → `code 2001`；
已是终态（completed/error/stopped）→ `code 0` + `{ stopped:false, alreadyFinished:true, status }`，
**不会**把正常跑完的扫描改写成"被停止"。

#### `POST /scan/:id/pause` / `POST /scan/:id/resume`

暂停在**请求边界**生效：暂停期间不再向目标发包。此前它只在「点边界」生效，而一个点是几十上百个
包 —— 点了暂停流量照发，接口却回成功，这就是「自证」。

```json
{ "code": 0, "data": { "paused": true }, "message": "ok" }
```

- 未知 id / 上下文已回收 → `code 2001`（`SCAN_NOT_FOUND`）；
- `pause` 打在不在运行中的扫描上 → `code 2001` + `{ "paused": false }`（"扫描不在运行中，无法暂停"）；
- `resume` 打在未暂停的扫描上 → `code 2001` + `{ "resumed": false }`（"扫描未处于暂停状态"）。

#### `POST /scan/:id/point/:pointId/retest`

单点重测：带新 config 只重跑指定注入点（调参验证省分钟级等待）。`pointId` 需来自同一份报告；
引擎按 `location:param` 锁定单点（跨扫描 pointId 不稳定），请求量从数百降到几十。

请求体（均可选，仅覆盖想调整的项）：

```json
{ "config": { "level": 3, "risk": 2, "techniques": ["boolean", "time"] } }
```

响应：

```json
{
  "code": 0,
  "data": {
    "scanId": "新扫描 ID（事件流/报告与普通扫描一致）",
    "point": { "id": "…", "location": "url", "param": "id", "encoding": null },
    "configApplied": { "level": 3, "risk": 2, "tamper": null, "techniques": ["boolean", "time"] }
  },
  "message": "ok"
}
```

错误码：`1002` 基线扫描不存在 / `1002` 注入点不存在（pointId 需来自同一报告）/ `1002` 基线缺目标信息；重测自动剥离子项 `extractScope`（避免重复枚举与误触发写入），scope 与 SSRF 校验与全扫一致。

#### `PATCH /scan/:id/findings/:findingId/triage`

人工裁决（交付层标注：**不改变** verdict、风险等级、漏洞条数或退出码）。`findingId` 可传
报告里的 `vuln.id`，也可传稳定 `findingKey`（跨复扫不变；报告中每条 vuln 都带该字段）。

请求体（只允许这两个字段，未知字段 → `1003`）：

| 字段 | 必填 | 说明 |
|---|---|---|
| `status` | 是 | `open` / `confirmed` / `false_positive` / `accepted_risk` |
| `note` | 否 | 备注，trim 后 ≤ 2000 字符 |

```json
{ "code": 0, "data": { "findingKey": "GET http://host/item|url|id|boolean",
  "triage": { "status": "false_positive", "note": "人工复现为页面差异", "updatedAt": "2026-10-22T00:53:28.273Z" } }, "message": "ok" }
```

读取报告、导出（JSON/HTML/Markdown/CSV/SARIF）与 MCP `get_findings`/`get_report` 会合并
`vuln.triage` 与 `summary.triage`（SARIF 误报映射为 external suppression）。错误：
`1003` 非法状态/字段/备注过长；`2001` 扫描或 finding 不存在。

落盘（[D355]）：`<ledger>/triage.json` 是快照（`{version:2, findings, logBytes}`），
`<ledger>/triage.json.log.jsonl` 是 append-only 日志 —— 每次 PATCH 只追加一行，读时「快照 + 重放
`logBytes` 之后的尾巴」。因此多进程（桌面端 + CLI / 双实例）共用一个 data 目录时不会互相覆盖裁决；
日志攒到 256KB 会把两者压实成新快照，但**不截断日志**（截断需要跨进程锁）。语义仍是
last-write-wins：同一 finding 被两人同时改，后写的生效。

#### `GET /scan/:id/report`

完整报告（`ReportModel`），附 `source`（`live` 内存 / `ledger` 台账回读）。
扫描上下文完成后仅保留 `SCAN_RETIRE_TTL_MS`（默认 30s），之后由台账兜底 —— 历史报告的
可读性不依赖浏览器缓存。

```json
{
  "code": 0,
  "data": {
    "scanId": "abc123",
    "target": { "baseUrl": "…", "method": "GET", "bodyParams": {}, "cookieParams": {}, "headerParams": {}, "config": {} },
    "startedAt": "…", "finishedAt": "…",
    "dbms": "MySQL",
    "points": [ { "id": "p1", "location": "url", "param": "id", "originalValue": "1", "confirmed": true, "technique": "union", "dbms": "MySQL" } ],
    "vulns": [ { "id": "v1", "pointId": "p1", "technique": "union", "dbms": "MySQL", "riskLevel": "High", "payloads": ["…"], "description": "…", "evidence": "…", "trace": null } ],
    "data": { "databases": [], "tables": {}, "columns": {}, "rows": {} },
    "riskLevel": "High",
    "summary": { "totalPoints": 1, "totalVulns": 1, "byTechnique": {}, "byRisk": {} }
  },
  "message": "ok"
}
```

#### `GET /scan/:id/report/bundle`

整套报告 ZIP（`application/zip`，带 `Content-Disposition` 与 `Content-Length`）。包根目录
`sqli-report-<id>/`，固定含 `report.html`、`report.json`、`report.md`、`report.csv`、`report.sarif`
与 `manifest.json`（记录 scanId / engine / generatedAt / 每文件字节数与 MIME）。
与单格式导出共用同一渲染器；扫描不存在返回 `404`。

#### `GET /scan/:id/report/export?format=json|html|csv|markdown|md|db-json|sarif`

导出报告，返回**裸内容**（非 `{code,data,message}` 包装），`Content-Disposition` 附带文件名。
历史扫描（内存已回收）同样可导出：读台账里的原始报告，走同一条渲染路径，不另写一套格式。

[D355] 响应是**分块写出**（chunked transfer）：正文按 32K 字符分段写、尊重 socket 回压，
**不带 `Content-Length`**。所以别指望从响应头读文件大小；下载端按流落盘即可。

| format | 说明 |
|------|------|
| `json` | 完整报告 JSON（`target` 脱敏形态） |
| `html` | 内联样式单页 HTML |
| `csv` | 漏洞表 + 拖库数据（BOM 头，Excel 不乱码；公式前缀转义） |
| `markdown` / `md` | Markdown 报告（适合贴工单） |
| `db-json` | 仅拖库数据部分（`report.data`） |
| `sarif` | SARIF 2.1.0（供代码扫描平台/GHAS 消费） |

失败形态（这是**文件下载**端点，不能用 200 表达失败，否则前端 `res.ok` 会把错误体存成报告文件）：

| 情形 | 响应 |
|------|------|
| 扫描不存在/未落台账 | `404` `{code:2001}`，且**不带** `Content-Disposition` |
| `format` 不在白名单 | `400` `{code:1002}` |
| `db-json` 而本次没有枚举/拖库数据 | `400` + 指明下一步（带 `config.extractScope` 或 `enableExtract` 重扫）；不再回 200 + `"null"` 的 4 字节空附件 |

#### `GET /scan/:id/diff?base=<scanId>`

与**基线扫描**对比（复测场景：同一目标前后两次扫描差了什么）。`base` 必填 —— 缺失时回
`code 1` 并指明正确写法 `/api/scan/<id>/diff?base=<scanId>`；任一份报告不存在 → `code 2001`
（消息区分"当前扫描不存在"与"基线扫描不存在"）。

```json
{
  "code": 0,
  "data": {
    "base": { "id": "…", "finishedAt": "…", "vulnCount": 3, "riskLevel": "high" },
    "current": { "id": "…", "finishedAt": "…", "vulnCount": 1, "riskLevel": "medium" },
    "fixed": [], "added": [], "remaining": []
  },
  "message": "ok"
}
```

对比单位不是 `vuln.id`（跨扫描不稳定），而是**点位指纹**（`location:param` + 技术通道）：
`fixed` = 基线有、这次没有；`added` = 这次新出现；`remaining` = 两边都有。

#### `POST /scan/:id/report/ai`

调用 AI 生成漏洞报告描述与修复建议。**不接受任何请求参数**——key/model 组合仅由服务端
环境变量控制（防他人通过 API 选择不同 key 烧配额）。限速：每 IP 每分钟 3 次（429）。

```bash
curl -X POST http://127.0.0.1:4567/api/scan/abc123/report/ai
```

环境变量（真实取数源 `server/src/services/ReportAI.js`）：`AI_REPORT_API_BASE`（OpenAI
兼容 endpoint，数据外发 opt-in——未设置时返回 409，不会静默外发）+ `AI_REPORT_KEY_1..3`
（至少 1 个即启用，失败/429 自动同角色降级再跨角色降级）。角色流水线固定为
analyst→writer→reviewer；超时由 `AI_REPORT_TIMEOUT_MS` 控制（默认 600s，REST 与 CLI 共用），
整场另有 `AI_REPORT_TOTAL_TIMEOUT_MS`（默认 600s）总闸，分步模式单章 `AI_REPORT_STEPWISE_TIMEOUT_MS`
（默认 120s）。生效值可直接查 `GET /scan/:id/report/ai/limits`，不要按旧文档的 120s 估算。
`AI_REPORT_MODEL_1/2/3`（[D192]）可分别覆盖三个角色的模型名（不设即默认裸名）——自建/本地
网关常强制 `provider/model` 全名（如本机 dsh 网关对裸名一律 400），覆盖后同款模型仍可用。
`AI_REPORT_API_BASE` 须是**完整的 chat/completions URL**（服务端原样 POST，不拼路径）。

`AI_REPORT_MASK`（[D205]/[D275]）：默认 `1`/未设 = 脱敏（prompt 里 host 写成 `<目标Host>`、路径写成 `/***`，
query 值与注入点原始参数值也替换为 `***`，**PoC 因此不可直接复现**）；设 `0` 时 host 与路径原样进 prompt，
适用于**本机/自建**网关。注意报告正文里同时会带引擎实测判据（真/假响应长度、长度差、差异偏移与差异片段，
取自 `vuln.trace`），这不是模型编的——脱敏只影响 URL 与参数值，不影响判据。

> CLI 侧同一能力用 `--ai-report [dir]`（[D205]，落 `ai-report.md` + `ai-report.json`），
> 与 REST 共用同一 `ReportAI.js` 和 `AI_REPORT_TIMEOUT_MS`（默认 600s）。

[D412] 报告解析顺序：ScanManager 内存 → 台账 → **sqlmap 桥（内存记录 / 终态快照）**。sqlmap 报告
（`GET /sqlmap/:id/report` 的同一形状）会先映射成内置报告形状再进 ReportAI：`dbms` 只从日志
`back-end DBMS:` 行推断（不猜）；每条 sqlmap 命中映射为一条 vuln，`riskLevel` 固定 `High`
（sqlmap 无分级，命中即按高危口径），`payloads` 用 sqlmap 原始 Payload 行，不补造 trace / cvss；
`summary.verdict` 有命中为 `vulnerability_detected`、0 命中且 `completed` 为
`no_vulnerability_detected`、未正常结束（`error`/`killed`）为 `inconclusive`。因此 sqlmap 报告页的
「AI 分析」同样可用，返回的 `boundary.verdict` 与上述口径一致。

```json
{ "code": 0, "data": { "success": true, "model": "deepseek-v4-flash→glm-5.2→sensenova-6.8-flash-lite", "content": "…", "reviewNote": "✅ 已经过安全审阅角色校验", "pipeline": "analyst→writer→reviewer", "usage": { "prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0 }, "boundary": { "verdict": "vulnerability_detected", "reliable": true, "unverifiedSurfaces": [], "uncoveredSurfaces": [], "triage": { "open": 0, "confirmed": 0, "false_positive": 0, "accepted_risk": 0, "untagged": 0, "total": 0 } }, "trace": [ { "role": "analyst", "model": "…", "status": 200, "finish_reason": "stop", "ms": 1234 } ], "shortPromptRetries": [] }, "message": "ok" }
```

[D275] 正文末尾固定追加 `<!-- engine-boundary -->` 标记的「结论口径与覆盖边界」章节，由引擎
报告字段确定性生成（不是模型生成）：引用报告时必须连同该章节一起引用。`boundary` 是同一份
结构化事实；`usage` 在网关不返回用量时为 `null`（不伪造 0）；`trace` 逐请求记录
role/model/status/finish_reason/ms（不含 prompt 与 key）。`finish_reason=length` 的非空截断
响应按失败处理，不会写进正文冒充完整内容。

> 命中报告缓存（TTL 内同指纹复扫）时返回体额外带 `"cached": true`。缓存键包含
> `boundary` 指纹（verdict/未验证面/未覆盖面/triage），且**半成品/未过审结果不写缓存**。

#### `GET /scan/:id/report/ai/configs`

返回 3 个角色的固定配置预览（role→model 映射在服务端写死）。

```json
{ "code": 0, "data": [ { "role": "analyst", "model": "deepseek-v4-flash", "desc": "漏洞分析+风险评估", "label": "deepseek-v4-flash (漏洞分析+风险评估)" }, … ], "message": "ok" }
```

#### `GET /scan/:id/report/ai/limits`

[D275] 返回当前进程生效的超时矩阵（读 `AI_REPORT_TIMEOUT_MS` / `AI_REPORT_TOTAL_TIMEOUT_MS` /
`AI_REPORT_STEPWISE_TIMEOUT_MS`，默认 600000 / 600000 / 120000 毫秒）。
[D277] 同时回显分步并发度（`AI_REPORT_STEPWISE_CONCURRENCY`，默认 1 = 串行，上限 4）。

```json
{ "code": 0, "data": { "requestTimeoutMs": 600000, "totalTimeoutMs": 600000, "stepwiseTimeoutMs": 120000, "stepwiseConcurrency": 1 }, "message": "ok" }
```

#### `GET /settings/llm` / `PUT /settings/llm`

[D395] 桌面端扫描页「高级设置」里的 LLM API 配置（复用 AI 报告三角色流水线）。
`GET` 返回公开设置（Key 只回掩码，不回明文）：

```json
{ "code": 0, "data": { "apiBase": "https://api.example.com/v1/chat/completions", "hasKey": true, "keyMasked": "****1234", "models": { "analyst": "…", "writer": "…", "reviewer": "…" }, "enabled": true }, "message": "ok" }
```

`PUT` 请求体：`{ "apiBase": "https://…/chat/completions", "apiKey": "sk-…", "clearKey": false, "models": { "analyst": "…", "writer": "…", "reviewer": "…" } }`；
`apiKey` 留空表示沿用已保存的 Key，`clearKey: true` 清除已保存的 Key。校验失败返回 HTTP 400 + `INVALID_PARAM`。
保存后写入 `<ledger>/llm-settings.json`、回写运行期配置并立即生效（无需重启）；`apiBase` 必须是 http(s) 地址。

---

### 4.3 扫描（sqlmap 高级模式）

#### `POST /sqlmap/start`

```json
{
  "target": { "url": "http://target/page?id=1", "method": "GET", "data": "id=1", "cookie": "…", "headers": "X-A: 1\nX-B: 2" },
  "config": {
    "sqlmap": { "level": 1, "risk": 1, "techniques": ["B","E","U","T"], "tamper": [], "dbms": null, "threads": 1, "dump": false, "osShell": false, "fileRead": null, "proxy": null, "timeoutMs": 30000, "retry": 3, "randomUA": false, "flushSession": false, "freshQueries": false, "unionCols": null }
  }
}
```

返回 `{ "code": 0, "data": { "scanId": "sq1" }, "message": "ok" }`。参数以数组形式 spawn 传给 sqlmap（防注入）。
新增参数：
- `flushSession` (bool)：清空 sqlmap 会话缓存重新扫描（`--flush-session`）
- `freshQueries` (bool)：绕过查询结果缓存，每次重新执行 SQL（`--fresh-queries`）
- `unionCols` (string)：限定 UNION 探测列数范围，如 `"1-15"`（`--union-cols`）
- `unionChar` (string)：UNION 探测使用的字符，如 `"null"`（`--union-char`）
- `unionFrom` (string)：UNION 查询 FROM 子句，如 `"dual"`（`--union-from`）
- `smart` (bool)：仅当 payload 在响应中产生显著变化时才深入检测（`--smart`）
- `noCast` (bool)：禁用 CAST 提取（`--no-cast`）
- `hex` (bool)：使用 hex 转换提取数据（`--hex`）
- `noEscape` (bool)：禁用字符串转义（`--no-escape`）

#### `GET /sqlmap/:id/status`

[D404] 轻量运行态（批量队列轮询用，对齐内置 `/scan/:id/status`）：只回状态与计数，不带 `logs` / `vulns` 正文。

```json
{ "code": 0, "data": { "scanId": "sq1", "status": "running", "vulnCount": 1, "logCount": 42 }, "message": "ok" }
```

`status` 取值：`running` / `completed` / `error` / `killed`（用户停止）。未知 id ⇒ `SCAN_NOT_FOUND`。

> [D412] 报告快照：桥在终态把报告落盘到 `<台账目录>/_sqlmap-reports/<scanId>.json`
> （`SQLI_SQLMAP_REPORT_DIR` 可覆盖目录，`SQLMAP_SNAPSHOT_MAX` 默认保留 100 份、超出按 mtime 淘汰最旧）。
> [D426] SQLite 拖库产物落在 `<台账目录>/_sqlmap-reports/artifacts/<scanId>/`，随快照同生命周期（旧快照淘汰时一并删除）。
> 内存记录 60s 回收后，`/report`、`/report/export`、`/status`、`/diff` 与 AI 分析都回退读这份快照，
> 不再 `SCAN_NOT_FOUND`。快照与台账同口径脱敏：`target` 只留 `{url, method}`（url 内嵌凭据打码），
> 日志里的 Cookie/Authorization 行打码，cookie/headers/body 等凭据字段不落盘。
> 仍只能停止内存里的任务：已过 TTL 的 id 调 `/stop` 仍按「任务不存在或已结束」处理。

#### `GET /sqlmap/:id/events` / `POST /sqlmap/:id/stop`

与内置引擎同一套 SSE / 停止契约。

#### `GET /sqlmap/:id/report`

```json
{
  "code": 0,
  "data": {
    "engine": "sqlmap",
    "status": "completed",
    "logs": [ { "level": "success", "text": "…", "ts": "…" } ],
    "vulns": [ { "param": "id", "technique": "boolean-based blind / error-based", "raw": "id=1' AND …" } ],
    "result": {
      "info": { "dbms": "SQLite", "currentDb": null, "currentUser": null, "hostname": null, "isDba": null },
      "databases": [],
      "tables": [ { "database": "<current>", "name": "users" } ],
      "columns": [ { "database": "<current>", "table": "users", "name": "username", "type": "TEXT" } ],
      "dumps": [ { "database": "<current>", "table": "users", "columns": ["username"], "rows": [ { "username": "张三" } ], "rowCount": 4, "truncated": true } ],
      "artifacts": [ { "file": "SQLite_masterdb.sqlite3", "database": "SQLite_masterdb", "tables": ["users"] } ],
      "counts": { "databases": 0, "tables": 5, "columns": 5, "dumpTables": 1, "dumpRows": 4 }
    },
    "artifacts": [ { "id": "SQLite_masterdb.sqlite3", "name": "SQLite_masterdb.sqlite3", "kind": "sqlite", "size": 8192, "database": "SQLite_masterdb", "tables": ["users"] } ],
    "target": { "url": "http://127.0.0.1:8140/item?id=1", "method": "GET" },
    "startedAt": "2026-12-19T01:00:00.000Z",
    "finishedAt": "2026-12-19T01:00:09.000Z"
  },
  "message": "ok"
}
```

（`target` / `startedAt` / `finishedAt` 为 [D412] 新增的元数据字段：只记 url+method，供快照与 AI 报告做上下文。
[D426] `result` / `artifacts` 为 sqlmap 枚举/拖库结构化结果（无枚举动作或旧快照时为 `null` / `[]`）；
报告中拖库数据每表最多保留 200 行、单元格最长 1000 字符，完整数据以下载的 SQLite 文件为准。）

#### `GET /sqlmap/:id/artifacts/:name`

[D426] 下载该次扫描落盘的 SQLite 拖库产物（`Content-Type: application/vnd.sqlite3`、`Content-Disposition: attachment; filename="…"`，流式返回）。`:name` 用报告 `artifacts[].id`；重名产物在落盘时已自动加 `-2`/`-3` 后缀。产物不存在或名字非法（路径穿越/不在报告登记清单）返回 `404` JSON，不泄露服务端路径。鉴权与其它 `/api/sqlmap/*` 接口一致。

#### `GET /sqlmap/:id/report/bundle`

sqlmap 整套报告 ZIP：包根目录 `sqlmap-report-<id>/`，含 `report.json`、`report.html`、`report.md`
与 `manifest.json`（engine=`sqlmap`）。桥没有 CSV/SARIF 渲染器，包内不出现这两类文件；
扫描不存在返回 `404`（下载端点不用 200 表达失败）。

[D435] 本轮有拖库产物（`--dbs`/`--tables`/`--columns`/`--dump` 等）时，报告 `artifacts[]` 登记的 SQLite
文件按 `artifacts/<name>` 一并进包，`manifest.json` 逐文件登记字节数与 MIME（`application/vnd.sqlite3`）。
只认报告登记且 `resolveSqlmapArtifactPath` 校验通过的 id（与 `/artifacts/:name` 同一条路径防护）；
产物文件已过期/读取失败只跳过该文件并 warn，不拖垮打包（仍返回 200）。无拖库产物的扫描包内仍是
`report.json` / `report.html` / `report.md` / `manifest.json` 四件。

#### `GET /sqlmap/:id/report/export?format=json|markdown|md|html`

导出为附件（`content-disposition`）。格式**白名单是 json / markdown / md / html** ——
`html`（D409）是面向小白的独立漏洞报告（含白话说明 + 修复建议 + 可折叠原始 Payload，所有来自 sqlmap 输出的字段做 HTML 转义）；csv / sarif 是内置引擎报告渲染器的交付面，桥侧不假装支持，传了返回 `400`（不做静默降级成 json）。
[D426] json 导出带顶层 `result` / `artifacts`；markdown / html 导出追加「提取结果」段落（表清单、表结构、拖库数据表、SQLite 导出文件清单，HTML 逐字段转义）。

```bash
curl -OJ "http://127.0.0.1:4567/api/sqlmap/sq1/report/export?format=markdown"
# → sqlmap-sq1.md
```

#### `GET /sqlmap/:id/diff?base=<scanId>`

与内置 `/scan/:id/diff` 同契约：拿本次结果跟基线扫描比，输出 `added` / `removed` / `unchanged`，
语义是「修好一个点后重扫一遍」的取证。

sqlmap 桥的 vuln 形状是 `{ param, technique, raw }`，与内置报告的 points/vulns 不同构，
故 diff 键取 **`param::technique`**（同键视为同一条发现）。

- 缺 `base` ⇒ `INVALID_ARGUMENT`（提示正确写法，**不返回空 diff**）；
- 任一侧扫描不存在 ⇒ `SCAN_NOT_FOUND`。

```bash
curl "http://127.0.0.1:4567/api/sqlmap/sq2/diff?base=sq1"
# → { "code": 0, "data": { "added": [], "removed": [ "id::U" ], "unchanged": [ "cat::E" ] } }
```

---

### 4.4 利用模块（破坏性，需 `EXPLOIT_ENABLED=1` + `authorized: true` + 声明授权范围）

七条动作端点（`/exploit/sql`、`/exploit/file-read`、`/exploit/file-write`、`/exploit/os-shell`、
`/exploit/reg-read`、`/exploit/reg-add`、`/exploit/reg-del`）共用一套门槛：

1. 服务端 `EXPLOIT_ENABLED=1`（默认关闭；**每次请求现读**，改 `.env` 后无需猜是否生效）；
2. 请求体 `authorized: true`（前端勾选语义，仅作审计，安全边界是 ①+ token）；
3. **声明授权范围**（`scope` 或 `scanId` 至少其一，否则 `code: 1007`）——
   与 `SCOPE_VIOLATION(1004)` 是两件事：`1004` = 范围给了但目标越界，`1007` = 根本没给范围；
4. 独立限速桶（默认 5 req/s，`EXPLOIT_RATE_PER_SEC` 可调）→ 超限回 `code: 4290`；
5. 目标过 SSRF；给了 `scope` 时按 `scope` 校验，给了 `scanId` 时沿用该次扫描登记的范围。

**写类端点额外加严**（`/exploit/file-write`、`/exploit/os-shell`、`/exploit/reg-add`、
`/exploit/reg-del`、`/exploit/side-effects/cleanup`，会不可逆地修改目标状态）：

6. 必须提供**显式 `scope`** —— 不接受仅凭 `scanId` 间接推断范围（`scanId` 可能已回收、也可能指向另一台主机），否则 `1007`；
7. 必须声明 `confirmDestructive: true`，否则 `6005`（与 `config.productionMode` / `confirmDestructive`、
   `secondOrder.allowWrites` 同一口径）。

> 读类端点（`sql` / `file-read`）只需第 1–5 条；`confirmDestructive` 对它们无意义，
> 传了也不会改变行为。`/exploit/capabilities` 是公开只读端点，不受上述门槛约束。

#### 写副作用：查询与清理（[D90] 2026-10-18，补 P2-5）

写类能力（file-write / os-shell / udf-install / stacked 写）会在目标上留下痕迹。此前只有
`docs/pentest-handover/05` 的人工条款 R5/R6 要求「记录全部副作用并清理」，**代码里没有对应物**。

| 端点 | 方法 | 门槛 | 语义 |
|---|---|---|---|
| `/exploit/side-effects` | GET | **只读，不需 EXPLOIT 门**（与 `ledger show` 同口径） | 返回该次扫描的副作用登记与清理计划；关掉利用能力后仍可查残留 |
| `/exploit/side-effects/cleanup` | POST | **与写类端点同门控**（第 1–7 条全适用） | 执行自动清理；会对目标再发一次命令/写请求，故绝不绕门。按登记类型路由：SQL 类（`DROP FUNCTION` / 反向 DML）走 sql-shell，文件/注册表走 os-shell（[D250] 单一判据 `cleanupChannel`） |

**为什么清理默认不自动执行**：扫描器「自作主张再动一次目标」比不清理更危险 ——
故 `cleanup` 必须显式调用，且撤销动作走与利用同一套 HTTP 客户端与门控，
不新开第二条写链路（避免「有门控的利用 + 无门控的清理」这种半开状态）。

**可逆性分档**（登记时即标注，报告里可见）：`file_write` 可删；`udf_install` 可尝试卸载；
`stacked_dml` 仅在给了反向语句时可逆；**`os_shell` 标 `irreversible`** ——
命令执行起的进程/临时文件无法保证收回（同类工具一致），不假装能清。

**登记是「写前」而非「写后」**：写入失败也留痕（`status: failed`）——
「试过但没记」比「记了失败」危险得多。

#### 形态 A：引用扫描结果（推荐）

```json
{ "scanId": "abc123", "pointId": "p1", "authorized": true, "sql": "SELECT VERSION()" }
```

> `scanId` 形态可省 `scope`（沿用该次扫描登记的范围）——但**写类端点除外**：
> `file-write` / `os-shell` 必须显式给 `scope` + `confirmDestructive: true`。

服务端从该扫描上下文解析 `target` / `point`（含 `boundary`、`echoCols`、`encoding`）与定库结果，
并**沿用扫描作用域的 HttpClient**（cookieJar / `auth` / CSRF / safeUrl / 限速桶）——
需要登录态的目标，利用请求不会再被 401 弹回。响应额外带 `resolvedFrom`，说明实际用了哪个点位：

```json
{
  "code": 0,
  "data": { "ok": true, "type": "select", "delivered": true, "value": "8.0.28",
            "resolvedFrom": { "scanId": "abc123", "pointId": "p1", "location": "header",
                              "param": "x-section", "dbms": "MySQL", "sessionInherited": true } },
  "message": "ok"
}
```

扫描上下文已被回收时回 `code 2001` 并提示改用形态 B 或重扫（不静默降级成"猜一个点位"）。

#### 形态 B：手工给 target + point

```json
{
  "target": { "url": "…", "method": "GET" },
  "point": { "originalValue": "1", "location": "url", "param": "id" },
  "dbms": "MySQL",
  "authorized": true,
  "scope": ["target.example.com"],
  "sql": "SELECT 1"
}
```

手工形态**必须**带 `scope`（没有扫描上下文可沿用），否则回 `code: 1007`。
`point.location` / `point.param` 必填。⚠ 手工形态的 `location` 只能是调用方自己确定的一项，
body/cookie/header 点位与编码点位建议走形态 A，否则等于让用户手抄报告里已有的字段。

#### 结果口径

- `sql-shell`：SELECT 类走标量提取。**`ok:true` 必须带回显值**；投递成功但取不到值时回
  `ok:false` + `delivered:true` + 原因（无回显列 / UNION 打不进该上下文 / 被 WAF 半拦），
  不再用 `ok:true, value:null` 这种自相矛盾的形态。
- `file-read` / `file-write`：受目标 `secure_file_priv` 约束；写文件回读校验失败即 `verified:false`。
- `os-shell`：MySQL 需 `sys_eval` UDF；能力不存在时如实失败并给原因（不是假成功）。

#### `POST /exploit/sql`

任意 SQL 执行。入参形态与其它利用端点一致（形态 A：`scanId` + `pointId`；形态 B：手工
`target` + `point` + `dbms`），额外字段 `sql`（上限 200000 字符）。

```json
{ "code": 0, "data": { "ok": true, "value": "8.0.33", "delivered": true }, "message": "ok" }
```

SELECT 类走标量提取：`value` 就是取回的值；语句投递成功但取不到值时回 `ok:false` +
`delivered:true` + 原因（见上节「结果口径」）。

#### `POST /exploit/file-read` / `POST /exploit/file-write` / `POST /exploit/os-shell`

- `file-read`：额外字段 `path`。
- `file-write`：额外字段 `content`、`remotePath`（≤1MB）。
- `os-shell`：额外字段 `cmd`。

#### `POST /exploit/reg-read` / `POST /exploit/reg-add` / `POST /exploit/reg-del`（[D200]）

Windows 注册表面（对标 sqlmap `--reg-*`；仅 MSSQL `xp_reg*`，非 MSSQL 引擎侧返回
`ok:false` + 原因）。门档：`reg-read` 读类（scope 声明即可）；`reg-add` / `reg-del`
写类（显式 scope + `confirmDestructive:true`——`reg-del` 走 `xp_regdelete` 按值名删除、
不可逆，与 os-shell 同档）。

- `reg-read`：额外字段 `key`（必填）、`value`（可选，缺省读键默认值）。
- `reg-add`：额外字段 `key`、`value`、`data`（必填），`type`（可选，默认 `REG_SZ`）。
- `reg-del`：额外字段 `key`、`value`（必填）。

#### `GET /exploit/side-effects`

- 查询参数 `scanId`（必填）。返回该次扫描的写副作用登记、清理计划与汇总。
- **只读端点，不需 EXPLOIT 门**（与 `ledger show` 同口径）：关掉利用能力后运维仍需
  能查到「目标上留了什么」，否则痕迹不可见比不做清理更危险。
- 响应字段：`effects[]`（每条含 `kind`/`target`/`status`/`reversible`/`cleanedAt`）、
  `plan`（可清理项 + `irreversible[]` + summary）、`summary`（无副作用时为 `null`）。

#### `POST /exploit/side-effects/cleanup`

- 请求体额外字段 `scanId`（必填）。执行清理并逐条回报 `cleaned` / `failed` / `skipped` / `irreversible`。
- **与写类端点同门控**（第 1–7 条全适用）：清理会对目标再发一次命令/写请求，属利用动作。
- 撤销动作经与利用**同一个 HTTP 客户端与同一套门控**执行，不新开第二条写链路。
- **通道路由**（[D250]）：`udf_install` 的 `DROP FUNCTION` 与 `stacked_dml` 的反向语句走
  `sql-shell`；`file_write`（rm/del）与 `reg_write`（reg delete）走 `os-shell`。
  旧实现全部走 os-shell，DROP FUNCTION 会被当系统命令执行 —— 失败不静默，但清理从未成功。
- **写前登记随上下文透传**：手工入参（`target`+`point`+`dbms`）同时带 `scanId` 时，
  `file-write` / `udf-install` / `reg-add` 的写操作会登记到该扫描台账；不带 `scanId`
  则只执行不登记（无账可清，响应里不会假装有）。
- 失败不静默：任一撤销失败都会出现在 `results[]` 的 `failed` 项里（客户须知道哪个残留没清掉）。

---

## 5. 扫描状态机

`pending → running → completed | stopped | error`。

并发上限默认 `8`（`MAX_SCAN_API_CONCURRENT` 覆盖）；扫描进入终态（completed/stopped/error）自动释放并发槽位。
[D356-4] 该上限现在是**跨进程全局额度**：REST 启动先 `claimJob` 把同一个 `scanId` 与 start 行写进
任务账本，再启动引擎；全局 running（含 paused）已满时返回 `ENGINE_BUSY`，不会先启动再补账。
账本关闭（`SQLI_JOB_STORE=0`）时退回本进程 `activeScanCount` 的旧语义。`interrupted` 任务不计入
running，额度随收尾释放。启动限速的跨进程共享另由 `SQLI_MULTI_WORKER=1` 控制（只覆盖
`POST /scan/start` 的分钟级窗口）。

---

## 6. SSE 事件类型

| 事件 | 说明 | payload 摘要 |
|------|------|------|
| `scan_started` | 扫描开始 | `{ scanId, engine?, target? }` |
| `point_discovered` | 发现注入点 | `{ point }` |
| `point_stage` | [D382] 注入点内阶段进度（给前端「实时活动」说明正在做什么） | `{ pointId, param?, location?, stage, techniques?, found? }`；`stage` ∈ `boundary`（闭合前缀）/ `fingerprint`（基线采样与定库）/ `fast`（快速层）/ `slow`（慢速层）/ `adaptive-retry`（WAF 重跑）/ `done`；不含请求/响应正文；空层不播报 |
| `point_testing` | 正在测试注入点 | `{ pointId, technique, param?, location?, tamperRetry? }` |
| `point_skipped` | resume 跳过已完成点 | `{ pointId, reason }` |
| `detection_found` | 检测命中 | `{ pointId, technique, result }` |
| `extraction_progress` | 拖库进度 | `{ db?, table?, count?, totalTables?, doneTables?, note? }`（`count` = 当前表已取行数；[D302] `doneTables/totalTables` 给出表级 ETA，消费端结合事件 ts 估算剩余墙钟） |
| `scan_completed` | 扫描完成 | `{ scanId, vulnCount?, logCount? }` |
| `scan_stopped` | 已停止 | `{ scanId }` |
| `scan_error` | 扫描失败 | `{ scanId, message }` |
| `sqlmap_log` | sqlmap 原始输出行 | `{ level, text }` |
| `sqlmap_vuln` | sqlmap 确认注入点 | `{ param, technique, raw, location?, titles? }`（`location` = 摘要块位置词 GET/POST/COOKIE/…；`titles` = 每条 Type 的 Title） |
| `waf_detected` | 识别到 WAF | `{ vendors: [], suggestions: [] }` |
