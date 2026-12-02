# D357 六批：Agent-first MCP 契约验证（2026-12-02）

> 本批不是完整 D357，交付了六块：**等到终态、预算可声明、重试不重复开扫**（首批）、
> **无需 stdio 握手的工具 schema 出口**（第二批）、**认证配置 authProfile**（第三批）、
> **Burp/curl 原始请求导入**（第四批）、**REST OpenAPI 清单**（第五批）、
> **同机跨进程/重启级幂等**（第六批）。
> 外部参照：Dalfox 的 MCP run/progress/preflight 形态、Nuclei 的 JSONL/CI 消费方式。完整对比见
> [GitHub 同类项目对比与优化路线](GitHub同类项目对比与优化路线-2026-12-02.md)。

## 1. 为什么先做这三个

D352 已修掉 `scanId` 回落、双超时、preflight 真实请求、报告分页四个确定性契约错误。但 agent 仍会：

1. 自己写 `get_scan_status` 忙轮询，浪费宿主回合和 token；
2. 以为传了预算，实际没有任何预算字段；
3. 网络抖动重试 `run_scan`，重复开扫、重复占全局额度。

这三件事都不改变检测算法，风险低、收益直接，所以作为 D357 首批。

## 2. 改动

### 2.1 `wait_for_scan`

```json
{ "scanId": "abc", "timeoutMs": 30000, "pollIntervalMs": 500 }
```

- 终态：`completed` / `stopped` / `error` / `failed` / `interrupted` / `finished`；
- 返回 `terminal / timedOut / waitedMs / next`；`timedOut=true` 只表示本次等待到点，不表示扫描失败；
- `paused` 不是终态，继续等或显式 `resume_scan`；
- 与 `get_scan_status` 共用 `scanStatus()`：内存优先，归档回落台账（字段 `scanId`）。

### 2.2 `run_scan.budget`

```json
{
  "url": "https://target.example/item?id=1",
  "budget": { "ratePerSec": 5, "concurrency": 2, "requestConcurrency": 4, "totalTimeoutMs": 600000 }
}
```

- 四个旋钮走真实 `sanitizeStart`，不是 MCP 层自建旁路；
- 与 top-level `totalTimeoutMs` / 旧 `timeoutMs` 冲突时返回 `INVALID_PARAM`；
- **不暴露 `maxRequests`**：引擎尚无全场请求硬预算，先不承诺做不到的参数（D358 再评估）。

### 2.3 `run_scan.idempotencyKey`

- 同键同目标：返回原 `scanId`，`reused=true`，不重复 `start`；
- 同键换目标：`INVALID_PARAM`，避免把旧目标的扫描结果当成新目标结论；
- 作用域：**同机跨进程/重启**。MCP stdio 入口注入文件索引（默认 `server/data/mcp-idempotency/`，
  `SQLI_MCP_IDEMPOTENCY_DIR` 可改），键与目标只存 SHA-256，不落原始 URL/Token；
- 并发：`withFileLockAsync` 把「查记录 → start → 写记录」串成临界区，两个真实 Node 进程同键
  并发只有一个真正 `start`；文件锁只承诺同机共享文件系统；
- 已知窗口：进程在「引擎已启动、记录尚未落盘」之间崩溃，恢复后同键会再 start 一次；
  彻底消除需要引擎侧持久化事务或 JobStore 的 scan 创建原子操作，本批不冒充已解决。

### 2.4 工具 schema 只读出口

`GET /mcp/tools`、`GET /api/mcp/tools`（公开只读，加入 `PUBLIC_READONLY`）：

```json
{ "code": 0, "data": { "schemaVersion": "2026-12-02", "tools": [ { "name": "run_scan", "inputSchema": { ... } } ] }, "message": "ok" }
```

- 与 stdio `tools/list` 同源：`buildToolDispatch(createToolContext()).listTools()`，不会出现两份定义；
- 供 CI、代码生成器、无法先跑 stdio 握手的宿主直接消费；
- 只读工具契约，不接收参数、不启动扫描、不含目标/凭据。

### 2.5 `run_scan.authProfile` / `preflight.authProfile`

```json
{ "type": "bearer", "token": "..." }
{ "type": "basic", "username": "alice", "password": "..." }
{ "type": "digest", "username": "alice", "password": "..." }
{ "type": "header", "name": "X-API-Key", "value": "..." }
{ "type": "cookie", "cookie": "session=abc; uid=7" }
```

- `bearer/header/cookie` 进入既有 `headers`/`cookie` 通道：预检与开打同形态，cookie/header 仍可被
  TargetParser 识别为注入点；
- `basic` 进入 `config.auth.basic`，由 `mergeAuthHeaders` 生成 Basic 头；`digest` 进入
  `config.auth.digest`，交给 `httpClient` 的挑战-重放；不新造发送旁路；
- 密码/Token 不出现在工具输出；非法类型、空 token、头名/值含 CR/LF 在启动前报 `INVALID_PARAM`。

### 2.6 `run_scan.request` / `preflight.request`

```http
POST /login?next=%2Fhome HTTP/1.1
Host: example.invalid
Content-Type: application/x-www-form-urlencoded
Cookie: session=abc; uid=7

user=alice&pass=secret
```

- 直接接收 Burp/curl 复制的原始请求；`Host` 用于补全 URL，`Cookie` 拆成 `cookieParams`，
  `Content-Length` 不重复携带（由传输层重算）；
- 表单/multipart 的原始 body 单独保留，preflight 按原字节发送，不重新编码；
- 显式 `url/method/body` 优先于原始请求；无 `url` 时必须有可解析的 `request`；
- 原始请求里的 `Authorization`/Cookie 与 `authProfile` 同用时，显式 `authProfile` 最后合并。

### 2.7 `GET /openapi.json` / `GET /api/openapi.json`

- OpenAPI 3.1；从真实 Express 路由表生成（`server/src/api/openApi.js`），路由增删自动同步；
- `servers` 给 `/api`（Web/Vite）与 `/`（Tauri）两个前缀，`paths` 只保留一份规范路径，
  不会把同一操作写成两份 `operationId`；
- 公开只读：不含目标、凭据或运行时数据；公开元数据端点标 `security: []`，其余同时声明
  `x-api-token` 与 Bearer 两种方案；
- SSE 端点返回 `text/event-stream`，导出端点返回文本/二进制，不把全部响应伪装成 JSON；
- 当前 40 条路径；只承诺方法/路径/路径参数/鉴权/响应类型，字段级 schema 仍以 `docs/api.md` 为准。

## 3. 测试

`server/tests/mcp.agent.d357.test.js` 5 例：

1. `wait_for_scan` running → completed，返回终态与 `waitedMs`；
2. 始终 running 时按 `timeoutMs` 返回 `timedOut=true`，不误报完成；
3. `budget` 四个旋钮进入真实 `sanitizeStart` 配置；
4. 同键同目标只 start 一次；同键换目标报错；
5. `budget.totalTimeoutMs` 与 top-level 冲突时报错。

`server/tests/mcp.requestFile.d357.test.js` 6 例：

1. 表单原始请求拆出 URL/method/header/cookie/bodyParams；
2. JSON body 进入 `jsonBody`，原始 body 保留给基线；
3. 显式 `url/method` 覆盖原始请求，但原始 header/body 不丢；
4. 非法原始请求启动前拒绝；
5. `request` 与 `authProfile` 的 Cookie 合并；
6. `preflight` 按原始表单 body 原样发送，不重新编码。

`server/tests/openapi.d357.test.js` 5 例：

1. OpenAPI 3.1、双前缀 `servers`、40 条路径与核心路径存在；
2. 公开只读 `security: []`，数据端点同时给出 header/bearer 方案；
3. `operationId` 唯一，路径参数统一为 `{name}`；
4. SSE / 导出响应类型分流，不一律冒充 JSON；
5. `/api/openapi.json` 与 `/openapi.json` 均公开可达且返回原始规范。

`server/tests/mcp.idempotency.d357.test.js` 5 例：

1. 换 store 实例（模拟重启）仍复用同一 scanId，落盘不含原始键/目标 URL；
2. 同键换目标显式拒绝，且不启动第二次；
3. 两个 store 实例并发同键只 start 一次；
4. 两个真实 Node 子进程同键并发，文件锁只放一个 start；
5. 工具层跨 context 重启仍复用同一 scanId。

`server/tests/mcp.authProfile.d357.test.js` 6 例：

1. bearer 进入 target 的 `Authorization`，不重复写 `config.auth`；
2. 自定义 header 进入 target；
3. cookie 进入 `cookieParams`，可被识别为注入面；
4. basic 进入 `config.auth.basic`，密码不出现在 target；
5. digest 进入 `config.auth.digest`；
6. 未知类型/空 token/头名或 Cookie 含换行均在启动前拒绝，start 次数为 0。

`server/tests/healthRoutes.test.js` 补 1 例：`GET /api/mcp/tools` 返回 10 个工具，`inputSchema.type='object'`，
且 `run_scan` 公开 `budget`/`idempotencyKey`/`authProfile` 字段；工具名与 stdio 清单完全一致。

另跑 `mcp.contract.d352.test.js` 7 例与 `mcp.server.test.js` 10 例，确认工具数变化不影响 stdio/协议。

## 4. 边界

- 不承诺跨主机/NFS 幂等；同机文件锁只覆盖共享文件系统，跨主机需外部租约服务；
- 崩溃窗口：引擎已启动、幂等记录未落盘时进程死亡，恢复后同键会再 start 一次（见 2.3）；
- 不解决 `maxRequests`；当前只有速率/并发/总超时；
- `wait_for_scan` 不主动发 HTTP、不改扫描状态；
- 已补工具 schema 出口、`authProfile`、`request` 原始请求导入、REST OpenAPI 与同机跨进程幂等，但三个真实宿主 GUI 装载仍未交付，D357 不关闭。

## 5. 本批验证

- 定向：`mcp.agent.d357.test.js` 5/5；`mcp.authProfile.d357.test.js` 6/6；`mcp.requestFile.d357.test.js` 6/6；`openapi.d357.test.js` 5/5；`mcp.idempotency.d357.test.js` 5/5；`mcp.contract.d352.test.js` 7/7；`mcp.server.test.js` 10/10；`healthRoutes.test.js` 5/5。
- 全量：`npm test` **4582 tests / 4576 pass / 0 fail / 6 skipped**（263.5s，退出码 0）。
- 门禁：`gate:fast` **26/26、298.5s**；`lint` 0 error / 4 个既有 warning；前两次分别抓到 `applyRequestFile` 圈复杂度 16 与 `applyAuthProfile` 未使用导出，拆分/收口后复跑通过，未放宽基线。facts 重采后 README badge **5167**、服务端 4582/4576，`facts:check` / `readme:check` 通过。
- 说明：先前手工直跑 `node --test` 未带官方 `--test-concurrency=3`，并行负载下时间/限速类断言出现抖动；按官方 `npm test` 口径复跑为 0 fail。

## 6. 复现

```powershell
cd D:\projects\sqli-scanner\server
node --env-file=.env.test --import=./tests/_setup.mjs --test tests/mcp.agent.d357.test.js
node --env-file=.env.test --import=./tests/_setup.mjs --test tests/mcp.authProfile.d357.test.js
node --env-file=.env.test --import=./tests/_setup.mjs --test tests/mcp.requestFile.d357.test.js
node --env-file=.env.test --import=./tests/_setup.mjs --test tests/openapi.d357.test.js
node --env-file=.env.test --import=./tests/_setup.mjs --test tests/mcp.idempotency.d357.test.js
node --env-file=.env.test --import=./tests/_setup.mjs --test tests/mcp.contract.d352.test.js
node --env-file=.env.test --import=./tests/_setup.mjs --test tests/mcp.server.test.js
node --env-file=.env.test --import=./tests/_setup.mjs --test tests/healthRoutes.test.js
```

全量与 `gate:fast` 在批次收口时统一执行；本机全量需把 `C:\Program Files\Git\cmd` 放进 `PATH`。
