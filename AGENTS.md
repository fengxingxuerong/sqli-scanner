# AGENTS.md —— AI 代理 / 自动化驱动指引

> 面向 AI 编码代理（Claude Code / Cursor / MCP 客户端等）与 CI 机器人的操作契约。
> 人读文档见 [README.md](README.md) 与 [docs/](docs)；本文件只写「代理该怎么安全、
> 正确地把这台扫描器跑起来」，与 README 同源核对（改 CLI 面 必须同步本文件）。

## 0. 授权红线（先读这个）

- 本工具是**授权渗透测试**用途。代理代人操作时，**只能扫用户明确给出的目标**；
  MCP 入口默认拒绝内网/回环（`SSRF_ALLOW_PRIVATE=1` 或 CIDR 才放行）；CLI 为本机靶场默认允许回环/私网，
  设 `SSRF_STRICT=1` 可收紧。云元数据/链路本地等基础层在两种入口都无条件拒绝。
- `--risk 3`（高危 payload 池）需要显式 `--confirm-destructive`；利用面（SQL shell /
  文件读写 / OS shell）需要服务端 `EXPLOIT_ENABLED=1`。默认 `AUTH_DECLARATION_STRICT=strict`，
  还要求请求体带结构化声明 `authDeclaration{operator,scope,timestamp,validWindowMs?}`
  （[D366] GUI/CLI/MCP 入口都要发；仅 `authorized: true` 会被 `AUTH_DECLARATION_MISSING` 拒绝）。
  不要替用户「顺手」解锁这两道门，也不要替用户编 operator。
- 扫描结论进报告前，先看 `summary.verdict`：`inconclusive`（会话失效/签名被拒等）**
  不等于**「未检出」，不要向上游汇报成"没有漏洞"。

## 1. 两种驱动方式

### 1.1 CLI（子进程，推荐）

```bash
node server/bin/cli.js --help          # 全部开关；README 的 API/参数表由 npm run readme:check 双向核对
node scripts/one-click-scan.mjs -u "http://target/page?id=1"   # 一条命令出全套报告
```

- **退出码即门禁**：`0` 完成且结论可信、无高危 / `2` 发现 Critical 或 High / `1` 执行失败或**结论不可信、报告未完成**。
  CI 里直接判码，不要去 parse stdout。[D329] 起「目标不可达 / 全被拦截 / 会话失效 / 被 `--timeout` 截断」
  不再判绿——`--allow-inconclusive` 只放行「结论不可信」，**不放行执行失败或超时未完成**（`2` 不受影响），CI 门禁不要默认开。
- 产出固定在 `reports/<主机名>-<时间戳>/`（`manifest.json` 是机器可读清单，先读它再读 report.json）。
- **配置档案**：`--config <file.json>` 预载参数（键=长参数名去前导 `--`，如 `{"level":5}`），
  `--save-config <file>` 把本次非默认参数写回。argv > 档案 > 内置默认；档案含未知键会**拒绝启动**。
- **定向复测**：`-p <param>` 只测指定参数、`--param-filter body` 只测某位置、
  `--param-exclude <regex>` 排除噪声参数（[D41] 对标 sqlmap）。筛选把点位删光时报错退出——
  这说明参数写错了，不是目标没洞。[D253] 两条 CLI 入口（`cli.js` / `one-click-scan.mjs`）
  都走 `server/src/services/scanExit.js` 的 `scanExitCode`：执行失败 **exit 1**，
  不落「看起来正常」的 0 洞报告；`server/tests/scanExit.guard.test.js` 钉住判据与接线。
  [D329] 同一真源还覆盖「结论不可信 / 报告未完成」（`verdict=inconclusive`、`validity.reliable=false`、
  缺 `finishedAt`/`verdict`），默认 exit 1；批量模式里任一目标命中这一档同样收场 exit 1。
  [D329] 主目标 DNS/SSRF 预检失败立即终止；总超时主动 stop 且不落结果报告；被出站守卫拒绝的点计入 `unverifiedSurfaces`。
- **修复回路**：`--fix-prompt [dir]`（[D176]）把命中项渲染成「为什么能注入 / 该怎么改 /
  改完怎么验（复测命令 + 期望 0 命中）」的 Markdown，落在 `<--out>/fix-prompts/` 或指定目录。
  它**不自动改代码**，也不替 agent 判断业务语义；`verdict=inconclusive` 时会先声明口径。
- **复现判定**：`--repro-check [dir]`（[D177]）把每条命中的 PoC 重放 2 次，判定
  `reproduced`（两次一致）/ `single_hit`（不一致，证据不稳）/ `unreplayable`（无 PoC 或发不出去，
  带 `reason`），写进 `vuln.repro` 与 `summary.repro`，并产出 `repro-*.sh` + `.expect.json`。
  **一致 ≠ 漏洞仍存在**；比对前剔除 10 位以上数字与 ISO 时间戳（易变标记），不做相似度。
- **CI 判红口径**（一键扫描）：`--fail-severities <critical|high|medium|low 子集>` 显式
  覆盖退出码判红等级（[D152] 对标 nuclei `-severity`）；不传 = 默认（普通模式 Critical/High、
  diff 模式新增即红）。低于口径的新增会披露不判红——引用「未判红」结论时先看
  `manifest.gate.failSeverities` 确认口径。
- 代理超时预算紧张时：`--retries 1 --http-timeout 5000 --timeout <整场上限毫秒>` 收敛等待；
  `--skip-static` 与 `--smart` 可显著省请求（语义见 help）。

### 1.2 REST API（长扫描 / 面板形态）

服务：`npm run server`（默认 `http://127.0.0.1:4567`，非回环监听强制 `SCAN_API_TOKEN`）。
端点全集见 README「后端 API」表（与代码双向核对）。代理走 REST 的最小闭环：

1. `POST /api/scan/start`（config 白名单外的键会被丢弃并告警——看响应里 dropped 提示）
2. `GET /api/scan/:id/events`（SSE；EventSource 不能带 header，token 走 query）
3. `GET /api/scan/:id/status`（[D354] **轮询用这条**：只回运行态与计数，KB 级、不读报告正文；
   `GET /api/scan/:id` 是完整报告快照，10MB 报告每次轮询都要付整份序列化成本）
4. `GET /api/scan/:id/report` / `GET /api/scan/:id/report/export?format=json|html|markdown|sarif|csv`
   —— 扫描进入终态后**必须直接产出一份漏洞报告并交付**（见 §4.3），不能只回状态或 findings 数量
5. 异常路径：`POST /api/scan/:id/stop | pause | resume`；单点复测 `POST /api/scan/:id/point/:pointId/retest`

**并发旋钮是两个**（[D354]）：`concurrency` 是**点级**并发，`requestConcurrency` 是**请求级**
在飞上限（0/缺省 = `concurrency×4` 且 ≥ 8）。只调前者不等于限住了真实请求量——单点内多检测器
并行 + 采样并发会把它乘大。进程级全局上限默认跟随连接池（`REQUEST_MAX_INFLIGHT` 可覆盖），
水位看 `GET /api/health` 的 `requests`。

**台账落盘是异步队列**（[D355]）：服务端扫描终结时不再同步写盘，任务进 `services/ledgerQueue.js`
串行队列（`recordScanAsync`）。落盘失败/队列溢出只 warn + 计数，不影响扫描结果；要判断"审计是不是在丢"
看 `GET /api/health` 的 `ledger.queue`（`failed`/`dropped` 任一 >0 就要查盘），`lastError` 只给
`write-failed`/`queue-overloaded` 类别（原始错误串含路径，只进日志）。

**裁决是 append-only 日志**（[D355]）：`<ledger>/triage.json` 只是快照（带 `logBytes`），真正写入落在
`<ledger>/triage.json.log.jsonl`。别把快照当唯一真源手工改 —— 会与日志重放结果打架，且跨进程
（桌面端 + CLI）会互相覆盖。日志不截断，读取只重放 offset 之后的尾巴。

**任务状态在 append-only 账本里**（[D356]）：`<ledger>/jobs.jsonl` 记每次扫描的 start / 节流 2s 的 beat /
finish，`GET /api/jobs` 与 `/api/jobs/:id` 读它。`owner` 是每次进程启动的 bootId（形如
`<pid>-<time>-<rand>`）。REST 启动先 `claimJob()` 在同一文件锁内「查重 + 数全局 running + 追加
start」，再把同一个 scanId 交给引擎；同一 scanId 只能被一个进程认领，`maxConcurrent` 是跨进程
全局额度（paused 也占额度）。服务启动时 `sweepOrphanJobs()` 只把 **owner pid 已死/无法证明
活着** 的 running 标成 `interrupted` —— 活着的别的 API 进程不会被误杀。别手工改这个文件：它是
last-write-wins 重放，改单行可能被后面的 finish 覆盖。它只回答「任务跑到哪」，不记进度细节、
不记凭据（target 已剥 userinfo/query）。

**心跳过期会回收**（[D356]）：进程活着但扫描卡死时，`jobReaper` 每 15s（`SQLI_JOB_REAP_INTERVAL_MS`）
读一遍账本，把本进程 owner 下 `heartbeatAt` 超过 5 分钟（`SQLI_JOB_STALE_MS`）的 `running` 标成
`error`（`error=heartbeat-timeout`），发 `scan_error(code=SCAN_TIMEOUT)` 释放并发槽，并调 `manager.stop()`
真正停引擎/Worker。同一个 reaper 还会收 **别的 owner 的过期租约**：锁内 `finishExpiredJob()` 原子写成
`interrupted` / `lease-expired`，只改账本、不跨进程杀引擎；`paused` 在 owner 活着时不按租约回收。
`/api/health.jobs` 可看回收器开关、`lastSwept/totalSwept` 与 `lastForeignSwept/totalForeignSwept`。
租约长度默认等于 `SQLI_JOB_STALE_MS`，可用 `SQLI_JOB_LEASE_MS` 单独覆盖；`claimJob` 只对同一
`scanId` 去重，请求级幂等属 D357。

**扫描可跑在独立进程**（[D356]）：`SQLI_SCAN_WORKER=1` 时每扫描 fork 一个 `scanWorkerMain.js`，
API 只持镜像；路由预生成的 `scanId` 经 RPC 原样传给子进程。`getReport/exportReport/stop/pause/resume`
因此变成 Promise；默认 `0` 时仍是进程内 ScanManager。Worker 模式的报告在终态缓存，30s 后随镜像
回收（与进程内 TTL 同口径），之后读台账。按 scanId 利用**不继承**扫描 Cookie（子进程会话不桥接），
需要会话就显式传 headers/cookies。当前仍是一扫描一进程，**没有复用池**；复用池属后续性能项，
不是 D356 的验收条件。`SQLI_MULTI_WORKER=1` 只把 `POST /scan/start` 的分钟级限速切到
`<ledger>/rate-limit.json` 共享窗口（默认关闭，单进程零磁盘开销）。

## 2. 结果判读（代理最容易读错的五件事）

| 现象 | 正确判读 |
|---|---|
| `vulns: []` 且 verdict=`no_vulnerability_detected` | 引擎按配置跑完且无命中。若你没配认证（`--auth`/`--cookie`/`--refresh-url`），先补认证再下结论。**⚠ 还要看 `summary.unverifiedSurfaces`**：目标整体健康 ≠ 每个注入面都测过（见下行） |
| 报告存在 `summary.unverifiedSurfaces` / `summary.unverifiedSentence` | **[D123]** 有注入点**没能完成有效检测**（被 WAF/守卫拦、或网络层失败），且已按注入面摊开（如「HTTP 请求头 2/2」）。这些点的「未检出」是**没测成**，不是「测了没洞」——引用阴性结论时必须同时声明它们是未验证面，且 `verdictNote` 已带有该提示 |
| 报告存在 `summary.uncoveredSurfaces` / `summary.crawlBrowserFallback` | **[D124]** `uncoveredSurfaces` = 这些注入面**按当前配置压根没测**（如默认 level=1 的 cookie/header/path/表单）；`crawlBrowserFallback` = 请求了 `--crawl-browser` 但降级成 HTTP 爬虫（SPA 的 XHR 面可能整体未发现）。两者都不影响已测面的结论，但引用「未检出」时必须同时声明覆盖缺口 |
| 报告 `vuln.triage` / `summary.triage` 存在 | **[D125]** 这是**人工交付标注**（open/confirmed/false_positive/accepted_risk），不是引擎检测结论；误报仍保留在 `vulns` 中，且**不改变** verdict、风险等级或退出码。对外汇报按裁决口径引用，不要把它当成重新扫描的结果 |
| verdict=`session_expired` / `inconclusive` | 会话半途失效或签名/加密把请求拒了。修认证或配 `--request-script` 后重扫 |
| 报告 `summary.dbmsEvidence.caveat` 存在 | 命中的 DBMS 只有模板适配、未经真引擎验证——对外引用时必须带上该告警 |

## 3. 仓库工程纪律（改代码前必读）

- 每批改动走 **D 编号批次**（见 `TODO.md` 顶部），一次批次 = 代码 + 测试 + README/CHANGELOG 同步 + 门禁全绿。
- **门禁零增长（D347 立规）**：收口清单上限 **57 项**，钉在真源 `scripts/lib/gate-list.mjs` 的 `GATE_CAP`——`closeGateList()` 构造完整清单后即断言，超限直接抛错；`gate:close` / `quality-ledger` / `--list` / `--selftest` 全走这个入口，无处可绕。**新增一条门禁的唯一合法路径是先退役一条**（净项数不增），且当批必须写清「删谁 / 加谁 / 为什么新增的判据不能被退役那条覆盖」。不许上调 `GATE_CAP` 来绕过——上限只在有意识减负时下调。判据自证在 `gate-close.mjs --selftest`（构造第 58 项必须抛）。这条管的是**清单项数**，不等于禁止加强现有判据：在既有门禁内加断言、加 wiring 文件、收紧基线都不受此限。
- `npm run readme:check`：README 与代码**双向核对**。数字类口径（方言分层 / tamper 数 / payload / 端点表）自 D53 起核对；**CLI 旗标类（D68 的 ⑯ / D69 的 ⑰）自 2026-10-14 起才真正双向**——此前门禁只核数字，「加了开关不写文档」一直没人守，实测 CLI 168 个旗标里 README 曾漏 73 个、user-guide 漏 123 个、**`--help` 自己漏 11 个**。判据实现在 `scripts/readme-consistency.mjs`（⑯⑰ 在 `scripts/readme-flag-coverage.mjs`）。
- **收口清单已固化为一条命令：`npm run gate:close`（D71 立；**D143 起 24 项、D144 起 25 项、D145 起 27 项、D175 起 29 项、D178 起 31 项、D179 起 33 项、D182 起 35 项、**D218 起 37 项、D232 起 39 项、D234 起 41 项、D249 起 43 项、**D251 起 49 项、D252 起 51 项、D260 起 52 项、D276 起 54 项、**D280 起 55 项、D343 起 57 项**（57 补 perf 请求预算基线 + 自证——perf:budget 此前只打印不判定，「测了但不钉住」；确定性请求数落盘 `docs/_perf-budget.json`，判据「只许持平或下降」，探针抛错/键缺失 = 结构漂移 exit 2；探针在 `e2e/perf/`，按 D276 的 e2e 入口型三向核对口径接线；**D378 起该 57 项内的 `perf-budget` 改由 `scripts/perf-gate.mjs` 串跑三条判据**——请求预算 / 10MB 正文正则语义一致+病态上限 / 导出结构不变量，项名与项数不变）（55 补批内快门禁 `gate:fast` 的受影响面推导判据自证——见下条分层语义；恒跑组不空转 / 无映射必警告 / 退出码传播 / 自证入口反例，8 组自证）（54 补 AI 报告确定性 mock 网关链路 + 自证 —— 真网关套件在 CI 长期 SKIP；52 补服务端覆盖率门禁 + 排除名单双向自证 —— D259 实测本地 51/51 全绿而 CI `Server coverage gate` 红，同形态第 5 次重演；51 补 MCP 客户端连接兼容性矩阵 + 自证；37 补 `changelog-index` 的 check 与 selftest，39 补 ReDoS 审计，41 补「已作废口径复述」检测，43 补 arch:guard + 自证——D247 实测 gate:close 全绿而 arch 红；49 一次补齐 pre-commit 三道只活在别处的门禁 `error-contract` / `module-loadable` / `version-sync` + 各自证——D202 实测 gate:close 43/43 全绿而提交时 error-contract 红）**；`--quick` 跳最慢三项（lint / typecheck / server-coverage））。** 手写清单如下（漏一条都会被 CI 抓）：`npm run lint` + **`npm run typecheck`** + **七道门禁逐道跑**（`node scripts/{arch,complexity,nesting,duplication,deadcode,debt,typecoverage}-guard.mjs`）+ **各门禁 `--selftest`**（arch 的 12 条判据自证 D249 起） + **预提交三道**（`node scripts/{error-contract-guard,module-loadable,version-sync}.mjs` + 各自 `--selftest`，D251 补：它们只在 pre-commit / CI 跑，收口清单看不见） + **`node --test server/tests/（guard 与 wiring 类测试全量，判据见 scripts/gate-close.mjs 的 wiringTestFiles()，大小写不敏感）`** + `npm run readme:check` + `npm run facts:check` + `node scripts/ref-integrity.mjs` + `node scripts/e2e-wiring-check.mjs`（+`--selftest`）+ **`node e2e/ai-gateway-lab/run-mock.mjs`（+`--selftest`）**（D276 补：真网关套件在 CI 长期 SKIP；mock 网关跑真实 HTTP + 真实 ReportAI 代码，`--selftest` 用 reviewer 空响应证明判据能红）+ **`node scripts/build-portable.mjs --selftest`** + **`node scripts/portable-smoke.mjs --selftest`**（D143 补：交付件链路的两道判据也要自证）+ **`node scripts/labs.mjs --selftest`**（D144 补：本机靶场体检判据的自证）+ **`node scripts/redos-audit.mjs`（+`--selftest`）**（D232 补：检测器正则跑在目标可控的响应体上，灾难性回溯 = 被目标拖死的 DoS 面；静态打分排序 + worker 限时动态探测，1.4s）+ **`node scripts/perf-gate.mjs`（+`--selftest`）**（D343 补请求预算基线、D378 扩为统一性能门禁：`--check` 串跑「请求预算对照 `docs/_perf-budget.json` 只许持平或下降 → 10MB 正文正则语义一致+病态上限 → 导出结构不变量」；此前 perf:budget 只打印不判定；有意改请求预算的批次复跑 `node e2e/perf/request-budget.probe.mjs --write` 并在 CHANGELOG 说明）+ **`node scripts/stale-claim-check.mjs`（+`--selftest`）**（D234 补：已作废口径不得复述回当前文档 —— D130 只扫了主 README，`e2e/` 下两份 README 把「Benchmark 4/12、参考靶场不接门禁」写了 13 天）+ **`node scripts/greenguard-check.mjs`（+`--selftest`）**（D145 补：它只跑在 CI lint，收口清单没有它 ⇒ D143 的 build-portable 被误判恒绿，本地全绿而 CI 红）。 + **`cd server && npm run test:coverage`（D260 补：CI-only 的覆盖率门禁；现委托 `scripts/server-coverage-gate.mjs` 校准多进程合并口径，排除 9 个含 `?query` 隔离实例的测试文件（D275 新增 2 个 AI 链路 guard、D378 补 D368 的 aiHumanInLoop 1 个），另将 3 个计时敏感文件（timeDrift / timeCharset / fetchUsing）移出插桩测量、门禁模式先无插桩串行预跑（D378）——它们仍在 `npm test` 全量执行；阈值 85/74/77 与 include 一律未改）** + **`npm run test:coverage:all`（D363 起由它取代上面那条单独的服务端命令：`scripts/coverage-gate.mjs` 串跑「前端 vitest thresholds 88/77/67/88 → 服务端 server-coverage-gate」，任一红即整体红、失败早停，前端 ~256s + 服务端 ~290s。起因是 D362 实测「本地收口 57/57 全绿，而前端 statements 85.53% < 阈值 88%」——前端阈值此前**只活在 CI**（ci.yml「Frontend tests (with coverage gate)」），本地没人跑这条判据，红了两周没人知道，属「门禁只活在别处」第 N 次重演。挂在**既有** `server-coverage` 项内（项名保留是历史锚点，CHANGELOG 按它记录红绿），清单仍 57 项，符合 D347 零增长）**。
**已漏九次**：D66 漏 typecheck、D70 漏五道门禁、D70b 漏 wiring（基线改完必须跑 wiring —— 防虚高判据在测试里，不在门禁输出里）、D94 前补 typecoverage（D87 起 JSDoc 覆盖跌破基线，pre-commit 被 SKIP_PRECOMMIT 绕过后收口清单里没有它，红到 push 才现——**跳过 pre-commit 的批次，收口清单是最后一道自留地**）、D95 补 e2e:wiring（D93 建的 param-name-lab 有入口从不执行，且该门禁只在 ci-local/CI、收口清单没有它——同一形态第二次重演；判据把注释当接线导致假阳性，一并修+自证）、**D97 修 wiring 收集（2026-10-18：wiringTestFiles() 用大小写敏感的 `includes('Guard')`，把 26 个 `*.guard.test.js`（含 D89 wafExternalParity.guard、wafSamples.guard 与新增 wafRealSamples.guard）漏在收口之外——它们只在 `cd server && npm test` 全量里被兜底跑，gate:close 看不见**）、**D145 补 greenguard（2026-10-24：greenguard 只跑 CI lint，收口清单没有它；D143 把便携包的失败退出收敛到 `failWith()` 后，恒绿判据看不见委托路径，把 build-portable 判成 only-exit-0 —— 本地 gate:close 绿、CI lint 红。判据已识别 failWith + 补自证，并接进收口）**、**D249 补 arch:guard（2026-11-04：它只跑 pre-commit 与 check:all，收口清单没有它——D247 实测 gate:close 41/41 全绿而 arch 红（TargetParser 1241 行）；D145 greenguard「门禁只活在别处」同一形态第三次重演。接进收口 + 12 条判据自证，并显式钉住「单行块注释 console 仍命中」的现行规则契约）**、**D251 补三道（2026-11-04：pre-commit 的 `error-contract` / `module-loadable` / `version-sync` 都不在收口清单里——D202 提交前 error-contract 抓出 5 处裸 Error，而 gate:close 43/43 全绿，同形态第 4 次重演；本批一次接进三道 + 各自证，并补齐 version-sync 在 ci-local 的接线使三向核对成立，43→49 项）**。
- **批内快门禁（D280）**：`npm run gate:fast`——pre-commit（≤1.2s）与收口（~25min）之间的**批内闸**：恒跑组（七道 guard + 预提交三道 + refs/greenguard/changelog-index/台账一致性/孤儿配置键，全静态 ≤1.5min；D316 起补 `quality-ledger --check`——D315 实测改台账数据源未重生成即提交，「gate:fast 绿 ≠ 可以提交」应验）+ 受影响组（按 git 改动自动推导：server/src→命中它的测试 + typecheck:server、scripts→自身 --selftest、前端→vitest + 前端类型、文档→facts/readme、清单→pack-check；推导判据在 `scripts/lib/gateFastPlan.mjs`，自证 `--selftest` 已进收口）。它红必须修；**它绿不等于可以提交**——提级仍以 gate:close 为准（尾行显式声明）。
  scripts 改动只认**真正的 `--selftest` 入口**（逐行跳过注释 + 启动参数上的判断），不认「文件里出现过自证旗标字样」：`ci-local.mjs`（全量执行器）、`gateFastPlan.mjs` / `gate-list.mjs`（库模块）一律不映射、只出警告。D280 收口实测：字符串包含判定把整套 CI 当成一步自证拉起 >240s，并给库模块造出「顶层零断言 exit 0」的恒绿假自证。
- `npm run acceptance`：28 套件验收门禁，提级提交前必跑（缺 MySQL/Docker 时套件如实 BLOCKED/SKIP，不计通过；含 6 个第三方外部裁判 Juice/VAmPI/DVWA/Benchmark/VulnLab/DVGA）。
- 引擎**有意零运行时 npm 依赖**（server 的 runtime deps 除外）；给引擎加能力请用 Node 内置能力。
- 检测判据/定库签名的测试是校准过的——不要为了让测试变绿而放宽断言；行为变化必须有靶场证据。

## 3.5 结论的永远质疑与推翻协议（2026-10-14 立规）

> **前提**：本仓所有对外结论（检出率 / 覆盖率 / 对标 sqlmap / WAF 绕过 / 数据库支持等级）
> 一律视为**未经证实的断言**，直到有**可复现命令 + 落盘产物**支撑。README 的门面数字不是证据，
> 门禁的绿灯也不是——门禁只保证「这条判据此刻没退化」，不保证「判据本身是对的」。
>
> **对外可信度页**：[docs/质量台账.md](docs/质量台账.md)（[D178]）——门禁项数 / 用例 / 覆盖率 vs 阈值 /
> 结论台账状态分布全部由 `node scripts/quality-ledger.mjs` 从真源生成，手改即红（`--check` 已在收口清单）。
> 它**只汇总既有判据的产出，不做能力声明**；要引用检出率之类结论，仍须回到台账里那条 claim 的 `refute_cmd`。

### 一、什么算「关键结论」

| 类别 | 例 |
|---|---|
| 能力声明 | 「检出 19/19」「误报 0/7」「747ms」（注：19/19 正是被 D91 推翻过的实例——见 §三 表与台账 `detect-benchmark-redteam-26`，示例保留缘于此） |
| 对标声明 | 「tamper 84/84」「字面一致 100/115」「6 种真引擎验证」 |
| 效果声明 | 「WAF 绕过 N/N」「某链是首选链」 |
| 安全声明 | 「0 误拦」「护栏不可绕过」 |

### 二、推翻协议（发现一条假数据时按序执行，**不许打补丁**）

1. **停用**：该结论立即标记为**待推翻**（`docs/_claims-ledger.json` 写 `status: refuted`），
   暂停一切对外引用；**禁止**"先留着以后再说"。
2. **列影响面**：grep 出所有引用它的地方——README / CHANGELOG / 报告模板 / 门禁基线 /
   提示词 / 对外话术。**引用它的地方全部作废**，包括"只在某段里顺口提一句"的地方。
3. **作废重做**：不是把数字改小，是**推翻结论本身、按新事实重做**。若新事实改变了某项能力
   的定性（如"绕过有效"变成"无可证增益"），相关实现 / 判据 / 基线一并重做。
4. **记推翻链**：CHANGELOG 写清「原结论 → 反证 → 新结论」，**保留旧数字**并标注作废——
   删掉历史等于把教训一起删了。
5. **补门禁**：能机器化的立即补成 selftest/门禁；不能机器化的进 `docs/_claims-ledger.json`
   的待复核队列，**每批 D 批次至少复核 1 条**。

### 三、已发生的推翻（不是口号，是本仓已执行过的先例）

| 原结论 | 反证 | 新结论 |
|---|---|---|
| 「tamper 挂链可有效绕过 CRS（2→8）」 | 执行器保真度实测只有 **60.7%**（`(?i)` 被吃、`TX/MATCHED_VARS` 未实现） | 保真度修到 **99.3%** 后同一批探针结论全变 → PL1 无增益、PL3/PL4 全零；**旧数字作废** |
| 「dash2hash+hexliterals 是 WAF 首选链」 | 真 ModSecurity 容器实测 **0/19 打穿** | 仅 unionvaluesrow 系 2/19；首选链推荐被 artifact-drift 门禁当场打回 |
| 「3 种数据库真实验证」 | 仓库里实际有 **7 种**引擎的真实验证记录 | 分层重列（真引擎/部分通道/模板适配），且等级写进每份报告的 `summary.dbmsEvidence` |
| 「D57 迁移后测试全绿即等价」 | A/B 快照对比抓出**旧状态机不复位**的真 bug（多字面量场景漏处理） | 迁移即修复；门禁绿 ≠ 行为等价，必须 A/B |
| 「红队检出 19/19、误报 0/7、中位 747ms」（10-05 三轮证据） | 10-17 全量 acceptance 实测 **18/19**：D11-cookie 静默假阴性——`--header "cookie:"` 双处存储 + axios 1.20.0 同名大小写头**后写赢**，服务端永远收到原值（124 探针全打在未注入值上，与「这个站没注入」同形） | D91 双层修复 + 6 例守卫（双向变异有牙）；复跑恢复 19/19。**旧证据 refuted、新证据另立**；`acceptance` 判据 ≥90% 曾把 18/19 判成 PASS ⇒ 判据阈值本身留观 |

### 四、常驻待复核队列（`docs/_claims-ledger.json`）

**以台账为唯一真源**（`status` 字段）：**不在此硬编码任何计数**——读 [质量台账](docs/质量台账.md)
（由 `node scripts/quality-ledger.mjs` 从 `docs/_claims-ledger.json` 生成，`quality-ledger --check`
已进收口清单）。**stale 规则**：本节禁止写「N 条 = X verified / Y refuted / Z unverified」
这类带数字的状态快照——D284 写死 34/25/8/1，到 D366 已漂到 50/38/11/1，两次都是
「代理读的第一份指令」先过期。要引用就跑生成命令取当前真值，或直链台账。
`refuted` 必须保留旧数字、标注作废、指向新证据，并在 CHANGELOG 留推翻链——本仓已执行的
7 条：`detect-benchmark-redteam-26`（D91）、`waf-bypass-legacy-claim`（09-19 重写 + D73）、
`external-judge-dvga-d114` / `graphql-inline-injection-gap`（D121）、`external-judge-benchmark-d114`（D115）、
`boolean-channel-false-alarm-d126`（D126：缺表被误判成能力退化）、
`juice-shop-runnable-local-d137`（D137：把「Juice Shop 本机不可复现」推翻——真因是源码树缺 `data/`、
前端依赖需扁平安装、必须跑 Node 22 而非 24）。

剩余**未验证**条目（禁止对外当结论引用）：

| 结论 | 状态 | 已有的证据 | 待办 |
|---|---|---|---|
| 62 个 WAF 指纹的**真机命中率** | **unverified** | 62 条 matcher + 判据单测；外部双源对拍（wafw00f 18 家 × 36 样本 100%、WhatWaf 27 家 + nuclei Safe3）；真机样本仅 ModSecurity 1/62 | 采集商业云 WAF 授权样本（`docs/WAF-真机样本采集-runbook.md`），补命中率之前只能说「62 条规则 + 构造样本对拍」 |

> 复核命令：`node scripts/verify-tamper-upstream-examples.mjs`（读 `drift` / `excluded` 两字段，
> `drift` 里 `[variant]` = 已对齐、`[queued]` = **已知未修的真缺陷**）。
> 台账里每条都要有**可跑通**的 `refute_cmd`——D127 曾实测出两条指向不存在命令/文件
> （`npm run bench`、`crs-fidelity.mjs`），已修；新增条目时请先跑一遍再写。

## 4. MCP（已落地，D43）

AI 代理宿主（Cursor / Claude Code / VS Code 等）可经 **MCP stdio** 直接驱动扫描器——
「MCP 是 CLI 的一个模式」（对标 dalfox `dalfox mcp` / semgrep `semgrep mcp`）：

```json
{ "command": "node", "args": ["<repo>/server/bin/cli.js", "mcp"] }
```

工具集（11 个）：`run_scan`（异步启动，返回 scanId；走与 REST 同一条 sanitizeStart 白名单 +
SSRF/scope 护栏；可选 `budget`、`idempotencyKey`、`authProfile`，也可用 `request` 直接导入 Burp/curl 原始请求；
[D389] 拖库/定库参数支持 `dbms` / `unionCols` / `hex` / `knownPoint` / `dumpWhere` / `extractScope`）/ `get_scan_status` / `wait_for_scan`（等待终态或超时，
避免 agent 自己轮询）/ `get_findings`（CWE·CVSS·受影响参数·PoC curl；
[D153] 附 `nextSteps` 下一步建议——按结论可信度/未验证面/未裁决态给出可执行动作，
**建议是对既有披露的引用，不是新检测结论**）/ `get_report`（json|markdown|md|html|csv|sarif|db-json；
[D235] 工具输出统一 minify JSON——消费方是代理，token 按字符计费）/
`save_report`（[D389] 把完整报告落盘到 `reports/mcp/` 或 `SQLI_MCP_REPORT_DIR`，返回 savedPath）/
`list_scans` / `stop_scan` / `pause_scan` / `resume_scan` / **`preflight`**
（零 payload 侦察：可达性 + 注入点发现——**开打前先跑这个**）。

[D357] 需要不跑 stdio 就生成强类型客户端时，读 `GET /api/mcp/tools`（公开只读）：返回同源
`data.tools[]`（`name`/`description`/`inputSchema`），不含目标与凭据，也不启动扫描。
REST 端点清单读 `GET /api/openapi.json`（同样公开只读）：OpenAPI 3.1，从真实 Express 路由表生成，
`servers` 同时覆盖 `/api` 与 `/` 前缀；只承诺方法/路径/路径参数/鉴权/响应类型。

`idempotencyKey` 现在是**同机跨 MCP 进程/重启**级：MCP stdio 入口写
`server/data/mcp-idempotency/`（`SQLI_MCP_IDEMPOTENCY_DIR` 可改），键与目标只存 SHA-256；
同键换目标报 `INVALID_PARAM`。文件锁只承诺同机；崩溃窗口见 D357 文档。

红线不变：`risk=3` 需显式 `confirmDestructive=true`（用户同意后才设）；`verdict=inconclusive`
不等于「未检出」（get_findings 的 verdictNote 会提示）。落地前请用 1.1/1.2 的两种方式驱动。

MCP 参数口径：`requestTimeoutMs` 是单请求超时，`totalTimeoutMs` 是整场上限；旧
`timeoutMs` 在 MCP 中是总超时别名，REST 配置中仍指单请求。发现分页使用 `offset/limit`，
报告窗口可加 `section`（仅 JSON）并读取 `nextOffset` 直到 null。详细兼容规则和本机
回归命令见 [docs/agent-装载.md](docs/agent-装载.md)；不能把回归测试当成宿主 GUI 验收。

### 4.1 装载面（D175：能力有 ≠ 装得上）

宿主侧的三个清单已入库，装法与宿主差异见 [docs/agent-装载.md](docs/agent-装载.md)：

| 文件 | 作用 |
|---|---|
| `.mcp.json` | 项目级 MCP 配置（`mcpServers.sqli-scanner` → `node server/bin/cli.js mcp`） |
| `.claude-plugin/plugin.json` | 插件清单（字段与 `server/package.json` 版本号**同一真源**） |
| `skills/sqli-scan/SKILL.md` | 技能说明：必带三条硬口径（`inconclusive` / `unverifiedSurfaces` / `confirmDestructive`）与红线，且必须提到全部 12 个工具名（含 `sqlmap_scan`） |

`npm run agent:check`（含 `--selftest`，已进收口清单与 pre-commit）把三者钉住：版本漂移、
工具改名后技能还在教旧名字、技能里出现越界话术（目标发现 / dork / 自主渗透）都会红。
改 MCP 工具名或加工具时，**同一个批次里同步 SKILL.md**，否则门禁红。

### 4.2 连接兼容性（D252：清单一致 ≠ 宿主连得上）

`npm run mcp:compat` 真 spawn `node server/bin/cli.js mcp`，按 **14 个智能体宿主画像**
（协议版本 / id 形态 / 通知习惯 / 资源与提示探测 / CRLF+BOM / 坏输入 / batch / 并发流水）
写真实字节、逐行读 stdout；挂住即超时即红，结果落 `logs/mcp-compat/compat-matrix.json`。
`mcp:compat:selftest` 用坏 server 夹具与「修前行为注入」自证判据有牙。
两者已接进收口清单、CI、ci-local 与 pre-commit。

**边界**：客户端形态仿真，**不是** Claude Code / Cursor 真机插件装载；宿主 GUI 的插件发现、
信任弹窗、配置解析不在覆盖内（真机装载缺口仍登记在 `docs/agent-装载.md` §五）。
JSON-RPC batch 只保证「不挂住」，不承诺按 batch 语义处理。

### 4.3 接入智能体 / API 后必须直接产出漏洞报告（2026-12-17 立规）

**硬口径**：无论通过 MCP（智能体宿主）还是 REST API 接入，扫描进入终态后**必须直接产出一份
可交付的漏洞报告**；不能只回复「扫完了 / 发现 N 条」或只贴 findings 列表，报告是默认交付物。
有工作区/文件系统时落盘为 Markdown 或 HTML 文件（并附原始报告/证据路径）；无文件系统时在回复
正文给出完整 Markdown 报告。

- **MCP 链路**：`preflight` → `run_scan` → `wait_for_scan` 到终态 → `get_findings` →
  必须调用 `get_report` 取原生报告并交付；有文件系统时用 [D389] `save_report` 把完整报告落盘为
  Markdown / HTML 文件并附 `savedPath`。人类阅读默认 `markdown`（或 `html`），机器/CI 消费用
  `json` 或 `sarif`；完整 JSON 超过 20 万字符窗口时用 `format=json + section` 与 `nextOffset`
  分节读全后再汇总，不得只读第一窗就下结论。`get_report` 失败时在报告中写明失败原因与未完成状态。
- **REST API 链路**：`POST /api/scan/start` → 轮询 `GET /api/scan/:id/status` 到终态 →
  必须调用 `GET /api/scan/:id/report/export?format=markdown|html|json`（或 `/api/scan/:id/report`）
  取得报告并原样交付，不能停在状态快照或 findings 摘要。
- **报告最低内容**：目标与授权范围、扫描配置、`verdict` / `validity`（含 `verdictNote`）、
  `unverifiedSurfaces` 与 `uncoveredSurfaces`、漏洞清单（技术 / CWE / CVSS / 风险 / 受影响参数与位置）、
  每条发现的 PoC 与 Payload 示例、修复建议、限制与残余风险、原始报告与证据位置（报告文件/scanId）。
- **口径纪律**：`verdict=inconclusive` / `session_expired` **不等于**「未检出」；不得隐去未验证面，
  不得手改或编造报告数字，不得把目标不可达或扫描未完成包装成「0 漏洞通过」。
- 实现参考：`skills/sqli-scan/SKILL.md` 的「交付要求」与 `docs/agent-装载.md` §四；本文件与技能说明
  由 `npm run agent:check` 守住装载面一致性。
