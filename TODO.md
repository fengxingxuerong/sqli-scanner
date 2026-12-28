# sqli-scanner 待办清单

> 生成于 2026-09-13 全面审计后。P0 四项已全部完成（见文末「已完成」），本清单按优先级维护后续优化空间。
> 原则：每项标注依赖前提与验证口径，避免「文件存在=能力存在」的误读。

---

## 2026-12-29 批次（一）· sqlmap 一键扫描支持多目标批量（D436）

**目标**：`--engine sqlmap` 不再只能单目标——`--openapi <规范>` / `-m <URL 列表或请求集合>` 展开后逐目标跑 sqlmap，一键出「每目标报告目录 + 批量汇总」。

- 入口：`scripts/one-click-scan.mjs` 分派顺序调整（`--engine sqlmap` 优先于批量转交），批量路径进
  `oneClickSqlmap.mjs::runOneClickSqlmapBatch`；目标源加载复用 `bin/cli/openapiInput.js::loadBatchInput`，
  集合条目映射复用 `bin/cli/batchTargets.js::scanArgsFromRequest`。
- 产出：`<out>/<NN>-<主机>/report.html|json|md + manifest.json`（有产物带 `artifacts/`）+ 根目录 `summary.json`
  （source / totals / exitCode / targets[{index,url,method,status,scanId,vulns,dir,error}]）。
- 退出码：任一目标未完成/失败 → 1（优先于命中）；全部 completed 且有命中 → 2；全部 completed 且 0 命中 → 0。
- 顺带修：`buildSqlmapInput` 读 `headerObj`（`-r` 请求文件 / 批量集合的结构头此前被静默丢弃）→
  `sqlmapHeadersFromObj` 拼成字面量 `\n` 单行串（sqlmap option.py 认；桥 CRLF 闸不破）；
  `bin/cli.js --engine sqlmap --openapi` 从「目标 URL 格式非法」改为清晰早拒并指向 one-click 批量入口。
- 顺带修（测试并发竞态）：三个测试文件的 `_clearForTest()` 会清空并发共享的 `auth.jsonl` 抹掉别的文件
  刚写的事件（E 盘连续两轮命中 0 条）→ 不再清共享文件，断言只依赖自己的 eventId。
- 顺带修（wiring 并发泄漏）：`api.retestGuard.test.js` 桩 `sm.start` 固定返回 `'scan-new'` 不认 claim 的
  `opts.scanId` → 账本 jobId 等不到 finish，占并发额度 5 分钟，wiring 连跑两次即 ENGINE_BUSY → 桩改为返回 `opts.scanId`。
- 边界：批量不支持 `--diff-base` / `--fix-prompt`（显式拒绝）；串行执行。
- 真机（8140）：`-m` 2 目标 19.4s → 命中 1、exit 2；`--openapi` 2 目标 exit 2；SSRF 拦截目标混入 → failed 点名、exit 1。
- 判据：`server/tests/d436.sqlmapBatch.test.js` 7 例。工作副本在 E 盘（`E:\projects\sqli-scanner-d436`，分支 d436）。

---

## 2026-12-28 批次（五）· sqlmap 整套报告 ZIP 纳入 SQLite 拖库产物（D435）

**目标**：GUI「整套报告 (ZIP)」在 sqlmap 模式也要真的「整套」——报告 + 拖出来的数据一起归档，不再分两次下载。

- 端点：`GET /api/sqlmap/:id/report/bundle` 在原有 `report.json/html.md + manifest.json` 基础上，
  把报告 `artifacts[]` 登记的 SQLite 文件按 `artifacts/<name>` 收进包；`manifest.json` 逐文件登记
  字节数与 MIME（`application/vnd.sqlite3`）。
- 安全：只认报告登记且 `resolveSqlmapArtifactPath` 校验通过的 id（与 `/artifacts/:name` 同一条路径防护）；
  artifact 重名时按 `-2`/`-3` 去重，不让同名条目顶掉 ZIP 条目。
- 容错：产物文件已过期/读取失败只跳过该文件并 warn，仍返回 200 出包；无拖库产物的扫描包内仍是四件。
- 判据：`server/tests/d426.sqlmapArtifacts.test.js` 新增 2 例（产物进包 + manifest 登记 + 原始 SQLite 字节；
  缺文件跳过且 manifest 不登记）。
- 文档：README / `docs/api.md` / `docs/user-guide.md` 的「整套报告」口径同步补 `artifacts/*.sqlite3`。

---

## 2026-12-28 批次（四）· 发版冒烟修复：npm 包补回 scripts/lib 运行时依赖（D434）

- **问题**：全局安装 1.5.0 后 `sqli-scanner --help` 报 `ERR_MODULE_NOT_FOUND`（缺 `scripts/lib/diffGateRun.mjs`）—— D429/D431 把 sqlmap 一键入口与 diff 门禁抽进 `scripts/lib/` 后，npm 包构建脚本仍只拷 `one-click-scan.mjs` 单文件。
- **修复**：`scripts/build-npm-package.mjs` 新增 `RUNTIME_SCRIPTS` 清单（`one-click-scan.mjs` + `lib/diffGateRun.mjs` + `lib/manifestFields.mjs` + `lib/oneClickSqlmap.mjs`），按清单逐个拷入 `dist-npm/scripts/`；`files` 增 `scripts/lib`。
- **判据**：`server/tests/npmPackage.guard.test.js` 新增 ⑥ —— 递归追踪 `one-click-scan.mjs` 在 `scripts/` 内的相对 import，未列入 `RUNTIME_SCRIPTS` 即判红（6/6 通过）。
- **真机**：重打 `sqli-scanner-1.5.0.tgz`（558 文件 / 1,537,628 B / SHA256 `D75B9028…C439B3AE`），独立 prefix 安装 207 依赖后 `--help` 正常；包内 `scripts/lib/` 三件套齐。

---

## 2026-12-28 批次（三）· GUI 一键下载整套报告（D433）

**目标**：报告页不再让用户逐格式点四下再自己拼目录；一次下载拿到整套可交付产物。

- 新端点：`GET /api/scan/:id/report/bundle` 与 `GET /api/sqlmap/:id/report/bundle`，返回
  `application/zip`；内置引擎含 HTML/JSON/Markdown/CSV/SARIF，sqlmap 含 JSON/HTML/Markdown。
- 包内固定 `manifest.json`（scanId / engine / generatedAt / 每文件字节数与 MIME），包根目录
  `sqli-report-<id>` / `sqlmap-report-<id>`，解压即可归档。
- ZIP 写入器 `server/src/services/zipStore.js`：store 模式 + CRC32，无第三方依赖；拒绝 `..`、
  绝对路径与反斜杠逃逸。
- 前端报告页「整套报告 (ZIP)」按钮走 `saveBinaryFile`（按文本写会把包写坏），busy 期间与其它
  导出按钮互斥。
- 真机：内置引擎 3 漏洞报告 70,202 B（6 文件）、sqlmap 1 漏洞报告 21,527 B（4 文件），
  Windows `Expand-Archive` 均解压通过；headless Chrome 点击按钮真实落盘 `sqli-report-*.zip`。
- 判据：`server/tests/zipStore.test.js` 4 例、`server/tests/reportBundleRoutes.test.js` 2 例、
  `sqlmapRoutes.test.js` 2 例、前端 `useScan.export.test.tsx` 2 例 / `reportExport.test.tsx` 2 例。

---

## 2026-12-28 批次（二）· sqlmap 模式支持 --fix-prompt（D432）

- `--fix-prompt [dir]`：按注入点/技术通道生成修复提示词，默认 `<outDir>/fix-prompts/`，
  显式目录直接写入；`manifest.files` 登记。
- 复测命令走 sqlmap 入口：技术名 → `--technique` 取值映射，`--sqlmap-args "-p <param>"` 收窄参数。
- 证据只给 sqlmap 原始命中行；`guidanceFor` 接受 sqlmap 技术名，不再退化成「未收录通道」。
- 真机：3 技术 → 3 份提示词，boolean/error/UNION 各自对应改法；外部目录与 manifest 路径验证通过。
- 判据：`fixPrompt.test.js` + `oneClickSqlmap.test.js` 共 17 例。

---

## 2026-12-28 批次 · sqlmap 结果进台账 + diff 门禁（D431）

**目标**：让 sqlmap 模式也能用 CI 的「只对新增判红」语义，而不是每次全量报红。

- `sqlmapReportToLedger` 单向适配：一条 sqlmap 命中的多技术拆成多条漏洞（一条漏洞 = 一个技术通道），
  避免技术集扩张被 diff 误判成「修复 + 新增」；确认注入统一 High，completed 才进台账/参与 diff。
- `one-click-scan --engine sqlmap` 默认写台账（`--no-ledger` 可关），支持 `--diff-base <scanId|auto>`；
  `manifest.json` 增 `diff` 与 `gate.failSeverities`。
- `--diff-base` 执行提取到 `scripts/lib/diffGateRun.mjs`，内置引擎与 sqlmap 共用同一裁决与 `diff.json`。
- 真机（8140，同 URL）：boolean 基线 → 全技术复扫 = 修复 0 / 新增 2 / 仍存在 1 → exit 2；
  同配置复扫 = 新增 0 / 仍存在 1 → exit 0。
- 判据：`server/tests/oneClickSqlmap.test.js` 8 例。

---

## 2026-12-27 批次（二）· 一键 sqlmap 报告出口统一（D429/D430）

**目标**：把「给一个目标 → 交给 sqlmap → 一键扫描 → 一键出报告」在 CLI 交付层补成一条命令，
不再要求用户记住「sqlmap 模式用 bin/cli.js、全套报告用 one-click-scan」两套入口。

- `scripts/one-click-scan.mjs --engine sqlmap`：同构目录（report.html/json/md + manifest.json），
  复用同一 SqlmapBridge、SSRF/scope 守卫与授权声明；退出码 2/0/1 与 CLI 同源。
- 无法兑现的组合显式拒绝：sarif/csv、--diff-base、--fix-prompt、--repro-check、--tamper、-d。
- npm CLI 缺 sqlmap 时给三条可执行引导（便携包 / tools:prepare / SQLMAP_PATH），不再只抛原始错误。
- 真机对账：专属靶场 query-num 上报告与 sqlmap 原始输出（参数/位置/类型/3 条细分标题）四项一致，
  exit 2；safe 对照 0 命中 exit 0；脚本 `e2e/dedicated-lab/oneclick-sqlmap-parity.mjs`。
- 判据：`server/tests/oneClickSqlmap.test.js` 5 例。

---

## 2026-12-27 批次 · MCP 幂等转默认 + 静默过滤证据收紧

**① 幂等 JobStore 转默认（`4f98289f`）**：`SQLI_JOBSTORE` 不再需要手动打开，`SQLI_JOBSTORE=0`
退回 claim 补偿链路；解析抽成 `resolveJobStoreEnabled()`，拼错的值仍按开启处理。
判据 4 例 + 真 stdio 双路径冒烟（默认写账本不写 claim 文件；opt-out 反之），`mcp:compat` 14/14。

**② 「error-only ⇒ 静默过滤」A/B 后收紧为默认严格证据**：旧启发式只要「有 5xx + 存在 error-only 点」
就换算子链重跑，waf=off 目标上会把「boolean 没采到」误读成「被过滤」。现在默认要求静默过滤探针
实证（原始 `AND 1=1-- -` 5xx + 双写真假稳定显著不同）；`SQLI_FILTER_EVIDENCE=legacy` 可回退。

- 真 MariaDB A/B（`bench/filterEvidenceAb.mjs`）：无过滤、只能报错识别的目标上
  旧口径 **230 请求** / 触发 `filterBypass`，严格口径 **129 请求** / 不触发，检出同为 `error`。
- 过滤目标不回归：`e2e/pentest-lab` 13 场景全 PASS，`silent_on` 仍 `on-boolean=1 probe=1`。
- 判据 `server/tests/filterProbe.evidenceMode.test.js` 4 例（无过滤不触发 / 真过滤仍触发 /
  无 error-only 时两条口径一致 / 开关与 5xx 为 0 时零探测）。

**待观察**：严格口径在「error-only 真由过滤造成、但原始探针不返 5xx」的过滤实现上会漏触发；
目前 /bl、/silent、ModSecurity 类样本都覆盖到了，遇到新过滤形态先补样本再放宽。

**③ 任务账本清理策略（本轮补上工具，未自动跑）**：`npm run jobs:compact`（`scripts/jobs-compact.mjs`）
按「终态任务保留 7 天 + 心跳只留最后一拍」重写 `jobs.jsonl`，与服务端共用 `jobs.jsonl.lock`，
锁内重读后再 `rename`；`--dry-run` / `--max-age-days=N` / `--file=` 可调。真账本副本实测
1895 行 → 399 行、310KB → 74KB（-76%），第二次运行报「没有可压缩内容」（幂等）。
注意：过期任务的 `keyHash` 绑定会随之消失（同键重扫会重新起任务）——这是保留期语义，不是缺陷。
判据 `server/tests/jobStore.compact.test.js` 4 例（含「压缩后重放状态与原文一致」）。

---

## 2026-12-22 批次 D430 · 真实环境矩阵 + 规模性能基线 + 发版清理自动化（v1.4.8）

- **发版清理**：`pruneOutputArchives` + `build-npm-package` 成功后自动清 `dist-npm.prev-*`；`stalePortableArtifacts` / `pruneStalePortableArtifacts` + `build-portable` 默认输出目录自动清同平台旧版本目录/zip；自定义 `--out` 不碰同级文件；清理失败不阻断构建。
- **性能基线**：新增 `e2e/perf/scan-scale.probe.mjs`（8 参数 × 并发 4 × union/error/boolean，两轮取中位）与 `docs/_perf-scale.json`（maxRequests=595 / maxMedianMs=10s / maxVulns=0）；`scripts/perf-gate.mjs` 从 3 探针扩成 4 探针，收口清单仍 57 项。
- **真实环境矩阵**：新增 `scripts/reality-matrix.mjs`（`npm run verify:reality`），本机实测 4 PASS（SQLite 11/11、MariaDB 11/11、PostgreSQL OOB A/B、Oracle 检测+拖库）/ 1 SKIP（SQL Server 服务未启且无权限拉起）/ 0 FAIL；PostgreSQL 端口未开但存在 `D:/pg-smoke` 沙箱时自动经 `e2e/run-with-pg.py` 起停。
- **公开基准**：`bench/run.mjs` 默认解析内置 sqlmap 1.10.12 + Python 运行时；DVWA 5 例 3 轮：双方 TP3/FN0/FP0/TN2，我方中位总耗时 12.9s vs sqlmap 82.6s（约 1/6.4，本地小样本，见 `docs/benchmarks/2026-12-22-dvwa.md`）。
- **测试**：新增 `server/tests/d430.engineeringBaseline.test.js` 7 例；扩 resetOutputDir/portable/npm-package/bench selftest 与测试；文档补 README、bench/README、docs/benchmarks 两份记录。
- **收口**：`facts:refresh:fast` → 前端 819/819，服务端 4829（4823 pass / 0 fail / 6 skip，徽章 5642）；`gate:fast` 24/24（33.6s）；`gate:close` 57/57（含 server-coverage 818.4s）。
- **版本与交付**：版本 1.4.8（10 处同步）；便携包 `sqli-v1.4.8-portable-win32-x64.zip` 57,543,745 B / SHA256 `B5D25B61…7D7BD753`，干净解压 + 最小 PATH 实测版本 1.4.8、内置 sqlmap 可用、OpenAPI `allOf` 解析与未解析 `$ref` 告警、内置真扫 3 漏洞；npm 包 `sqli-scanner-1.4.8.tgz` 551 文件 / 1,511,319 B / SHA256 `C8C51570…848086D9`，独立 prefix 安装后 OpenAPI 真靶场 exit 2、3 漏洞（`param=id`）；构建自动清理生效（旧 v1.4.7 便携目录/zip 与 `dist-npm.prev-*`），桌面旧 v1.4.7 zip 已删除。
- **边界**：未新增商业 WAF 真机样本；SQL Server 真机项 SKIP；不 push/tag/publish。

---

## 2026-12-21 批次 D429 · OpenAPI 边界加固 + 批量规模回归（v1.4.7）

- **解析器**：`resolveSchemaNode` 支持 `allOf` 合并（properties/required/type/example）与 `oneOf`/`anyOf` 取首分支；拆 `mergeAllOfSchema` / `pickSchemaVariant` / `resolveSchemaChildren` 守复杂度；循环 `$ref` 深度封顶并告警。
- **测试**：新增 `server/tests/d429.openapiEdge.test.js` 6 例（循环 `$ref`、`allOf`/`oneOf`/`anyOf`、JSON Pointer 转义、500 operation 规模、远程规范直连/302 云元数据 SSRF 拦截、batchPool 300 项并发/故障隔离/全失败）；服务端 4816→4822（4816 pass / 0 fail / 6 skip，徽章 5635），前端 819/819。
- **版本与交付**：版本 1.4.7（10 处同步）；便携包 `sqli-v1.4.7-portable-win32-x64.zip` 57,543,470 B / SHA256 `475CC3C5…628B5F764`，干净解压 + 最小 PATH 实测版本 1.4.7、内置 sqlmap 可用、OpenAPI `allOf` 解析与未解析 `$ref` 告警、内置真扫 3 漏洞；npm 包 `sqli-scanner-1.4.7.tgz` 551 文件 / 1,511,071 B / SHA256 `E6088820…1327787`，安装后 OpenAPI 真靶场 exit 2、3 漏洞；旧 v1.4.6 包已清理。
- **收口**：`gate:fast` 21/21（43.8s）；`gate:close` 57/57（含 server-coverage 944.5s）；旧 v1.4.6 便携包清理；不 push/tag/publish。
- **边界**：真实 DBMS / 商业 WAF 真机证据留待后续；本轮聚焦 OpenAPI 边界、批量池规模与发版。

---

## 2026-12-21 批次 D428 · OpenAPI 目标生成（`--openapi` / `--openapi-base` / `--openapi-tags`）

- **背景**：对标 sqlmap 1.10.12 同名三旗标；原有 `-m/-r` 顺带展开 OpenAPI，但缺专用 `--openapi`（文件/URL）、`--openapi-base`、`--openapi-tags`，解析器也不支持 `$ref`、`servers` 优先级/变量与 Swagger 2.0 参数面。
- **解析器**：`requestCollectionParser.js` 新增文档内 `$ref` 递归解析（未解析引用计数告警）、root→path→operation `servers` + variables、`baseUrl/origin` 补全、tags 过滤、`in:name` 参数去重、cookie 聚合、Swagger 2.0 `formData`/`in:body`、requestBody JSON/字符串、`{var}`→`1`。
- **CLI**：`args.js` 三旗标；新增 `cli/openapiInput.js`（本地/URL 规范经统一 `httpClient` 拉取、origin 取 URL）；`cli.js` 入口互斥与 base 绝对地址校验、`-m` 非规范配 base/tags 拒启；help/README 同步。
- **测试**：parser 30→36、batchTargets +1、新 `d428.openapiCli.test.js` 6、`batchLab.wiring` 接线守卫更新；服务端净增 13 例；E2E 相对 servers + tags 过滤通过。
- **底账**：OpenAPI 三旗标 `gap:P3 → ok`，缺口 29→26（分母 242），生成文件已刷新。
- **npm 包**：`one-click-scan.mjs` 批量/OpenAPI 旗标转交 `server/bin/cli.js` 并补 help；重建 `sqli-scanner-1.4.6.tgz`（551 文件 / 1,510,442 B），安装后真靶场 E2E exit 2、3 漏洞、`param=id`。
- **收口**：facts 前端 819/819、服务端 4816（4810 pass / 0 fail / 6 skip，徽章 5629）；`gate:fast` 22/22（39.1s）；`gate:close` 57/57（含 server-coverage 867.3s）；版本维持 1.4.6，不 push/tag/publish。
- **边界**：不支持外部 `$ref`、OpenAPI 认证流与参数依赖推导；缺省参数仍为占位 `1`。

---

## 2026-12-21 批次 D427 · npm CLI 交付包修复与安装实测

- **背景**：D370 的 `npm:build` / `npm:pack` 从未实跑；D427 首跑发现 `npm:pack` 在仓库根裸跑 `npm pack`，把 2303 文件的 monorepo 打进 tarball，而不是 `dist-npm` 最小交付面。另有 459 个宿主 `.artifact.json` / 日志与 70 个开发/门禁/临时脚本混入。
- **打包修复**：`package.json` `npm:pack` 改为 `npm pack ./dist-npm --pack-destination dist-npm`；`scripts/build-npm-package.mjs` 仅复制 `scripts/one-click-scan.mjs`，复制 `server/src`/`server/bin` 时按 `isIgnoredPackagePath` 过滤 `.artifact.json`、`*.log`、`.tmp-*`、`.DS_Store`、`Thumbs.db`；`buildManifest` 白名单收窄、描述改 CLI 交付包。
- **测试**：`server/tests/npmPackage.guard.test.js` 3→5 例（打包对象、入口脚本白名单、残留过滤）。
- **实测**：`npm run npm:pack` → `sqli-scanner-1.4.6.tgz` 1,505,034 B / 550 文件（修复前 1,883,397 B / 1089 文件）；独立 prefix 全局安装 207 依赖成功；独立 cwd `sqli-scanner --help` exit 0；真扫专属靶场 `product?id=1` exit 2、3 条命中（`id` 的 union/error/boolean）、`report.json` 可解析。
- **收口**：`facts:refresh:fast` → 前端 819/819，服务端 4803（4797 pass / 0 fail / 6 skip，徽章 5616）；`gate:fast` 19/19（38.4s）；`gate:close` 57/57（含 server-coverage 733.4s）；版本维持 1.4.6。
- **文档**：README 安装表新增 npm CLI 包一行并注明仅自研引擎/不含 sqlmap 运行时/未发布 registry；CHANGELOG/TODO 同步。
- **边界**：仅本地打包与验证，不 publish、不推远端/tag；跨平台依赖 Node >=22；`--engine sqlmap` 需本机自备 Python + sqlmap。

---

## 2026-12-21 批次 D426 · sqlmap 枚举/拖库结构化 + SQLite 产物导出（v1.4.6）

- **背景**：D425 后 `--dbs/--tables/--columns/--dump` 结果只在原始日志里；本批把枚举/拖库输出结构化进报告，并把拖库 SQLite 文件做成可下载产物。
- **解析器**：新增 `server/src/engine/sqlmapResultParser.js`（流式解析 `info/databases/tables/columns/dumps/artifacts/counts`；200 行/表、1000 字符/格、2000 表、4000 列上限；Markdown/HTML 片段转义）；新增 `d426.sqlmapResultParser.test.js` 5 例。
- **产物链路**：`sqlmapReportStore.js` 新增 `captureSqlmapArtifacts` / `resolveSqlmapArtifactPath` / `cleanupSqlmapOutDir`，产物落 `<报告目录>/artifacts/<scanId>/`，快照淘汰同步删除；新测 `d426.sqlmapArtifacts.test.js` 4 例；REST 新增 `GET /api/sqlmap/:id/artifacts/:name`；`sqlmapBridge.js` 拖库自动补 `--dump-format=SQLITE`、固定 UTF-8 子进程管道、close 落 `result/artifacts`。
- **入口与前端**：CLI `--out` 复制 `<out>.artifacts/`；MCP `sqlmap_scan` 返回 `result/artifacts`；导出 JSON/Markdown/HTML 带结构化结果；GUI 提取数据 Tab 新增 `SqlmapStructuredView`（表格 + 下载），`tauriBridge.saveBinaryFile` + `fs:allow-write-file` 权限；中英文 i18n 25 键；前端 `sqlmapStructured.d426.test.tsx` 4 例。
- **文档**：README（功能表 + CLI `--out` + API 行）、`docs/api.md`（新端点 + 报告字段）、`docs/faq.md`、OpenAPI 45 端点、CHANGELOG/TODO。
- **实测**：专属靶场 CLI `--dump -T users --columns -T users --tables` → 自动 SQLite 格式、`users` 4 行含中文 `张三`、`SQLite_masterdb.sqlite3` 8192 B 并复制到 `.artifacts/`，临时目录清理。
- **收口**：`facts:refresh:fast` 前端 819/819、服务端 4801（4795 pass / 0 fail / 6 skip，徽章 5614）；`gate:fast` 23/23（187.1s）；`gate:close` 57/57（含 server-coverage 924.7s）；版本 1.4.6。
- **交付**：`sqli-v1.4.6-portable-win32-x64.zip` 57,541,516 B（SHA256 `216F8028…B113D58503`）已放 `D:\Desktop`；便携包最小 PATH 实扫 `--dump -T users --columns -T users --tables` 通过（`dumpRows=4`、`张三`、SQLite 产物 8192 B 下载可查询、MD/HTML 含提取结果）；旧 v1.4.5 包与解压目录已删除。
- **边界**：报告内拖库数据截断（200 行/1000 字符），完整数据看 SQLite；旧报告无 `result/artifacts`；不推远端/tag。

---

## 2026-12-21 批次 D425 · sqlmap 全量选项透传（274 组/283 旗标 + 分级门控）

- **背景**：D424 内置运行时只是「跑得起来」；桥接层此前仅映射约 50 个结构化字段，其余 sqlmap 1.10.12 参数在 GUI/CLI/REST/MCP 不可达。
- **目录**：`server/src/engine/sqlmapOptionCatalog.json`（从内置 `lib/parse/cmdline.py` 提取，274 组 / 283 旗标；1.10.12 已无 `--replicate`，用 `--dump-format=SQLITE`）。
- **透传**：`server/src/engine/sqlmapArgsPassthrough.js`（分词/目录校验/分级门控/`--file-write` 成对校验/显式代理识别）；`buildArgs` 追加 `c.extraArgs`；CLI `--sqlmap-args`、REST `config.sqlmap.extraArgs`、MCP `sqlmapArgs`（受控参数需 `confirmDestructive=true`）、GUI 文本框 + 破坏性告警。
- **分级**：目标替换/辅助 URL/爬虫/元模式/宿主写文件/`--alert`/`-z` 助记符恒拒；`--tamper` 仅允许内置脚本名（拒绝本地 `.py` 路径，防任意代码加载）；利用与任意 SQL 需 `EXPLOIT_ENABLED=1`；`--eval`/`--preprocess`/`--postprocess` 需 `SQLMAP_ALLOW_EVAL=1` + API 鉴权。
- **测试**：`d425.sqlmapArgsPassthrough.test.js` 10 例；CLI/MCP/前端补充 11 例；契约测试修字符串字面量 `/*` 陷阱。
- **实测**：专属靶场 CLI `--sqlmap-args "--tables"` 拿到 `products/users/sqlite_sequence`（exit 2），`--dbs` 证明参数被 sqlmap 消费。
- **收口**：`facts:refresh:fast` 前端 815/815、服务端 4791（4785 pass / 0 fail / 6 skip，徽章 5600）；`gate:fast` 23/23（119.2s）；`gate:close` 57/57（含 server-coverage 592.0s）；版本 1.4.5。
- **边界**：原始日志进报告，不二次结构化 sqlmap 枚举/拖库数据；对标底账分母 242 不变。

---

## 2026-12-21 发版 v1.4.5（D425：sqlmap 全量选项透传）

- 版本号 10 处对齐 1.4.5（`npm run version:fix`）；CHANGELOG 把 Unreleased 封为 `## [1.4.5] - 2026-12-21`（D425 汇总段），Unreleased 回到空占位；`changelog-index --write` 重生成。
- 门禁：`facts:refresh:fast` → 前端 815/815、服务端 4791（4785 pass / 0 fail / 6 skip，徽章 5600）；`gate:fast` 23/23（119.2s）；`gate:close` 57/57（含 server-coverage 592.0s）。
- 透传安全加固：`-z` 助记符恒拒（可展开任意选项绕过分级）；`--tamper` 仅允许内置 tamper 脚本名，拒绝本地 `.py` 路径与未知脚本（防任意代码加载）；测试 10 例覆盖。
- 桌面端重打包（已执行）：`npm run package:portable` 通过（Rust/MSVC 环境注入）→ `sqli-v1.4.5-portable-win32-x64.zip` 57,534,128 B（SHA256 `68642B80712240F6BDC1CC278F914B7AF9F56C59A332533682797D6B108E3084`）；干净解压冒烟通过（version=1.4.5、authEnabled=true、内置 sqlmap available:true）；最小 PATH 直启解压目录 sidecar 走 REST `extraArgs:"--tables"` 实扫专属靶场完成：1 注入点、报告日志含 5 张表（`access_log`/`comments`/`products`/`sqlite_sequence`/`users`）；同运行时下 `-z bat` 与自定义 `--tamper "C:\evil\x.py"` 均返回 code 1003 拒绝。新 zip 放 `D:\Desktop`，旧 `sqli-v1.4.4-portable-win32-x64.zip` 与 `dist-portable\sqli-v1.4.4-*` 已删除。
- **边界**：只 Windows 本地 release + 便携包，不跑 `package:win` NSIS、不推远端/tag、不发 npm/GHCR。

---

## 2026-12-21 发版 v1.4.4（D423–D424：sqlmap 内置运行时 + 对比性能修复）

- 版本号 10 处对齐 1.4.4（`npm run version:fix`）；CHANGELOG 把 Unreleased 封为 `## [1.4.4] - 2026-12-21`（D423–D424 汇总段），Unreleased 回到空占位；`changelog-index --write` 重生成；`facts:refresh:fast` → 前端 810/810、服务端 4776（4770 pass / 0 fail / 6 skip，徽章 5580）。
- 门禁：`gate:fast` 23/23（51.9s）；`gate:close` 57/57（含 server-coverage 863.8s）。
- 桌面端重打包（已执行）：`npm run package:portable` 通过（`RUSTUP_HOME/CARGO_HOME` + Rust 工具链 PATH 前置 + `vcvars64.bat` 注入 MSVC；新壳 / 新 sidecar 均为 1.4.4）→ `sqli-v1.4.4-portable-win32-x64.zip` 57.5 MB；干净解压冒烟通过（version=1.4.4、authEnabled、内置 sqlmap available:true、包内 python 跑 sqlmap 1.10.12 `--version`）；最小 PATH 下源码 CLI `--engine sqlmap` 11.8s 命中专属靶场。新 zip 放 `D:\Desktop`，旧 `sqli-v1.4.3-portable-win32-x64.zip` 与 `dist-portable\sqli-v1.4.3-*` 删除。
- 冒烟清理修复：`portable-smoke.mjs` 直启 sidecar 探针后 `killChildAndWait` 等进程退出 + 临时目录删除重试（Windows 句柄未释放时立刻删 `sqli-engine.exe` 报 EPERM）。
- **边界**：只 Windows 本地 release + 便携包，不跑 `package:win` NSIS、不推远端/tag、不发 npm/GHCR。

---

## 2026-12-21 批次 D424 · 内置 sqlmap 运行时（便携包自带 sqlmap 1.10.12 + Python 3.9.13）

- **背景**：sqlmap 引擎依赖本机 Python + `server/tools/sqlmap`；便携包只带壳与 sidecar，换台 Windows 电脑深度检测不可用。用户要求把 sqlmap 当内置工具用。
- **准备脚本**：新增 `scripts/prepare-sqlmap-runtime.mjs`（`npm run tools:prepare`）：固定 sqlmap 1.10.12 tar.gz（SHA256 `7a05c994…`）与 Python 3.9.13 embeddable zip（SHA256 `938a1f3b…`）；同盘临时目录解压并下沉顶层单目录；`python39._pth` 写 `../sqlmap`；内置 Python 跑 `sqlmap.py --version` 自检；`package:portable` 串上此步。
- **桥接层**：`resolveInterpreter(env, platform, dirname, cwd)` 显式 env → 内置（源码树/cwd/exe 旁 `tools/python`）→ PATH 默认；`status()` 绝对路径解释器存在校验。
- **打包/冒烟**：`build-portable.mjs` 递归复制 `tools/sqlmap` + `tools/python`（931 文件 / 30.4 MB），缺运行时硬失败；`buildManifest` 递归登记子目录；`portable-smoke.mjs` 新增 `probeBuiltinSqlmap`（最小 PATH 下内置 python+sqlmap `--version` + 直启 sidecar `/api/sqlmap/status` available:true）；`--dir` 相对路径修复。
- **守卫登记**：`ciWindowsOnly.guard.test.js` +3 条 win 专属锚点。
- **边界**：嵌入版 Python 只随 Windows 便携包；不扩大 sqlmap 参数透传（`--replicate` 等仍欠账）。

---

## 2026-12-21 批次 D423 · 对比 sqlmap 后的性能修复（`--rate 0`）与 P3 长尾三项

- **背景**：同靶场对比 sqlmap 1.10.12 暴露 `--rate 0` 被 `Number(next()) || 默认` 吃成 10 req/s（`verify` 的 `COMMON_CLI_ARGS` 名义不限速实际限速，10-16s/靶点 vs sqlmap 2.3s）；同一批收 P3 长尾 3 项（底账 32 → 29）。
- **性能**：`args.js parseRateLimit()` 显式 `0`=不限速（非法/负/缺省仍 10）；修复后同靶点 15.9s → 1.03s。
- **对比脚本**：`e2e/dedicated-lab/sqlmap-compare.mjs` 扩为双引擎同题（我方 CLI 复用 `targets.mjs` + sqlmap）；实测我方 8/8（含二阶）0/3 误报 11.6s/1444 req，sqlmap 7/7（二阶 skip）0/3 误报 24.4s → 总耗时约 2.1× 更快。
- **长尾三项**：`--tor-type`（socks4/socks5/http，须配 `--tor`，非法/单给硬拒）、`--csrf-retries`（0-10，取 token 失败/缺失重试，默认 0 旧行为；CLI+档案+REST+defaults+csrfKeeper 全链）、`-v/--verbose`（0=error 1=info 2+=debug，只动控制台；底账记 part:--verbose，3-6 不逐级分档）。
- **测试**：`server/tests/d423.longtail.test.js` 9 例 + `configWhitelist.passthrough.test.js` 补 `csrfRetries` 成对守卫；CLI 实测三项。
- **文档**：README / help / CHANGELOG / `docs/sqlmap-对标底账.md` / `docs/_sqlmap-parity.json`。
- **边界**：`--tor-port` 仍未暴露（part:--tor）；`--csrf-retries` 不重试业务请求；`-v` 3-6 不等价 sqlmap 逐级报文；对比为本地专属靶场观测。

---

## 2026-12-21 发版 v1.4.3（D321–D422，打包测试版）

- 版本号 10 处对齐 1.4.3（`npm run version:fix`）；CHANGELOG 把 Unreleased 封为 `## [1.4.3] - 2026-12-21`（85 个批次汇总段），Unreleased 回到空占位；`changelog-index --write` 重生成；`facts:refresh:fast` 重采（`server/package.json` 指纹随版本变化）。
- 桌面端重打包：`npm run build` → `build:sidecar` → `tauri build --no-bundle`（release，新壳）→ `dist:portable` → `dist:portable:smoke`（干净解压冒烟：壳自拉 sidecar、`/api/health` 版本=1.4.3、`authEnabled`）。
- 旧版本清理：删旧 debug 壳/引擎 exe（启动器 `resolve_exe` debug→release 回退，自动落到新 release 壳）、桌面旧 `sqli-scanner-完整版.zip`（2.2GB）、失效开始菜单快捷方式（指向不存在的 `D:\tmp\sqli-install-test3`）、旧 sidecar assets 备份；新便携 zip 放桌面。
- **边界**：只做 Windows 本地 release + 便携包，不跑 `package:win`（NSIS 需联网下工具链）、不推远端/tag、不发 npm/GHCR。

---

## 2026-12-21 批次 D422 · GraphQL 裸查询 body 通道（application/graphql）

- **背景**：竞品对标挂账项「裸 `application/graphql` 未覆盖」（D359/P2）。D121 只覆盖 JSON `{query:"…"}` 包裹；`-r` 抓到 `Content-Type: application/graphql` 时 body 不是合法 JSON/表单 ⇒ 整段静默丢弃 ⇒ 0 注入点；CLI `--body '<query>'` 直接 `JSON.parse` 抛错；REST/MCP 没有承载字段。
- **引擎**：`models.js` Target 增 `graphqlBody`（`InjectionPoint.carrier` 增 `'graphqlRaw'`）；`TargetParser._appendStructuredBodyPoints` 统一分派 xmlBody / graphqlBody（jsonBody 优先），新增 `_appendGraphqlRawPoints` + 共用 `_pushGraphqlLiteralPoints`（JSON query 字段与裸查询同一套命名：参数名 / `filter[2]` / `literal1`）；`injection.js` 新增 `buildGraphQLRawRequest`（只换字面量、骨架不动、CT 缺省兜底 application/graphql）+ `buildGraphQLLiteralRequest` 分流（保持 `buildInjectionRequest` 复杂度基线不涨）；`prefilter.js` 抽 `isGraphqlCarrier`（同值字面量按点保留，不增基线）；`paramMine` 跳过裸 GraphQL；零注入点提示文案补 `graphqlBody`。
- **入口**：CLI `--graphql-body`（`server/bin/cli/graphqlBody.js`：`pickGraphqlBody` / `parseCliBody` / `announceGraphqlBody`）；`--body` + `Content-Type: application/graphql` 自动识别；`-r` 抓包 `application/graphql` 自动写入（`args.js applyBodyToArgs`）；`configFile.js` 登记 `graphqlBody`；`help.js` 文案。REST `sanitizeStart` 接受 `graphqlBody`（10KB + 形态校验，抽 `clampXmlBody` / `clampGraphqlBody` 守住行数/复杂度基线）。MCP `mcpRequest.js`：原始 `request` 的 application/graphql body 进 `_requestGraphqlBody`，`body`+CT 也认，`baselineHeaders` 兜底 CT。
- **测试**：`server/tests/graphqlRawBody.test.js` 15 例全过。
- **文档**：`docs/api.md`、`README.md`、`MAINTAINERS.md`。
- **收口**：`facts:refresh:fast` → 服务端 4766 用例（4760 pass / 0 fail / 6 skip，徽章 5570）；复杂度基线下调 4 个函数；`gate:fast` 23/23（203.3s）；`gate:close` 57/57（server-coverage 631.5s）。
- **边界**：block string / 未闭合字符串不生点；variables 仍走 jsonBody；单点重测不重建 xml/graphql body（沿既有边界）；未起真实 GraphQL 靶场 e2e（单测 + 接线测试为证）。

---

## 2026-12-21 批次 D421 · sqlmap 报告补全详细参数（参数位置 / Title / 报告元信息 / 导出详情）

- **背景**：sqlmap 引擎已有报告页与 HTML/Markdown/JSON 导出（D409/D412），但摘要块解析只取 `Parameter:` / `Type:` / `Payload:`——`Parameter: id (GET)` 括号里的**参数位置词**被丢弃、每条 `Type` 下的 `Title`（细分类型）不采集；漏洞卡只显示「参数 id」，报告页注入点位置固定 `url`，HTML/Markdown 导出缺目标/时间/数据库与逐条详情（Markdown 只有一张 参数|技术 表）。
- **解析与映射**（`server/src/engine/sqlmapBridge.js`）：`parseSqlmapSummaryBlock` 新增 `location`（括号内位置词，缺失 null）与 `titles`（每条 Type 的 Title 数组）；新增 `mapSqlmapLocation`（GET/URI→url、POST/PUT/PATCH→body、COOKIE→cookie、HEADER→header，未知/缺失回退 url）；`renderSqlmapHtml` / `renderSqlmapMarkdown` 补报告元信息（目标/方法/起止时间/数据库行）与逐条详情（位置、细分类型、Payload、白话说明、修复建议），不可信字段继续转义；拆出 `sqlmapHtmlEsc` / `sqlmapVulnHtml` / `sqlmapMetaHtml` / `sqlmapLogsHtml` / `sqlmapReportMeta` / `sqlmapVulnMarkdown` 助手守住复杂度门禁。
- **前端与 AI**：`SqlmapVulnEntry` 增可选 `location?` / `titles?`（旧报告兼容）；`SqlmapVulnCard` 增位置 chip 与细分类型行；进度事件 `sqlmap_vuln` 参数名后显示 `（GET）`；`wrapSqlmapReport` 注入点 `location` 按位置词映射；`server/src/services/sqlmapAiReport.js` points/vulns 同步映射并带入 `locationRaw` / `title`；CLI `--engine sqlmap` stderr 摘要打印位置词；zh/en i18n 新增 `report.sqlmapVuln.locationChip` / `titles`。
- **测试**：服务端 +4（`sqlmapRoutes.test.js` +3、`reportAiSqlmap.test.js` +1）；前端 +3（`useScan.test.tsx`、`qa_sqlmap_report.test.tsx`、`progressUtils.test.tsx` 各 +1）。
- **文档**：`docs/api.md` 的 `sqlmap_vuln` 事件载荷补 `location?` / `titles?`；README `/api/sqlmap/:id/report/export` 格式列表补 `html`（D409 已支持，文档滞后）。
- **收口**：`npm run facts:refresh:fast` → 前端 810 / 服务端 4751 用例（4745 pass / 0 fail / 6 skip，徽章 5555）；`npm run gate:fast` **23/23 通过**（102.0s）；`npm run gate:close` **57/57 通过**（含 server-coverage 755.1s）。
- **边界**：不伪造风险等级/CVSS（sqlmap 无分级）；位置词只做展示与注入点归类，不改 sqlmap 调用参数；`titles` 只取 Title 原文不翻译；旧快照/历史报告缺字段时按原样省略。

---

## 2026-12-20 批次 D420 · D419 改动后的外部裁判复核证据落盘

- **背景**：D419 改了预筛选、有效性守卫、JSON 顶层多字段与 GET 空体归一，属核心引擎改动。改动后复跑三个第三方外部裁判，结果此前只写在 D419 的 TODO/CHANGELOG 条目与 `%TEMP%` 日志里，缺一份可追溯的落盘证据。
- **证据**：新增 `e2e/results/external-recheck-2026-12-20.md`（环境、三裁判关键数字、可信度告警检查、三份 exit 行逐字誊写）；`docs/_claims-ledger.json` 新增 verified 声明 `external-judge-recheck-2026-12-20-d419`；`e2e/results/external-judges-manifest.json` 重生成（6/6 verified，head=055183cd）；`docs/质量台账.md` 重生成（54 条结论）。
- **复核结果**：VAmPI 真值 2/2 + 同源 2/2 + 安全 0/5 + Bearer 未测 0；DVWA 真值 5/5 + 同源 1/1 + impossible 0 误报；Juice Shop 真值 2/2 + 同源 2/2 + 安全 0/4；三份 `run.mjs` 均 exit 0 / pass=true，日志零 `session_expired`/`target_error`/`inconclusive`/`结论不可信` 告警。
- **边界**：只复跑三个裁判，非全量 43 套件；Benchmark / DVGA / VulnLab / extract-proof / oob-interactsh 沿用 D414 证据未重跑；单裁判声明仍指 D414 既有 id，新声明是汇总复核、不替代单裁判口径。

---

## 2026-12-20 批次 D419 · 独立靶场暴露的四类缺陷修复（JSON 顶层多字段 / 登录表单预筛与 401 判定 / GET 空体 / 文案口径）

- **背景**：用全新独立靶场（Python 标准库 + SQLite，项目此前从未见过）做能力测试，暴露四类问题：
  ① JSON 顶层多字段（`{"username":"a","password":"b"}`）注入一个顶层键时**同级字段丢失**——`applyJsonBodyInjection` 要求 param 含 `.`，顶层键落到表单分支只写 `{[param]: injected}`，JSON 登录基线请求变成 `{"username":"alice"}` ⇒ 401 ⇒ 整点漏检；
  ② 登录表单（urlencoded / JSON，错凭据 401、无 SQL 报错）默认 level 1–5 全漏：预筛选「输入校验甄别」把 401 当白名单拦截（quote 与良性 `zz9qx0` 同构 401 → 剪点），随后 401 又被有效性守卫记成 authLost/authChallenge ⇒ `session_expired`/`neverAuthenticated`（inconclusive，exit 1）；原先只有 `--skip-static --ignore-code 401` 才检出；
  ③ 所有 GET 请求带 `Content-Length: 2` + body `{}`（axios 序列化空对象）⇒ 不读 GET 体的服务端 keep-alive 错位成 `{}GET ...` 501（独立靶场第一版大面积假阴性）；
  ④ 已命中 High + validity 不可信时 CLI 仍打印「结论不可信（未检出 ≠ 无漏洞）→ exit 1」（真实 exit 2）；5xx 占比文案写「近 40 次请求中 5xx 共 16 次（占比 0.8）」（分母用配置窗口 40，比例按实际 20 样本算）。
- **引擎修复**（`server/src/engine/injection.js`、`server/src/engine/scan/prefilter.js`、`server/src/core/scanValidityGuard.js`、`server/src/core/http/transport.js`、`server/bin/cli/scanOutcome.js`）：
  - `applyJsonBodyInjection` 去掉顶层键限制（表单点用 `formMethod`/非空 `formValues` 排除），顶层 JSON 键按单段路径替换后整体重序列化，**同级字段原样保留**；
  - 预筛选新增 `NON_VALIDATION_STATUSES`（401/403/406/429/503）：认证/拦截类状态码不进「输入校验甄别」，一律保守保留完整检测；为守住复杂度基线，把甄别判据与探针可用性判定分别抽成 `isValidationReject` / `validProbes` / `responseOf` / `hasTimeSignal`；
  - 有效性守卫新增并导出 `hasCredentialField`（对象/urlencoded/JSON/query 四载体识别 password 类字段）与 `isAuthChallenge`：凭据字段上的 401 是「错凭据被拒」的业务否定，不记入认证挑战/会话失效账；`summary()` 的「近 N 次」改用快照实际样本数（samples）而非配置窗口上限；
  - 传输层新增并导出 `normalizeRequestBody`（空对象 `{}`/空串 → undefined，类实例/非空体原样保留），axios 与 undici(h2) 两条通道都归一 ⇒ GET 不再带 body；
  - CLI 已命中高危时改打「已命中高危（判码仍为 2），但目标健康度告警」，仅在未检出/结论不可信分支保留「结论不可信（未检出 ≠ 无漏洞）→ exit 1」。
- **测试**：新增 9 例（`jsonBody.injection` +1、`phase3.prefilter` +2、`scanValidity` +2、`requestBody.emptyObject` 2、`cli.scanOutcome.message` 2）；回归 12 处 cast（src/tests 99→87）消除 D418 遗留的 cast 预算红，OpenAPI 路径数 43→44 同步真实路由表；`d-class-engineering.test.js` 仓库根定位改为按文件位置解析（gate:fast 从仓库根跑时解析到 D://projects 的既有缺陷）。
- **真机复测（独立靶场）**：urlencoded 登录与 JSON 登录默认 level 2 均检出 4 漏洞（union/boolean × username/password，15.7s，exit 2，`validity.reliable=true`）；GET 原始报文无 `Content-Length`/`Content-Type`/body；header 点文案改为「已命中高危（判码仍为 2）… 近 20 次请求中 5xx 共 16 次（占比 0.8）」；user/orders/path/search 仍检出，参数化对照 0 误报。
- **收口门禁 & facts**：`npm run facts:refresh:fast` → 前端 807、服务端 4747 用例（4741 pass / 0 fail / 6 skip，徽章 5548），README / `_facts.json` / `_facts.sources.json`（674 文件）/ `docs/质量台账.md` 同步；`npm run gate:fast` **23/23 通过**（199.7s）；`npm run gate:close` **57/57 通过**（含 server-coverage 864.6s）。
- **外部裁判复跑（改动后）**：VAmPI 真值 2/2 + 同源 2/2 + 安全 0/5 + Bearer 5 端点未测 0；DVWA 真值 5/5 + 同源 1/1 + impossible 0 误报；Juice Shop 真值 2/2 + 同源 2/2 + 安全 0/4；三份日志均无 `session_expired`/`target_error`/`inconclusive` 告警（三脚本均 exit 0 / pass=true）。
- **边界**：凭据字段识别按 password 类字段名（`password` / `passwd` / `pwd` / `pass` / `passcode` / `pass_word` / `user_password` / `userpass` / `new_password` / `old_password`），无密码字段的登录（仅 OTP/token）不在覆盖内；`NON_VALIDATION_STATUSES` 只减少跳过（多测请求），不放宽任何检出判据；GET body 归一只针对「纯空对象/空串」，HPP 等非空 GET body 不受影响；本批不新增门禁项（57 项上限不变）。

---

## 2026-12-19 批次 D414 · 外部裁判复跑 + 证据清单重生成 + Benchmark `{call}` 口径同步

- **背景**：D412 后全量 e2e 中 5 个外部相关套件（juice-shop-lab / vampi-lab / dvwa-lab / benchmark-lab / extract-proof）因靶场供应物缺失被跳过、oob-interactsh-lab 因出网不通跳过；`e2e/results/external-judges-manifest.json` 停留在 2026-12-05（漏收 12-18 / 12-19 VulnLab 证据；Benchmark claim 仍是 D115 旧口径「`{call}` 4 条真值未检出」）。
- **靶场重建配方（本机实测，`.verify-labs` / `.box-agent-scratch` 被清后可照抄）**：
  - DVWA：`https://codeload.github.com/digininja/DVWA/tar.gz/refs/heads/master` 解压到 `.verify-labs/DVWA-master`（`config.inc.php` 由 `.dist` 复制，getenv 驱动）→ `node scripts/ci-dvwa.mjs up`（建库 `dvwa` + setup 装表 + `php -S 127.0.0.1:8099`，pid 记 `.box-agent-scratch/ci-dvwa.pid`）。
  - VAmPI：`https://codeload.github.com/erev0s/VAmPI/tar.gz/refs/heads/master` + Python 3.9 venv `python -m venv .verify-labs/vampi-venv` + `pip install --only-binary=:all: -r requirements.txt` → `node scripts/labs.mjs --up=vampi-vuln,vampi-safe`（自动播种 `/createdb`）。
  - Juice Shop 20.3.0：`https://codeload.github.com/juice-shop/juice-shop/tar.gz/refs/tags/v20.3.0` → 根/frontend 各 `npx -y pnpm@9 install --shamefully-hoist --ignore-scripts` → `node_modules/.pnpm/sqlite3@5.1.7/...` 与 `libxmljs2@0.37.0/...` 各 `npx -y prebuild-install` → `frontend/angular.json` production `optimization` 改 `{scripts:true,styles:true,fonts:false}` 后 `npm run build` → 根 `npx tsc --moduleResolution node` 产出 `build/app.js`（本地 node 22.x 可用；tsc 的 `moduleResolution=node10` 弃用告警可忽略，产物已生成）→ `$env:NODE22_EXE=...\22.23.4-6\node.exe; node scripts/labs.mjs --up=juice`。
  - OWASP Benchmark：`https://codeload.github.com/OWASP-Benchmark/BenchmarkJava/tar.gz/refs/heads/master` → `.box-agent-scratch/BenchmarkJava-master`；`JAVA_HOME=D:/tools/jdk/jdk-17.0.2` + `mvn initialize clean package -Pdeploy -DskipTests -Dspotless.check.skip=true -Dspotless.apply.skip=true`（4:42）→ Tomcat 9.0.122 直连 archive.apache.org 极慢（~17KB/s）：改从 `https://mirrors.huaweicloud.com/apache/tomcat/tomcat-9/v9.0.122/bin/apache-tomcat-9.0.122.zip` 下载并校验 Maven Central 的 `.sha512` 后放到 `%TEMP%\cargo\installs\apache-tomcat-9.0.122.zip`（cargo 缓存命中）→ `node scripts/labs.mjs --up=benchmark-db,benchmark-app`（9001/8443）。
- **复跑结果（`node e2e/run-all.mjs --only`）**：juice-shop-lab 24.7s ✅（真值 2/2、同源复检 2/2、安全 0/4）；vampi-lab 8.2s ✅（真值 2/2、同源复检 2/2、安全 0/5、Bearer 5 端点未测 0）；dvwa-lab 39.9s ✅（真值 5/5、同源复检 1/1、impossible 0 误报）；benchmark-lab 26.6s ✅（43/43、0/24、证据不足 0、header 2 + 参数名 50、`{call}` 4/4 + 0/3、exit 0）；extract-proof 34.4s ✅；oob-interactsh-lab 8.5s ✅；合计 6 PASS / 0 FAIL / 0 SKIP。注：benchmark-lab 在 Tomcat 冷启后立刻探活时首个 JSP 编译超过 8s 探活阈值被 SKIP（8.9s），预热后重跑通过。
- **清单与口径**：`e2e/benchmark-lab/results/external-judge-2026-12-19-benchmark.md`（Benchmark 74 条基线明细）；`e2e/results/external-recheck-2026-12-19.md`（总报告）；`docs/_claims-ledger.json` 新增 `external-judge-benchmark-recheck-2026-12-19`（manifest 选中的现行 Benchmark claim：`{call}` 4/4 检出、旧口径作废；按 `selectClaims` 的 id 排序选中，故不带 `lastReviewed`，与 DVGA recheck 同形）与 `external-judge-recheck-2026-12-19-real-labs`；`node scripts/external-judge-manifest.mjs` 重生成 `e2e/results/external-judges-manifest.json`（6/6 verified；VulnLab 23 份 artifacts 含 12-18/12-19；Benchmark claimId=`external-judge-benchmark-recheck-2026-12-19`）。
- **文档/台账**：`docs/质量台账.md` 重生成（verified 39→41、合计 51→53）；`node scripts/changelog-index.mjs --write`（81 批次）。
- **收口门禁**：`node scripts/gate-fast.mjs` **18/18 通过**（32.8s）；`node scripts/gate-close.mjs` **57/57 通过**（含 server-coverage 726.1s）；`node scripts/quality-ledger.mjs --check` 一致（结论 53 条）。
- **边界**：仅定向复跑 6 个外部相关套件，不是全量 43 套件验收；MSSQL ×3（mssql-lab/mssql-oshell/mssql-dump）仍缺管理员权限起 `MSSQL$SQLI` 服务；DVGA 沿用 D351 真机复核（仅随清单重算哈希）；Benchmark 只重跑 74 条基线（178 条三份全量清单沿用 2026-10-21 记录）；Tomcat 9.0.122 来自华为云镜像（SHA-512 与 Maven Central 一致）；本批不改检测引擎代码。

---

## 2026-12-19 批次 D413 · 历史清单分页 + 全量 total（GET /api/scans offset / 历史页加载更多）

- **背景**：D408 边界——`GET /api/scans` 默认只取最近 50 条（上限 500），且 `data.total` 等于本页返回行数而非全量台账条数：台账超过 50 条时历史页永远只列 50 条、副标题永远「共 50 条」，首页「总扫描次数」也只是已加载前 50 条里的行数。
- **后端**（`server/src/services/scanLedger.js`、`server/src/api/scanRoutes.js`）：`listScans(limit, offset)` 支持 offset（按尾部块预取 `limit+offset` 条再切片，与「全量新→旧列表 slice(offset, offset+limit)」等价；offset 缺省/负/NaN 按 0，非正 limit 保持旧语义）；新增 `countScans()`：台账全量有效登记数（按 scanId 去重、坏行不计，与 `ledgerSummary().entries` 同口径），按索引文件（路径+size+mtimeMs）缓存，避免每请求全量解析 5.8MB 索引；`GET /scans` 支持 `limit`/`offset`（offset 上限 100000），响应回显 `offset`/`limit`，`total` = `countScans()` + 内存中尚未落账的 live 条数；先取候选台账行合并内存行并排序后再切 `[offset, offset+limit)`，翻页不重不漏。合并/计数逻辑抽成 `mergeScanListRows` / `countMergedScans` 等模块级 helper（createRoutes 圈复杂度 86→64、行数 229→220；`docs/_complexity-baseline.json` 重生成：下调 createRoutes、删除已不超软上限的 `<arrow@1041>`，基线函数 205→204）。
- **前端**（`src/shared/apiClient.ts`、`src/hooks/useServerHistory.ts`、新增 `src/components/HistoryLoadMore.tsx`、`src/pages/HistoryPage.tsx`、`src/components/home/HomeStats.tsx`、`src/pages/HomePage.tsx`、`src/i18n/zh.json` + `en.json`）：`useServerHistory` 新增 `total / hasMore / loadingMore / loadMoreError / loadMore()`（offset = 已拉到的服务端行数，按 scanId 去重追加；失败保留已有 rows 并写 `loadMoreError`，可再次点击重试）；历史页副标题/筛选计数口径用真实总数 `max(rows.length, server.total)`，列表下方按 `hasMore` 显示「加载更多（已显示 X / 共 N 条）」；首页「总扫描次数」改用服务端全量 total；新增 i18n `history.loadMore / loadingMore / loadMoreFailed`（加载更多条拆成 `HistoryLoadMore` 压 HistoryPage 圈复杂度 19→≤15）。
- **测试**：新增/更新 13 例——`server/tests/scanRoutes.list.test.js` 4→6（limit 不再截 total、offset 翻页不重不漏/越界/负数/NaN、分页×live 合并）；`server/tests/scanLedger.listTail.guard.test.js` +2（offset 与全量切窗等价、跨块边界）；新增 `server/tests/scanLedger.count.test.js` 4（缺失/坏行/去重与 ledgerSummary 同口径/追加失效/切目录）；`src/tests/useServerHistory.test.ts` 4→6（total/hasMore + loadMore 去重追加、失败可重试）；`src/tests/historyServerSource.test.tsx` 7→10（加载更多按钮 / 无更多不显示 / 失败提示）。
- **文档**：`docs/api.md`（GET /scans 分页与计数口径 + 响应示例）、`README.md` 端点表 `/api/scans` 行。
- **收口门禁 & facts**：`npm run facts:refresh:fast` → 前端 792、服务端 **4734 用例（4728 pass / 0 fail / 6 skip）**、徽章 5520，README / `_facts.json` / `_facts.sources.json`（672 文件，指纹 adef703e0ed380db）/ `docs/质量台账.md` 同步；`node scripts/gate-close.mjs` **57/57 项通过**（含 server-coverage 642.0s）
- **边界**：首页其余三张统计卡（发现漏洞 / 高危风险 / 已检测目标）仍按已加载的前 50 条计算；sqlmap 扫描不进 `/api/scans` 清单（维持 D408 口径）；`countScans()` 首次调用仍要全量读一遍索引（之后命中缓存）；offset 深翻页按 `limit+offset` 读尾部块，超过 100000 上限被夹回。

---

## 2026-12-19 批次 D412 · sqlmap 报告快照持久化 + AI 分析接入（历史页导出不再断链 / 报告页 AI 对 sqlmap 可用）

- **背景**：D409 边界两条——sqlmap 桥记录只在内存留 60s（RECORD_TTL_MS），过期后 `/report`、`/report/export`、`/status`、`/diff` 全 `SCAN_NOT_FOUND`，从历史页再点开旧 sqlmap 报告导出就断链；报告页「AI 分析」只认 ScanManager 内存 + 台账里的内置引擎报告，对 sqlmap 报告恒 404。
- **报告快照落盘**（新增 `server/src/services/sqlmapReportStore.js`；`server/src/engine/sqlmapBridge.js`、`server/src/services/scanLedger.js`、`server/src/api/sqlmapRoutes.js`）：桥在终态（completed / error / killed）把报告快照写到 `<台账根目录>/_sqlmap-reports/<scanId>.json`（`SQLI_SQLMAP_REPORT_DIR` 可覆盖目录；`SQLMAP_SNAPSHOT_MAX` 默认保留 100 份，超出按 mtime 淘汰最旧）；tmp+rename 原子写，失败只 warn 不影响扫描主链路。桥记录新增 `target.{url,method}` + `finishedAt`，`getReport` 统一返回报告视图（engine/status/logs/vulns/target/startedAt/finishedAt），内存记录回收后回退读快照；`GET /sqlmap/:id/status` 改走 `bridge.getReport`（不再直接读 `bridge.scans`）。快照同台账口径脱敏：target 只留 {url,method}（url 内嵌凭据打码）、日志里 Cookie/Authorization 行打码，cookie/headers/body 不落盘。
- **AI 分析接入 sqlmap 报告**（新增 `server/src/services/sqlmapAiReport.js`；`server/src/api/reportAiRoutes.js`）：`resolveReportForAi` 顺序改为 ScanManager 内存 → 台账 → sqlmap 桥（内存记录 / 终态快照）；sqlmap 报告先映射成 ReportAI 认识的内置报告形状再进三角色流水线：dbms 只从日志 `back-end DBMS:` 行推断（识别不出 null）、每条命中 → 一条 vuln（technique/Payload 原样带入，riskLevel 固定 High，按 D411 口径；无 trace 不补造、cvss 不填）、verdict 三态（有命中 vulnerability_detected / 0 命中且 completed no_vulnerability_detected / error·killed inconclusive）并同步 validity。前端「AI 分析」按钮零改动（同端点同入参）。
- **测试**：新增 15 例（`server/tests/sqlmapReportStore.test.js` 5、`server/tests/sqlmapSnapshotRoutes.test.js` 4、`server/tests/reportAiSqlmap.test.js` 6）。
- **文档**：`docs/api.md` 同步（status/report 响应字段、[D412] 快照说明、report/ai 解析顺序与 sqlmap 映射口径）。
- **收口门禁 & facts**：`npm run facts:refresh:fast` → 前端 787、服务端 **4726 用例（4720 pass / 0 fail / 6 skip）**、徽章 5507，README / `_facts.json` / `_facts.sources.json`（671 文件）/ `docs/质量台账.md` 同步；`node scripts/gate-close.mjs` **57/57 项通过**（含 server-coverage 668.2s）
- **边界**：已过 TTL 的 id 调 `/stop` 仍按「任务不存在或已结束」处理（只能停内存里的任务）；快照属本机台账同源数据，不额外加密；AI 对 sqlmap 报告没有引擎判据 trace，prompt 明确「判据需人工确认」，不编造响应长度；AI 映射的 points.location 沿用前端 wrapSqlmapReport 口径为 `url`（sqlmap 摘要块未保留 GET/POST/Cookie 位置）。

---

## 2026-12-19 批次 D411 · CLI / MCP 接入 sqlmap + 同靶场对标 sqlmap

- **背景**：D409 的 sqlmap 一键出报告只在 GUI / REST 可用；CLI（智能体/CI 常用）与 MCP 只能跑内置引擎。上批真机验证后补齐这两条入口，并在同一专属靶场与 sqlmap 做同题对比。
- **CLI `--engine sqlmap`**（`server/bin/cli/sqlmapMode.js`、`server/bin/cli.js`、`server/bin/cli/args.js`、`server/bin/cli/help.js`）：单目标（`-u` 或 `-r` 请求文件）切到本机 sqlmap 桥，复用 `--method/--body/--cookie/--header/--level/--risk/--technique/--http-timeout/--out/--format`；报告支持 json/markdown/md/html；与 REST 同源的 SSRF + `--scope` 守卫；`--technique` 未知名显式报错（不静默丢技术位）；批量 `-m/-l`、直连 `-d`、csv/sarif 都显式拒绝。退出码沿用 CLI 语义：命中 2 / 无命中 0 / 失败或超时 1（sqlmap 报告无分级，命中即按高危门禁处理）。**真机实测**：`node server/bin/cli.js --engine sqlmap -u "http://127.0.0.1:8140/product?id=1" --technique union,error,boolean --level 1 --risk 1 -o report.json` → exit 2、1 个注入点（boolean/error/union 合并）。
- **MCP `sqlmap_scan`（第 12 个工具）**（`server/src/mcp/tools.js`）：同步等到终态并返回确认注入点 + 日志尾部（桥不在 ScanManager/账本里，同步形态避免双引擎状态面翻倍）；只开放检测型参数，拖库/文件读写/OS Shell 不暴露；`risk=3` 必须显式 `confirmDestructive=true`（代理不得代解锁）；SSRF/scope 与 REST 同源；超时如实 `timedOut=true` 并停任务，不把没跑完说成无漏洞。**真机实测**：stdio `tools/list` 12 个工具，`sqlmap_scan` 扫靶场 2.3s 完成、1 个注入点，risk=3 未确认被拒。
- **共用等待/映射**（`server/src/engine/sqlmapBridge.js`）：新增 `mapSqlmapTechniques`（CLI/MCP 共用，不静默丢技术位）与 `waitForSqlmapReport`（共用超时收敛，不误报完成）。
- **同靶场对标 sqlmap**（新增 `e2e/dedicated-lab/sqlmap-compare.mjs` + `npm run lab:dedicated:compare`）：真值仍取专属靶场 `targets.mjs`。我方 `npm run lab:dedicated:verify` **11/11**（8 注入面全中 + 3 安全对照 0 误报，含二阶注入）。sqlmap 1.10.12 给各面最佳配置（Cookie 加 `--skip-urlencode`、Header 用 `*` 标记 + `--level 3`）后单请求注入面 **7/7**、安全对照 **0/3 误报**；二阶注入 sqlmap 不支持，单列 skip 不算漏检。若只用默认参数，sqlmap 会漏 Cookie / Header 两面（5/7）——对比报告如实记录配置差异，不外推通用检出率。
- **测试与文档**：新增 `server/tests/sqlmapMode.test.js`（5 例）与 `server/tests/mcp.sqlmap.test.js`（6 例）；`healthRoutes.test.js` / `mcp.server.test.js` 工具数 11→12；README / `docs/api.md` / `docs/agent-装载.md` / `AGENTS.md` / `skills/sqli-scan/SKILL.md` / `docs/user-guide.md` 同步；`main` 复杂度基线**下调**（241→236 行、86→85 圈）。
- **收口门禁 & facts**：`npm run facts:refresh:fast` → 前端 787、服务端 **4711 用例（4705 pass / 0 fail / 6 skip）**、徽章 5492，README / `_facts.json` / `_facts.sources.json`（668 文件）/ `docs/质量台账.md` 同步；`node scripts/gate-close.mjs` **57/57 项通过**（含 server-coverage 869.4s）。
- **边界**：CLI sqlmap 模式只支持单目标；MCP `sqlmap_scan` 是同步等待工具，不提供跨工具生命周期（需要异步/进度走 GUI、REST 或内置引擎的 `run_scan`）；同靶场对比是本地观测（靶站自研、真值自证），不构成第三方检出率背书。

---

## 2026-12-19 批次 D410 · 测试基建修复与全量 e2e 复跑（对拍报告去写死 / 文件锁死循环 / 并发端口 / D409 导出断言对齐）

- **sqlmap 对拍脚本去写死**（`e2e/recall-lab/sqlmap-benchmark.e2e.js`、`e2e/sqlmap-benchmark/run.mjs`）：报告头版本号改为实跑 `sqlmap --version` 解析（旧模板写死 1.10.7）；11 场景结论段全部由本次 rows 计算（双方均检中 / 仅引擎 / 仅 sqlmap、请求占比、更快场景数、sqlmap 检出数），23 关报告头 `--level/--risk` 取实际配置（旧模板 L3 模式也写死 level=1）。重跑：11 场景 sqlmap 1.10.12、双方均检中 8 / 仅引擎 3（orderby/time/stacked）/ 仅 sqlmap 0、请求 655 vs 688（≈95%，旧模板写死「40%（347 vs 862）」已严重失真）、11/11 场景耗时更短；23 关单轮我方 100.0%（23/23）vs sqlmap 65.2%（15/23），平均耗时 260ms vs 3.5s（产物不入库）。
- **fileLock 死循环与锁残留修复**（`server/src/services/fileLock.js`、`server/tests/fileLock.test.js`）：stale 锁 `unlinkSync` 失败（宿主批量删除守卫 / 文件被占用）时旧实现在 catch 里无条件 `continue` 跳过超时判定 → 同步死循环钉死事件循环（全量 e2e 中 api-range-lab 实测：锁残留后 `/scan/start` 连续 2002、`GET /api/scans` 60s 超时）。同步/异步两版共用 `tryClearStale`：unlink 失败时改名挪走 stale 锁（固定 `.stale` 落点）；`release` 在 unlink 被拒时改名到 `.old` 释放锁路径；新增「目录占位」用例（unlink 对目录必失败）5/5。
- **api-range-lab 对齐 D409 导出面**（`e2e/api-range-lab/cases.mjs`）：`format=html` 由「必须 400」改为 200 + `text/html` + 「sqlmap 漏洞扫描报告 / 修复建议」，改测 `format=csv` 仍 400；四处 `rmSync` 清理加 try/catch，宿主批量删除守卫拒绝清理时不再把已通过用例判红。
- **concurrent-isolation 端口动态分配**（`e2e/concurrent-isolation/e2e.mjs`）：写死 8272/8273 在本机撞上 Windows 动态排除端口段 → `listen EACCES`；改为默认 `listen(0)` 由内核分配（`CONC_PG_PORT` / `CONC_MY_PORT` 仍可显式固定）。
- **补齐 `/api/scans` 路由单测**（新增 `server/tests/scanRoutes.list.test.js` 4 例）：台账新→旧 + limit、坏行/尾部半行跳过、live 覆盖 ledger 同名条目 + live-only、reportToken 401/200。
- **全量 e2e 复跑**（`node e2e/run-all.mjs`）：首轮 31 通过 / 6 跳过 / 2 失败 / 4 未跑（跳过 = 外部裁判服务未起：juice-shop / vampi / dvwa / benchmark / extract-proof / oob-interactsh；未跑 = MSSQL ×3 + Oracle:1521 未起）；2 条失败（api-range-lab 300s 超时、concurrent-isolation EACCES）修复后单跑均通过：api-range-lab **49/49**（84.1s）、concurrent-isolation PASS（15.0s）→ 本轮环境可跑 33/33 通过。新增外部裁判证据 `e2e/vulnlab-lab/results/external-judge-2026-12-19-d156.md`（low/medium 检出、high 零误报）。
- **收口门禁 & facts**：`npm run facts:refresh:fast` → 前端 787、服务端 **4700 用例（4694 pass / 0 fail / 6 skip）**、徽章 5481，README / `_facts.json` / `_facts.sources.json`（666 文件）/ `docs/质量台账.md` 同步；`node scripts/gate-close.mjs` **57/57 项通过**（含 server-coverage 695.9s）。
- **边界**：6 个外部裁判套件本轮因服务未起而跳过（D407 曾 40/40）；MSSQL ×3 需管理员起服务、Oracle 服务本轮未起；对拍结果为本地观测单轮，不构成对外检出率声明。

---

## 2026-12-19 批次 D409 · 图形化 sqlmap 一键出漏洞报告（引擎入口前置 / 报告小白化 / 导出断链修复 / 摘要块解析）

- **用户诉求**：「sqlmap 链接进去了吗，我需要的就是图形化的 sqlmap，方便小白给一个目标一键出漏洞报告」。核查结论：sqlmap 1.10.12 已装（`server/tools/sqlmap`，D405 修桌面端路径/解释器解析）、服务端桥接 `/api/sqlmap/*` 与前端 `EnginePicker`/`SqlmapOptions` 都在，但 GUI 入口被埋在扫描页「高级设置」折叠里且叫「sqlmap 高级模式」，默认引擎是内置引擎 —— 小白看不到也找不到。本轮按「目标 URL → 选 sqlmap → 开始扫描 → 报告页导出 HTML」全链路实测并补齐。
- **引擎入口前置到主区**（`src/components/EnginePicker.tsx`、`ScanWizard.tsx`）：引擎芯片从「高级设置」Collapse 提到主区（目标 URL 下方、扫描强度上方）；文案改小白向：「内置引擎（快速）」/「sqlmap 深度检测」；选中即显示一行说明（`scan.engineBuiltinHint` / `scan.engineSqlmapHint`），sqlmap 预检可用时显示绿字「sqlmap 已就绪：默认参数即可一键出报告…」，不可用保留警告。sqlmap 选中时隐藏无关的「无参数目标自动发现」开关（`ScanAutoDiscovery.tsx` 直接 return null）与右栏摘要「自动发现」行（`ScanSummaryPanel.tsx`）——sqlmap 桥不消费 autoDiscover，展示只会误导。
- **导出断链修复**（`src/hooks/useScan.ts`、`ReportExportButtons.tsx`、`ReportExport.tsx`、`server/src/api/sqlmapRoutes.js`）：`exportReport` 旧实现固定打 `/api/scan/:id/report/export`，sqlmap 报告在报告页点任何导出都会 404/SCAN_NOT_FOUND。改为 `exportUrl()` 按 `reportEngine` 路由到 `/api/sqlmap/:id/report/export`；sqlmap 报告工具条只展示 JSON / HTML / Markdown（隐藏内置引擎专属 CSV / SARIF / 拖库导出）。服务端新增 `renderSqlmapHtml(report)`（`server/src/engine/sqlmapBridge.js`）与 `format=html` 白名单：独立 HTML 漏洞报告（白话说明 + 修复建议 + 可折叠原始 Payload + 日志，来自 sqlmap 的字段全部 HTML 转义防 XSS），csv/sarif 仍显式 400。
- **sqlmap 命中解析修复**（`server/src/engine/sqlmapBridge.js`）：旧 `tryParseVuln` 只认 `is vulnerable ... [y/N]` 交互提示行 → 报告卡片 technique 显示成 `(if any)`、raw 是提示行。新增 `parseSqlmapSummaryBlock` + `createSqlmapVulnCollector` 流式收集 sqlmap 末尾 `Parameter: id (GET)` / `Type:` / `Payload:` 摘要块：同参数多种技术合并为一条发现（`boolean-based blind / error-based / …`，不虚增命中数）、raw 取真实 Payload；摘要块缺失（被停止/异常退出）时用 `is vulnerable` 行兜底 `technique: unknown`。
- **报告页小白化**（新增 `src/components/SqlmapVulnCard.tsx`、`SqlmapTechChart.tsx`、`src/shared/sqlmapTechnique.ts`；改 `src/shared/sqlmapReport.ts`、`ReportSummarySection.tsx`）：① 漏洞卡片常驻「这意味着什么：参数 id 存在 SQL 注入…」+「修复建议：参数化查询/最小权限/输入校验」，技术名中文化（布尔盲注、报错注入、时间盲注、联合查询…）；原始 Payload 收进「展开原始命中行」按钮。② `wrapSqlmapReport` 从 sqlmap 日志回填 DBMS（`back-end DBMS: MySQL >= 5.6` → MySQL）与注入点（按参数去重），报告摘要不再显示「未知数据库 / 0 个注入点」。③ sqlmap 报告此前显示「无漏洞数据，无法展示图表」→ 新增技术分布条形图（`SqlmapTechChart`，注明 sqlmap 不提供分级风险）；`ReportSummarySection` 顺带拆出 `TechniqueBar`/`SummaryMetaChips` 压复杂度（187→160 行、圈 31→25）。
- **i18n**（`zh.json` + `en.json` 同步）：新增 `scan.engineBuiltinHint` / `engineSqlmapHint` / `engineSqlmapReady`、`report.sqlmapVuln.{what,whatUnknown,fixTitle,fix,showRaw,hideRaw,tech.*}`、`report.charts.sqlmapDesc`；改写引擎名、`engineSqlmapNote`、`configHints.enginePick`。
- **验证**：前端 **97 文件 / 787 用例全绿**（+5）；服务端 `sqlmapRoutes.test.js` 18/18（新增摘要块/兜底/HTML 导出转义/纯函数 5 例）；`typecheck:frontend|tests|server` 通过、`eslint src` 0 问题、四项结构门禁通过（complexity 基线下调 ScanWizardInner / SqlmapBridge.start / ReportSummarySection，duplication 2906→2903）、`npm run build` 成功。**真实端到端实测（DVWA `127.0.0.1:8099/vulnerabilities/sqli/?id=1&Submit=Submit`）**：不点「高级设置」直接选 sqlmap → 开始扫描 → 19s 完成（High / 1 注入点 / MySQL）→ 查看报告 → 4 项技术中文展示 + 白话说明 + 修复建议 + 4 条 Payload → 点 HTML 导出得到 `report_<id>.html`（含转义后的报告全文）；浅色/暗色双主题截图核对。
- **真机复核（重新打包，含 sidecar 重建）**：`npm run build` → **`npm run build:engine && npm run build:sidecar`** → `npx tauri build --debug --no-bundle`（MSVC 环境配合同 D408）。⚠️ 坑：只跑 `tauri build` 不会重打 sidecar（`src-tauri/binaries/sqli-engine-*.exe` 仍是旧代码），首次真机复核时桌面端报告仍把 technique 显示成 `if any` → 重打 sidecar 后再 `tauri build`，经 AppData 启动器拉起真机走查：扫描页主区直接可见「内置引擎（快速）/ sqlmap 深度检测」、选 sqlmap 出绿字就绪且自动发现开关隐藏；对 DVWA `127.0.0.1:8099/vulnerabilities/sqli/?id=1&Submit=Submit` 点「开始扫描」19.5s 完成（High / 1 注入点）→「查看报告」：风险卡 MySQL / 1 个注入点，分布视图「布尔盲注 / 报错注入 / 时间盲注 / 联合查询」各 1，漏洞卡片展示「参数 id」+ 白话说明 + 修复建议 + 收起原始命中行，导出条只有 JSON / HTML / Markdown。
- **收口门禁 & facts**：`npm run facts:refresh:fast` → 前端 787、服务端 **4695 用例（4689 pass / 0 fail / 6 skip）**、徽章 5476，README / `_facts.json` / `_facts.sources.json` / `docs/质量台账.md` 同步；`node scripts/gate-close.mjs` **57/57 项通过**（含 server-coverage 652.7s）。顺带修 `server/tests/support/listenSafe.test.js` 用例 ③：写死 blocked 端口 2049 在本机 Windows 排除端口段（`netsh` 实测 1992–2091）下 bind 报 EACCES 恒红，改为从高位 blocked 端口候选逐个尝试取首个可绑定者（全部绑不上仍判失败，不跳过），与用例 ① 同口径。
- **边界**：sqlmap 报告仍无逐条风险等级（桥不提供，不伪造）；报告页「AI 分析」仍走内置引擎的 AI 报告接口，对 sqlmap 报告不可用（未在本轮改）；批量扫描的 sqlmap 入口维持原样；本轮之前保存的旧 sqlmap 历史记录 technique 为 `(if any)`，前端兜底显示「未记录（旧版扫描）」，无法还原真实技术。

---

## 2026-12-19 批次 D408 · 前端走查修复（首页接入服务端台账 / 降级提示人话化 / 诊断页三处误报与误导）

- **首页数据源与历史页统一**（`src/pages/HomePage.tsx`、`src/components/home/HomeStats.tsx`、`HomeRecent.tsx` + 新增 `HomeRecentRow.tsx`）：此前首页只读 zustand 本地历史 —— 本机起引擎后历史页列着 50 条记录，首页四张统计卡却全是 0、最近扫描写「还没有扫描记录」（换浏览器/清缓存后更明显），两个页面各说各话。现改走 `useServerHistory()` + `mergeHistory(server.rows, history)` 与历史页同一入口：服务端清单驱动统计与最近 5 条（真实台账实测 50 总扫描 / 24 漏洞 / 10 高危 / 12 目标）；首次读取显示「正在读取扫描记录…」不闪空态；服务端读不到且本机无记录时在空态下补「本地引擎未响应，当前只显示本机保存的历史记录」；inconclusive 且 0 漏洞的行不编风险等级（「风险未知」+「结论不可信（未完成有效检测）」），与 HistoryRowCard 同口径。单行渲染拆到 `HomeRecentRow.tsx`（HomeRecent 原函数体 113 行 > 复杂度软上限 100）。
- **历史页降级横幅人话化**（`src/pages/HistoryPage.tsx`）：不再把 axios 原文拼进句子（旧：「服务端清单读取失败，当前显示的只是本机历史：Request failed with status code 502」）→ 结论「本地引擎未响应，当前只显示本机保存的历史记录」+ 一句下一步提示（刚启动等几秒/重开本页/到诊断页看后台进程）+ 原始错误弱化 caption（沿用 D399 ReportLoadError 范式）。首次读取服务端清单显示读取态（页头副标题 + 进度环），不再先闪「还没有扫描记录」；无记录时页头不放 CTA（空态卡片里已有「开始第一次扫描」，原来两个同名按钮重复）、有记录时页头按钮文案改为「新建扫描」。
- **诊断页三处**（`src/shared/diagnosticRows.ts`）：① 引擎未响应建议分模式 —— 浏览器模式不再说「请点击顶部提示中的『重启引擎』」（浏览器里没有这条提示），改为「请确认本地检测引擎已启动（默认端口 4567）后点『重新检测』；浏览器模式不会自动拉起后台进程」，桌面端保留原文案；② 台账仅「重复 1 行」（同一扫描被重复登记，`listScans` 按 scanId 去重）此前一律挂「警告」+「损坏行会被自动跳过，可保留 index.jsonl.bak 备份用于恢复」→ 改为「正常」状态 + 说明「同一扫描被重复登记，列表展示时已按扫描 ID 自动去重，不影响使用」，坏行/尾部半行/落盘失败仍报「异常」；③ 行名「历史数据」→「本机历史」（文案不重复前缀），避免 0 条本地记录与历史页 50 条服务端台账各说各话。
- **i18n**（`src/i18n/zh.json` + `en.json` 同步）：新增 `home.loadingRecent`、`history.loading`、`history.newScan`、`history.serverUnavailableHint`、`diagnostics.engineDownAdviceWeb`、`diagnostics.ledgerDuplicateAdvice`；改写 `history.serverUnavailable`、`home.stats.totalScansHint`、`home.recentScansDesc`、`diagnostics.rows.history`。
- **验证**：前端 **97 文件 / 782 用例全绿**（+8：首页服务端清单驱动/读取态/降级说明/inconclusive，历史页读取态/单 CTA，诊断建议分模式/台账仅重复）；`typecheck:frontend` + `typecheck:tests` 通过、`eslint src` 0 问题、`complexity-guard` 通过（863 文件）、`nesting-guard --fix-baseline` 重生成（HomeRecent 拆出后嵌套 7→5 移出基线；全量重扫补入 `scripts/ui-layout-check.mjs: 7`，基线 14 文件）、`npm run build` 成功、`npm run test:layout` **54/54**；真实台账（`/api/scans` 50 条，含 High 报告 `HxaBbKTEAmNb`）双主题截图走查首页/历史/诊断/报告 + Playwright 拦 `/api/**` 造 502 复核降级态。
- **真机复核（重新打包）**：`npm run build` 后 `npx tauri build --debug --no-bundle` 重建桌面壳（本机需显式注入 MSVC `cl.exe`/SDK 的 INCLUDE/LIB/PATH 与 `RUSTUP_HOME=D:\Tools\rust\rustup`、`CARGO_HOME=D:\Tools\rust\cargo`，且 `D:\Tools\rust\cargo\bin` 的 rustup 代理须排在 `actual-bin` 前，否则报缺 `cl.exe` 或 `can't find crate for std`）→ 经 AppData 启动器拉起新壳真机走查：WebView2 首页显示 **52 总扫描 / 117 漏洞 / 30 高危 / 10 目标**（口径注「本机历史 + 服务端台账的扫描总数」）；历史页「共 52 条记录」+ 页头「新建扫描」，本地行标「仅本机」与 `/api/scans` 行（标「服务端」）合并正确；诊断页 **11/11 正常、需关注 0 项**，桌面壳构建于 2026-12-19 03:39:36、后台进程「运行中 · v1.4.2」、「本机历史」行名生效。
- **边界**：`GET /api/scans` 默认只取最近 50 条（上限 500），首页统计与历史页同口径都只覆盖这 50 条，且 `data.total` 目前等于返回行数（不是全量台账条数）——分页/全量计数未在本轮做；诊断页「本机历史」仍只检查本地 IndexedDB/旧 localStorage 缓存。

---

## 2026-12-19 批次 D407 · 外部靶场补齐（Benchmark / 多引擎 ×3 / 方言模板 / Oracle 真机）+ labs 配方与自检两处修复

- **Benchmark-lab 转绿（根因：webapps 空壳目录）**：上一轮把 `HSQL_JAR` 指到 `target/tomcat9x/webapps/benchmark/WEB-INF/lib/hsqldb-2.7.4.jar`，先建出 `webapps/benchmark` 且只有一个 jar（还被 HSQLDB 进程锁着）。Tomcat 启动时见「已解压目录」就按目录部署（无 class / web.xml），`/benchmark/*` 全 404，而 `cargo.log` 仍写「部署完成 441ms」、`labs:check` 只看 8443 端口 → 整条链假绿。修：`HSQL_JAR` 回到默认 `~/.m2/.../hsqldb-2.7.4.jar`，删掉空壳目录重启 `benchmark-db` / `benchmark-app` → 用例 URL HTTP 200 → `benchmark-lab` ✅ 22.6s（官方真值全检出含 `{call}`、安全用例零误报）。坑写进 `scripts/lib/labs.mjs` 注释。
- **多引擎 ×3 + dialect-templates 转绿**：按 `run-all.mjs` 默认路径补齐 `D:\engines\jars\{h2,hsqldb,derby,derbyshared}.jar`（H2 2.2.224 / Derby 10.16.1.1 + derbyshared / HSQLDB 2.7.4 拷自 `.m2`，Maven Central 下载）；`multi-engine-lab` ✅ 8.8s、`-no-waf` ✅ 5.3s（9/9、定库基线）、`-crs-pl1` ✅ 6.8s、`dialect-templates` ✅ 1.5s（PASS 16/16）。
- **Oracle 真机转绿**：本机 `OracleServiceFREE` / `OracleOraDB23Home1TNSListener`（Manual）停着 → `sc start` 拉起（当前账户有权限），1521 起来后首跑仍 SKIP：PDB `FREEPDB1` 还在打开（监听器未注册），等 `lsnrctl status` 显示 `freepdb1` READY 后重跑 → `oracle-lab` ✅ 2.0s（union/error/boolean + 拖库正确性）。
- **waf-lab 端口冲突**：全量 run 时本机 DVWA 靶场占着 8099 → `waf-lab` EADDRINUSE 失败；`WAF_LAB_PORT=8199` 重跑 ✅ 31.6s（tamper 绕过 WAF 成立）。
- **MSSQL ×3 仍缺依赖**：`MSSQL$SQLI` 服务存在但当前账户无启动权限（`sc start` → `OpenService FAILED 5 Access denied`；WMI `StartService` ReturnValue=2；`MSSQL16.SQLI\MSSQL\DATA` 不可读）→ 需管理员启动服务，3 个套件保持「未跑」。
- **全量 `node e2e/run-all.mjs`**：通过 39 / 跳过 0 / 失败 1（waf-lab 8099 冲突，换端口复验通过）/ 未跑 3（MSSQL ×3）→ 可跑 40/40（D406 时是 28/9/2/4）。
- **修 `scripts/lib/labs.mjs` 的 benchmark-app 配方**：D299 只给 `ci-benchmark.mjs` 注入了 `-Dtomcat.url`（pin 9.0.122 在 downloads.apache.org 已 404），本机配方还是裸 `cargo:run -Pdeploy …`，缓存过 `target/cargo/installs` 的机器看不出，干净机器 8443 永不就绪。新增导出常量 `BENCHMARK_TOMCAT_URL`（默认 archive 的 9.0.122，env `BENCHMARK_TOMCAT_URL` 可覆盖）并注入参数；`server/tests/ciBenchmarkWiring.guard.test.js` 加 D407-1/2（正向 + 反例自证，守卫 9/9）。
- **修 `scripts/labs.mjs` 迁移自检在本机必挂**：`labs --selftest` 的迁移用例用 `fs.cpSync` 在 `%TEMP%` 下复制，本机用户目录带非 ASCII（`Admin（无密码）`）→ Node 22 Windows 下 `fs.cpSync` 源/目标带非 ASCII 分量直接 `0xC0000409` 崩进程或 `EIO Access denied`（最小复现确认，跨盘同崩）。新增 `copyTree`（mkdir + readdir + copyFile，同路径实测正常）替换两处 `cpSync`（自检 + `--migrate --apply`）；`labs --selftest` 全过（13 + 4 条判据）。这是 `gate:close` 的 `labs:selftest` 必过项。
- **facts 刷新**：`facts:refresh:fast` → 服务端 4689 → **4691 用例（4685 pass / 0 fail / 6 skip）**、测试徽章 5457 → 5459、README / `_facts.json` / `_facts.sources.json` / `docs/质量台账.md` 同步。
- **收口门禁 & 长稳冒烟**：`node scripts/gate-close.mjs` **57/57 项通过**（含 `labs:selftest`、`lint`、`typecheck`、`server-coverage` 588.2s）；`desktop-acceptance.mjs soak --minutes 5 --interval 15` **PASS**（20 次采样，app 47.3MB / engine 77.5MB 稳定，health=up，报告 `logs/acceptance/soak-2026-12-18T19-16-49-969Z.json`）；8 小时 `acceptance:soak` 仍未跑。
- **边界**：`acceptance:soak` 仍未跑；MSSQL ×3 需管理员启动服务；`D:\engines\jars` 为本机供应物（不在仓库内，换机器需重新下载）；e2e 重跑改写的时间戳/随机结果文件已还原不入库。

---

## 2026-12-19 批次 D406 · 全量测试清红 + 重测试全量回归（覆盖率 / e2e / 桌面验收 / 性能 / sqlmap 对拍）

- **修 3 条服务端全量单测红**（`cd server && npm test` 4680/4689 → **4683 pass / 0 fail / 6 skip**）：
  - `src/tests/useEvents.test.tsx` 的 D402 夹具 3 处 `as any` 改成合法类型（`ScanEvent` 补 `ts` + `payload`，`wafSuggestion` 改 `WafDetectedPayload` 形状），castBudget 守卫 `src/tests` 94 → 91 回落到基线。
  - `docs/_complexity-baseline.json` 重生成（`--fix-baseline`：删除 3 个腐烂项、下调 11 项、0 新增，205 个函数）；`complexityGuard.wiring.test.js` 形态-7 转绿（`reportAiRoutes.js::<arrow@41>` 等已测不到）。
  - `server/tests/httpClient.protocol.test.js`「未开启 ignoreRedirects 仍跟随跳转」的跳转 `location` 改用公网 IP 字面量 `93.184.216.34`：每跳 SSRF 校验走真实 DNS（不经 `_assertEgressAllowed` stub），本机 Fake-IP（example.com → 198.18.2.17）下会被判禁止地址而恒红；IP 字面量只判地址段不解析，离线也稳定。
- **`facts:refresh`**：README 数字刷新（前端 723→774、服务端 4667→4689、覆盖率前端 stmts 89.84 / branch 81.34 / func 86.81、服务端 lines 95.55 / branch 81.76 / func 90.49、tests badge 5384→5457），`docs/_facts.json` / `_facts.sources.json` / `docs/质量台账.md` 同步；`facts:check` 转绿。
- **`scripts/ui-layout-check.mjs`**：D392 移除利用台前端入口后矩阵里仍留着 `/exploit`（`router.tsx` 无此路由 → 等 `#main-content` 30s 超时，390/768/1440 × 双主题 6 条恒红，`npm run test:layout` 一直红）；移除该路由项后 `--selftest` + `test:layout` 54 项全过。
- **重测试实测（本轮真实退出码）**：
  - 单测：前端 97 文件 / 774 全过；服务端 565 文件 / 4689 用例（4683 pass / 0 fail / 6 skip）。
  - 覆盖率门禁 `test:coverage:all`：frontend exit 0（277.4s）、server exit 0（312.2s）。
  - e2e `node e2e/run-all.mjs`：通过 28 / 跳过 9 / 失败 2 / 未跑 4。2 条失败均为环境原因并已单跑复验通过（→ 可跑 30/30）：real-mysql-lab 因早前 D405 真机验证遗留的 dedicated-lab 进程占着 8140 端口（停掉后重跑通过）；file-read 因 MySQL 沙箱启动 120s 超时（瞬态，重跑 11.0s 通过）。未跑 4 = MSSQL ×3 + Oracle ×1 缺依赖；跳过 9 = 需外部靶场/引擎（juice-shop、vampi、dvwa、benchmark、extract-proof）+ multi-engine ×3 / dialect-templates 按设计跳过。
  - 桌面端验收：`acceptance:desktop` **50/50** 连续启停无异常；`acceptance:inject` corrupt-data + engine-crash 全过。
  - 性能 `perf:gate` **3/3**（请求预算 121+35 持平；10MB 正则 7 条路径全过；导出 10MB / 320 段 p95 0.1ms）。
  - UI 专项：`test:layout` 54 项全过、`test:history` 9 场景通过。变异 `mutation:quick`：**PASS 无存活变异**（200.0s）。
  - `sqlmap-benchmark`（装机后首次可跑；先把 Python39 的 pip sqlmap 1.10.7 升到 1.10.12 与 `server/tools/sqlmap` 同版本，`Scripts` 在 PATH 里才可 spawn）：11 场景双方均检中 8、仅引擎 3（orderby / time / stacked）、仅 sqlmap 0；总请求引擎 655 vs sqlmap 688。**报告模板里版本写死 1.10.7、结论段写死「347 vs 862」已陈旧**（harness 模板未改，仅记）。
  - 新增证据：`e2e/vulnlab-lab/results/external-judge-2026-12-18-d156.md`（VulnLab 三档：low/medium 检出、high 零修复误报，exit 0）。
- **静态门禁 `check:all`**：lint / typecheck ×3 / defaults / 各守卫 / refs / modules / facts / readme / changelog-index / version / release:check:selftest 全过；唯 `lint:rust` 跑不了（本机 PATH 的 cargo 无 `fmt` 子命令，缺 `cargo-fmt.exe`）——单独用 `rustfmt --edition 2021 --check src-tauri/src/lib.rs src-tauri/src/main.rs` 通过（exit 0）。
- **未做/边界**：`acceptance:soak`（8h 长稳）未跑；9 个需外部靶场 / ENGINE_JARS 的 e2e 仍跳过；sqlmap-benchmark 模板写死的版本与结论文字未修。

---

## 2026-12-19 批次 D405 · 安装 sqlmap 环境 + 桌面端默认路径/解释器解析修复

- **安装**：把 sqlmap 1.10.12 装到 `server/tools/sqlmap`（FAQ 方式二默认回退目录，898 文件 / 14.5MB），`.gitignore` 增加 `server/tools/sqlmap/`（本机安装物不入库）；默认环境（不设 `SQLMAP_PATH` / `PYTHON_PATH`）下 `GET /api/sqlmap/status` → `available:true`。
- **修默认路径解析**：`resolveSqlmapScript` 此前只算 `__dirname/../../tools/sqlmap`——桌面端 sidecar 是 SEA 单文件 exe（`__dirname` = exe 所在目录），算出来是 `src-tauri/target/tools/...` 永远不命中，装好 sqlmap 也报「未找到脚本」；现依次尝试源码形态（`server/src/engine` → `server/tools/sqlmap`）、`cwd` 为仓库根时的 `server/tools/sqlmap`（启动器 `Popen(cwd=仓库根)`）、exe 同目录 `tools/sqlmap`（打包预留）。
- **修默认解释器**：`resolveInterpreter` Windows 默认由 `python3` 改为 `python`（官方安装无 `python3.exe`，启动器最小 PATH 只带进 pythonw 同目录的 `python.exe`）；非 Windows 仍 `python3`，显式 `PYTHON_PATH` / `SQLMAP_PYTHON` 仍最优先。
- **顺带修缺陷**：`SqlmapBridge.start` 把 `buildArgs` 校验挪到建会话之前——此前非法输入（缺 url / 非 http(s)）会先建 scanId 再回 `code:0`，只因没装 sqlmap 时被「未找到脚本」提前挡住才没暴露（装上后 `sqlmapRoutes.test.js`「POST /sqlmap/start 无 url 时返回错误」立刻复现）。
- **文档**：`docs/faq.md` 更新 sqlmap 定位顺序与 Windows 解释器默认值（并修正路径笔误 `engines` → `engine`）。
- **验证**：新增 `server/tests/sqlmapBridge.resolve.test.js`（解释器 / 脚本路径 5 条）；sqlmap 相关 + 集合解析 / 接口清单 / 安全守卫 103 条服务端测试全过；重建 sidecar + 桌面端后以桌面快捷方式同款启动器（Python39 pythonw、默认环境）真机复核：`/api/sqlmap/status` → `available:true`、扫描页 sqlmap 模式不再出现「sqlmap 不可用」警告、单条扫描 `http://127.0.0.1:8140/product?id=1` 由 sqlmap 12.1s 跑完 →「扫描完成 风险 高危 命中注入点 1 个 日志 30 条」，报告页「1 个漏洞（sqlmap）/ 参数 id 已确认注入（sqlmap）/ SQLMAP 日志 (30)」。
- **边界**：`server/tools/sqlmap` 不入库，换机器需按 FAQ 重新安装或设 `SQLMAP_PATH`；`facts:check` 仍为既有红未处理。

---

## 2026-12-18 批次 D404 · 批量扫描放开 sqlmap 引擎 + 拖库（整批二次确认）

- **能力**：批量扫描不再禁用 sqlmap 引擎与拖库等破坏性开关——整批共用当前选中的引擎（自带 / sqlmap）；带破坏性选项（自带 `enableExtract`，sqlmap `dump / osShell / fileRead`）时点「开始」先弹整批二次确认（`ScanBatchConfirmDialog`，取消不发请求，确认才启动）；清单区在 sqlmap 引擎下显示耗时提示、开启破坏性开关时显示整批警告。
- **服务端**：`server/src/api/sqlmapRoutes.js` 新增轻量运行态端点 `GET /api/sqlmap/:id/status`（`{scanId,status,vulnCount,logCount}`，未知 id → `SCAN_NOT_FOUND(2001)`「sqlmap 任务不存在或已结束」），批量执行器轮询它而不用每 2s 拉全量报告；OpenAPI 端点数 42→43，README / `docs/api.md` 同步；`sqlmapBridge.js` 找不到脚本的提示统一为 `server/tools/sqlmap`（与界面警告一致）。
- **前端**：`src/shared/scanDestructive.ts`（`destructiveKind` 判据）、`src/shared/sqlmapReport.ts`（`wrapSqlmapReport` 抽为纯函数）、`batchRunner` 双引擎（端点前缀 `/scan` 与 `/sqlmap`、`waitForScanEnd` 状态轮询、`fetchBatchReport` 报告包装、`killed → stopped` 归一、停止按会话引擎选端点）、`scanSession.startScanSession` 按引擎选 `/sqlmap/start`、`ScanBatchPanel` 去掉 `blocked` 并透传 `sqlmapConfig`、新增 `ScanBatchConfirmDialog`；zh/en `batch` 段。
- **真机实测发现并修复**：取消 sqlmap 整批确认弹窗时，关闭退场动画期间 `kind` 已置 null，标题闪成另一套「拖库」文案 → `ScanBatchConfirmDialog` 用 `useRef` 记住最后一次非空 kind，并补单测。
- **验证**：sqlmap 可用路径（`SQLMAP_PATH` + `SQLMAP_PYTHON` 经 launcher 注入）→ 批量 1 条走 `/sqlmap` 真跑、条目「已完成 1 个参数 0 个漏洞」、报告页「SQLMAP 日志 (12)」；默认无 sqlmap 环境 → 引擎区提示「sqlmap 不可用…」、批量条目可读失败「未找到 sqlmap 脚本… server/tools/sqlmap」，取消确认弹窗不启动、连续采样不闪「拖库」文案。前端 **97 文件 / 774 测试全绿**，服务端 `sqlmapRoutes` / `openapi` / `sqlmapBridge` 47 条全绿；`typecheck:frontend` / `lint` / 复杂度 / 嵌套 / 架构 / 重复代码 / 死代码 / 错误契约 / 版本 / README 等门禁通过。
- **边界**：批量仍一次一个（串行）；sqlmap 的 osShell / fileRead 同样视为破坏性并原样透传；`typecheck:tests` 与 `facts:check` 为 HEAD 既有红，本次未处理。

---

## 2026-12-18 批次 D403 · 桌面端批量扫描：集合导入 + 串行队列

- **能力**：扫描页右栏新增「批量扫描」面板——导入 Burp XML / HAR / Postman / OpenAPI 集合，或粘贴每行一个 URL（服务端 `POST /api/collection/parse` 只解析不发包，上限 500 条 / 32mb，非 http(s) 与越界方法进 warnings）；勾选后按顺序逐个扫描（自带引擎，一次一个），可「停止整批」（其余目标标记已跳过）、单条「查看报告」。
- **实现**：`src/shared/scanBatch.ts`（清单上限 200、单批上限 50）、`scanBatchSlice` / `batchRunner`（模块级串行执行器，切页不中断）、`ScanBatchPanel` / `ScanSideColumn`；sqlmap 引擎或开启拖库时禁用并给出提示。
- **真机实测发现并修复**：导入清单后右栏被 flex 压扁，「开始批量扫描」被裁在窗口外且滚不动 → 面板改为自然高度交右栏滚动，导入成功后自动滚入可视区（含面板已展开时再导入）；顶栏呼吸灯在批量两条扫描交接的间隙不再熄灭；英文界面去掉全角括号与「1 params」复数问题。
- **验证**：真机（靶场 8140）粘贴 3 条串行得 2 / 3 / 0 漏洞、切到历史页不中断；5 条跑到第 4 条时停止 → 第 4 条已停止、第 5 条已跳过；HAR 经原生文件对话框导入；sqlmap 下禁用提示正常。前端 97 文件 / 768 测试全绿，服务端相关 42 条全绿；`typecheck:frontend` / `lint` / 复杂度 / 嵌套 / 架构 / 重复代码门禁通过。
- **边界**：首版不支持 sqlmap 引擎与拖库；只解析不发包。`typecheck:tests` 与 `facts:check` 为 HEAD 既有红，本次未处理。

---

## 2026-12-18 批次 D402 · 真机实测体验修复（终态会话 SSE 噪音 / 地址跨路由保留 / 报错提示 / PoC 说明去内部名）

- **终态会话不再重开 SSE**：回到扫描页时若会话已 `completed / stopped / error`，不再按 scanId 重订阅（服务端对已回收会话回推 `scan_error`「扫描不存在或已结束」，被当成真实错误追加进事件流——实测已完成扫描冒出「错误 2 个」、耗时被拉到 5m57s）；终态下收到的同类噪音不入事件流（`src/hooks/useEvents.ts`）。
- **目标地址跨路由保留**：`formUrl` / `setFormUrl` 移入 `scanStore`（`reset()` 时清空），离开扫描页再回来输入框不再被清空、右栏摘要不再显示「尚未填写目标地址」。
- **可操作提示**：启动扫描返回「目标 URL 格式非法」时追加 `scan.errors.urlFormatHint`（「请填写以 http:// 或 https:// 开头的完整地址…」）；新增 `ClosableAlert`，提示框关闭按钮 aria-label 跟随界面语言（中文界面不再出现英文 "Close"）。
- **内部标记不进用户界面**：诊断页引擎版本不再透出 `versionSource`（如 `env:ENGINE_VERSION`）；`pocBuilder.js` 的 PoC 说明不再出现内部函数名 `buildInjectionRequest` 与配置键 `pocRedactAuth`。
- **验证**：新增 `src/tests/useEvents.test.tsx`，`src/tests/scanPage.test.tsx` 补「离开再回来目标地址保留」。

---

## 2026-12-18 批次 D401 · 收起扫描页侧栏说明面板 + 报告页 AI 行补流水线说明

- **改动**：扫描页右栏「授权与扫描边界」「CI 门禁退出码」改为可折叠且默认收起（手风琴，一次只开一块，`aria-expanded` 与展开/收起 aria-label 跟随界面语言），空闲态右栏不再比左侧向导高出一截、左下方不再空出约 300px 白；`CyberPanel` 新增 `collapsed` 属性（只渲染头部）。报告页 AI 行右侧补 `reportExport.aiPipelineHint` 流水线说明。
- **验证**：新增 `src/tests/scanSidebar.test.tsx`、`src/tests/aiReportSection.test.tsx`；zh/en 文案同步。

---

## 2026-12-18 批次 D400 · 真机验收修复（注释泄漏 / 事件行 [object Object] / 扫描页留白与滚动遮挡 / 英文单复数）

- **改动**：① 报告页 `ReportVerdictHint` 里误写进 JSX 子节点的 `//` 注释会被原样显示到界面 → 移到函数外；② D399 的事件行截断用 `String(ReactNode)` 导致 `http_request` 行整屏变成 `[object Object]` → 改为 CSS 两行截断（`-webkit-line-clamp: 2`），完整原文放 `title`（最多 2000 字符），复制 / 下载日志仍走 `formatEvents` 全量；③ 结果卡 + 进度区收进左栏（修右栏 sticky 比左栏高约 300px 的留白），结果卡加 `scrollMarginTop: 96`，`scrollIntoView` 不再把「扫描完成」标题顶到固定导航栏底下；④ 拖库不可用提示 `dumpHint` 挪到拖库按钮后面同一行；⑤ 英文补 `_one` / `_other` 复数形态（`eventsCount` / `injectionPointCount` / `vulnCount` / `vulnCountSqlmap` / `history.subtitle` / `history.vulns`），`scan.builtinStatus` 改中性措辞。
- **验证**：新增 `src/tests/eventTimelinePreview.test.tsx`、`src/tests/reportVerdictHint.test.tsx`。

---

## 2026-12-18 批次 D399 · 用户视角体验修复（结果卡前置 / 事件日志截断 / 报告工具栏与失败页）

- **改动**：扫描完成 / 停止后结果卡自动滚入视口，并把结果卡挪到进度区之前（扫完第一眼就是结论与「查看报告」，不用先滚过整块事件日志）；事件时间线单行预览限制 320 字符（完整原文挂 `title`）；报告页改用 `PageHeader`，竖向三块按钮收成一层横向 `ReportExportBar`，页头动作拆成 `ReportHeaderActions`（返回 / 刷新 / 续跑）；加载失败改用 `ReportLoadError`（人话提示 + `report.loadErrorHint` 指引 + 重试 / 回首页），不再直接显示 axios 原文；`AiReportSection` 标题与按钮同排；新增 `report.overview`（「报告概览」，避免与页头「检测报告」重名）。
- **验证**：浅色 / 暗色两版报告加载失败页截图目检。

---

## 2026-12-18 批次 D398 · 对标同类项目优化前端（Hero 工作流预览 / 强度卡片 / 扫描摘要 / 暗色报告对比度）

- **改动**：首页 Hero 右侧新增终端风「本地扫描工作流」预览卡（`HeroPreview`：引擎 / 检测 / 报告 / 自动化四行 + 授权脚注，纯展示），Hero 改两栏网格；三档扫描强度预设加图标与短标签（`ScanWizardControls`，`fullWidth`，未选时按 `standard` 高亮）；扫描页右栏新增「本次扫描摘要」`ScanSummaryPanel`（目标地址 / 检测引擎 / 扫描强度 / 自动发现）；`PageHeader` 新增 `titleEnd` 属性（`ScanWizardHeader` 改用它并在标题旁放 `InfoHint`）；`VulnDetail` 的复制框与 PoC 块由固定 `#f5f5f5` / `#1e1e1e` 改走 `--cy-bg` / `--cy-text` 变量，`index.css` 把 `bg-gray-50` / `text-gray-700` 等旧 Tailwind 固定色类统一覆写为 `--cy-*`，`terminal-block` 补浅色样式。
- **验证**：首页浅色、扫描页暗色截图目检。

---

## 2026-12-18 批次 D397 · AI 报告读取支持台账兜底，修复桌面端报「扫描任务不存在」

- **问题**：桌面端 Worker 模式下扫描结束后内存镜像会按 TTL 回收，`POST /api/scan/:id/report/ai` 只查 `sm.scans`，导致已完成扫描仍回 404「扫描任务不存在」。
- **实现**：`server/src/api/reportAiRoutes.js` 新增 `resolveReportForAi`（内存 `sm.getReport` 优先，未命中读台账 `readReport(scanId)` 并 `attachTriage`）；错误到 HTTP 状态映射拆成 `aiErrorStatus` / `respondAiError`（429 / 404 / 409 / 503 / 502）。
- **验证**：新增 `server/tests/reportAiLedgerFallback.test.js`。

---

## 2026-12-18 批次 D396 · 前端视觉美化（环境光晕 / 玻璃顶栏 / 卡片层次 / 主题按钮）

- **改动**：`index.css` 给 body 叠低饱和径向渐变（暗色偏青紫、浅色偏蓝紫）+ 顶部椭圆遮罩点阵；`TopBar` 改 `position: sticky` 半透明渐变玻璃（`backdrop-filter: blur(18px) saturate(160%)` + 底部投影，暗 / 浅两套）；`App.tsx` 的主题组件覆写按明暗拆成 `buildThemeComponents(dark)`（主按钮 / 输入框 / 卡片 / 进度条 / 滚动条分别取色）；`.glass` 改渐变玻璃 + 内高光；`CyberPanel` 头部、`CyberStat`、`PageHeader`、`HomeGuide`、`TopNav` 激活态、`HistoryRowCard` 悬停阴影、Hero `heroRootSx` / `ctaSx` 跟随主题取色；`LlmSettingsSection` 对缺失 `apiClient.llmSettings` 的测试 / 精简环境静默跳过。
- **验证**：首页浅色、暗色两版截图目检。

---

## 2026-12-18 批次 D395 · 扫描页高级设置新增 LLM API 配置与热重载

- **问题**：AI 报告此前只能通过 `AI_REPORT_*` 环境变量启用，桌面端用户没有可填入口。
- **实现**：服务端新增 `server/src/services/llmSettings.js`——设置落盘 `<ledger>/llm-settings.json`（`SQLI_LLM_SETTINGS_FILE` 可覆盖），字段 `apiBase` / `apiKey` / `models{analyst,writer,reviewer}`；`maskApiKey` 只回 `****末4位`；`apiBase` 必须 http(s)，`apiKey` 留空沿用已保存 Key、`clearKey: true` 清除；启动时只补齐未设置的环境变量，保存时强制回写。新增 `server/src/api/settingsRoutes.js`：`GET /api/settings/llm`、`PUT /api/settings/llm`（保存后 `reloadAiConfig()` 立即生效，无需重启）；`loadEnv.js` 在业务模块求值前套用已存设置。前端新增 `LlmSettingsSection`（接口地址 / API Key / 三角色模型，挂进 `ScanConfigPanel` 高级设置）与 `apiClient.llmSettings.get/save`，zh/en 文案与 README 端点表、`docs/api.md` 同步。
- **验证**：新增 `server/tests/llmSettings.test.js`、`src/tests/llmSettingsSection.test.tsx`；`server/tests/openapi.d357.test.js` 同步。

---

## 2026-12-18 批次 D394 · 修复白天 / 浅色主题多处低对比度与深底失配

- **问题**：浅色主题下顶栏两支都是暗底、主色仍是霓虹青 `#00d4ff`（白底对比 < 2:1）、Hero `.glass` 写死暗底（深色标题落在深灰底上）、`InfoHint` Popover 固定深底上正文仍是深色——导航、链接、帮助图标发白看不清。
- **实现**：`App.tsx` 色盘按 `DARK_PALETTE_EXTRA` / `LIGHT_PALETTE_EXTRA` 分流（浅色 primary `#0369a1`、secondary `#6d28d9`、error `#dc2626`、warning `#b45309`、success `#15803d`、info `#0369a1`）；`TopBar` 按实际生效主题取白底深字 / 暗底浅字；`TopNav` / `TopBarControls` / `MobileNavigation` / `HelpCenter` / `OnboardingTour` / `InfoHint` 的固定色改走 `--cy-*` 变量；`InfoHint` Popover 正文显式 `#e2e8f0`；`index.css` 补 `[data-theme='light'] .glass` 浅色玻璃。

---

## 2026-12-18 批次 D393 · 修复暗色 / 浅色主题低对比度文字看不清

- **问题**：暗色 `text.secondary` `#64748b` 在 `#0a0e16` / `#111827` 上仅约 3.7:1；浅色 `text.disabled` 默认 `rgba(0,0,0,0.38)` 约 2.8:1；事件时间线与 sqlmap 日志写死 Material 旧色板（`#1565c0` / `#2e7d32` / `#374151` …），在暗色终端底 `#0b0d13` 上只有 2~3:1；报告风险等级文字（Low `#2e7d32`）在暗卡片上约 2.6:1。
- **实现**：`App.tsx` 暗色 `text.secondary → #94a3b8`（≈6.4:1）、`disabled → #7d8ba1`（≈4.9:1），浅色 `disabled → #64748b`（≈4.8:1）；`progressUtils.tsx` 的 `EVENT_STYLE` / `LOG_COLOR` / `renderSecondary` 与 `ReportPage.tsx` 的 `SQLMAP_LOG_COLOR` 改走 `--cy-*` 变量；`cyber.css` 提亮 `--cy-text-faint`（`#64748b → #8494ab`）并新增 `--risk-text-critical/high/medium/low`（暗 / 浅两套）；`ReportSummarySection` 风险等级文字改用该变量。
- **验证**：`src/tests/liveActivity.test.tsx`、`src/tests/progressUtils.test.tsx` 期望值同步。

---

## 2026-12-18 批次 D392 · 移除利用台前端入口

- **改动**：顶栏、路由、报告详情按钮不再暴露 `/exploit`；页面源码与后端 API 保留，以后需要再恢复。
- **边界**：服务端利用开关与 strict 授权声明不变；CLI/MCP/REST 不受影响。
- **验证**：`typecheck` / `lint`、前端接线测试、桌面壳生产模式重建。

---

## 2026-12-18 批次 D391 · 无参数目标自动发现：给一个根 URL 就能扫描

- **问题**：桌面 / 网页扫描页只填根 URL（如 `http://127.0.0.1:8140`）时，默认 `level=1 / crawlDepth=0 / crawlForms=false` 解析出 0 个注入点，扫描立刻结束且 verdict=`inconclusive`——是「没测」，不是「没洞」。
- **实现**：新增纯函数 `src/shared/scanAutoDiscovery.ts`，无显式 query / Body / Cookie / Header 参数时自动设 `crawlDepth=1 + crawlForms=true`（只爬首页链接 + 首页表单，同域、有页数上限）；显式参数、快速扫描预设、sqlmap 引擎、手动爬虫/参数挖掘设置一律不覆盖。
- **接线**：`ScanPage` 启动链路统一套用；`ScanWizard` 显示开关与生效提示（组件 `ScanAutoDiscovery`）；`useScanFormGuard` 把关闭自动发现视为未保存改动；zh/en i18n 同步。为守住复杂度基线，启动请求与 URL 粘贴识别分别拆到 `useScanStartRequest` / `useScanUrlInput`。
- **验证**：真靶场 `dedicated-lab` 根 URL（CLI 等价参数 `--crawl 1 --level 1 --forms`）实测 8 个注入点 / 21 条命中 / verdict=`vulnerability_detected`；基线 0 点 / 0 洞 / `inconclusive` 已复现。前端新增 7 条纯函数守卫 + 3 条接线测试。
- **边界**：不自动开 `paramMine` / `testPath` / `testHeaders` / level 提升；CLI / API 默认面不变。自动发现只扩大「找点位」范围，不把未测面写成无漏洞。

---

## 2026-12-18 批次 D390 · 专属靶场（dedicated-lab）：8 注入面 + 3 参数化安全对照 + 正常商城外观

- **靶场**：新增 `e2e/dedicated-lab/`（`lab.mjs` / `ui.mjs` / `server.mjs` / `targets.mjs` / `verify.mjs` / `README.md`），零外部依赖（sql.js/SQLite），只监听 127.0.0.1，默认 8140；对外是正常「优选商城」（首页商品列表/搜索/登录/会员中心/商品详情/评价），靶场控制台低调放在 `/__lab`；`/__lab/*` 提供真值/计数/重置。
- **覆盖**：8 注入点（query 数字/字符、form 登录、JSON body、cookie、header XFF、path 段、二阶评论→审核面板）+ 3 参数化安全对照；报错页 HTTP 200 页内回显 + CSS 外链（避免 prefilter 误剪）。
- **验收**：`npm run lab:dedicated:verify` 逐靶点 spawn 真 CLI，断言注入点必中、安全对照 0 误报、靶站侧计数增长；11/11 通过（4 路并发约 50s）。
- **门禁**：`gate:fast` 19/19、`orphanScripts.guard` 5/5、`e2e/run-all --list` 已收录、`e2e-wiring`/`refs`/`readme`/`changelog-index` 通过。
- **接线**：`package.json`（`lab:dedicated` / `lab:dedicated:verify`）、`e2e/run-all.mjs`（`dedicated-lab`, `deps: []`）、`e2e/README.md`、`README.md`、`.gitignore`。
- **边界**：真值自证、仅 SQLite 方言、不验 time/stacked；不替代外部裁判（DVWA/VAmPI/Juice Shop/OWASP Benchmark/VulnLab/DVGA）。

---

## 2026-12-17 批次 D389 · MCP 拖库参数与报告落盘、SQLite/JSON 报错检测修复

- **MCP 拖库/定库**：`run_scan` 补齐 `dbms` / `unionCols` / `hex` / `knownPoint` / `dumpWhere` / `extractScope` 透传（走 `sanitizeStart` 白名单；`extractScope` 不夹带 `blindDump`）；新增 `save_report` 落盘报告并返回 `savedPath`（默认 `reports/mcp`，`SQLI_MCP_REPORT_DIR` 可覆盖，`fileName` 禁路径穿越）；工具集 10→11。
- **报错检测**：SQLite `near \"x\": syntax error`（含 JSON 转义）进入 `ERROR_SIG` 与 DBMS 指纹；桌面靶场 `/api/item` 由 `[boolean,union]` → `[boolean,error,union]`（dbms=SQLite）。
- **构建配置**：`vite.config.ts` 代理目标可配（`VITE_API_PROXY_TARGET`）+ dev watcher 忽略重型目录（长稳结束后随之重建桌面产物）。
- **验证**：服务端 4667 用例（4661 pass / 0 fail / 6 skip）、前端 712/712（87 文件）；`agent:check`、`complexity:guard`、`readme:check`、`facts:refresh:fast`、`gate:fast` 通过；详见 CHANGELOG D389。
- **遗留**：8 小时长稳仍在后台运行（约 2026-12-18 05:37 结束）→ 结束后读取最终 verdict 并重建 dist / sidecar / 桌面壳复验；Windows 125%/150%/200% 真机显示缩放人工抽查仍未做。

---

## 2026-12-17 批次 D388 · 本地靶场实测与 WebView2 未保存确认框修复

- **靶场实测**：real-world-lab 全部通过（注入点召回 8/8、误报 0）；recall-e2e 16/16 通过（MySQL 场景按设计跳过，需 3307 实例）；DVWA+MariaDB 扫出 3 条注入（High、MariaDB、exit 2）；桌面端隐藏窗口+CDP 对 real-world-lab 12/12 通过（扫描/报告/历史/删除确认/诊断 11/11/未保存守卫）。
- **实测修复**：Tauri WebView2 的 `window.confirm` 静默返回 true，改用应用内 `UnsavedGuardDialog`（`runGuardedLeave` 队列 + 全局弹窗），新增组件测试；重建 dist 与 exe。
- **备注**：DVWA 首轮请求有超时告警，经自适应重试后结论可信度 ok；recall-e2e 的 MySQL 两场景未跑（无 3307 实例）。
- **验证**：前端 712/712（87 文件）、gate:fast 25/25、gate:close 57/57（详见 CHANGELOG D388）。

---

## 2026-12-17 批次 D387 · 历史检索与操作保护、缩放适配与桌面验收自动化

- **历史记录**：搜索（URL / scanId）、风险/结果/来源筛选、筛选空态与清除、页码收敛；删除二次确认与反馈；续跑单飞防重复点击。
- **操作保护与统一反馈**：导出/扫描启动单飞守卫；扫描表单未保存站内/关闭确认；`OperationFeedback` 统一 Snackbar+Alert。
- **缩放适配**：`test:layout` 覆盖 125%/150%/200% 视口与诊断页，60/60 通过。
- **验收自动化**：`scripts/desktop-acceptance.mjs`（launches/soak/inject/--selftest）+ npm 脚本；隐藏窗口模式不抢前台；50/50 连续启停通过，短时长稳冒烟通过，异常数据与引擎强杀注入通过。
- **待人工/长时间项**：`npm run acceptance:soak` 完整 8 小时长稳需本机长时运行；125%/150%/200% 真机桌面缩放已用等效 CSS 视口自动化验证，建议实际 Windows 显示设置下人工抽查一次。
- **验证**：详见 CHANGELOG D387。

---

## 2026-12-17 批次 D386 · 系统诊断中心、数据安全与桌面稳定性

- **系统诊断中心**：新增 `/diagnostics` 页面（顶栏「诊断」入口）：应用版本（界面/壳/引擎一致性 + 构建时间 + 源码版本）、桌面窗口、后台进程、WebView2、数据目录、磁盘空间、本地配置、历史数据、台账完整性、MCP 工具接口、日志文件；支持重新检测 / 复制诊断信息 / 导出脱敏日志。
- **版本统一**：构建期注入构建时间与源码版本（前端 `vite.config.ts` + 壳 `src-tauri/build.rs` 同口径）；顶栏版本角标与启动等待页展示版本信息。
- **数据安全**：台账产物原子写（临时文件 + rename）、索引尾部半行自愈并备份、prune 前滚动备份 `index.jsonl.bak`、`/api/health` 暴露完整性计数；损坏 `meta.json` 不再抛错；前端诊断信息与日志导出统一脱敏。
- **窗口聚焦**：启动器改为 `AttachThreadInput` 组合置前，失败时 `FlashWindowEx` 闪烁任务栏；进程存在但无可见窗口才报错。
- **Rust 诊断命令**：`get_desktop_diagnostics` / `read_diagnostic_logs`（只返回状态与计数，不回传绝对路径与 token）。
- **只读 MCP**：`D:/1/desktop-health-mcp` 扩为 7 个只读工具（版本 / 资源 / 数据完整性 / 脱敏日志摘要 / 运行环境 / 自检 + 原桌面状态）。
- **验证**：前端 683/683、服务端 4651 用例（4645 pass / 0 fail / 6 skip）、`gate:fast` 22/22、Rust `cargo test --lib` 7/7 + clippy 通过；真机 `/diagnostics` 11/11 正常、重新检测/复制诊断（已脱敏）可用，二次启动 `focused=True` 单实例。详见 CHANGELOG D386；后续待办：8 小时长稳测试、50 次连续启停自动化、125%/150%/200% 缩放比例实测、网络异常与异常数据文件注入回归。

---

## 2026-12-17 批次 D385 · 桌面端功能回归补测：深链导出与跨源响应头

- **现象 1**：深链 `/report/:id`（刷新/从历史页直接打开/外链进入）时，报告页能显示报告，但「导出报告 / AI 分析」按钮全部禁用。根因：`ReportExport` 只用 `store.scanId` 判禁用，而深链页面没有 SPA 扫描会话，`scanId` 为空。修复改为优先取当前展示报告的 `report.scanId`（抽纯函数，避免组件顶到复杂度/行数基线）。
- **现象 2**：桌面 WebView 从 `http://tauri.localhost` 跨源 fetch `127.0.0.1:*` 导出报告时，服务端虽返回 `Content-Disposition`，但浏览器默认不向 JS 暴露该响应头；前端 `exportReport` 的「必须是文件」守卫读不到它，把成功的 HTML 正文当成错误提示「导出失败（HTTP 200）」。修复：`server/index.js` 的 CORS `exposedHeaders` 增加 `Content-Disposition` 与 `X-Error-Code`。
- **验证**：新增 `src/tests/reportExport.test.tsx` 深链导出用例与 `server/tests/api.csrfGuard.test.js` 暴露头用例；重建 dist + sidecar + 生产模式 debug 壳；真机 CDP：深链报告导出按钮可用，HTML 导出经原生对话框成功落盘到 `%LOCALAPPDATA%` 下（13KB 报告正文），AI 无 key 时展示明确错误不崩溃；引擎强杀后自动重启并清除横幅（两轮：直接启动与启动器启动均通过）；利用台未勾选授权时执行被拦并提示。
- **边界**：未配置 AI key，故只验证错误态；利用台只验证授权前置校验与跨页传参，未执行高危 SQL 利用。

---

## 2026-12-17 批次 D384 · 桌面端全链路问题排查：启动/交互/路径/权限/健壮性

- **启动运行**：`tauri.conf.json` 的 CSP `connect-src` 放行 `ipc: http://ipc.localhost`（此前每次 Tauri IPC 都被 CSP 拦后回退 postMessage，控制台持续报错）；Rust 壳 `spawn_engine` 改为异步回填 token（不再在 setup 阻塞等 5s），EngineStatus 带 generation + error，spawn 失败即时可见；`stop_engine` 清空实连信息；新增 `default_file_dir` 命令把导出/导入对话框默认落到用户可写的下载/文档目录（中文用户名路径正常）；壳经 `SQLI_PARENT_PID` 告知引擎自身 pid。
- **孤儿进程**：新增 `server/src/core/parentWatchdog.js` —— 桌面壳崩溃/被强杀时 sidecar 自行优雅退出（未设 pid 完全 no-op，不影响 CLI/服务端）；新测 5 例。
- **界面交互**：报告页按路由 id 校验 store 报告（SPA 跳到不存在 id 不再显示上一份报告）；刷新/裁决后重取接住错误并显示；历史页 `inconclusive` 不再显示「未发现漏洞」与兜底低危；扫描入口统一经 `tauriBridge.ensureEngineReady()`（ScanPage / 历史续跑 / 报告续跑覆盖同一条引擎就绪语义），失败给可读原因。
- **桥接/持久化**：`onEngineExit` 修复「listen 尚未解析就取消」导致的监听器泄漏；`restartEngineAndApply` 单飞合流 + 引擎 error 快速失败；SSE token 改用 `getApiToken()`（运行期 token 优先）；localStorage 统一经 `safeStorage` 容错（i18n 初始化/主题/免责声明/引导/历史迁移不再因存储异常白屏）。
- **启动器（AppData 侧 .pyw）**：Win32 句柄 argtypes/restype 修正（64 位安全）；exe 缺失/spawn 失败写 `launcher.log` 并弹原生错误框（pythonw 无控制台时不再静默）；已有实例时把主窗口带到前台；`SQLI_SCANNER_ROOT` 可覆盖仓库路径；最小环境保留 SQLMAP/PYTHON 与 SQLI_LEDGER_DIR；额外 WebView2 参数保留并追加兼容参数。
- **构建**：重建 dist + sidecar（含 D379–D383 服务端代码与 `point_stage`）+ 生产模式 Tauri debug 壳（`npx tauri build --debug --no-bundle`；注意纯 `cargo build` 是 devUrl 模式）。
- **验证**：`cargo test --lib` 7/7、`cargo fmt --check` 与 `cargo clippy -- -D warnings` 通过；新增/更新前端用例后全量 vitest **640/640**（74 文件）；服务端新增 `parentWatchdog.test.js` 5/5，facts 采集服务端 4644 用例（4638 pass / 0 fail / 6 skip；期间 `castBudget` 因新增 2 处测试 cast 判红，已改为无 cast 写法并单跑 3/3 通过）；`gate:fast` **25/25** 通过（含 arch/nesting/complexity/duplication/deadcode/typecode/error-contract/version/refs/facts/readme/pack-check 与三端 typecheck）；重建 dist + sidecar（SEA 冒烟：point_stage 事件链 + SQLite 真扫通过）+ `npx tauri build --debug --no-bundle`。桌面真机（经 AppData 启动器以 Python39 pythonw 拉起 + CDP）：控制台 IPC/CSP 报错 0 条；`get_engine_info` 返回 port=4567 / token 64 位 / error=null；`default_file_dir` 返回 `C://Users//Admin（无密码）//Downloads` 且另存为对话框默认落在 Downloads；二次运行启动器日志 `already running pid=… focused=True`；扫本地召回靶场 `/num?id=1` 完成1 注入点 / 5 漏洞并出现 `point_stage` 实时活动卡（完成/命中 5 条 + 最近请求 200）；SPA 跳到不存在报告显示「未找到报告」而非上一份报告；历史页 inconclusive 行显示「结论不可信（未完成有效检测）」；强杀壳进程后 sidecar 8 秒内自行退出、4567 释放。

---

## 2026-12-16 批次 D383 · 修复秒级扫描 SSE 初次订阅漏终态导致下一目标被锁死

- **现象**：桌面端扫完一个目标后，下一个目标不能执行（按钮卡「停止扫描」、输入框禁用、一直「正在启动扫描…」）。
- **根因**：`useEvents.ts` 首次订阅省略 `lastEventId`（lastSeq=0）→ 服务端不回放；零参数/秒级扫描的 `scan_completed` 在 EventSource 握手前已 emit 而丢失 → 前端 status 永久 running → `startScan` 运行中守卫 + 表单 disabled 锁死。
- **修复**：首次订阅也带 `lastEventId=0`，服务端回放全部缓冲（含终态则收尾）；重连沿用推进游标。
- **验证**：useEvents 16/16（含新增回放回归）、eventBus 12/12（含 lastEventId=0 用例）；重建 dist/Tauri 壳后 CDP 两连扫复验：首页 16ms 完成正常收尾，第二个 `article?id=1` 可开扫并 completed High/3 洞/1 点/105 请求。docs/api.md §SSE 回放说明同步。

---

## 2026-12-16 批次 D382 · 扫描过程可见性增强（实时活动卡 + point_stage 阶段事件）

- **服务端**：detect.js 新增 `emitPointStage`，按 `boundary → fingerprint → fast → slow → adaptive-retry → done` 播报 `point_stage`（空层不播报）；只带阶段/技术/命中数，不带报文。
- **前端**：新增 `LiveActivity`（经 `ScanLiveHeader` 接入 `ProgressView`，主组件行数不涨）、`pointActivityUtils` 人类可读渲染；i18n 中英同步。
- **验证**：真实 DVWA 扫描经 REST/SSE 实测播报 8 个 `point_stage`（boundary/fingerprint/fast/done × 2 点）；`detect.orchestration` 19/19；facts 全量刷新后前端 629/629、服务端 4638（4632 pass/0 fail/6 skip）；三端 tsc、eslint、vite build、facts/readme/changelog/version 与 complexity/nesting/deadcode/arch 守卫通过。
- **边界**：真实靶场只验证事件通道与阶段顺序（slow/adaptive-retry 由单测覆盖）；D381 编号仍留给 `--safe-req` / `--proxy-file`。

---

## 2026-12-16 批次 D380 · D374 后半之一：--abort-code 与 --unstable 收口

- **`--abort-code <c1,c2>`**：命中即中止整场（新粘滞状态 `aborted`，severity 6，shouldAbort 纳入；counts 增 `abortHits`/`abortCode`）；CLI→REST 全链 `abortCodes`；UI 类型/映射/i18n 同步。
- **`--unstable`**：CLI 弱网档，未显式指定时 timeoutMs 30s→60s、retry 3→5（本仓上限 5）、timeBlindSleepSec 2s→4s；显式旗标优先；CLI-only。
- **对标底账**：两项转 `ok`，缺口 34 → 32。
- **验证**：d380 新测 6/6、相关服务端 54/54、前端 57/57。
- **边界**：未起真实靶场 e2e；`--safe-req` / `--proxy-file` 留给 D381。

---

## 2026-12-16 批次 D379 · D374 前半：对标 1.10.12 刷新 + --csrf-data / --safe-post 收口

承接 D374（对标底账刷新 + 5 个实用 P3 缺口）；本批先落地对标刷新与两个会话层缺口，其余 4 个 P3 留下批。

- **对标底账 1.10.7 → 1.10.12**：真源为上游源码包实跑 `-hh`；分母 222 → 242，缺口 22 → 34（新增 21 项多为非 SQL 通道/OpenAPI 等长尾 P3；`--audit`/`--exclude`/`--mine-params` 本已实现记 ok，`--predict-output` 上游已移除）。`sqlmapParity.guard` 9/9、`--selftest`/`--check` 全绿。
- **`--csrf-data <data>`**：取 token 的 POST 带 urlencoded 附加表单体（`csrfKeeper`）；**`--safe-post <data>`**：保活改发 POST + 表单体（`safeUrlKeeper`）。接线穿过 args → configFile → config → defaults → KNOWN_CFG_KEYS → scalarsCore clamp → scanClient；help/README 同步。
- **验证**：会话层 14/14；配置白名单/可达性/对标守卫 53 例通过；前端配置契约 20/20。
- **边界**：两缺口只有 mock 单测 + 接线守卫，未起真实靶场 e2e；`--abort-code` / `--unstable` / `--safe-req` / `--proxy-file` 仍 `gap:P3`。

---

## 2026-12-16 批次 D378 · D358 收口：大 body 正则基准、慢通道预算与统一 perf 门禁（已完成，D358 可关闭）

承接 D358 剩余两项（① 大 body 正则 CPU 微基准、③ 慢通道请求预算），并把此前「完成但没人跑」的导出探针接进收口。

- **大 body 正则 CPU 微基准**：新增 `e2e/perf/regex-body-cpu.probe.mjs`——10MB 正文跑真实函数（`matchBounded`/`stripEchoedPayload`/`detectGenericBlock`/`chunkSimilarity`）。判红只靠「有界/无界命中一致 + 单次 CPU ≤ 病态上限」；实测约 80–210 / 0–15 / 0–1 / 45–65ms，指标落盘 `docs/_perf-regex-cpu.json`。绝对值只做跨版本对照，不硬判墙钟。
- **慢通道请求预算**：`request-budget.probe.mjs` 增加 time / stacked / oob（stub 立即返回、OOB 只计投放）。检测阶段 96 → **121** 请求，提取 35 不变；基线已 `--write` 重建。新增「0 请求 = 探针未驱动到」守卫（exit 2），防空基线假绿。
- **导出探针接线**：`exportStream.probe.mjs` 增加 `--check`（只读不写盘），实测 10MB / 320 段 / p95 0.1ms / max 1.9ms。
- **统一门禁**：新增 `scripts/perf-gate.mjs` 串跑三条判据，替换 gate-list / ci-local / ci.yml 里的 `perf-budget` 命令；收口清单仍 57 项（D347 零增长），`--selftest` 钉住失败早停与退出码传播。
- **顺带修复**：① `npmPackage.guard.test.js` 的字面量断言误杀 `outputBase(env)` 实现（全量测试真红）；② D368 的 `aiHumanInLoop.guard.test.js` 用 `?query` 隔离实例却漏进覆盖率排除名单（收口 `server-coverage` 红），补进 `EXCLUDED` 到 9 个、阈值不动。facts 刷新后服务端 4627 例（4621 pass / 0 fail / 6 skip），README 徽章 5241。
- **覆盖率插桩下的时序 flake**：收口连续两次红在时间盲注用例（`timeDrift` 修复①单字节腐蚀、`timeCharset` gt 探针 21>16、`fetchUsing` blockGt 三抽 574/0/0）。定性为插桩放大墙钟抖动，不是产品回归。`server-coverage-gate.mjs` 新增 3 个 `TIMING_SENSITIVE` 文件，门禁模式先以 `--test-concurrency=1` **无插桩**预跑（断言/标定原样），再从覆盖率测量排除；`--report-only` 不预跑（facts 前已跑 `npm test`）。`fetchUsing` 三抽每抽清 `_extractCache` 修掉「首抽错值被后两抽缓存复读」。预跑 30/30（92s），自证 10 条；阈值 85/74/77 与 include 未动。
- **验证**：三条探针 `--selftest`、`perf-gate --selftest`、`server-coverage-gate --selftest`（10 条）、计时敏感预跑 30/30、`gateListWiring` 6/6、`gate-close --selftest`（57 项 / wiring 113）、`facts:check`、`quality-ledger --check` 全绿。详见 CHANGELOG 同名条目。
- **边界**：CPU 上限是灾难性退化兜底，不是性能承诺；sleep 墙钟与 OOB 回连不计。`chunkedSimilar` 对 >64KB body 只采首尾（中段差异会判相似）是**检测语义问题**，另批带靶场证据处理，不混进性能批次。

---

## 2026-12-05 批次 D377 · 靶场端口避让与零弹窗进程树判据（已落地）

承接 D368 收口后的基线遗留项：全量 run-all 剩余 3 个失败中的两个是端口占用，看门狗旧判据会把同机其他会话窗口算进来。

- **端口避让**：新增 `e2e/lib/pickLabPort.mjs`——首选端口空闲则沿用（保留可复现命令），被占则取内核分配的空闲端口。`oob-real-lab` 让监听端口与 `callbackBase` 同源；`csrf-lab` 让靶站与 `csrfUrl` 同端口。实测 8899 被 Doubao python、8281 被 Marvis 占用时分别退到 10750 / 9768，两套靶场均真跑 PASS。
- **api-range-lab 超时**：现场是 `ENGINE_BUSY` 后请求排队 60s；隔离沙箱复跑 47 PASS / 0 FAIL / 2 SKIP（74s）未复现。判为瞬时时序，不改产品代码、不放宽断言。
- **清理策略**（前期改动一并登记）：`e2e/lib/resetOutputDir.mjs` 用改名归档替代 `rmSync(recursive)`，避开宿主 safe-delete 的 >50 文件阈值；`file-write` 改唯一文件名。
- **零弹窗判据 v3**：`e2e/lib/watchdog3.ps1` + `e2e/verify-nopopup.mjs` 只把调用方进程树派生的可见控制台/终端窗口判红，其他会话记 `EXTERNAL` 忽略；`watchdog3.ps1` 必须保持 CRLF（PowerShell 5.1 here-string 在 LF 上解析失败，已加守卫）。
- **验证**：`e2eLabInfra.guard.test.js` 13/13、`noPopupWatchdog.guard.test.js` 2/2；`node e2e/verify-nopopup.mjs -- python e2e/run-with-sandbox.py e2e/csrf-lab/e2e.mjs` 全链 112 次轮询、树内新增窗口 0。

**边界**：端口避让后的端口写在各靶场结果报告里，不作为固定复现命令承诺；win32 之外的宿主不执行窗口判据（直接跑命令，不伪造结论）；api-range-lab 的瞬时忙未做代码级修复，只记录复跑证据。

---

## 2026-12-05 批次 D368 · 外部裁判证据常态化（已落地，CI 远端待验证）

承接[渗透能力评估与优化路线图（12-05）](docs/渗透能力评估与优化路线图-2026-12-05.md) §7.2 第 3、8 条与 D359 主体。

- **nightly 不再空转**：`acceptance` job 从 `if: always() && event_name != 'schedule'` 改为 `if: always()`，六个外部裁判每天有一次全量机会；前置门禁仍把 failure/cancelled 判红。
- **证据可下载**：`scripts/external-judge-manifest.mjs` 从质量台账提取 verified 声明，每条绑定版本/样本数（`evidence`）、复现命令（`refute_cmd`）、不能外推的边界（`caveat`）与落盘证据 SHA256；产物随 `acceptance-report` artifact 一起发布，含六个 `external-judge-*.md`。
- **证据入账**：新增 `external-judge-vulnlab-d368`（三档真值 2/2 + 修复档 0/1 误报），六家外部裁判在台账中均有 verified 条目；本机生成清单 **6/6 verified**。
- **AI 边界**：`docs/ReportAI-人在回路边界-D368.md` 写死三条硬约束（只解释与复核 / 不改写检测结论 / 不决定测试行为），行为断言见 `aiHumanInLoop.guard.test.js`。
- **验证**：两份守卫 9/9；刷新 facts 后服务端 4621 例（4615 pass / 0 fail / 6 skip），`gate:fast` 25/25。

**边界（不得说成已完成）**：本机 Docker 未运行，nightly CI 的远端实跑未验证；未新增未经真机验证的外部靶场声明；清单证明的是证据可下载、可复跑，不等于第三方独立复核已完成。

---

## 2026-12-05 批次 D367 · 证据分级与 OWASP 双编号（已落地，整批收口见 CHANGELOG）

- `evidenceLevel`（疑似/已确认/已证明）：把 PoC / repro / 定库证据 / 服务端数据四项汇总成单一等级；「已证明」四项缺一不可，降级必须带 `evidenceReasons`。MCP `get_findings` 与 SARIF 已接线。
- OWASP 双编号：`owasp: A03:2021-Injection` 保留 + `owasp2025: A05:2025-Injection`（官方核实）。**推翻**评估文档 §7.2「补 API Sec 2023 标签」——2023 版无 Injection 类别，只给 `apiSec2019` 并显式标版本。
- 验证：`server/tests/evidenceLevel.test.js` 11/11（含接线守卫）；MCP/报告 48/48；七道静态守卫 + typecheck + lint 全绿。
- **边界**：报告 JSON 本体不落 `evidenceLevel`（repro 在 `--repro-check` 后挂，引擎期算会漏），消费方按模块现算；`proven` 的数据证据仅判非空，正确性另由 extract-proof 靶场守。

---

## 2026-12-05 批次 D365 / D366 · 证据工具与利用台闭环（已落地，整批收口见 CHANGELOG）

承接[渗透能力评估与优化路线图（12-05）](docs/渗透能力评估与优化路线图-2026-12-05.md) P0 两项。

- **D365**：F-1 弹窗四修 + stdio 完整性；F-2 红队 900s override + `ms`；F-8 参数面三靶场走隔离沙箱（沙箱真跑 param-name / param-mine PASS，detect-surface 代表性子集漏检 0 / 误报 0）。守卫 `server/tests/e2eLabInfra.guard.test.js` 9/9。
- **D366**：F-3 strict 授权声明前端闭环（operator / scope / 有效期）；F-4 sqlmap 命中不再固定 Critical；F-5 `AGENTS.md` 两处口径 + stale 规则。前端 exploitPage 11/11、reportPage 10/10。

**边界（不得说成已解决）**：redteam-lab 900s 是按 300.4s 实测推的 3 倍余量、未完整复跑；detect-surface 全量未在本轮跑满；零弹窗的「从 IDE 启动并枚举窗口」自动化判据未建；GUI 声明用浏览器时钟，跨机时钟偏 >5s 会被服务端拒绝。

---

## 2026-12-04 批次 D358（前半）· 事件循环 p95、队列失败率与导出指标（3/5 子项完成，余项由 D378 收口）

**来源**：[优化交接文档 D358](docs/优化交接文档-2026-12-01.md) 五任务中的第 4（事件循环 p95/p99 报告）与第 5（写盘队列长度与失败率指标）。此前 eventLoop 只有 p99/max、队列只有计数，两个数都不是「指标」——卡顿水位和审计丢盘率无法一眼读出。

**已完成**：
- `eventLoopWatch.js`：`summarizeHistogram` 同窗折算 p95/p99/max，`stats` 与 `/api/health.data.eventLoop` 增加 `p95Ms`（未启动时全零，形状恒定）。
- `ledgerQueue.js`：新增导出纯函数 `queueFailureRate(s)`，分母只含已终结任务（completed+failed+dropped），`/api/health.data.ledger.queue.failureRate` 同源暴露，空队列返回 0 而非 NaN。
- 测试：事件循环 p95 独立折算 + 分位倒挂原样呈现（不造假）；失败率真值表（0 / 0.25 / 1 / 0.3333）、health 同源同刻、真实失败落盘路径 failureRate=1、health 接线形状。四组 25/25 通过。

**判据口径**：判红靠结构不变量（字段存在、0..1、p95 取自 95 分位、与计数同源），**不拿墙钟数值硬判红**——D316 已实测 Windows/Node 24 上同步长条幅值入账随上下文漂移，拿墙钟当阈值就是在测机器负载。

**第二批（原任务 2：导出 p95 与内存峰值）已完成**：`reportStream.js` 的可选 `opts.metrics` 在真实写出路径逐段采 writeMs/RSS，纯函数 `createStreamMetrics` / `summarizeStreamMetrics` 折算 p95/max/RSS 峰值；`e2e/perf/exportStream.probe.mjs` 真 HTTP 跑 10MB，判据为结构不变量（字节完整、无 Content-Length、分块数>1、p95≤max、RSS 合法）+ 4 向自证，指标落盘 `docs/_perf-stream-metrics.json`。本机实测 320 段 / p95 0.1ms / max 3.5ms / RSS 增量 23.3MB——只做跨版本对照，不硬判墙钟或内存绝对值。`reportStream.test.js` 5/5。

**边界（不得说成 D358 已完成）**：原任务 1（大 body 正则 CPU 微基准）、3（慢通道请求预算）未做；事件循环 p95 沿用 D316 的「观察恢复流动」口径，不是长条幅值承诺；导出 writeMs 含背压 drain 等待，RSS 含 Node 进程基线。整批仍开放。

> **后续（2026-12-16 D378）**：任务 ① 大 body 正则 CPU 微基准、③ 慢通道请求预算已补齐，连同任务 ② 的导出探针一起接入 `scripts/perf-gate.mjs`；D358 整批关闭，证据见 CHANGELOG D378 与 TODO 首节。

---

## 2026-12-03 批次 D363 · 前端覆盖率接进本地收口（已完成，可关闭）

**来源**：D362 修完红之后暴露的更根本缺口——前端覆盖率阈值只活在 CI（`ci.yml`「Frontend tests (with coverage gate)」），本地 `gate:close` 只跑服务端覆盖率。所以「本地 57/57 全绿」与「前端 statements 85.53% < 88%」能长期并存。

**已完成**：`scripts/coverage-gate.mjs` 串跑「前端 `run-coverage.mjs` → 服务端 `test:coverage`」，任一红即红、失败早停；挂进**既有** `server-coverage` 项，清单仍 **57 项**（D347 零增长，不退役任何门禁）。`gateListWiring` ①c 增加三条断言钉住「前端在本地有执行路径」。

**判据自证 + 三次注入**：A 改回只跑服务端 → ①c 红；B 换掉前端步骤 → **首轮假绿**（宽正则 `/run-coverage\.mjs/` 被脚本注释命中），改精确匹配步骤定义行 + 追加 `--selftest` 第三向后转红；C 阈值抬到 99 → `coverage-gate --frontend` exit 1，还原后 exit 0（256.4s）。

**代价**：`gate:close` 8m13s → 约 13～14 分钟。**没有**为了省 4 分钟去动 `--no-file-parallelism`——并行 worker 的空快照会让覆盖率假跌（D324：93.31 → 38.30），那个坑不能再踩。

**边界**：阈值数字未改；CI 侧未动；`gate:fast` 不含本项；项名沿用 `server-coverage` 是历史锚点（改名会让 CHANGELOG 里的旧红绿记录指向空）。

---

## 2026-12-03 批次 D362 · 前端覆盖率门禁实红修复（已完成，可关闭）

**来源**：上一轮项目评估时发现 `_facts.json` 记前端 `statements 85.53` 而 `vitest.config.ts` 阈值是 88，台账却写 `fail: 0`。当时判为「采集故障」，**判断错了**：实测 `npm run test:coverage` 退出码 1、报 `Coverage for statements (85.53%) does not meet global threshold (88%)`。`fail:0` 指测试用例失败数，与覆盖率阈值是两回事。真红，不是假红。

**根因**：D355 的前端持久化层没有测试。`src/store/historyDatabase.ts` 68 条语句 58 条未覆盖（14.7%）、`historyPersistence.ts` 23 条未覆盖，合计缺口 81 条 > 阈值缺口 70 条。

**已完成**：`src/tests/historyDatabase.test.ts`（14 例）+ `src/tests/historyPersistence.test.ts`（13 例），用 devDependencies 里既有的 `fake-indexeddb` 驱动真实 IDB 语义（open/upgrade/事务/游标），覆盖建库、排序还原、正文与索引分离、脱敏、孤儿报告裁剪、空库清空、无 IDB 拒绝、克隆失败回滚，以及 onblocked/onerror/onversionchange/tx.onabort 四条事件级故障。结果 statements **85.53 → 88.57**、branches 78.11 → 79.72、functions 82.43 → 85.00、lines 88.69 → 91.19，前端 **618/618**，`test:coverage` exit 0。

**边界（不得在对外口径里说成已解决）**：

- 事件级故障用例只仿真 IDB 请求/事务的**事件派发**，被测逻辑是真代码；未验证真实浏览器多标签页并发写。
- 阈值余量仅 **0.57pt**，下一批新增前端代码前必须先补测试。
- **前端覆盖率仍不在 `gate:close` 里**（只有 `server-coverage`）——本地收口照旧看不见这条判据，属「门禁只活在别处」的又一次重演。接入需按 D347 零增长先退役一条，另立批次。

详见 [CHANGELOG D362](CHANGELOG.md) 与 `docs/优化执行台账-2026-12-02.md`。

---

## 2026-12-02 批次 D356 · 持久化任务与 Worker 隔离（子项 1/2/3/4 已完成，整批关闭）

**来源**：优化交接文档 D356（任务 1 Job Store 与状态迁移 / 2 Worker 进程隔离 / 3 崩溃恢复与超时收尾 / 4 多 Worker 配额和限速）。

**子项 1（Job Store 与崩溃恢复）已完成**：`server/src/services/jobStore.js` append-only 任务账本（`start` / 节流 2s 的 `beat` / `finish` 追加到 `<ledger>/jobs.jsonl`），`owner` 为每次启动的 bootId，启动时 `sweepOrphanJobs()` 把别家 owner 的 `running` 收尾为 `interrupted`；新增 `GET /api/jobs`、`GET /api/jobs/:id`（未知 404）。实测 1000 任务 = 3000 行 / 345KB，全量重放 `listJobs(200)` p50 3.5ms、`getJob` p50 2.5ms、单条追加 0.197ms、启动收尾 300 个孤儿 52.6ms；服务端全量 **4503 tests / 4497 pass / 0 fail / 6 skipped**。详见 [JobStore 与崩溃恢复验证](docs/D356-JobStore与崩溃恢复验证.md)。

**子项 2（Worker 进程隔离）已完成**：`SQLI_SCAN_WORKER=1` 时每扫描一个子进程（`server/src/engine/worker/scanWorkerMain.js`），父进程 `ScanWorkerManager` 转发事件/镜像状态/按需取报告，终态缓存后回收；崩溃 → `scan_error` → jobStore `error` + 释放并发槽（实测 kill -9 到 error 7.1ms）。Worker 就绪 66.3ms，真实 start +0.8s，10MB 报告 IPC 11.5ms。10 例测试；全量 **4513/4507/0 fail/6 skip**。详见 [扫描 Worker 进程隔离验证](docs/D356-扫描Worker进程隔离验证.md)。

**子项 3（心跳过期回收）已完成**：`jobStore.listStaleJobs()` 找本进程 owner 下 `heartbeatAt` 超过 `SQLI_JOB_STALE_MS`（默认 5 分钟）的 running；`jobReaper` 每 `SQLI_JOB_REAP_INTERVAL_MS`（默认 15s）发 `scan_error(code=SCAN_TIMEOUT)` → `trackScanTerminal` 写 `error`（`error=心跳超时文案`）+ 释放并发槽，再 `manager.stop()` 真正停引擎/Worker；无监听者时直接补 finish；`paused` 豁免。1000 任务/100 个过期：`listStaleJobs` p50 2.09ms、`tick` 22.26ms、无过期 tick 1.94ms。10 例测试；全量 **4523/4517/0 fail/6 skip**。详见 [心跳过期回收验证](docs/D356-心跳过期回收验证.md)。

**子项 4（多 Worker 配额/租约 + 共享限速）已完成**：任务账本升级为租约账本——`start/beat` 写
`leaseUntil`/`leaseId`，`claimJob()` 在文件锁内完成「查同 jobId + 数所有进程 running + 追加 start」，
同一 `scanId` 只能被一个进程认领；REST 路由预生成 scanId，claim 成功才交给 `ScanManager`/Worker，
引擎启动失败补 `finish(error,start-failed)`。启动 sweep 只收 owner pid 已死/无法证明活着的任务，
活着的别的 API 进程不再被误杀；`paused` 在 owner 活着时不按租约回收；`recordJobFinish` 锁内幂等；
跨进程 reaper 只把过期租约写成 `interrupted/lease-expired`，不跨进程杀引擎。`SQLI_MULTI_WORKER=1`
时 `scanStartLimiter` 使用 `<ledger>/rate-limit.json` 共享固定窗口（默认仍是进程内 Map）。
新增/修改测试 31 例（lease 6、multiprocess 3、reaper cross 2、rate shared 3、rate multiworker 2、
route claim 3、worker manager +2、fileLock 4、rateStore 2、rate multiprocess 1、scanManager scanId 2、
real worker +1），两个真实 Node 子进程同时 claim/收尾均只有一个成功；三个真实子进程共享限速窗口
max=2 时恰好一个 429。
详见 [多 Worker 租约与配额验证](docs/D356-多Worker租约与配额验证.md)。

**边界**：`claimJob` 只保证同一 `scanId` 不被重复执行，请求级 `idempotencyKey` 属 D357；跨进程
reaper 只能改账本，不能停对方进程仍在跑的引擎；`SQLI_MULTI_WORKER=1` 只共享 `/scan/start` 限速，
`/exploit/*` 与 `/report/ai` 仍是各进程内；Worker 复用池未实现（仍是一扫描一进程，属后续性能项）；
Worker 模式默认关闭、MCP 未接、按 scanId 利用不继承扫描会话；账本仍未做快照/压实；pid 复用存在
极端误判风险；D356 整批可关闭，但这些边界不得在对外口径里说成已实现。

**全表状态**：[优化执行台账](docs/优化执行台账-2026-12-02.md)。

---

## 2026-12-02 批次 D357 · Agent-first MCP（六批完成，批次未关闭）

**来源**：优化交接文档 D357；外部对照 Dalfox/Nuclei 的 MCP/API 形态——代理需要“等待终态、预算、幂等”，而不是自己忙轮询。

**已完成（首批）**：

- `wait_for_scan(scanId, timeoutMs, pollIntervalMs)`：等到 `completed/stopped/error/finished` 或超时；
  `timedOut=true` 明确表示仍在跑，`paused` 不误判完成；与 `get_scan_status` 共用内存→台账回落。
- `run_scan.budget`：`ratePerSec/concurrency/requestConcurrency/totalTimeoutMs` 进入真实 `sanitizeStart`；
  与 top-level 总超时冲突报 `INVALID_PARAM`；不暴露尚未实现的 `maxRequests`。
- `run_scan.idempotencyKey`：同键同目标复用 `scanId`；同键换目标显式拒绝，不静默返回旧结果（第六批把作用域扩到同机跨进程/重启）。
- 新增 `server/tests/mcp.agent.d357.test.js` 5 例；MCP 工具从 9 增至 10，SKILL/AGENTS/装载文档同步。

**已完成（第二批）**：

- `GET /mcp/tools`、`GET /api/mcp/tools`：公开只读的 MCP 工具清单 + `inputSchema`，与 stdio
  `tools/list` 同源（`buildToolDispatch(...).listTools()`）；不含目标/凭据、不启动扫描。
  供 CI、代码生成器、无法先跑 stdio 握手的宿主直接消费；`healthRoutes` 测试补 1 例。

**已完成（第三批）**：

- `run_scan.authProfile` / `preflight.authProfile`：`bearer/header/cookie` 进既有 headers/cookie 通道；
  `basic/digest` 进 `config.auth`（Digest 走挑战-重放）；非法配置启动前拒绝。新增 6 例定向测试。

**已完成（第四批）**：

- `run_scan.request` / `preflight.request`：接收 Burp/curl 复制的原始 HTTP 请求，拆出 URL/method/
  headers/cookie/body；原始 body 原样留给 preflight 基线，显式 url/method/body 优先。新增 6 例定向测试。

**已完成（第五批）**：

- `GET /openapi.json`、`GET /api/openapi.json`：公开只读的 OpenAPI 3.1 清单，从真实 Express
  路由表生成（40 条路径）；`servers` 覆盖 `/api` 与 `/` 双前缀，公开元数据 `security: []`，
  其余声明 `x-api-token`/Bearer；SSE 与导出响应类型分流。新增 5 例定向测试。

**已完成（第六批）**：

- `run_scan.idempotencyKey` 扩展为**同机跨进程/重启级**：MCP stdio 入口注入文件索引
  （默认 `server/data/mcp-idempotency/`，`SQLI_MCP_IDEMPOTENCY_DIR` 可改），键与目标只存
  SHA-256；`withFileLockAsync` 串行化「查记录 → start → 写记录」，两个真实 Node 子进程同键
  并发只有一个真正 start。新增 `mcp.idempotency.d357.test.js` 5 例。

**已完成（第七批 · 2026-12-25）：两阶段记录，关掉「start 完、记录未落盘」的崩溃窗口**：

- 先写 `state=starting` 的占用声明（pid + startedAt）再 start，成功后才改写 `state=ready`；
  start 抛错则删掉声明，保证同键能立刻重来（不留半截状态挡路）。
- 遇到残留声明时不再默认重扫：归属进程活着且未过期 ⇒ `ENGINE_BUSY` + `retryable: true`，
  提示「用同一个键稍后重试，换键会真的扫两遍」；进程已死/过期 ⇒ 按声明的 `startedAt`
  去台账认领（同 URL、5s 容差），认到补成 ready 并 `reused: true`，认不到才重新 start。
- 判据：`mcp.idempotency.d357.test.js` 由 5 例增至 **13 例**，新增「start 抛错不留 claim」、
  「活进程 claim ⇒ ENGINE_BUSY 且 start 未调用」、「死进程 + 认领命中 ⇒ 复用且不重启」、
  「死进程 + 认领未命中 ⇒ 才允许重启并覆盖」、「**工具层经真实台账认领**」，
  以及**幽灵记录**三例（新鲜记录且查不到 ⇒ 仍复用；老记录且查不到 ⇒ 重扫并
  `replacedPhantom: true`；存在性说有 ⇒ 老实复用）。

**已完成（第八批 · 2026-12-25）：幽灵记录兜底（记录在、扫描没了）**：

- 旧行为：ready 记录里的 scanId 一旦不存在（崩溃在归档前 / 台账被清理），同键调用会把这个死 id
  一直返回，调用方 `wait_for_scan` 永远等不到终态。
- 现行为：认领前先问引擎「这 id 还在吗」（内存 `scanManager.status` → 台账 `listScans`）；
  查不到**且**记录老过 10 分钟才重扫，避免把「另一个 MCP 进程刚 start、尚未归档」误判成幽灵。
  台账读失败时保守当作存在（宁可让调用方看到一次 SCAN_NOT_FOUND，也不重复扫）。

**已完成（第九批 · 2026-12-25）：幂等键接进 D356 任务账本（JobStore）**：

- `jobStore.claimJobWithKey()`：在**同一把文件锁内**完成「按键查已有任务 → 目标一致性 → 查重 →
  并发额度 → 追加 start」，键绑定与任务创建是同一条 append —— 「扫描已起、键未记」的窗口为 0。
  同键第二次认领返回 `{ok:false, reason:'key-bound', existingJobId}`；同键换目标 `key-target-mismatch`；
  旧任务仍在跑时 `rebind` 也不许抢，只有终态或租约过期才允许回收。
- `findJobByKeyHash()` / `hashIdempotencyKey()`：账本只存 sha256；重启后按键查任务即可复用。
- MCP 层：`ctx.jobStore` 打开时走这条路径（预生成 scanId → 认领 → `start(..., {scanId})`，
  返回值不一致立刻失败并落 `scanid-mismatch` 终态），不再写 claim 文件；关闭时保留原补偿链路。
- 判据：`jobStore.idempotencyKey.test.js` 6 例（同键复用 / 换目标拒绝 / 跑着的任务不可抢 /
  终态可回收 / 只存哈希 / 工具层同键只 start 一次且不碰 claim）；job 相关既有 33 例全绿。
  真 stdio 冒烟（`SQLI_JOBSTORE=1`）：同键两次 `reused=false → true`、同一 scanId、账本含 keyHash。

**第十批 · 2026-12-27：JobStore 转默认**：

- `resolveJobStoreEnabled()`（`server/src/mcp/index.js`）：不设 `SQLI_JOBSTORE` 即走账本；
  `0/false/off/no`（大小写与空格容错）才退回 claim 链路，拼错的值不会静默降级。
- 判据 `server/tests/mcp.jobStoreDefault.test.js` 4 例；两条真 stdio 冒烟都跑过：
  默认路径账本 1 行含 keyHash、**无 claim 文件**；`SQLI_JOBSTORE=0` 账本 0 行、claim 文件落盘，
  两条都 `reused=false → true` 且同一 scanId。
- 文档：`docs/D357-JobStore原子创建方案.md` 顶部状态改为「默认路径 + opt-out」。

**待办**：旧 claim 文件迁移（opt-out 链路仍在，删之前要确认没有部署在用 `SQLI_JOBSTORE=0`）、
账本清理策略（旧 job 记录何时压缩）。
设计稿见 [docs/D357-JobStore原子创建方案.md](docs/D357-JobStore原子创建方案.md)。

**边界**：同机文件锁只覆盖共享文件系统；认领依赖台账行已落盘（归档有延迟时可能认不回，
此时退回重新 start——窗口从「整段 start 过程」缩到「崩溃那一瞬」）；彻底消除仍需引擎侧
持久化事务/JobStore 原子创建；真实宿主 GUI 装载 **2/3**（2026-12-25 TRAE CN 3.4.38 GUI 成功 +
Claude Code 2.1.228 CLI 的 MCP 层 `√ Connected`，记录见 [docs/agent-装载.md §六](docs/agent-装载.md)），
Cursor 与 Claude Code 插件仍缺；这些完成前 D357 不关闭。

**验证**：官方 `npm test` 口径 **4582 tests / 4576 pass / 0 fail / 6 skipped**（263.5s）；
`gate:fast` **26/26、298.5s**；facts 重采后 badge 5167、服务端 4582/4576，`facts:check` / `readme:check` 通过。

详见 [GitHub 同类项目对比与优化路线](docs/GitHub同类项目对比与优化路线-2026-12-02.md)。

---

## 2026-12-02 批次 D354 · 请求级并发信号量 + 轻量状态端点

**来源**：优化交接文档 BE-01（P0，配置并发不是请求级并发）/ BE-03（P1，状态接口返回完整报告）。

**改动**：
- `server/src/core/http/requestGate.js`（新）：请求级信号量。按 scanId 分桶 + 全局上限；超额排队不丢弃；跨扫描隔离（A 打满不阻塞 B）；排队者支持 AbortSignal 立即取消；扫描退役 `_disposeScan` 调 `forgetRequestGate` 回收。全局上限默认跟随 `AGENT_MAX_SOCKETS`（可用 `REQUEST_MAX_INFLIGHT` 覆盖）。
- `HttpClient.request`：每次 attempt 在 `t0Net` **之前**取槽、`finally` 归还 —— 排队耗时不能进 `__networkMs`（否则时间盲注把"等槽"读成"数据库睡了"）。`forScan(scanId, rate, rateGroup, requestConcurrency)` 随视图注入上限；`gateStats()` 暴露观测面。
- 新配置键 `requestConcurrency`（0/缺省 = 自动 `concurrency×4` 且 ≥ 8）：defaults + `KNOWN_CFG_KEYS` + `scalarsCore` clamp[0,64] + CLI `--config` 档案登记 + `buildConfig` 落地。
- `GET /api/scan/:id/status`：只回 `ScanManager.status()` 字段（+ source），归档回落台账行，未知 id 回 `SCAN_NOT_FOUND`；`/api/health` 增 `requests` 水位。

**验收**：
- `server/tests/requestGate.test.js` 10/10：自动上限推导 / 单扫描硬上限 / 全局跨扫描 / 隔离 / abort / forget / 幂等释放 / 未挂 scanId 桶。
- `server/tests/requestGate.http.test.js` 4/4：**真实本地目标统计"同时处理中的请求数"**（不是 mock Scheduler）——上限 2 时目标侧峰值 ≤2、全局 3 双扫描合计 ≤3、forget 后排队请求立即收场、health 水位归零。
- `server/tests/d354.statusRoute.test.js` 4/4：**10MB 报告**下 `/status` **零次**调用 `getReport`、载荷 < 4KB；`GET /scan/:id` 仍返回完整报告（零回归）；未知 id 不回 code:0；非法 scanId 400。
- `server/tests/d354.config.test.js` 7/7：REST/MCP 透传与 clamp、`--config` 档案键合法、`buildConfig` 落地、缺省不落键、`scanClient → forScan` 接线。

**实测数字**：服务端全量 4465 tests / 4459 pass / **0 fail** / 6 skipped；`e2e/detection-runner` 19 PASS / 0 FAIL（与基线同）；`perf:budget` 96+35 持平；`gate:fast` 26/26。

**踩到的两处门禁（已按规则修，未放宽基线）**：`complexity` 报 `createRoutes` +1 行 / `HttpClient.request` +7 行 ⇒ 拆出 `registerReportMetaRoutes` 与 `_attempt`；`scanConfig.contract` 的缺口表要求新键显式登记 ⇒ 归入调优类并注明「默认自动、不接不造成假阴性」。

**未完成 / 边界**：多 Worker / 多进程下的全局额度与作业持久化属 D356（本批全局上限只是**进程级**）；CPU/内存峰值与事件循环 p95/p99 指标属 D358；MCP `get_scan_status` 本就走 `ScanManager.status()`，本批只是让 REST 与它同源，不做额外工具改动。

**全表状态**：[优化执行台账](docs/优化执行台账-2026-12-02.md)。

---

## 2026-12-02 批次 D355 · 浏览器历史异步存储子项（整批未关闭）

**范围**：FE-02 的 IndexedDB 正文与摘要分离、旧记录事务迁移、失败重试、离线回读；FE-05 历史分页；FE-04 限制六个并行 worker；ENG-03 中英文 CI 边界披露。

**实现与验收**：[浏览器历史存储验证](docs/D355-浏览器历史存储验证.md)。前端最终五轮各 591/591；存储真实浏览器 9/9、布局 30/30、完整类型通过。门禁结果执行后回填。服务端裁决日志、流式写盘仍未改，不把前端子项当作 D355 全部完成。

**服务端子项 1（台账）已完成**：`recordScanAsync` + `ledgerQueue` 串行异步落盘，`/api/health` 增 `ledger.queue`；10MB 报文主线程最大间隔 48.7ms → 15.2ms（阈值 40ms），同步/异步落盘逐字段等价；服务端全量 4487/4481/0 fail。详见 [台账异步写盘验证](docs/D355-台账异步写盘验证.md)。**仍未做**：报告导出流式写盘 —— 做完前 D355 不关闭。

**服务端子项 2（裁决）已完成**：`triage.json.log.jsonl` append-only + 快照 offset 合并，跨进程不再丢更新；1000 次裁决 0.26ms/次（库内 1000 条）、0.30ms/次（库内 5000 条），旧口径 1.38/4.86ms。详见 [裁决 append-only 验证](docs/D355-裁决append-only验证.md)。

**服务端子项 3（导出）已完成**：导出响应改分块写出（32K 字符/段、回压等 drain、不设 `Content-Length`）；10MB 主线程最大间隔 16.6ms → 1.5ms，总耗时 37ms → 25ms。详见 [导出流式写出验证](docs/D355-导出流式写出验证.md)。

**D355 状态**：前端子项 + 服务端三项均已落地，本批可关闭；仅剩"生成也流式（渲染器改生成器）"属 D356 范围，已在文档中声明。

**全表状态**：[优化执行台账](docs/优化执行台账-2026-12-02.md)，明确区分部分完成、未实施与缺少真实外部证据。

---

## 2026-12-01 批次 D353 · 前端响应式与测试稳定性

**来源**：优化交接文档 FE-01 / FE-03 / FE-04；已有 D352 工作树改动保留。

**实现**：窄屏顶栏与导航抽屉、共用设置、无障碍链接名称；真实首页模块预热与媒体查询测试桩修正；生产包五页三档双主题布局检查接入现有前端 CI，附真实越界自证与截图上传，收口清单仍为 57 项。

**验收记录**：[D353-前端响应式验证](docs/D353-前端响应式验证.md)。本机五轮前端测试各 591/591；生产包布局 30/30（390px 页面宽度 661→390）；类型通过；`gate:fast` 24/24、完整 `gate:close` 57/57。

**未完成**：截图像素基线尚未人工批准，FE-03 的自动像素对比留待后续；实体移动设备、Safari、远端 CI 未验证。D354 请求级并发与轻量状态 API、D355 异步持久化及后续批次仍按交接文档排期。

---

## 2026-12-01 批次 D351 · DVGA CI 闭环：pin digest 硬起 + 真机实证

**起点**：D350 只接了 acceptance 的线，ci.yml 没起 DVGA 的步骤、`--require-labs`/`--expect` 也没它 ⇒ CI 恒 SKIP，是「接了线从没真跑过」的半批状态。

**改动**：
- ci.yml 加「启动 DVGA」步骤：`dolevf/dvga` pin digest（040aa33c…）+ 5013 + GraphQL `data.pastes` 真值探针（不只 ping 端口），起不来即红；acceptance 加 `--require-labs=dvga` + `--expect=dvga`。
- `scripts/lib/labs.mjs` 加 `dvgaSpec`（probeOnly，`--require=dvga` 可判 id），selftest 白名单 + dvga 硬要求判据。
- 修 D350 遗留：`dvgaVerdict` 的"证据不足"正则容忍 runner 实际打印的「请求<各自下限；常规 30」，facts 不再恒"取不到"。

**真机实证（本机 Docker 等价验证）**：pin digest 容器 2–3 秒就绪；`run.mjs` 真值 1/1（union/error/boolean，112 请求）+ 安全 search 0 误报（129 请求）+ 无 filter 结构对照；`acceptance --only=dvga --expect=dvga` 1 PASS/0 FAIL/0 SKIP、expect 兑现。证据落 `e2e/results/external-judge-dvga-2026-12-01-d351.md`；台账 +1 verified（36→37 / 48）；质量台账重生成。

**边界**：本机 Docker 等价 ≠ CI 实跑（CI 接线待下次 push 确认）；工作区 dirty 21 文件、报告不对应任何提交；单一端点不外推；block string / 裸 application/graphql 不在通道内。

---

## 2026-12-01 批次 D350 · DVGA 升为外部裁判 6 号：GraphQL 实测转回归判据

**起点**：项目评价「检测能力实证」方向 + 独立勘查确认 11-23 清单大面积过期。
DVGA 的 GraphQL 内联注入 D121 已手工验证 1/1，但因「只有一次性 stdout」留在参考靶场。

**改动**：
- `e2e/acceptance.mjs` 加 `dvga` suite（27 → 28 套件），判定抽到 `e2e/lib/dvgaVerdict.mjs`
  可单测真源；四道防自欺（文本判据 / SKIP 三态 / 端点防缩水 / 请求下限）配 7 例测试
  （含 5 反例缺陷注入）全绿。
- `e2e/dvga-lab/run.mjs` 端点行补打 `query="…"` 骨架 —— 单测当场抓出真 bug：原正则写
  `pastes(public: true, filter`，runner 只打印 desc，真实通过会被误判「端点缺失」永远红。
- `e2e/reference-labs.json` 移除 dvga（接线后不得留白名单）；文档套件数 27 → 28
  （README/AGENTS/MAINTAINERS/新人路径 + acceptanceExpect 防空转计数）；质量台账重生成
  （靶场 36/7 → 37/6）；`facts:refresh` 重采。

**验证**：dvgaVerdict 7/7；`acceptance --only=dvga` 未起靶场 SKIP 三态不假绿；
e2e-wiring 43 靶场 37/6/0 绿；facts/readme/quality exit 0。

**边界**：DVGA 仍 optional，本机/CI 未 provisioning，本批只完成接线与判据自证，
真值证据仍是 D121 的 1/1（union/error/boolean）。下一步需起靶实跑
`acceptance --only=dvga --expect=dvga` 才能拿到 28 套件时代的真机数字；单一端点不外推。

---

## 2026-12-01 批次 D349 · 真实靶场复核：当前代码上的可复现证据

**起点**：核实后发现评价口径不准——真实外部靶场证据既有且充分，短板是"当前代码上是否仍成立"。

**实跑（两轮）**：① VAmPI 双实例 + Juice → `acceptance --only=vampi,juice-shop`：
Juice 2/2 + 安全 0、VAmPI 2/2 + 安全 0/5；② mariadb + DVWA → `--only=dvwa`：
5/5 + impossible 0 误报 + 四形态全覆盖。合计 3 PASS / 0 FAIL / 0 SKIP。
DVWA 首轮未起是 3306 bind 竞态，单独重试即成功。

**落盘**：`e2e/results/external-sweep-2026-12-01-real-labs.md`（证据 + 复现命令 + 未覆盖声明）；
台账新增 1 条 verified（36/47），质量台账重生成。DVGA/Benchmark 未纳入范围，如实声明不编数字。

**验证**：quality-ledger --check 绿；gate:fast + gate:close 57/57 全绿。

---

## 2026-12-01 批次 D348 · 新人接手最小路径：30 分钟主干 + 避坑

**起点**：项目评价指出「知识高度集中在单人」——256 篇文档 + 57 项门禁缺一条主干路径。

**改动**：新增 `docs/新人接手最小路径.md`（心智模型 → 环境 → 验证闭环 → D 批次六步 →
门禁地图 → 判据真源 → 踩坑速查）；修正 CONTRIBUTING 里检测器分层的已作废口径
（`scanRunner.js` → `strategyOrder.js`）；重建 docs/INDEX.md（62 篇）。

**验证**：refs/stale-claims/readme/facts 绿；gate:fast + gate:close 57/57 全绿。

---

## 2026-12-01 批次 D347 · 门禁零增长：57 项上限钉进真源

**起点**：项目评价确认「质量已过剩、复杂度成本 C」——收口清单从 D71 的十几项涨到
57 项，每批只增不减，维护成本开始挤占检测能力迭代。

**改动**（不新增门禁项，避免自指）：
- `scripts/lib/gate-list.mjs`：导出 `GATE_CAP = 57` + `assertGateCap()`；
  `closeGateList()` 构造完整清单后即断言，超限抛错。所有调用方（gate:close /
  quality-ledger / --list）走同一入口。
- `scripts/gate-close.mjs --selftest`：加反例——塞入第 58 项必须抛且带上限数字。
- AGENTS.md §3 / CONTRIBUTING.md：立「新增一条必须先退役一条」规矩；禁止上调上限。

**盘点（57 项）**：28 项 selftest + 29 项主判据；5 个孤儿 selftest（flag /
portable-build / portable-smoke / labs / gate-fast，主项在 CI 或 pre-commit 另跑）。
本批**只登记不退役**——退役需单独批次 + 覆盖等价论证。

**验证**：`gate-close --selftest` 绿、清单仍 57 项、58 项抛错 / 57 项放行；
gate:fast / gate:close 全绿。

---

## 2026-11-30 批次 D346 · 前端本地测试并行恢复（303.5s → ~52s）

**起点**：jsdom 偶发挂起 + tinypool worker 崩溃（2026-09-13）导致本地强制串行；
Node 24.22.1 + vitest 5.1.2 下两历史问题均未复现。

**实验**：串行基线 303.5s → 并行 63.2s 全绿 → 连 2 轮 53.6s / 49.9s 全绿（3 轮 591×3）。

**改动**：本地默认并行（threads 多线程，CI 口径不变）；逃生阀 `VITEST_SERIAL=1`
回串行姿态（偶发型历史问题复发时免改配置，已实测）。

**验证**：并行 3 轮全绿 + 逃生阀跑通 + 完整验收 27/27（`OOB_INT_SERVER=oast.live`）
+ gate:fast / gate:close 绿。

**边界**：不采纳 `isolate: false`（跨文件状态共享风险）；挂起根因不做代码级定位
（环境已消解，不值得追）。

---

## 2026-11-30 批次 D345 · 元文档归档：根目录评价/交付报告迁入 docs/archive/evals-2026/

**起点**：《下一步进步空间》元规模治理项——根目录 11 份评价/交付/审计报告线性堆积
（含 9 份评价类），与 P-7「文档面向维护者而非使用者」同根。

**改动**：
- git mv 11 份 → `docs/archive/evals-2026/`（历史一字不改，同 D331 口径）。
- `stale-claim-check.mjs` 收集面扩展：归档内的交付命名报告仍进扫描集合（D285 判据
  跟命名惯例走），自证补归档路径样本。
- `gen-docs-index.mjs` 增归档段（53 篇幂等），「时点快照」属性入索引。

**验证**：stale-claim 自证/实扫绿；INDEX 重生成；facts 重采；gate:fast / gate:close 绿。

**边界**：AUDIT-SEC-2026.md 留根目录（现行审计文档）；报告互引为 prose 提及不修；
后续时点报告直接落 `docs/archive/evals-<年份>/`。

---

## 2026-11-30 批次 D344 · 台账工具化：prune --dry-run + health 台账概况

**起点**：P-9b 半修残留——保留策略默认关（README 明文设计，本批不动），但 prune 没有
预览、health 不暴露规模，「数百目录无限累积」只有翻目录才看得见。

**改动**：
- `pruneLedger` 增 `dryRun`（与实删同一段判定、原子重写前返回、零写入）；
  CLI `ledger prune --dry-run` 点名将删条目。
- `ledgerSummary()` 新导出（去重条数 + retention 两维度，不可读如实 null）；
  `/api/health` 增 `ledger` 字段（布尔/计数口径，无路径）。
- README 保留策略段补 `--days`/`--dry-run`/health 观测点。
- 棘轮约束拆分：`parseLedgerIndex`（pruneLedger 95→68 行）、`cli/ledgerPrune.js`
  （prune 子命令出 main，cli.js 1208→1151 行）。

**验证**：scanLedger + healthRoutes 测试 29/29（含真起 CLI 的 dry-run 零写入用例、
预览与实删一致性、ledgerSummary 去重与无路径断言）。

**边界**：默认不清历史不变；不暴露磁盘字节占用（遍历成本违背 health 轻量口径）。

---

## 2026-11-30 批次 D343 · perf 请求预算基线钉住 + sqlmap 导出 minify

**起点**：《下一步进步空间》登记的「perf:budget 只打印不落基线」与 11-01 卡死报告
量化路径的残余——性能数字「测了但不钉住」，请求预算上涨无人守。sqlmapRoutes 的
pretty 序列化是 P2-1 在 MCP 面（D235）之外最后一处。

**改动**：
- 探针三模式：`--write`（确定性请求数落盘 `docs/_perf-budget.json`，耗时/CPU 不入基线）、
  `--check`（上涨=回归 exit 1 / 下降=改善放行 / 键缺失或抛错=结构漂移 exit 2）、
  `--selftest`（超/平/降/缺四态自证）；默认打印输出逐字不变。
- 三向接线：gate-list 55→57 项 + gate-close must 表 + ci.yml/ci-local 各两步
  （e2e/perf 入口走 D276 e2e 入口型核对口径）。
- sqlmapRoutes 导出 JSON minify（对齐 D235）。

**验证**：--selftest 绿；基线落盘（检测 96 + 提取 35，与 2026-10-03 量级一致）；
压低基线实测 exit 1、恢复绿；gateListWiring 三向核对绿；quality-ledger 重生成。

**边界**：time/stacked/oob 慢通道与完整拖库路径仍未采样；有意改预算须复跑 --write 并说明。

---

## 2026-11-30 批次 D342 · 主目标 DNS 假红测试修复 + 11-29 证据回填

**起点**：11-29 全量验收服务端单测 fail=5。定位：[D329]「主目标 DNS 预检失败立即终止」后，
`scanManager.scheduling.test.js`（保留 TLD `x.test`）与 `scanManager.secondOrder.test.js`
（`mock` 主机名）在 NXDOMAIN 路径下预检即抛 AppError(1003)，纯编排测试 0 检测器调用假红；
此前全绿只是当时的 DNS 路径碰巧解析成功。

**改动**：
- 两文件主目标改字面回环 IP `127.0.0.1:9`（端口不可达但无 DNS 依赖）：检测器/指纹/提取器
  全桩、parser 离线，无桩外组件真连 9 端口；断言零放宽。
- 回填 11-29 证据四份 + VulnLab 外部裁判 11-29 一份（见 CHANGELOG 同名条目）。

**验证**：两文件 10/10；服务端全量 `npm test` 干净复跑 4429 用例（4423 pass / **0 fail** /
6 skip，skip 为环境依赖显式跳过）；`gate:fast`、`changelog-index --check`、`facts:check` 通过。

**边界**：只改测试目标写法与证据回填；D329 语义不动。

---

## 2026-11-30 批次 D341 · 证据回填与评价报告入库（零代码）

**起点**：11-26→11-29 的重采证据（检测回归 19/19、全量验收 25 PASS / 1 FAIL / 1 SKIP、WAF / OOB
时间戳）与两份 VulnLab 外部裁判（11-27、11-28）留在工作树未入库；独立评价报告（2026-11-26）与
进度看板（2026-11-24）一直未跟踪；`output/` 是 D329 排障日志残留，`gate:fast` 报「无自动映射」。

**改动**：
- 回填 4 份证据：detection-report（11-29 重跑 19/19，D340 修复后）、acceptance-report（11-28 全量，
  FAIL=检测回归 orderby，由 D340 修复并 3 轮 19/19 复验）、oob-real-report、waf-real-report。
- 新增 vulnlab-lab external-judge 2026-11-27 / 11-28 两份。
- 项目评价报告-2026-11-26.md 与 项目进度看板-2026-11-24.html 入库（沿根级按日期命名的
  评价/交付报告既有惯例，同 `下一步进步空间-2026-11-23.md`）。
- `.gitignore` 补 `/output/`（运行/排障产物不入库，同 `reports/` 策略；磁盘文件保留）。

**验证**：改动前基线 `gate:fast` 16/16（33.2s）；改动后复跑全绿；`changelog-index --check`、
`facts:check`、`quality-ledger --check` 通过。

**边界**：零代码改动；acceptance-report 里的 1 FAIL 是 11-28 时点事实，不回改历史结论，
修复证据见 D340 与 detection-report 的 11-29 重跑。

---

## 2026-11-29 批次 D340 · ORDER BY 子句探针瞬时失败重试

**起点**：最终单轮验收的 `orderby` 只检出 time、漏掉预期 boolean；隔离复跑 30/30 通过，
未能稳定复现。审查发现子句轮把首次网络不可用响应直接当未命中，缺少有界重试。

**改动**：
- 子句轮基线、真假探针和稳定性复核统一经 `sendUsableClauseProbe`：仅在响应不可用时重发一次。
- 取消、SSRF/scope 等硬拒绝仍按原逻辑抛出；语义差异、WAF 防线和稳定复核判据不变。
- 新增回归测试：首次真条件探针网络失败后重试成功，修复前断言为红、修复后为绿。

**验证**：子句相关 32/32 通过；lint、服务端类型、复杂度与嵌套门禁通过，未调整基线。
`orderby` 修复后压力测试 10/10 通过；完整检测回归连续 3 轮 19/19。
完整服务端 4429 用例（4425 pass / 0 fail / 4 skip）。
服务端覆盖率 lines 95.44 / branch 81.67 / func 89.57；徽章通过数 5016，源码指纹 589 文件。
`gate:close` 55/55 通过。

**边界**：不放宽 golden 断言，不把重试当检测证据；未提交、未推送。

---

## 2026-11-28 批次 D339 · 前端分段接线测试性能收口

**起点**：D337 精确树前端覆盖率单轮 825.9s，最慢文件 `scanConfigSections.bindings.test.tsx` 126.2s；
每条用例都渲染完整 15 段配置面板，成本与分段行为断言不匹配。

**改动**：
- 分段行为测试直接渲染对应 Section，保留真实受控 harness、点击/输入与 patch 断言。
- 保留一条完整 ScanConfigPanel 折叠头测试，覆盖点击与键盘展开/收起，不放宽任何行为断言。
- 首个长 describe 按 OOB/二阶与 NoSQL/枚举拆组，确保匿名函数不超过 100 行软上限，并删除已腐烂的旧基线项。
- 只改测试文件，不改生产代码、覆盖率阈值或测试并发策略。

**验证**：
- 定向 49/49 通过，单文件 17.6s；完整前端 71 文件 / 591 用例全过，覆盖 88.17 / 79.76 / 84.50 / 90.86。
- 完整覆盖率总耗时 825.9s → 426.7s；慢文件 126.2s → 6.0s，阈值未改。
- 徽章通过数 5015，源码指纹 589 文件；`gate:close` 55/55 通过。

**边界**：不为性能冒并行稳定风险；未提交、未推送。

---

## 2026-11-28 批次 D338 · 静默过滤真机 A/B 与重跑复杂度收口

**起点**：D337 已补齐静默过滤探针，但无 error 命中时的新分支只有单元证据；真实扫描曾因
`point.boundary=''` 和未知方言下 `dash2hash` 仍生成 `-- ` 而无法触发重跑。

**改动**：
- 空 boundary 时按共享候选表验证闭合前缀；未知方言先试通用注释，再试 MySQL `#`，双重证据成立才返回方言提示。
- 方言提示只用于重跑语法，不改变报告的 DBMS 结论；首轮真假探针不成立时不再发送重复请求。
- 抽出通道降级选择与重跑方言 helper；匿名重跑回调复杂度 28 → 20，`detectPhase` 192 → 183。
- 完整验收的服务端单测从单线程对齐为 3 并发，避免 Windows 并行负载下撞 20 分钟上限；断言不变。
- 批量 C3 夹具按 D329 接受「空点对照导致 exit 1」，但必须同时证明真目标检出且报告完整，不能放行执行失败。
- `changelog-index --write` 只替换索引块，保留正文原始换行字节；补混合 EOL 与 CRLF 自证。
- 新增固定 500 的 `/silent` 靶场与关闭/开启自适应 A/B；acceptance 强制校验五项结果，boolean 每轮稳定命中才通过。

**验证**：
- 静默过滤探针 8/8；完整刁钻靶场连续 3 轮 12/12、安全场景 0 误报。
- 每轮严格 A/B：`off=0 off-adaptive=0 on-boolean=1 on-adaptive=1 probe=1`。
- 精确隔离树服务端全量 4428 用例（4424 pass / 0 fail / 4 skip），覆盖 lines 95.43 / branch 81.62 / func 89.56。
- 前端沿用 D337 精确树 590/590（88.17 / 79.76 / 84.50 / 90.86）；徽章通过数 5014，源码指纹 589 文件。
- 完整验收 22 PASS / 0 FAIL / 5 SKIP；interactsh 与 OOB 真回连均通过。
- interactsh 外部隧道场景 A/B 通过；场景 B 首次回连丢失后由既有重试恢复。
- SEA sidecar 在空目录完成启动、health、token 与 SQLite 真扫；便携包仍缺 Tauri 壳产物，本机无 cargo。
- 批量 C3 严格夹具单独通过：空点对照 exit 1、真目标检出、报告完整；真目标峰值 12 req/s。
- 本地 Ollama 真网关累计 6/8 通过；两次失败均为 0.5B reviewer 空响应/超时，单独复测连续 3 次通过。
  验收仅增加一次整体重试，两次都过同一严格断言才 PASS，首次现场保留，审阅断言未放宽。
- 服务端类型、变更文件 ESLint、复杂度、嵌套、架构、类型覆盖、错误形态与 e2e 接线门禁通过。

**边界**：本批靶场为自建 MySQL 靶场，证据不外推为真实 WAF 泛化能力；完整验收 22 PASS / 0 FAIL / 5 SKIP，未提交、未推送。

---

## 2026-11-27 批次 D337 · SSRF 基础层不可放行与静默过滤探针收口

**起点**：全方位评价发现 `SSRF_ALLOW_CIDRS` 在基础黑名单之前生效，精确放行 `169.254.169.254/32`
即可覆盖“云元数据无条件拒绝”的文档承诺，而健康状态仍固定返回 `cloudMetadataBlocked: true`。

**修复**：
- IPv4/IPv6 的基础层拒绝全部先于显式 CIDR 判定；`SSRF_ALLOW_CIDRS` 只放行严格层私网/回环。
- 精确元数据 CIDR、`0.0.0.0/0` / `::/0` 均不能覆盖基础层；健康状态与实际行为重新一致。
- README、部署、FAQ、环境变量模板与 SECURITY 同步契约；SECURITY 移除已过时的 Vitest 回退叙述。
- 为工作区新增的 `filterProbe.js` 补齐类型标注，core 类型覆盖从 51.2% 恢复到 52.2%（基线 51.6%）。
- `gate:fast` 的 src 映射测试在 Windows 上因命令行过长启动前失败；改为按 7000 字符切批，
  自证覆盖切批完整性、顺序与长度上限；SSRF 与 detectPhase 复杂度基线只降不升。
- lockfile 将开发依赖 zod 4.4.3 升级到 4.6.7，修复 GHSA-mrhx-c7xc-m3w5；只摘取该安全修复，
  不混入 MUI 9 工作树改动。
- 前端 583 项原用例全过，但覆盖率 85.1% / 87.65% 低于 88% 阈值；新增帮助中心与新手引导
  3 项用户流程测试（页签/搜索/回看/延迟弹出/四步导航/持久化），以及拖库数据树 4 项行为测试
  （模型推导/空态/键盘展开/分页/CSV·JSON 导出/失败提示），阈值不放宽。

**验证**：
- 修复前本地判定：精确元数据 CIDR → `blocked=false`；修复后 → `blocked=true`，健康状态为 `true`。
- HTTP 出口加固 + SSRF 定向 44/44；静默过滤探针 6/6；服务端类型检查通过。
- 真 MySQL 刁钻靶场连续 3 轮均 11/11、安全点 0 误报；D336 记录的 `bl` 漏检本轮未复现。
- 重建损坏的隔离沙箱后，fileRead / fileWrite 真闭环均 PASS（文件系统侧已确认落盘）。
- 根包生产依赖、根包全部依赖、服务端生产依赖审计均为 0 vulnerabilities。
- 提交版隔离重采：前端 590/590，覆盖 stmts 88.17 / branch 79.76 / func 84.50 / lines 90.86；
  服务端 4426 用例（4420 pass / 0 fail / 6 skip），覆盖 lines 95.41 / branch 81.66 / func 89.49。
  前端覆盖率单轮 825.9s；最慢文件为分段接线 126.2s，性能优化另列，不以并行冒险换绿。
  徽章通过数 5010，facts 与质量台账检查通过；`gate:fast` 26/26 通过（1005.1s，超 150s 预算，
  前端全量 752.2s，按现行规则只告警）；工作树 `gate:close` 55/55 通过。
- 完整验收 25 PASS / 0 FAIL / 2 SKIP：interactsh 外部隧道与 AI 真网关因环境未执行；fileRead /
  fileWrite 宿主真闭环、五个外部裁判、红队 19/19、安全点 0 误报均 PASS。报告仍标注 dirty，
  不对应已提交版本；最终证据另存 `logs/d337-final/`。interactsh 先前受外部 fetch 间歇超时影响；
  D338 精确隔离树重试已通过场景 A/B（场景 B 首次丢失后按既有重试恢复）。
- 本地 Ollama 真网关单独验收通过：三角色实调、元数据 4/4、脱敏开启、边界判据完整，16586ms。

**边界**：未推送；不把定向单测当作完整验收或真实 WAF 泛化证据。`bl` 本轮走 error-only
重跑路径；无 error 命中时的新探针分支只有单元级证据，尚未构造真机 A/B 场景。

---

## 2026-11-27 批次 D336 · MUI 9 独立迁移与复杂度收口

**起点**：D332 留下的 MUI 5→9 大版本升级。上次官方 codemod 虽通过类型与 583 条测试，但让 25 个组件
突破复杂度基线，已完整回退；本批改为定向迁移，不再跑 `deprecations/all`。

**改动**：
- `@mui/material` / `@mui/icons-material` `5.15.20 → 9.6.0`，lockfile 同步。
- 官方 `v9.0.0/system-props` 定向迁移到 `sx`；TextField 旧 props 迁移到 `slotProps`。
- Grid v1 `item/xs/sm/md` 迁移到 v2 `size`；Dialog 移除已删除的 `disableEscapeKeyDown`。
- Button 主题覆盖改用 class selector；`HelpOutline` / `PauseCircleOutline` / `PlayCircleOutline` 图标改名。
- codemod 产生的 CRLF 与末尾换行噪声已恢复 LF；静态短 `sx` 压缩为可读单行，复杂度基线一行未改。
- 新增共享 `ConfigToggle` / `ConfigTextField` / `ConfigNumberField`，收敛配置区重复结构；重复代码块 2916 → 2896，
  低于 2906 基线，未改重复门禁基线。
- `e2e/batch-lab/run.mjs` 的 C3 断言按 D329 契约收紧：exit 1 仅在「空点对照不可信 + 真目标检出 + 报告完整」
  时成立，执行失败仍不放行；隔离复跑 PASS。

**验证**：
- 前端类型、测试类型、服务端类型全绿；前端 71 文件 / 591 用例全通过，覆盖 88.18 / 79.79 / 84.57 / 90.87。
- lint 0 error / 4 既存 warning；生产构建成功；全量 npm audit 0 漏洞。
- 事实台账重采：前端 591 / 服务端 4428（4424 pass / 0 fail / 4 skip），徽章 5015，源码指纹 589 文件。
- complexity 与 duplication 门禁通过；D339 的分段直接渲染优化保留，慢文件 5.3s。
- Playwright 生产包实测授权弹窗、扫描页高级配置、真实本地靶场扫描与历史页，`pageerror=0`。
- 后端完整验收沿用 D338 精确树 22 PASS / 0 FAIL / 5 SKIP；MUI 9 本轮只替换前端依赖与组件。
- `gate:close` 55/55 通过。

**边界**：未提交、未推送；TypeScript 7 仍等待 lint 工具链支持，macOS/Linux 桌面验证仍不在本批范围。
acceptance 生成物（`e2e/results/acceptance-report.md` 与 VulnLab 新结果）保留为本地现场，未混入源码提交。

---

## 2026-11-27 批次 D335 · P-5/P-6 发布风险与能力口径收紧

**起点**：外部评价 P-5/P-6。项目已诚实披露证据边界，但 README headline 仍把 tamper 名称覆盖、
WAF 指纹数量与可用证据并列，容易被读成行为等价或真机命中率。

**改动**：
- README 中英文与维护者指南明确：tamper 84/84 是**名字覆盖**；115 条上游示例字面比对 100 条一致、
  15 条差异逐条登记，不等于行为等价；英文 README 残留的验收套数 25 同步修正为 27。
- WAF 口径改为「62 家厂商 / 156 条 matcher」，并直接写明真机样本仅 ModSecurity 1/62；
  台账 `waf-fingerprint-coverage` 维持 `unverified`，记录 D335 复核。
- 维护者指南新增「外部采用与发布证据」：0 star/fork/watch 与 10 个 Dependabot PR 是 2026-11-26
  快照，当前质量证据仍为自产自证；列出第三方使用记录、干净 Windows Release 闭环、独立公开基准三项关闭条件。
- 记录 GitHub 仓库简介 228 与运行期 234 的发布元数据漂移，需有权限的维护者在发布前更新外部状态。

**验证**：
- `npm run tamper:examples` EXIT=0：84/84 名称覆盖；115 条字面比对 100 条一致、15 条已登记差异；复刻件 5/5。
- `npm run sqlmap:parity` EXIT=0：分母 222（同名同义 128 / 等价异构 31 / 部分覆盖 9 / 缺口 22 / 明确不做 29）。
- WAF 外部对拍与真机样本三组守卫 EXIT=0；readme 基线检查 EXIT=0。
- 最终 `gate:fast` 17/17 通过（38.1s）；readme、facts、作废口径、引用完整性、CHANGELOG 索引与质量台账均 EXIT=0。

**边界**：P-5 是采用与发布问题，不能由代码修改“修复”；本批不联网刷新 GitHub 指标、不改仓库简介、
不提交、不推送。MUI 9、TypeScript 7 与 macOS/Linux 桌面验证仍按既定边界挂起。

---

## 2026-11-27 批次 D334 · P-10 测试环境模板与快速开始补全

**起点**：外部评价 P-10。`server/.env.test` 不入库，缺失时服务端测试在加载阶段 exit 9，
但 README 快速开始与 CONTRIBUTING 都没说明如何准备。

**改动**：
- 新增 `server/.env.test.example`，只包含测试所需的 `SSRF_ALLOW_PRIVATE=1` 与 `EXPLOIT_ENABLED=1`。
- `.gitignore` 显式放行该无敏感信息模板；真实 `server/.env.test` 仍被忽略。
- README 快速开始与 CONTRIBUTING 补充复制命令、PowerShell 写法及缺失时 exit 9 的提示。

**验证**：
- 模板复制后可由 Node `--env-file` 正常加载，`git check-ignore` 不再命中模板。
- readme、引用完整性通过；`gate:fast` 17/17 通过（48.6s）。

**边界**：未推送本地提交；未把任何真实密钥或本机 `.env.test` 写入仓库。

---

## 2026-11-27 批次 D333 · P-9 持久化边界收口：副作用台账 append-only

**起点**：外部评价 P-9。复核后确认终态 SSE 已由 D318 瘦身、测试证据日志已由 D319 限界、
引擎日志已轮转、审计与扫描索引已 append-only；仍存在的高频全量重写点是 `side-effects.json`。

**改动**：
- `sideEffectLedger` 新登记与清理结果改追加 `side-effects.jsonl`，不再每次重写整份 JSON。
- 读取时先兼容旧 `side-effects.json`，再按顺序应用 JSONL 的 effect/cleanup 事件；坏行显式标记并跳过。
- 清理只追加本轮实际执行的回写事件，重复清理不重复记账；路径穿越与损坏文件判据保持不变。
- 人工裁决 `triage.json` 继续使用原子快照：更新频率低且需要稳定指纹视图，不属于高频审计链。

**验证**：
- 副作用/清理/利用路由定向 30/30；新增 append-only 与清理事件计数断言。
- typecheck:server、complexity、arch 通过。
- 事实台账：服务端 4419 条（4413 pass / 0 fail / 6 skip）；`gate:fast` 20/20 通过（67.9s）。

**边界**：桌面版仍只提供 Windows 构建，这是已披露的产品范围，不在本批伪造 macOS/Linux 验证；
本轮不删除任何历史审计数据。

---

## 2026-11-26 批次 D332 · P-8 依赖大版本升级（Express / React / Vite）

**起点**：外部评价 P-8 与 D328 保留的 major 升级项。按小步回归推进，不一次性盲升。

**改动**：
- 服务端 Express `4.22.3 → 5.3.0`；API/路由定向 133 条、服务端全量 4418 条均 0 fail。
- 前端 React `18.3.1 → 19.3.1`、Vite `7.3.7 → 8.4.0`；配套升级
  `@vitejs/plugin-react 6.3.0`、Vitest/Coverage `5.1.2`、React/Node 类型。
- Vite 8 的 `manualChunks` 改为函数，JSON 导入加属性；Vitest 5 mock 类型显式标注回调签名。
- Vitest 5 已修复 GHSA-82fw-gwwq-j7x9，删除已过期的 audit 例外登记。
- TypeScript 声明基线收紧到 `^5.9.3`；7.0.2 暂不升级——`typescript-eslint` 最新稳定版仍要求 `<6.1.0`。

**验证**：
- 前端/测试/服务端类型检查、生产构建、complexity/arch/deadcode 通过。
- React 19 + Vite 8 前端 583/583 通过；lint 0 error / 4 既存 warning。
- DNS guard 改为确定性失败夹具，消除系统 DNS 解析速度对墙钟断言的影响。
- 事实台账重采：前端 583 / 服务端 4418（4412 pass / 0 fail / 6 skip）；`gate:fast` 21/21 通过（1139.0s）。

**边界**：MUI 9 官方 codemod 虽通过类型与 583 条测试，但导致 25 个既有组件突破复杂度基线，
已完整回退源码与依赖，留作独立组件重构批次；TypeScript 7 等待 lint 工具链正式支持。本轮不提交、不推送。

---

## 2026-11-26 批次 D331 · README 用户版 / 维护者版拆分

**起点**：外部评价 P-7。README 912 行 / 107 KB，安装指引与批次战报、验收事故、性能史混在一起。

**改动**：
- README 精简为 402 行 / 35483 字节，只保留下载、快速开始、扫描/报告、功能、CLI/API、环境变量、测试与安全边界。
- 新增根目录 `MAINTAINERS.md`，承接架构、维护命令、能力证据、性能探针、WAF/红队/sqlmap 评测、验收事故与利用面实测。
- 185 个 CLI 旗标全部留在用户版速查表；动态测试数仍只由 `docs/_facts.json` 维护。
- CONTRIBUTING 清单增加维护者文档同步项。

**验证**：
- `readme:check`、旗标覆盖、`facts:check`、引用完整性、作废口径检查通过。
- README 从 912 行 / 107175 字节降到 402 行 / 35483 字节；维护者内容未删除，只迁移。
- `gate:fast` 17/17 通过（74.1s）；最终 readme/facts/index 定向复核通过。

**边界**：TODO / CHANGELOG 的历史叙事未删；本轮只拆 README，不改代码能力与门禁判据。

---

## 2026-11-26 批次 D330 · MCP 默认严格 SSRF，CLI 保持本机靶场能力

**起点**：外部评价 P-3。文档笼统承诺「内网/回环默认拒绝」，但 CLI 默认放行，MCP 也继承同一宽松姿态。

**改动**：
- 新增 `server/bin/cli/mcpStrictEnv.js`，在引擎模块加载前把 MCP 进程的 `SSRF_STRICT` 默认置为 1；
  显式 `SSRF_STRICT=0` 保留用户覆盖权，`SSRF_ALLOW_PRIVATE` / CIDR 仍可点名放行授权目标。
- CLI 普通模式不变，继续支持本机/内网靶场；服务端非回环 `HOST` 的既有严格策略不变。
- MCP `run_scan` / `preflight` 描述与拒绝提示明确「默认严格、代理不得代解锁」。
- AGENTS、README 中英文、技能、装载/CI/API/FAQ/runbook 与 Action 输入说明按入口分层同步。

**验证**：
- 新增真实子进程入口探针：CLI/MCP 默认姿态、显式 strict、ALLOW_PRIVATE/CIDR、云元数据不可豁免。
- MCP/SSRF 定向回归 32/32；服务端全量 4418 条 / 4412 pass / 0 fail / 6 skip。
- agent:check、readme:check、typecheck:server、arch/complexity 通过。
- 事实台账已重采：服务端 4418 / 前端 583，测试源指纹 586 个，`facts:check` 通过。
- `gate:fast` 21/21 通过（162.4s）；MCP 客户端兼容性由提交钩子真 spawn 验证。

**边界**：只收紧 MCP 默认姿态，不放宽基础层；CLI 显式 `SSRF_STRICT=1` 仍可统一严格策略。

---

## 2026-11-26 批次 D329 · CI 假绿修复：不可信/未完成退出码 + DNS 快速失败

**起点**：外部评价 P-1/P-2/P-4。普通模式把不可达、全被拦截和超时截断判成 0；
DNS/SSRF 的确定性拒绝被检测器当成「非网络错误按未命中」，继续采样到可信度守卫熔断，
且请求未到达目标的点没有进入 `unverifiedSurfaces`。

**改动**：
- `scanExit.js` 统一判码：执行失败/报告未完成始终 1；Critical/High 已确证命中仍 2；
  其余结论不可信默认 1。`--allow-inconclusive` 只放行结论不可信，不放行执行失败/超时。
- `cli.js` 单目标与 `-m`/`-l` 批量收场共用判码；执行失败/未完成报告进 failures，
  不当成功结果写盘。总超时主动 `stop()`，返回带 `SCAN_TIMEOUT` 的未完成报告并 exit 1。
- `HttpClient.assertSafeTarget` 按实际代理/scope/forceSsl 语义预检；发现点位后主目标
  DNS/SSRF 确定性拒绝立即终止，不进入指纹/检测器，并把点位写入未验证面与 `verdictNote`。
- 一键扫描在判红与落盘前拒绝执行失败/未完成报告；CLI 不再打印「未检出漏洞」假摘要。
- 等待/收尾判码拆至 `server/bin/cli/scanOutcome.js`，`cli.js` 保持 1200 行以下。

**验证**：
- 新增真实进程用例：DNS 失败、总超时均 exit 1，`--allow-inconclusive` 不放行，
  不落结果报告；SSRF/DNS 预检不调用指纹/检测器，未验证面计数 1/1。
- 定向回归 40/40；PGlite 真靶场：可注入点 exit 2，参数化安全端点 level 1/3 均 exit 0。
- 服务端全量：4415 条 / 4409 pass / 0 fail / 6 skip；一键扫描 e2e 33/33；lint 0 error / 4 既存 warning。
- 事实台账已重采（前端 583 / 服务端 4415）；采集首轮时间通道用例抖动，自动复跑 0 fail。
- 两条新增 guard 测试已纳入索引并重采事实：`_facts.sources.json` 覆盖 585 个测试源，`facts:check` 通过。
- `gate:fast` 22/22 通过（352.2s）；首轮唯一失败为既有 `extractor.timeDrift` 负载抖动，孤立连跑 3/3 通过后重跑快门禁全绿，未放宽断言。

**边界**：P-3「内网默认拒绝」文档与实现不一致尚未改动，需先确定改文档还是改默认姿态；
本批只修机器契约与失败收尾，不放宽任何 SSRF 基础层拦截。

---

## 2026-11-26 批次 D328 · Dependabot PR 清账（第二轮）+ CodeQL v4 迁移

**起点**：11-23 路线图 #2 续。用户选定「Dependabot PR 清账」方向；开工时 13 个开放 PR。

**PR 对账与处置**（远端 API 实读 2026-11-26）：

| PR | 目标 | 处置 | 依据 |
|---|---|---|---|
| #11 | setup-node 4→7 | **关闭** | master 9 处 workflow 引用均已是 `@v7`；分支 59 文件 diff 含旧历史倒退 |
| #27 | engine 四依赖 | **关闭** | pglite 0.5.16 / axios 1.21.1 / mssql 12.7.14 / sql.js 1.16.0 已在 D324 精确 pin |
| #7 | codeql-action 3→4 | **关闭** | 本批本地应用全部 3 处（见下）；v3 将于 2026-12 弃用 |
| #21 | login-action 3→4 | 保留开放 | 仅 tag/release 路径生效，当前 CI 不触发，需发版轮验证 |
| #23 | download-artifact 4→8 | 保留开放 | 同上；v8 为 2026 新版，不在无验证条件下盲升 |
| #2/#3/#5/#6 | dotenv 18 / express 5 / nanoid 6 / socks 10 | 保留开放 | server major，各需带回归 |
| #13/#14/#15/#16 | MUI 9 / TS 7 / React major / Vite 8 | 保留开放 | frontend major，各需带前端回归 + 截图对比 |

**改动**：`.github/workflows/codeql.yml` 的 `init` / `analyze` 与 `action.yml` 的 `upload-sarif`
共 3 处 `@v3` → `@v4`。官方迁移要求（2026-11 实查）：v3 于 **2026-12 弃用**、
v4 运行 Node 24 是当前唯一支持版本；本仓用法（init/analyze 子路径 + languages/build-mode，
upload-sarif 子路径）无需额外改造。全仓 `codeql-action` 引用已 grep 确认仅这 3 处。

**验证**：`gate:fast` 15/15（受影响面推导，本批只动 workflow，
恒跑组照跑、测试面不空转）、`readme:check` 绿、`facts:check` 绿、`greenguard` 绿。
代码与测试面未动，故不跑 server 全量与 coverage。

**边界**：#21/#23 虽是标准单行升级，但只在 tag/release job 生效，
本仓 CI 在 push/PR 轮不执行这两处——**未验证即不盲升**，留待发版轮或专门验证后处置。
D327 的 CI 首跑 Windows `browserCrawler` 时间通道红（27s 超时、本地 6.8s 通过、无依赖链），
同 sha 重跑 **Windows attempt 2 success** —— 一红一绿证实为 headless 浏览器时序 flake，与 D327 无关。

---

## 2026-11-26 批次 D327 · ReportAI prompt 族主动拆分（贴线三连收官）

**起点**：11-23 路线图 #7 最后一块。D325/D326 之后 `ReportAI.js` 1178 行、
距 1200 硬上限 22 行，是最后一个贴线文件。本批完成后路线图 #7 收官。

**改动**：
- 新建 `server/src/services/reportAiPrompt.js`（358 行）：prompt 构建 / 脱敏 / trace 判据族
  （`safeEvidence` / `formatBasis` / `buildAnalystPrompt` / `shortPayload` /
  `compressAnalysisForWriter` / `hostForPrompt` / `buildWriterPrompt` / `buildReviewerPrompt` /
  `maskUrl` / `valueForPrompt` / `urlPathForPrompt` / `summarizeTrace` 及内部辅助
  `numOrNull` / `sampleLens` / `pickDiffer`）完整搬入。**判据注释原文保留**（D205/D275
  的脱敏外发教训不因搬移丢失）。
- `MASK_ENABLED` 仍在**模块加载时求值**（与原文件一致）——测试通过
  `delete process.env.AI_REPORT_MASK` + 动态 import 控制脱敏，求值时机不得改。
- `ReportAI.js` 1178 → **847 行**；改为 import 新模块 + `export { summarizeTrace }`
  保持对外 API 兼容（测试与外部调用点零改动）。

**验证**：
- 对拍：旧段源码（`new Function` 注入 `buildBoundaryFacts`/`boundaryPromptBlock`）vs 新模块导出，
  **脱敏态与未脱敏态各 29 组全一致（MISMATCH=0）**。
- `server npm test` 4402 用例 / 4396 pass / 0 fail / 6 skip。
- 缺陷注入复验：注入 `maskUrl → 'INJECT-DEFFECT-HOST'` 后 D275 脱敏断言真红
  （`reportAI.service.test.js` 11 中 1 fail），备份恢复后 11/11 回绿。
- complexity / arch / deadcode / lint（0 error / 4 既存 warning）/ typecheck / facts:check /
  gate:fast 17/17 全绿。

**D326 CI 结论**：首跑 macOS `fetchUsing.test.js` 时间通道用例红（三抽错值 `5-7.40`、
耗时 12.8s，本地同用例 4.5s 通过、无 TargetParser/formParse 依赖链）。按纪律用
`rerun-failed-jobs` 端点重跑同一 sha：**attempt 2 success** —— 同 sha 一红一绿，
证实为 macOS 时序 flake，与 D326 改动无关。

**边界**：路线图 #7 三个贴线文件全部主动拆分完毕（均留 100+ 行改动余量），
本批无能力面变化、不带检出数字。

---

## 2026-11-26 批次 D326 · TargetParser 表单解析族主动拆分

**起点**：11-23 路线图优先级 7 的第二块。D325 拆 BooleanBlindDetector 后，
`TargetParser.js` 以 **1190 行**（距 1200 硬上限 10 行）成为最贴线文件。
沿用 D325 的「无状态纯函数族整体搬移 + 原类薄委托」套路，避免基线豁免。

**改动**：
- 新建 `server/src/engine/formParse.js`（169 行）：`_parseForms` / `_collectInputs` /
  `_collectTextareas` / `_collectSelects` / `_urlWithValues` 五个方法 + 模块级 `CSRF_RE` /
  `pickSelectValue` 完整搬入；内部 `this._attr` 改为直接调共享 `attrValue`（D247 已收敛的单一真源），
  **D120/D171/D168 判据注释按原文保留**。
- TargetParser 1190 → **1088 行**（留 112 行余量）；5 处改单行薄委托，类内
  `this._parseForms` 与类外 `parser._parseForms` / `parser._urlWithValues` 调用点零改动。

**验证**：
- 对拍：临时 harness 2000 组随机表单 HTML（input/textarea/select/option 各形态、属性引号变化、
  非法 base URL）比对旧类原型 vs 新模块导出，**MISMATCH=0**；harness 用完即删。
- `server npm test` 4402 用例 / 4396 pass / 0 fail / 6 skip。
- 缺陷注入复验：注入 `enctype → ''` 后 D168 的「enctype=multipart 被记录」**真红**（9 用例 1 fail），
  备份恢复后 9/9 回绿，证明委托路径可达。（首轮注入 `buttonNames` 拼后缀 9/9 全绿 = 判据不可达，
  已换到被断言字段重做——注入点必须让目标路径真不可达。）
- complexity / arch / deadcode / lint（0 error / 4 既存 warning）/ typecheck / facts:check /
  gate:fast 17/17 全绿。

**边界**：`ReportAI.js`（1178 行）仍贴线，留后续批次；本批纯结构重构，无能力面变化。

---

## 2026-11-26 批次 D325 · BooleanBlindDetector 贴线大文件主动拆分

**起点**：11-23 路线图优先级 7「贴线大文件主动拆分」。拆分前 `BooleanBlindDetector.js`
**1196 行，距 arch 1200 硬上限仅 4 行**；下一批 detector 改动即触发基线豁免决策
（「豁免一次锚就松一次」）。本批只做结构搬移，不改变任何检测判据。

**改动**：
- 新建 `server/src/engine/detectorSupport/booleanResponse.js`（229 行）：把 14 个无实例状态依赖的
  响应比对/相似度纯函数（`_similar` / `_stableDiffJudge` / `_diffSpan` / `_isMeaningfulDiff` /
  `_contentLengthOf` / `_lengthDiffer` / `_isWs` 等）连同顶部 `numericNormalized` / `isWsChar` /
  `WS_RARE` 完整搬入，**判据注释按原文保留**（每次误报根因不因搬移丢失）。
- 原类 14 个方法改为单行薄委托（`_bodyOf(r) { return bodyOf(r); }` 形态），**类内与测试侧
  `det._similar(...)` 等调用点零改动**；原文件 1196 → **1055 行**（留 145 行改动余量）。
- 纯搬移证据：临时 harness 对旧类原型方法与新模块导出的 14 个函数做 2800 组随机输入对拍
  （含空串 / 大 body / 空白 / Unicode / 动态数字 / 状态码组合），**MISMATCH=0**；harness 用完即删。

**验证**：
- `server npm test` 4402 用例 / 4396 pass / 0 fail / 6 skip。
- 缺陷注入复验：注入 `similar(a,a) → false` 后 `booleanStability` / `a-class-hardening` 等
  29 用例中 **2 个真红**，证明委托路径可达；用备份恢复后 29/29 回绿。
- `complexity-guard` / `arch-guard` / `deadcode-guard` / `lint`（0 error / 4 既存 warning）/
  `typecheck` / `facts:check` / `gate:fast` 17/17 全绿。本批未改测试文件与 README 数字，
  facts 指纹无漂移，故不重采 coverage（避开 D324 已登记的本机假数据陷阱）。

**边界**：
- 目标 Parser（1190）与 ReportAI（1178）仍贴线；本报告只处置评价点名的
  BooleanBlindDetector，其余留后续批次按同样「纯函数/职责线」拆法。
- 本批纯结构重构，无能力面变化；不带靶场检出率数字。

---

## 2026-11-26 批次 D324 · Dependabot 依赖债清账（绿组合并 + engine 组 rebase）

**起点**：11-23 路线图优先级 2「Dependabot 10 PR 清账」。远端实读发现已涨到 16 个开放 PR
（11-24 批量刷新），其中 4 个 CI 全绿（#29 rust / #31 frontend / #27 engine / #22 actions/cache）。

**改动**：
- 合并 #29（rust-minor，571628d）、#22（actions/cache 4→6，6a6549）、#31（frontend-minor 9 项，baa8e8a）。
  三组 push CI 的 lint / test-frontend / audit 全 success；最终含全部合并的 CI #45681802626 **success**。
- #27（engine-minor：pglite 0.5.16 / axios 1.21.1 / mssql 12.7.14 / sql.js 1.16.0）分支基于 v1.3.3，
  56 文件 diff 含大量历史倒退，405 无法直合。改在本地当前 master 上 `npm install --package-lock-only`
  精确 pin 四依赖重做，改动仅 `server/package.json` + `server/package-lock.json`（24+/24-）。
- `server npm test` 4402 用例 / 4396 pass / 0 fail / 6 skip；gate:fast 18/18；facts:check 绿。

**自纠（假数据推翻链）**：facts:refresh 两轮采到前端覆盖率 **38.30 / 79.93 / 56.13**，
并把假值写进 README。根因：vitest `coverage/.tmp` 的 worker 退出空快照被合并进报告
（日志里每个源文件出现「正常 + 0%」两行，阈值 stmts 88 当场红）。`CODEBUDDY_SAFE_DELETE_ENABLED=0`
关守卫后仍复现两轮 ⇒ 不是沙箱守卫，是本机 coverage 采集本身不稳定。
处置：停用假值 → 恢复 HEAD 真值 **93.31 / 84.53 / 81.02**（generatedAt 沿用 11-25 17:31 那轮，
本轮只更新测试数指纹）→ facts:check 绿。**本轮覆盖率数字不采信，不对外引用。**

**边界**：
- #27 PR 保留开放（base 过期，无法直合），依赖升级以本批次本地提交为准；
  后续需在 GitHub 侧关闭 #27 或 rebase 分支（本会话未做外部关闭动作）。
- 其余 12 个 PR（#23/#21/#11/#7 major、#16/#15/#14/#13 major、#6/#5/#3/#2 major）未合并，
  失败 job 多为同一 `extractor.timeDrift` 时序族（macOS run #45681745484 的 30s 超时 / 448 请求），
  与依赖无关；major 升级各需单独批次带前端回归。

---

## 2026-11-25 批次 D323 · 测试失败证据有界保留

**起点**：D319 的 `logs/test-evidence/` 单轮 TAP 可超 1MB，长期会形成新的无界日志面。

**改动**：
- `testEvidence.mjs` 新增按运行组修剪：默认保留最新 8 组，`.log`/`.json` 成对删除，
  目录内其它文件不动；每次写入自动执行，非法保留数 fail-closed。
- `testEvidence.guard.test.js` 新增 3 判据（最旧组删除、自动修剪、非法参数），合并 11/11。

**验证**：定向 11/11、ESLint/语法通过；facts 重采 4402 用例（4396 pass / 0 fail / 6 skip）；
gate:fast 与 gate:close 55/55 全绿。

**边界**：只治理 `logs/test-evidence/`，不删除其它业务日志；8 组约覆盖 4 次失败采集。

---

## 2026-11-25 批次 D322 · Benchmark 构建偶发依赖解析抖动的有限重试

**起点**：tag CI #497「启动 Benchmark」红，根因为 `maven-buildtime-extension:3.0.5`
偶发 `Failed to read artifact descriptor`（central 200、上轮 #496 success ⇒ transient）。

**改动**：新增 `scripts/lib/buildRetry.mjs`（transient 判据 + 3 次有限重试 + 递增退避）；
`ci-benchmark.mjs` 的 `build()` 接入且 `main()` 改 `await build()`；新增 6 条守卫判据
（真 #497 文本、确定性错误不重试、两次后成功、次数用尽、接线 + 反例）。

**验证**：定向 13/13；注入 transient 判据恒 false → 3 pass/3 fail，还原 6/6。

**边界**：不碰引擎与靶场真值，失败仍判红；重试只覆盖可恢复的依赖解析/网络错误。

---

## 2026-11-25 批次 D321 · Release 安装包名规范与校验清单修复

**起点**：v1.4.2 Release 已生成 6 资产，但 NSIS 中文安装包上传后被 GitHub 改为 ASCII 名，
`SHA256SUMS.txt` 仍记中文名，下载校验会找不到文件（哈希本身正确）。

**改动**：
- 新增 `scripts/normalize-release-assets.mjs`，Release job 在哈希/上传前将唯一 exe 统一为
  `sqli-scanner-<version>-x64-setup.exe`；0/多包与非法版本 fail-closed。
- CI 接在 download-artifact 之后、SBOM/SHA256 之前；releaseWiring 新增 4 判据，合计 10/10；
  ciWindowsOnly 为两处纯文件改名登记安全例外，合并定向 17/17。
- 认证 gh 修正 v1.4.2 的 SHA256SUMS 资产，API 复核 0 哈希/文件名不匹配。

**验证**：定向 17/17、lint/语法/YAML 解析通过；facts 重采 4399 用例（4393 pass / 0 fail /
6 skip）；gate:fast 17/17、gate:close 55/55；v1.4.2 manifest=1.4.2、6 资产、0 校验不匹配。
tag CI #497 仅 acceptance 的 Benchmark 启动红，desktop-package/release/docker-publish 均 success。

**自纠**：首版 CI 传 root=`release-assets`（脚本内部还会 join `release-assets`），真 runner 必红；
接线判据只认脚本名出现过 ⇒ 10/10 假绿。已改传 `.` 并补「解析 CI 参数 → 真 fixture 跑 CLI →
断言改名与顺序」判据；注入复验 9/10 红、还原 10/10 绿。

**边界**：标签未移动，不改检测行为；后续 tag 自动走新规范步骤。

---

## 2026-11-25 批次 D320 · v1.4.2 发版（D313–D319 收口）

**起点**：D318/D319 已提交并推送，push CI #494 与 CodeQL #166 均 success；v1.4.1 标签已存在，
不移动旧标签，按补丁版本从当前已验证提交切 v1.4.2。

**改动**：
- `npm run version:fix` 同步 10 处 1.4.1 → 1.4.2（npm/Tauri/Rust/插件/双 lock）。
- CHANGELOG `[Unreleased]` 升为 `[1.4.2] - 2026-11-25`，汇总 D313–D319 与便携包修复；
  新开空 Unreleased，重建索引。
- facts 重采（server/package.json 版本指纹漂移）；tag `v1.4.2` 由 CI 产出 Windows 安装包、
  便携包、SBOM、SHA256SUMS。

**验证**：version:check 10/10；前置提交 gate:close 55/55、CI #494 success。
本批 facts 首轮 2 fail、复跑 1 fail（均为 extractor.timeDrift 时序敏感族，完整现场已落
`logs/test-evidence/`）；该文件隔离 3/3 后独立全量重采 4385 pass / 0 fail / 4 skip，
本批 gate:close 55/55 全绿。tag 推送后的 desktop-package/release job 与资产清单以远端 CI/Release 为准。

---

## 2026-11-25 批次 D319 · 测试证据链与假绿收口

**起点**：全方面测试优化审计。前次服务端 `2 fail` 快照没有保留用例名；进一步发现
acceptance 可被子进程非零退出覆盖、api-range 两处环境跳过被记 PASS、CI 的 api-range
文件读写未注入 secure_file_priv 且失败现场不完整。

**改动**：
- `suiteVerdict.mjs`：显式 SKIP 仍优先；非零退出码一律 FAIL，沙箱未就绪则 BLOCKED，
  文本断言通过不再洗绿退出码。
- `api-range-lab/cases.mjs`：sqlmap fileWrite 与 export 的前置缺失改返回 `__skip` Error，
   runner 如实记 SKIP；CI 注入 `MYSQL_SECURE_FILE_DIR`，文件读写两条真跑。
- CI：api-range 开跑前清理旧验收报告；失败回显并上传 api-range JSON 与引擎日志。
- `facts-sync.mjs` + `testEvidence.mjs`：前端/服务端首轮、服务端复跑、前后端覆盖率
  失败或无法解析时，完整输出与结构化摘要落 `logs/test-evidence/`；采集函数可注入 runner，
  用合成 TAP 做真实集成测试。

**验证**：
- 修前红证：suiteVerdict 20/22（2 条假绿红）、apiRange guard 0/4；修后 22/22、guard 12/12。
- 全量：前端 583/583；服务端 4389 用例（4383 pass / 0 fail / 6 skip）。
- acceptance：本机 MySQL 8 环境 21 PASS / 3 FAIL / 3 SKIP；三处失败在隔离 MariaDB 复跑
  3/3（pentest 11/11、fileRead、fileWrite）。两轮合并 24 套通过、3 套环境 SKIP、0 未解释失败。
- api-range：隔离 MySQL 8 + secure_file_priv 真跑 **47 PASS / 0 FAIL / 2 SKIP**；
  SKIP 为未安装 sqlmap 的两条正向用例，旧行为会记 PASS。
- 语法、定向 ESLint、facts selftest/check、CI YAML 解析通过；`gate:fast` 24/24、
  `gate:close` 55/55（含 lint/typecheck/server-coverage）全绿。

**边界**：未放宽任何检测/覆盖率断言，未改引擎检测行为；测试生成的跟踪报告已还原，
  本机靶场与临时数据库已收摊。

---

## 2026-11-23 批次 D318 · 终态 SSE 事件瘦身（P1-4 载荷段收口）

**起点**：路线图短期清账项；D317 已收序列化放大段，本批收载荷段。
**前置调研**：REST 报告未脱敏、SSE 脱敏——但重连对账路径早已在用 REST 全量落库，
两条路径本就不一致；本批统一为都走 REST，SSE 脱敏语义升级为「结构不带 target」。

**改动**：
- finalize.js：scan_completed 载荷改终态元数据（scanId/engine/status/finishedAt/riskLevel/
  vulnCount）；报告本体走 GET /scan/:id/report（与重连对账同端点）。
- useEvents.ts：builtin 终态分支照搬 sqlmap/对账模式拉取后落库（含会话闸门与容错）。
- types.ts 载荷类型瘦身；finalize ⑭ 收窄为「结构不带」断言；useEvents/qa_history 落库用例改瘦负载荷。

**验证**：服务端受影响 5 文件 57/57；前端 20/20；两端 typecheck 零错；门禁见本批记录。
**边界**：历史落库数据源与既有重连路径同源，无新增脱敏面。

---

## 2026-11-23 批次 D317 · coverage 与真网解耦 + SSE 序列化单次化 + 平台时序行为表

**起点**：路线图《下一步进步空间-2026-11-23》短期清账；同日 gate:close 的 server-coverage
红定性为 exploitRoutes.validation 真 DNS 依赖（example.com 解析超时 11s）。

**改动**：
- exploitRoutes.validation.test.js：合法公网用例预置 dnsCache（模块级 DNS 缝），覆盖率跑批
  与真网解耦；零生产改动，用完即清。
- eventBus.js：SSE 帧单次序列化（WeakMap 缓存，不加字段）；守卫 =「2 订阅者恰 1 次序列化 +
  帧逐字节一致」。
- docs/平台时序行为表.md：D290/D315/D316 三批时序红点的定性依据固化 + 判据标定守则。

**验证**：见本批门禁记录（logs/）。

**边界**：终态 SSE 载荷瘦身留 D318（REST/SSE 脱敏语义差异需先做前端渲染审计）；O(n) 治理
重写与 BooleanBlindDetector 拆分按路线图顺延。

---

## 2026-11-23 批次 D316 · 测试优化：两条 CI flake 根修 + 裁判退出码留痕 + gate:fast 补台账检查

**起点**：全面评价（2026-11-22）指出 v1.4.1 发版链被两条已知 flake 卡红（#486/#484 各
1 条用例，同码 schedule 全绿）、quality-ledger --check 只活在 gate:close（D315 台账过期
应验）、五裁判报告缺退出码。

**改动**：
- `eventLoopWatch.test.js` D236 集成：单采 → 有界轮询（40ms×5s）。根因（本机探针实测）：
  观察回调在阻塞结束后 30~60ms 落账，单采 30ms 早于落账；断言维持 >0 标定口径，幅值断言
  在 Windows/Node 24 不可跨平台成立（探针 A/B 实测），平台口径写入 eventLoopWatch.js 注释。修后 20/20。
- `extractor.timeDrift.test.js` 修复③：纳入 D96补3/D240 stall 归因重抽（归因包装新增
  deadlineMs 透传，默认 30000 不变，修复③ 传 45000）；干净腐蚀仍立即红。修后 3/3。
  **批内 gate:fast 抓红修正**：classifyDraw 的「整体慢」20s 阈值是 TIGHT 标定，REALISTIC
  正常墙钟 ~17-19s 被误归因 env ⇒ 兜底红；已按档参数化（slowWallMs，真值表 ⑧⑨ 钉住），
  修复③ 传 100000（只采信 maxGap 非对称停顿证据）；合跑口径复验 3/3。
- 五裁判 run.mjs 退出前打印 `[exit] code=N`（vulnlab 落盘报告同步留痕）。
- gateFastPlan 恒跑组 +1（quality-ledger --check，14→15）；质量台账重生成；AGENTS.md 同步。

**验证**：语法 9/9；gate-fast --selftest 绿；两文件修后 20/20、3/3；gate:fast / gate:close
结果见本批门禁记录（logs/）。

**边界**：产品代码零行为变更（eventLoopWatch.js 仅注释）；不碰标定常数；发版解卡
（re-run #486/#484）仍需人工触发。

---

## 2026-11-22 批次 D315 · 五裁判复跑（本机实测）+ 裁判脚本超时崩溃修复

**起点**：用户要求「重起五裁判实测」。上一轮全量证据 D283（11-10）之后，
D284/D303/D304/D307–D314 都改过检测器，需重新实证对外口径。

**结果**：五裁判全通过 —— Juice 2/2、VAmPI 2/2（误报 0/5）、DVWA 5/5（误报 0）、
Benchmark 子集 43/43 + query 全量 111/111 + header 全量 33/33（合计 187/187 真值、
0/157 误报、证据不足 0）、VulnLab 2/2（修复档 0/1）。与 D283 逐位一致。
报告：`reports/五裁判复跑-2026-11-22.md`。

**真缺陷（已修）**：`e2e/benchmark-lab/run.mjs` 超时分支缺 `detail` 字段，展示行
`r.detail.length` 直接 TypeError ⇒ 单条用例超时 = 整轮裁判无结论（query 全量第 83 条
`BenchmarkTest01393` 首次触发；缺陷自 D114 潜伏至今）。
修法：补 `detail: []` + 消费侧可选链。守卫
`server/tests/benchmarkLabResultShape.guard.test.js` 4 例，真注入 3 红 / 还原 4 绿。

**口径作废**：`{call <过程名>}` 0/4 已不成立（D284 修到 4/4，本轮实测 4/4）。

**边界**：未跑 27 套 acceptance 全量；Benchmark 数字不得外推通用检出率。
冷启动超时（01393）只在首次冷 JVM 出现，预热后不复现，未改产品代码。

---

## 2026-11-21 批次 D314 · 四方言定库补齐 + 方言覆盖双向守卫

**起点**：D313 报告 §3.2 的 26 方言缺口。SAP MaxDB / Vertica / CUBRID / Presto 的 payload 已由
D307 装配，但 `dbmsFromError` 认不出其报错 ⇒ 自动定库到不了那四套 payload（只能 `--dbms` 手动指定）。

**改动**：
- `PRECISE_DBMS_FIRST` 2→6 条（新增四方言签名，取自 sqlmap errors.xml 驱动类名/独有句式，
  非裸品牌词），并 export 供判据消费（单一真源）。
- `core/errorSig.js` 补**检测门**：实测「定库 8/8 中、检测门仅 3/8」——ErrorDetector 先用
  `SQL_ERROR_SIG` 判报错页，判不出就走不到定库。只加异常类名 + 独有句式，不加纯驱动包名。
- 新增 `server/tests/sqlmapDialectCoverage.d314.guard.test.js` 14 例：四方言语料定库 /
  payload 存在性 / **检测门**（同一批语料须判为报错页）/ 正常页不误命中 /
  方言覆盖**双向**一致（缺登记红 + 白名单腐烂红）/ 理由非空。

**验证**：修前 10 红 2 绿 → 修后 14/14；三向自证（加已支持项→腐烂红、删登记→静默缺口红、
移除检测门特征→检测门红）；定库+高频+两批守卫 84/84 绿；gate:fast 17/17 绿；
13 条语料误伤扫描零误伤。

**边界**：其余 20 方言在 `UNSUPPORTED` 逐条登记理由（多数「本机无真库」）。四方言仍未经真机验证
（沿用 D310），本批只补「报错→定库」通道，不宣称检测能力已真验。

---

## 2026-11-21 批次 D313 · sqlmap 官方 tests / 报错语料对账（外部测试集第二轮）

**起点**：用户要求「找同类开源项目的测试文件测试本项目」。v1.4.1（D307–D311）用过 sqlmap
`data/xml/payloads/*.xml` 的 358 条 `<test>`；本批复用其**尚未用过的**资产：
`data/xml/errors.xml`（187 条报错正则 / 42 方言 fork）+ `tests/*.py`（内部 mock 单测，
跨语言不可直接跑）。报告：`docs/外部测试集对账-sqlmap官方tests-2026-11-21.md`。

**改动**：
- 对账脚本 `.box-agent-scratch/sqlmap-tests/reconcile2.mjs`（真代码 vs 真语料，非 mock）。
- 真缺陷（已修）：`dbmsFromError` 顺序表里宽泛词 `ODBC`/`SQL error code` 抢在精确方言前
  ⇒ sqlmap 官方 Firebird `Dynamic SQL Error SQL error code` 被误判 Sybase、
  Informix `ODBC Informix driver` 被误判 SQL Server。修法：`dbmsFromError` 加精确方言优先表
  （不调整数组顺序，避免高频库探测回归）。守卫 `sqlmapCorpus.d313.guard.test.js` 4 例。
- 推翻记录：① 首版字面量提取报「6/153 命中 3.9%」因样本构造失真（`\d`→`d`）作废；
  ② 初版把 Firebird/Informix 前移到数组高位触发 `errorDetector.highfreq.test.js` 回归
  （前 8 高频位被挤占），撤销改优先表。两条均按推翻协议停用。

**验证**：守卫修前 3 红 1 绿 → 修后 4/4；缺陷注入（精确表 Firebird 改 NEVER_MATCH）→ 1 红，
备份还原 → 4/4；全量定库+高频+守卫测试 70/70 绿。

**边界**：26 个方言分支（Doris/DuckDB/CockroachDB 等）定库表未覆盖——本机无真库、
D310 已记 4 方言静态移植未真验，按真实性优先不补裸品牌词（误报风险，D118 同型）。
报错语料复核证实首版 14 条「未命中」多为样本截断假缺口（完整报错含 `SQL syntax` 等已收特征）。
Firebird/Informix 本机无真库 ⇒ 本批无法真 e2e，只做真函数级对账 + 单测守卫。

---

## 2026-11-20 批次 D312 · v1.4.1 发版（版本对齐 + D307-D311 优化收口）

**起点**：D306（v1.4.0）已提交，D307-D311 五个批次全部 gate:close 55/55 绿且已提交，
按 D289/D306 先例执行版本对齐补发。

**改动**：`npm run version:fix` 10 处 1.4.0 → 1.4.1（package.json / server/package.json /
两个 lock / tauri.conf.json / Cargo.toml / Cargo.lock / plugin.json），version:check 10/10；
CHANGELOG `[Unreleased]` 升 `## [1.4.1] - 2026-11-20` + 汇总段（D307-D311 共 5 批），
新开空 Unreleased，changelog-index --write；facts 重采（server/package.json 改版本 ⇒ 指纹漂移）。

**边界**：tag v1.4.1 轻量标签指向本提交，desktop / docker / SBOM / SHA256SUMS 由 tag 场
CI release 链产出（与 v1.4.0 流程一致）。D307-D311 跨 3 个本地提交，推送按
push-via-api.mjs 从旧到新依次推（一个 tree 一次推送）。

---

## 2026-11-20 批次 D310 / D311 · 环境评估与偶发归因（不改代码）

- **D310 4 方言真验**：docker daemon 未起、4 DB 端口全 down、无靶场定义 ⇒ 本机无法真验。
  按诚实边界写死：4 个 key 静态移植、未真验、不进指纹面；真验待 docker + 靶场。
- **D311 Juice login 成本**：上轮 247 请求/5 超时，本轮真机复测 117 请求/0 超时全绿 ⇒
  偶发目标侧抖动不可复现；按"先量再改"不动引擎核心，成本口径如实保留。

---

## 2026-11-20 批次 D309 · DVWA high 档 time 噪声防线（per-endpoint 超时放宽）

**起点**：10-20 报告观察项（high 档官方随机 sleep(2~4) 曾偶发打穿 15s 超时 1 次），
11-20 重跑不可复现。按"先量再改"不动引擎，只在 e2e runner 给该档加预防性防线。

**改动**：`e2e/dvwa-lab/run.mjs` high 端点 `cfg: { timeoutMs: 30000 }`；desc 标注噪声。

**验证**：真机复跑 DVWA 5/5、误报 0，无回归；全局默认零变化。

**边界**：e2e runner 噪声防线，非引擎超时策略变更。剩余：D310 4 方言真验、D311 Juice 成本。

---

## 2026-11-20 批次 D308 · XOR 布尔形态补齐（社区 payload 对账唯一真缺口）

**起点**：第 2 轮社区 905 条 payload 特征对账唯一零命中项；用户 2026-11-20 全选四项优化
（XOR / time 抖动 / 4 方言验证 / Juice 成本），本批先做风险最小的 XOR。

**改动**：`detectors/xorPair.js` 新文件（XOR 真假对，默认关、仅 MySQL 系+boundary）；
`BooleanBlindDetector` 抽 `_candidatePairs` 合并 boundary+XOR；配置四处同步（defaults/
白名单/tuning/REST）；守卫 6 例含隔离验证 + 缺陷注入复验。

**验证**：MariaDB 真引擎 XOR 语义 / DVWA A/B / 配置守卫 15/15 / gate:fast 17/17 / facts+readme 绿。

**边界**：仅 MySQL 家族、默认关、opt-in；SQLite 等不投放；不宣称通用绕过能力。
后续三批：D309 time 抖动、D310 4 方言真验、D311 Juice 成本。

---

## 2026-11-20 批次 D307 · sqlmap 官方测试集暴露的 4 方言 payload 补齐（静态移植）

**起点**：用 sqlmap 官方测试文件（tag 1.10.11，358 条 `<test>`）交叉验证本项目，
静态对账发现 4 方言 18 条官方测试无 PAYLOADS 因子；用户 2026-11-20 选定 A 档
（只补本次测试暴露的缺口，不做 22 项 P3 CLI 缺口 / GraphQL / mssql 端到端）。

**改动**：`others.js` + `index.js` 补 SAP MaxDB / Vertica / CUBRID / Presto 4 个独立
payload key（18→22）；守卫 7 例 + 缺陷注入复验；README 模板数 1761→1817 / 1912→1968；
CHANGELOG 本段；facts 重采。

**边界**：本机无这 4 种 DB，静态移植未经真机验证，不宣称检出能力；自动指纹仍按
`dialects.json` 别名归一到 MySQL/PG，新因子仅 `--dbms` 显式指定命中。
真机验证（需 4 种 DB 靶场）与 4 方言的 CLAUSE 子句形态（MaxDB ORDER BY CASE WHEN）
留后续批次；本批不扩指纹识别面。

**门禁**：typecheck / lint / payload+dialect 160/160 / dbmsEvidence 23/23 /
readme:check / facts:check 全绿。

---

## 2026-11-20 批次 D306 · v1.4.0 发版（版本对齐 + D290-D305 优化收口）

**起点**：D305 推送（b8acf0e）后按 D289 先例执行版本对齐补发；CI #466 已证 lint / 双 OS
matrix / acceptance / docker / sidecar / release-smoke 全绿，唯 e2e artifact-drift 已由
D305 基线重采修复。

**改动**：`npm run version:fix` 10 处 1.3.3 → 1.4.0（package.json / server/package.json /
两个 lock / tauri.conf.json / Cargo.toml / Cargo.lock / plugin.json），version:check 10/10；
CHANGELOG `[Unreleased]` 升 `## [1.4.0] - 2026-11-20` + 汇总段（D290–D306 共 16 批，
D295 空号），新开空 Unreleased，changelog-index --write；facts 无需重采（D304 已重采，
本批只动版本串与文档，facts:check 复核）。

**边界**：tag v1.4.0 轻量标签指向本提交，desktop / docker / SBOM / SHA256SUMS 由 tag 场
CI release 链产出（与 v1.3.3 流程一致）；发版前置 = CI 对 D305 基线重采的实跑复核绿。

---

## 2026-11-20 批次 D305 · CI #464/#466 红点核销：基线重采 + 行为变化入账

**起点**：D302–D304 推送（6fe8a29）后 CI #466 终判：lint / test-server / test-frontend / audit /
docker / sidecar / release-smoke / **macos+windows matrix 双绿 / acceptance**，唯
`e2e-self-contained` 红在 **artifact-drift** 门禁。回溯 #464（0acde1c）的三处红，逐一归因核销。

**四条红的归属（两次 run，四个根因）**：
① #464 lint「文档数字口径」——`_facts.json` 生成于 11-18 22:58，D301 补漏的守卫用例 23:18
才落库（服务端测试 4330→4341，采集源指纹当场漂移）。D304 批次重采顺带修复；#466 lint 绿复核。
② #464 test-matrix macos「Server tests」——台账 `macos-time-channel-flake`（D297）已入账
非确定性假红；#466 macos+windows 双绿即终判，台账维持，不动。
③ #464 e2e `real-world-lab` `search_like`——boolean 通道误报（检出=[error] mustMiss=[boolean]，
PG LIKE 拼接）。D302「会话键不作 cookie 注入点」顺带摘除误报源；#466 run-all **0 失败**
（15 PASS）复核通过，误报不再复现。
④ #466 e2e `artifact-drift`——`multi-engine-report.md` 基线漂移 4 行：h2/hsqldb/derby 的
num 形态从「两侧均未检出」→「error 检出」。根因是 **D303 的值位后置探针**
（`runCallExprValuePostPass`，标准四通道零命中的值位点补发 `{call}` 探针）在 CRS 档
num 点上产生报错通道检出——`/num` 是数值拼接真注入点，no-waf 档检测断言未漂移、
labs 0 失败、safe 零误报 ⇒ **行为变化=真值检出扩展（能力增强），不是误报**。

**改动**：按 drift 门自己的规矩（「行为真的变了 → 更新基线并写明差异」）重采主档基线
`multi-engine-report.md` 4 行：三行 num（`error | error | -/- | 技术位与 tamper 前一致`）
+ 本档有效性段改为 `off 检出合计 3、on 检出合计 3 ⇒ 两侧持平` 口径。本机无 JVM，
内容按 CI #466 实跑输出（drift 门打印的 `+` 行）与 `verify.mjs` 生成器模板逐字核对后重写；
由 #467 的 drift 门（实跑 vs HEAD）做最终复核。

**边界**：str/blind 行未漂移——`{call}` 在引号上下文是字面量、blind 无报错回显，
语法差异不成立 ⇒ 后置探针只对未引用值位生效，与 D303 边界一致；`results/*.json`
孪生不入库、不在 drift 清单，不受影响；#464 的 facts 漂移属「采集时点早于批内末次入库」
老形态（D289 同源），facts 指纹判据已在、不另立门禁。

---

## 2026-11-20 批次 D304 · `--hex` 方言语义修正（SQLite 裸 BLOB 等值恒假）

**起点**：核对「`--hex` 仅 MySQL 家族」这条口径——代码里 `HEX_FNS` 已含 6 方言，
旧表述是「已验证范围」被当成了「代码范围」。复核语义时抓到真缺陷。

**缺陷**：SQLite `x'..'` 是 BLOB，`SELECT 'abc' = x'616263'` → **0**；提取链（D301）用等值
比较（标记/WHERE/SEPARATOR）⇒ 该方言拖库静默空结果。

**修复**：SQLite 形态改 `CAST(x'..' AS TEXT)`（LIKE 与等值同时成立）。

**证据**：node:sqlite 真引擎（等值 0→1、LIKE 1、空串 1）；PGlite 复核 PG 形态正确
（`convert_from(decode(...))`→true；裸 `0x616263`→数字 6382179；空串天然合法）。

**守卫**：`hexLiteral.dialect.guard.test.js` 7 例（真引擎 + 旧形态反例）；缺陷注入 4 红、还原 7/7。

**边界**：SQL Server `0x` 未验证；PG 只是 WASM 真引擎语义，**不是 HTTP 注入链路**；
提取链端到端真机仍只有 MySQL 家族。

---

## 2026-11-19 批次 D302 · 注入面与拖库的成本/留痕治理（4 项，不改判据）

**起点**：D301 全等级复验后暴露四类成本与可见性问题：会话 cookie 被当注入点、diffJudge 复验
重复读、盲注三标量串行等、二阶拖库写放大无账。

**改动**：① `TargetParser.cookiePoints`——`phpsessid/jsessionid/asp.net_sessionid/session_id/
sessionid` 默认不作 cookie 注入点，`-p` 点名恢复（静态小名单，自定义名仍生成）；②
`SecondOrderDetector` negBody 透传复用阴性读（2 写 3 读 → 2 写 2 读，判定稳定性未降级）；③
`extractBlindScalars` 三标量 `Promise.all` + 克隆 ctx（`extractConfidence`/`blindLenCapped`
per-extraction 可变）；④ `extractExtended` 记 `storeWrites/storePoint` 并把写放大写进
`summary.constraints`；`extraction_progress` 增 `totalTables/doneTables`。

**验证**：diffJudge 守卫 6/6、scanValidity 18/18、受影响批 1451/1451、typecheck 绿、
deadcode/complexity/nesting/duplication 绿。

**边界**：写放大计数与 ETA 只有单测口径，**未做真机复验**（下轮 DVWA 全等级复验补）；
ETA 是「已完成/总表数」，非精确剩余时间预测；会话键名单静态。

---

## 2026-11-19 批次 D303 · `{call }` 值位盲区修复 + Benchmark runner 判据适配

**起点**：Benchmark 官方 504 条 sqli 里三份清单只覆盖 336，探剩余 168 条时暴露两件事——
常规 query 值位 35/35 检出、0/48 误报（无回归）；**`{call }` 值位形态真值 0/12 漏检**。

**修复**：`callProcName.js` 门控从 `point.location !== 'paramName'` 放宽到值位集合
`{url,body,header,cookie,path}`（不含 direct/xmlName），`trace.position` 区分 key/value；
`detect.js` 新增 `runCallExprValuePostPass`（与 orderByKey 并列，error 族门控，只对标准四通道
零命中的值位点跑）；`e2e/benchmark-lab/run.mjs` 抽纯函数 `judgeCallDimension`（分母 0 记 N/A）。

**真机证据**：Benchmark 8443 值位 call 清单 45 条 → `{call}` 真值 **23/23**（修复前 0/12）、
安全 **0/21** 误报、exit 0 PASS。

**收口补漏（上一会话遗漏的两处门禁红）**：① `scanValidity.test.js` 等值请求数断言改**双向口径**
（下界保守卫「一条都不许少」+ 上界 ≤5 请求/点钉后置探针预算），缺陷注入双向自证（×8 红、×0 红）；
② `judgeCallDimension` 同文件使用无跨文件 import ⇒ 死代码门禁判红，补 `@used-by` 标记（未上调基线、
未删 export）。

**验证**：callProcName.test.js 14/14（含 5 例值位）+ `run.mjs --selftest` 6/6 + 受影响批
**1451/1451 绿**；typecheck 三件套绿；deadcode / changelog-index / complexity / nesting /
duplication / arch 全绿。

**边界**：`cookie` 自设值用例（`response.addCookie` 固定值→自读）官方标 true 但黑盒不可达，
不计漏检；值位 CALL 探针每点 +4~5 请求，仅在标准四通道零命中后启用。

---

## 2026-11-19 批次 D301 · 全等级复验收口：--hex 提取链 + 二阶布尔差异判定（GAP①② 关闭）

**起点**：D300 全等级复验（all-levels-verify）的两条显式 GAP 转入本批修复，同靶场转硬判据。

**GAP① --hex 提取链**（sqli medium 形态拖库空）：`hexifyStringLiterals` 把引擎自有引号字面量
（标记/SEPARATOR/WHERE 值）整体 0x 化 ⇒ payload 零引号，real_escape_string 无从作用；**空字面量
特判** `''` → `REPEAT(0x30,0)`（hex('') = 裸 0x 是语法错误——DVWA medium 真机实证 "Unknown column
'0x'" ⇒ data 查询全报错）；`extractScalar` 末行平换 `hexifyExtractPayload`（基线 19/17 只许持平）；
方言不支持 warn + 普通形态。入口：`--hex`/`config.hex` 既有，消费面扩到枚举+拖库全链。

**GAP② 二阶布尔差异判定**（报错抑制触发页检不出）：`SecondOrderDetector._maybeDiffJudge`——
签名（ERROR_SIG）未命中且 opt-in `secondOrder.diffJudge:true` 时，探针页/阴性页各复验
（1+2 读），归一后两两一致且存在差异才命中（三重防误报，宁漏不误）；`detect()` 末行平换
（基线 57/25 硬上限零变化）；归一器 `_normForDiff` 本地 6 行（不反向依赖服务层）。入口：
REST guardSecondOrder 压平单行收 diffJudge、CLI 档案 secondOrder 整组透传（configFile 登记 +
applySecondOrderGroup 带底合并，对齐 §A2）、defaults.diffJudge=false。

**顺带真因**：sqli high 检测 11 请求 0.2s = 存储点从未被发现（runner 未开 crawlForms ⇒
storePoints=[] ⇒ 检测器零执行）——补 crawlForms；「签名判定盲」是第二层叠加问题。

**验证**：extractor.hexDump.guard 6/6 + secondOrderDiffJudge.guard 6/6；**all-levels-verify
9 case 全 PASS 硬失败 0**（medium 拖库种子 5/5、high 检测 second_order 命中 354 请求 + 直驱拖库
5/5、盲注三标量全中 ×3、impossible ×2 零误报）；复杂度/重复/死代码门禁全绿（三处基线函数平换
零变化）；lint 0 error、typecheck 全绿；台账新增 d301 两条 verified。

**改动面**：`hexLiteral.js`、`Extractor.js`、`SecondOrderDetector.js`、`api/scanGuard/objectGroups.js`、
`bin/cli/config.js`（applySecondOrderGroup）、`bin/cli/configFile.js`、`config/defaults.js`、
`e2e/dvwa-lab/all-levels-verify.mjs`、README / docs/api.md。

**边界（留给后续）**：hex 提取链仅 MySQL/MariaDB/TiDB 家族（其余方言 warn + 普通形态诚实空结果）；
diffJudge 默认关（开启每存储点×触发页多 2 写 3 读）；UI 面板 blindDump/diffJudge 开关未暴露；
facts 指纹：新增守卫文件未入 git 索引，提交前 git add 后重跑 facts-sync。

---

## 2026-11-18 批次 D300 · 扩展拖库通道：二阶命中自动拖库 + 盲注 opt-in（接手续批收尾）

**起点**：上一会话在 D299 之后开了 D300（新文件 `scan/extractExtended.js` + 守卫 6 例 +
`scanRunner` 换 `extractPhaseD300` 包装层 + `supplementalRuns` 二阶命中挂 `_d300`）后中断，
工作区 2 改 2 增、门禁零跑、文档零同步。本批接手收尾。

**能力**：① 二阶命中（`_d300{pointId,triggerUrl,param}` 非枚举挂载）→ 「写 payload 到存储点 →
读触发页」适配器复用 Extractor 全套枚举/分页/取行拖库（基线函数体零改动）；② 盲注 opt-in
`extractScope.blindDump`（CLI `--blind-dump` / REST / MCP `run_scan blindDump:true`，默认关、
须用户同意）：boolean/time 命中逐字节提 current_user()/database()/version() 标量。允许无 mode
单传（引擎 `extractScope.js:15` 对无 mode scope 走 `extractAll`，不触碰模式 switch）。

**接手修正七处（守卫钉住 + 靶场复验发现，反例可红）**：① 适配器取 payload 补 URL query 一路——
伪点 `location='url'` 时 payload 只在 `req.url` 的 `?id=…`，旧适配器只在 data/params 找 ⇒ 拖库静默
全空；② 伪点列数尊重 `--union-cols`（默认 2 为 DVWA 系触发页形态）；③ 通道标记诚实化——空结果
不写 `summary.d300Channels`、`dumpUnconfirmed` 进 constraints、盲注 null 不写字段、单漏洞失败不阻断；
④ dbms 兜底链——二阶/盲注命中常不带 vuln.dbms（无回显指纹不出来）⇒ `resolveDbms(null)` 静默空转，
现 vuln.dbms→point.dbms→run.dbms→config.dbms 逐级回落 + 回显列现场探测 + dump 强制串行；
⑤ 适配器透传触发页真实状态码——恒回 200 会骗过 `_probeBody` 的「标记命中须在非错误响应」判据
⇒ PGlite 错误页回显标记 ⇒ 全列"可回显" ⇒ 表达式落 INT 列 ⇒ 全线 500 静默空转；
⑥ banner 补进 `extractMerge.js` FIELD_TABLE（D46 起漏了，枚举模式不走 merge 未暴露，盲注拖库被静默丢弃）；
⑦ 盲注闭合实战口径——`boundary=''` 时裸探针落引号内且 MariaDB 把 `'1 AND …'` 数值强转成 1 ⇒
布尔判据恒真（真/假探针全 exists），`--known-point` 人工闭合复活判据（引擎既有能力，写进验证脚本）。

**改动面**：`scan/extractExtended.js`、`scanRunner.js`（透传 dbms）、`engine/extractMerge.js`（banner
入白名单）、`api/scanGuard/{extractScope,bespokeKeys}.js`、`bin/cli/{args,config,help}.js`、
`mcp/tools.js`（+`applyDumpIntent` 助手）、`src/shared/types.ts`、`EnumerationSection.tsx`、
`docs/_complexity-baseline.json`（isEnumMode 21 圈 / buildExtractScope 键迁移 buildExtractScopeBase /
buildTools 247 行 70 圈 / sanitizeExtractScope 条目移除——keyword/user 形状闸去重 `sanitizeKeyword128`
抵平，行为逐字不变）、`docs/_dup-baseline.json`（--fix-baseline 重生成 2906：FIELD_TABLE 追加条目
延展了与 payloads/index.js 的令牌窗口）、README / docs/api.md；**靶场复验脚本**：
`e2e/dvwa-lab/d300-verify.mjs`、`e2e/real-world-lab/d300-so-dump.mjs`。

**验证（含真机靶场）**：守卫 14/14（新增 D300-7..14）+ 缺陷注入复验（pickFromUrl 恒 null ⇒ 仅
D300-7 红）；extractMerge 12/12、extractScope 族 48/48、cli.enum 34/34、config 守卫族 26/26、
complexityGuard.wiring 8/8；复杂度门禁 + selftest、duplication 门禁、lint（0 error）、typecheck
三件套全绿；**DVWA 外部裁判**（PHP 8.3 + MariaDB 10.11）：真值漏洞 5/5 检出、impossible 0 误报 ✅；
**DVWA 全等级复验**（all-levels-verify）：sqli low 拖库种子对账 5/5、sqli_blind low/medium/high
盲注三标量全中 ×3、impossible ×2 零检出零误报、sqli high 检测 GAP② + 直驱拖库对账 5/5（MySQL
触发页首次真机闭环）——硬失败 0 ✅；**二阶拖库真机闭环**（PGlite 拟真靶场）：postgres 库 5 表全拖、
种子对账 4/4 ✅；**一阶 union 回归**（D300 包装层在位）：12 库 / 30 表 / dvwa.users 5 行 ✅；
facts 重采集随本批落盘。

**边界（待办留给后续批次）**：① 二阶拖库已双库真机闭环（PGlite 严格类型 + MySQL DVWA sqli high
session 触发页，直驱适配器种子对账 5/5，哨兵原值破解 LIMIT 1 = 守卫 D300-14）；**DVWA 全等级
复验（`e2e/dvwa-lab/all-levels-verify.mjs`）硬失败 0**，显式缺口两条待后续批次：**GAP①** 提取链
`--hex` 化未接 dumpData/extractScalar（real_escape_string 全站逃逸目标拖库空，hexLiteral.js 基建
已在、只接了搜索 LIKE；候选 D301）＋ **GAP②** 二阶检测布尔差异判定路径（报错抑制型触发页
"Something went wrong." 形态，SecondOrderDetector 现只认 ERROR_SIG 签名；候选 D301）；② UI 面板
blindDump 开关未暴露（REST/CLI/MCP 可达）；③ tamper 编码 SELECT 字面量本身的链路（charunicodeencode
类）在二阶适配器诚实跳过，未做变体支持；④ 二阶拖库写放大（每 UNION 请求 = 一次真实写入）——
授权目标专用，报告侧可考虑加写放大提示；⑤ facts 指纹：新守卫文件未入 git 索引，提交前 git add
后重跑 facts-sync。

---

## 2026-11-18 批次 D299 · 修复 D298 接线首跑失败（Tomcat 9.0.122 下载 404）

**根因（已实证，非猜测）**：D298 首跑 `#456`（11-16）acceptance step20「启动 Benchmark」
在 311s 后 exit 1。用户提供的日志显示 `hsqldb/cargo 已起` 后卡在 `240s 内未就绪（9001/8443）`，
尾部全是 HSQLDB 的 `Network client is not a HSQLDB JDBC driver`（**TCP 探针无害噪音，非根因**）。
本地 curl 证实：pin 源码写死 `version.tomcat=9.0.122`，而
`downloads.apache.org/tomcat/tomcat-9/v9.0.122/...` 返回 **404**（现仅存 9.0.123/9.0.124），
`archive.apache.org/dist/tomcat/...v9.0.122/...` 返回 **200** ⇒ `cargo:run` 下载 Tomcat 失败，
8443 永不就绪。

- 修法：`scripts/ci-benchmark.mjs` 新增 `TOMCAT_URL`（默认 archive 的 9.0.122，可用
  `BENCHMARK_TOMCAT_URL` 覆盖），在 **build 的 `mvn package` 与 `cargo:run` 两处**注入
  `-Dtomcat.url=...`（Maven 命令行属性覆盖 pom property）。**保留 pin 版本不变**，只换下载底座。
- 顺带在 `waitReady` 的超时提示里点名该坑（HSQLDB 噪音会刷满 tail、盖住 cargo 真错）。
- 守卫：`ciBenchmarkWiring.guard.test.js` 新增 D299-1/2/3（7/7 绿）——钉住两处覆盖 +
  archive 域名 + 9.0.122 版本，反例「删一处 / 换回 downloads」均判红；缺陷注入实测
  （改回 downloads）2 条红、还原 7/7 绿。
- 台账：新增 `benchmark-ci-first-run-456-d299`（verified，根因）；`benchmark-ci-wiring-d298`
  维持 unverified 并加首跑失败交叉引用。诊断记录 `docs/ci-456-benchmark-diagnosis-2026-11-18.md`。

**✅ 远端核销（2026-11-18）**：D299 推送（`44552ce`）后 CI #461 acceptance success，
step20「启动 Benchmark」117s success（首跑 311s 超时失败）；acceptance-report 实读
「外部裁判 4 号 ✅ 真值 43/43、误报 0/24」，套件 **26 PASS / 0 FAIL / 1 SKIP**
⇒ Benchmark 由长期 SKIP **转 PASS**，台账 d298 转 verified。#461 唯一红是 lint step59
（CHANGELOG 索引漏更新，已补 `changelog-index --write`，随本核销二次推送）。

**边界**：43/43 是官方标注子集，不得外推通用检出率；唯一 SKIP = AI 网关 opt-in，
26/27 ≠ 27/27 全断言。archive 是 Apache 历史版本库（可用但非首选源），上游改版需同步复核。

---

## 2026-11-15 批次 D298 · 把外部裁判 4 号接进 CI（首次接线，待远端裁判）

**目标**：消除 `acceptance` 里长期挂着的「外部裁判 4 号 SKIP（环境不满足）」，
让当前版本代码第一次在 CI 上跑 OWASP Benchmark 官方逐条标注真值。

- 新增 `scripts/ci-benchmark.mjs`（Linux CI 专用，win32 拒绝 `up`）：pin 源码 →
  `-Pdeploy` 打包 → 手动常驻 HSQLDB @9001 → `cargo:run` https/8443 → 双探针，
  失败显式红、不留静默 SKIP。本机只跑 `check`。
- `ci.yml`：setup-java 17、硬起步骤（20min）、acceptance job 超时 25→45、
  `--require-labs` 加 `benchmark-db,benchmark-app`。**不动** `scripts/lib/labs.mjs`
  的 Windows 默认值（planLab 只看端口），`ciWindowsOnly.guard.test.js` 契约保持。
- 新增 `server/tests/ciBenchmarkWiring.guard.test.js`（4 例 + 4 组反例自证）。
- 台账新增 `benchmark-ci-wiring-d298` = **unverified**（等远端裁判），复核 1 条。

**⚠ 别当已完成推**：这只是接线，Maven 冷构建 / codeload / cargo / 自签探针**均未经远端 CI
实证**，首跑可能整轮红，需 1–2 轮调试；只有远端 acceptance 日志出现
「外部裁判 4 号 … PASS」才可把 SKIP→PASS 与台账转 verified。详见 CHANGELOG D298。

---

## 2026-11-15 批次 D297 · macOS 时间通道假红入账（别再当缺陷修）

**两个红点同族、与 D294 无关**：
- #449 attempt1（master）：macos `extractor.timeBaseline.test.js:150` 报 `"8036\u0000"`
  （错值）；本机三次单跑 3/3 绿；重跑 201 ⇒ attempt2 除 macos 外 15 job 全绿。
- #450（PR #28）：macos `timeDrift`「慢漂移 + 极小余量」**30s DEADLINE / 138 请求**。
  #446–#448 macos 全绿（462/536/479s）、#451 绿（515s）⇒ 跨分支跨用例非确定性。
- **#452（PR #27 推 facts 后）lint 转绿、0 fail** ⇒ D295 重采链路被远端验证。

**别做的事（已证伪/禁止）**：降并发、`TIME_TEST_WALL_SCALE=4` 放大外闸（3→5 fail）、
改 deadline / 降阈值 / 排除时间通道测试 / 跳门禁。DEADLINE 按 D280 语义刻意当场红，
保死循环探测器。`rerun-failed-jobs` 对 `in_progress` 的 #450 返回 **403**，须等整轮
completed 后再重跑（#449 是 completed failure 才能 201）。

**⑤ 补门禁**：台账新增 `macos-time-channel-flake`(verified)；本批复核
`ci-445-job-count`（API 逐 job 统计仍 11/5）。
**边界**：四轮 CI 整轮均未终判，只报已终判 job；PR 未合并 / 未关闭。详见 CHANGELOG D297。

---

## 2026-11-15 批次 D296 · PR 分支同步执行核销（口径作废）

**作废**：D294 边界「两个 PR 未合并 / 未关闭 / 未推送，外部动作待拍板」中的
**「未推送 / 待拍板」已作废** —— 用户明确授权后已执行；「未合并 / 未关闭」仍成立。

- Merges API 把 master 合进两个 PR 分支：#28 `f353b995`、#27 `7ea003e4`（201 无冲突），
  新判据 `JSON.parse` / `indentSelfChecks` 已进 PR 分支（Contents API 实读）。
- **#450（#28 重跑）**：lint / test-server / test-frontend / audit / release-smoke /
  sidecar-build 全 success ⇒ 旧 #443 双红消失。
- **#451（#27）**：lint step31 仍报 facts 采集源改动 ⇒ 本地用 PR 版 `server/package.json`
  真跑 `facts:refresh` + `facts:fix` + `--check`（全 0），4 个产物一次 commit 推到
  PR #27 ⇒ `b1bdb356`，触发 #452。数字 4297/4291/0/6、徽章 4872 不变。
- 坑（已解）：后台 `rm -rf coverage` 被沙箱静默拦 ⇒ refresh 报「找不到 Tests 行」；
  Git Data API header 嵌套写错 ⇒ POST 401。均详见当日流水。
- 本批复核台账 `version-sync-indent-fragility` 的 refute_cmd。

**边界**：#450 / #452 整轮 CI 仍 `in_progress`（GitHub 并发排队），只报已终判 job；
PR 未合并 / 未关闭；master 未改动、工作区已还原干净；本地 54/55 假红维持。
详见 CHANGELOG D296。

---

## 2026-11-15 批次 D294 · version-sync 缩进不敏感修复（PR #28 根因）

**口径推翻**：D291/D293 与上一轮答复把 PR #27/#28 红点写成「PR 侧问题、master 无缺陷」
⇒ **作废**。PR #28 实为**本仓判据缺陷**：Dependabot 把 `package-lock.json` 重写成
**1 空格缩进**（master 2 空格），旧 `version-sync.mjs` 用固定 `\s{2}` / `\s{6}` 缩进正则
读版本 ⇒ 合法 JSON 被读成「未找到版本号字段」，#443 lint step34 + test-server「接线-4」双红。
PR #27 的 facts 指纹过期才是门禁正确工作（需 PR 分支重采），不是缺陷。

- 修法：8 个 JSON 目标的 `pick` 改 `JSON.parse` 结构解析（坏 JSON / 缺字段 ⇒ null 判红），
  `replace` 改按第 N 个 `"version"` 键定位的缩进无关替换；`--selftest` 补 8 条缩进自证。
- 新增 `server/tests/versionSync.indent.guard.test.js`（4 例，真实文件副本 + 反向自证
  + 静态反例自证）；**缺陷注入复验**：注回旧正则 ⇒ 守卫 EXIT=1（2 条红），备份还原 ⇒ 全绿。
- facts 重采集：服务端 **4297（4291 pass / 0 fail / 6 skip）**、前端 581、徽章 4872。
- 证据：`docs/ci-439-upload-evidence-2026-11-15.md` §三；台账新增
  `version-sync-indent-fragility`（verified）。

**边界（别当已完成推）**：修 master ≠ PR #28 转绿（PR CI 跑 PR 分支代码，需同步 master
后重跑）；PR #27 仍需重采 facts；两个 PR 未合并 / 未关闭 / 未推送，外部动作待拍板。
本地 54/55 假红、v1.3.3 发版事实不变。详见 CHANGELOG D294。

> ⚠ D296 补记：上段「未推送 / 外部动作待拍板」**已作废**（用户已授权且已执行）；
> 「未合并 / 未关闭」仍成立。原文按推翻链保留，不删。

---

## 2026-11-15 批次 D293 · #439 上传根因 / #445 验收明细取证核销（零代码）

本轮取到 40 位 `GH_TOKEN`，拉到 #439 / #445 的 job 原始日志并落盘
`docs/ci-439-upload-evidence-2026-11-15.md`，推翻两条过期口径（按 §3.5 五步）：

- **#439 根因已定性**：`actions/upload-artifact@v4` 的 `CreateArtifact` **5/5 次 Request timeout**
  （GitHub ArtifactService 服务端），非本仓配置错 / 文件缺失 / build 失败 ⇒ D290 容错设计对症。
  仍**不能**说「上传服务已修复」：服务端不在本仓可控范围，#445 只是本轮未复现。
- **#445 验收明细已取到**：`25 PASS / 0 BLOCKED / 0 FAIL / 2 SKIP`，SKIP = Benchmark
  （缺 JDK17/Maven）+ AI 网关（opt-in）⇒ **27/27 全断言仍不成立**，但「明细未知」升级为
  「明细与 SKIP 项已定性」。CI 单测 `4293/4288/0/5` 与本地 facts `4293/4287/0/6` 是两套环境口径。
- 作废面：本文件 / CHANGELOG 的 D290 起点、D291 边界、结项报告 §12.6 / §12.7，均已加作废指引；
  README「从未有 27/27 全断言」与 §11 的 `25/2` 仍成立，不在作废面。
- ⑤ 补门禁：台账新增 `ci-439-upload-rootcause` / `ci-445-acceptance-suites`（verified）；
  本批复核 `ci-445-job-count`（重跑 API 逐 job 统计仍 `11/5`）。

详见 CHANGELOG D293 与结项报告 §12.8。日志有保留期，过期须重新取证。

---

## 2026-11-15 批次 D292 · #445 job 计数自查更正（推翻链，零代码）

D291 初稿写「#445 = 16 job / 12 success / 4 skipped」数错（漏 `desktop-package` 这个 skip，
且 12+4≠16）。按 §3.5 ①停用 ②grep 影响面（CHANGELOG / TODO / 结项报告 §12.7 + 提交消息
`11f0b61`）③作废重做 ④记推翻链 ⑤补门禁（进台账 + 本批复核 1 条）逐项执行。
**正确口径：16 job / 11 success / 5 skipped**，`#445 completed success` 结论不变。
细节与复现命令见 CHANGELOG D292；本段下方 D291 的计数已同步改对。

---

## 2026-11-15 批次 D291 · D290 远端裁判核销（收口，零产品代码）

**起点**：D290 在 11-14 做完但留在工作区（8 M + 1 staged A），文档里写「未提交 / 推送、
未重跑远端 CI」。本批把这条链补完并让远端裁判，同时把过期口径标作废（原文保留）。

- 提交前判据全绿（11 项，逐项 EXIT=0）：新守卫 6/6、`ciWiring` 8/8、facts / readme /
  stale-claim / changelog-index / greenguard / ref-integrity / typecheck / lint / `gate:fast`。
  `git fsck` 0 ⇒ 允许动刀。
- plumbing（禁 `git commit`，husky 曾删 `.git`）：`git add` 显式 9 路径 → `write-tree`
  `f43462f5` → `commit-tree -p c0e658f -F -` → `update-ref` 带 old value ⇒ **`6d6de8b`**，
  提交后工作区 0 处、对象库 0 坏链。
- Git Data API 推送（显式 `--base f4cd9865` 取远端真值 + `--dry-run` 先行）：远端
  **`82bcfffe`**，2135/2135 条目差异 0、根树一致、零失真。
- **远端裁判**：push CI **#445** completed **success**（16 job / 11 success / 5 skipped，D292 更正），
  `sidecar-build` 的 build、上传、复核三步全绿；CodeQL #130 同 sha 绿 ⇒ D290 设计闭环。

**仍未竟**（D293 复核后，别当已完成推）：~~#439 根因未定性 / acceptance 明细需 token~~
**两条已作废**（见本文件 D293 与 CHANGELOG D293）：根因 = ArtifactService `CreateArtifact` 超时，
验收明细 `25 PASS / 0 FAIL / 2 SKIP`，SKIP 项已定性。**仍成立的不竟项**：27/27 全断言不成立；
本地 `server-coverage` 假红维持（54/55）；Dependabot PR #27/#28 的 lint / test-server 红点未修未合；
不写「上传服务已修复」。详见 CHANGELOG D293 与结项报告 §12.8。

---

## 2026-11-14 批次 D290 · 取证上传不得改写 sidecar 门禁结论（CI #439 红点收口）

**起点**：远端 push CI run **#439**（`f4cd986`，11-13 22:18 触发的文档提交）整轮 **FAILURE**，
而 16 个 job 里只有 `sidecar-build` 的 **step 8「上传构建诊断（成功也传）」** 失败；
同 job 的 **step 7「Build sidecar (SEA) + smoke」SUCCESS**，其余 15 个 job（lint /
test-server / test-frontend / acceptance / e2e-self-contained / docker / release-smoke /
audit / test-matrix win+mac）全绿，5 个 skip 是周度或发版链。此前 6 次 push
（#427/#429/#430/#431/#437/#438）同配置连续 SUCCESS ⇒ 非门禁的 artifact 上传可用性
**绑架了整轮门禁结论**。本机无 `GH_TOKEN` / `gh`，拉不到该 step 日志 ⇒ 上传失败的根因
（服务端偶发 / 配置）**未定性、未洗绿**，本批修的是「结论被取证通道改写」这个确定的设计缺陷。

> ⚠ D293 补记：上两句是 11-14 当批的真实取证条件，**现已作废** —— 本轮取到 token 并落盘日志，
> 根因定性为 GitHub ArtifactService `CreateArtifact` 5/5 超时。见本文件 D293 / CHANGELOG D293 /
> `docs/ci-439-upload-evidence-2026-11-15.md`。原文按推翻链保留，不删。

**改动**（纯 CI 接线 + 判据，零产品代码）：
- `.github/workflows/ci.yml` `sidecar-build`：build 步加 `id: sidecar_build`；诊断上传步
  加 `id: sidecar_diag_upload` + `continue-on-error: true`（**仅取证通道**）；新增
  **「复核构建结论」**步（`if: always()`）显式读 `steps.sidecar_build.outcome`，
  非 `success` 即 `exit 1`，上传非成功只打 `::warning::`。
  两道保险：build 失败 ⇒ 自身判红 + 复核步判红；上传失败 ⇒ 不再拖红整轮，但取证降级可见。
- 注释同步改写历史红线：旧的「不是 continue-on-error，别再犯」针对的是**门禁步骤**被吞成
  恒绿；本批只对取证步骤容错，且用显式复核把结论拿回来，方向相反、语义不冲突。
- 新增 `server/tests/sidecarDiagUpload.guard.test.js`（6 例）：静态配对判据钉住
  build 绝不带 continue-on-error / 上传必须容错 / 复核必须 always、必须读两个 outcome、
  必须能 `exit 1` / 读的 step id 必须真实存在（D22 同款）+ 分母守卫。
  **有牙自证**：5 组从真实 ci.yml 片段变形的反例（删复核步、吞 build、复核不判红、
  读幽灵 id、回退到 #439 形态）全部必须被判红。首跑自证抓到自己的假反例——
  全局 `replace('exit 1')` 命中的是「前置门禁检查」步而非复核步，判据没被骗过；
  已改为只在复核片段内替换。

**验证**（本机，2026-11-14）：
- `yaml` 解析 ci.yml：`sidecar-build` **8 个 step**，id / continue-on-error / if 逐项符合预期。
- `node --test server/tests/sidecarDiagUpload.guard.test.js` **6/6**；既有
  `ciWiring.guard.test.js` **8/8**；`ci-local --quick` 的 job 覆盖自检「15 个 job →
  本地覆盖 8 / 显式排除 7 / **未声明 0**」。
- 六道静态门禁逐条 EXIT=0：`facts:check`、`readme:check`、`stale-claim-check`、
  `changelog-index --check`（含 `--write` 重生成索引）、`greenguard-check`、`ref-integrity`；
  `changelog-index --selftest` EXIT=0。
- **全量 `npm run gate:close`（非 `--quick`）：54/55**，唯一红 `server-coverage`
  —— Windows + 覆盖率插桩下时间通道用例 30s DEADLINE 超时，与结项报告 §12.2 登记的
  环境性假红**同族**（此前 11-13 三次覆盖率日志失败用例条数与名字各不相同 ⇒ 非确定性；
  CI Linux 同代码 `Server coverage gate` 绿）。本批零产品代码改动，未改 deadline、
  未降阈值、未跳过门禁；按口径如实保留 54/55，不外推 `--quick` 的 52/52。
- **假红反证（本批实跑）**：单独复跑覆盖率门禁（`logs/d290-cov-verify.txt`，EXIT=1）
  失败 **2** 条，均为时序 / 墙钟敏感用例 —— `eventLoopWatch.test.js:60`
  「120ms 同步阻塞应被测到（实际 maxMs=0）」与 `extractor.timeDrift.test.js:524`
  「失败探针导致请求数发散（53 > 20）」。与 11-13 三次覆盖率日志（分别 5 / 3 / 3 条、
  用例名各异）**完全不同** ⇒ 非确定性；这两文件**带插桩单跑 20/20 全绿**
  （`logs/d290-cov-single.txt`，EXIT=0），与 §12.2 反证 1 同款。本批零产品代码改动，
  失败面与本批文件无交集（`sidecarDiagUpload` 在覆盖率日志中出现 0 次）。
- **`npm run gate:fast` 17/17 EXIT=0**（42.5s，恒跑组 + 受影响组）；快门禁绿不外推全量。
- **facts 重采集**：服务端 **4293 用例（4287 pass / 0 fail / 6 skip）**、前端 581、
  徽章 4868、测试源 **569 文件**（指纹 `9a50cd21fd838f20`）。新守卫先 `git add`
  再 refresh —— 首跑 facts 明确警告「在磁盘上但未入 git 索引」会污染指纹（D284 同形态），
  按提示处置后重刷；`--fix` 回写 README 4 处实时口径、`quality-ledger` 重生成，
  `facts:check` EXIT=0。

**边界**：未放宽任何判据、未改 deadline、未降阈值、未跳门禁；build 失败仍 100% 让 job 红。
无 token ⇒ 未下载 #439 日志、未重跑远端 CI；本批只保证「上传失败不再改写结论」，
不宣称上传服务本身已修复。交付 / 发版事实仍以结项报告 §12 为准。

---

## 2026-11-13 批次 D289 · v1.3.3 发版（版本对齐 + D285-D288 优化收口）

**起点**：CI run #426（7805a1a）全绿（lint 转绿，上轮 step 31 卡点解除）。按结项报告
§6-5 版本对齐补发。

**改动**：
- `version:fix` 10 处版本号 1.3.2 → 1.3.3，`version:check` 10/10 一致。
- CHANGELOG `[Unreleased]` 整体升 `## [1.3.3] - 2026-11-13` + 汇总段，新开空
  `[Unreleased]`；`changelog-index --write` 重生成（71 批次）。
- TODO 补本条；facts 指纹因版本面文件改动重采集（数字无变化）。

**本版内容（自 v1.3.2 起，节选）**：D285 stale-claim-check 覆盖根目录交付报告；
D287 时间通道三抽归因 flake 收口；D286 交付文档三份入库；facts 4287 用例 0 fail。

**台账复核（本批 3 条，2026-11-13 复跑）**：verify-tamper（无新增漂移）、
`unverified-surfaces-d123`（9/9）、`echo-strip-variants-coverage-d119`（16/16）。

**边界**：tag v1.3.3 为轻量标签（与 v1.3.2 同形态）指向远端提交；desktop 安装包由
tag 触发的 CI release 链产出，本机不再产 dist-portable（D288 已清理）。

---

## 2026-11-13 批次 D287 · fetchUsing 时间通道「错值」批内三抽归因（D280 A2 同族收口）

**起点**：D283 实测（`reports/外部靶场复跑-2026-11-10.md`）——五靶场 JVM 预热噪声下，
`fetchUsing.test.js:233`（提取出 `5.7/40`）与 `:245`（越过终止符拖乱码）单抽硬钉各翻面一次，
单文件 ×3 复跑 33/33 ⇒ 非确定性缺陷。D283 边界明说「加批内重抽属 [D280] 已知取舍，
另立批次再做不迟」，本批即该批次（**纯测试侧，零产品代码改动**）。

**改动**（`server/tests/fetchUsing.test.js`）：
- 时间通道三连（gt 回归 / between 等价 / blockGt between）改走 `extractTimeAttributed`
  三抽归因：**语义照抄** D280 在 extractor.timeDrift.test.js 定下的口径——请求数预算内
  错值先重抽，任一抽真值 ⇒ 环境归因放行但 `console.warn` 大声登记疑似翻面；三抽全错且
  请求数稳定 ⇒ 确定性污染带全部错值红；请求数发散（max>min×3）⇒ 不归因原样红；
  **DEADLINE 截止触发 ≠ 错值，是挂死——不重抽、当场红**（保住死循环探测器原语义）。
- 绿抽零开销：命中即断，正常套件耗时不变（实测 ≈4.6s/用例，与改前一致）。
- 新增**有牙自钉**：恒空预言机（确定性污染形态）必须三抽后判红 + 「确定性污染」归因 +
  恰三次抽取，不许被重抽洗成绿（实测 1.5ms 判红）。
- `countingClient` 包装预言机请求计数（发散判据的数据源）。

**验证**：
- 单文件 ×4（1 首跑 + 3 复跑）全绿：**12/12 ×4**；`npx eslint` 改动文件 exit 0。
- facts 全量刷新（含覆盖率）：服务端 **4287 用例（4281 pass / 0 fail / 6 skip）**、前端 581、
  徽章 4862、指纹 568 文件；README 4 处实时口径自动回写（覆盖率 95.28 / 81.50 / 89.34）；
  `facts:check` 同批一致。
- `gate:close --quick` 52/52（本批同工作区实测）。
  ⚠️ **2026-11-13 复核（口径边界）**：`--quick` 跳过 lint / typecheck / server-coverage 三项，
  **52/52 不外推为全量门禁绿**。D289 全量实跑 54/55（server-coverage 在 Windows + 插桩下
  3 条时间通道用例 30s DEADLINE 超时；CI 同代码绿）⇒ 批次收口/发版必须跑全量。
  台账 `gate-close-quick-not-full`，详见 `交付结项报告-2026-11-12.md` §12.2。

**边界**：只覆盖时间通道「错值」形态（D283 实测的两种病征）；「第 2/3 抽才出真值」的 warn
分支本批未构造出确定性触发（环境噪声不可造），语义与 D280 原版逐字一致、靠恒空自钉背书；
布尔通道不在本批（无翻面案例）。

---

## 2026-11-13 批次 D285 · stale-claim-check 覆盖根目录交付报告（结项报告 §6-7 门禁缺口收口）

**起点**：2026-11-12 结项报告 §9 实证缺口——`stale-claim-check` 自报「扫描 11 个 README 类文档，2 条规则」，
根目录交付报告全部不在扫描集合内；11-01《交付状态报告》的过期结论（27/27 全断言 / gate:close 37/37）
靠人工加横幅停用，门禁没牙。

**改动**（`scripts/stale-claim-check.mjs`）：
- 扫描集合加入**根目录交付/审计报告**：`<主题>-YYYY-MM-DD.md` 命名家族（`DELIVERY_REPORT_RE`），
  11 → 15 个文档（现入 4 份：11-01 状态报告、11-12 结项报告、11-12 门禁实跑记录、11-01 审计报告）。
- 新增 2 条显式规则：`delivery-acceptance-2727`（27/27 全断言 / 27 PASS / 0 SKIP 是 D269 后作废口径）、
  `delivery-gate-count-stale`（37/39/41/43/49/51/52 写成现行全绿即过期；同数分母才判，54/55 不误伤）。
  2 → 4 条规则。
- **作废横幅豁免**：文档头 15 行内带「⛔/口径作废/已作废/时点快照/被取代」⇒ bannerExempt 规则整份豁免
  （与 §9「原文一字未删」口径一致）；行级 allow 词照常生效。豁免计数只统计真正适用 bannerExempt 的文档。
- 自证扩展：d285Bad 4 例 + d285Good 7 例；合计漏报 9 例全抓、误报 14 例全放过。

**验证**：
- `node scripts/stale-claim-check.mjs --selftest` EXIT=0；实扫 15 文档 / 4 规则 / 3 份横幅豁免，EXIT=0。
- 11-12 结项报告在**无豁免**口径下实测 0 命中（豁免不是过门禁的拐杖）。
- `npm run facts:check` EXIT=0；台账复核（本批 1 条）：`node scripts/verify-tamper-upstream-examples.mjs`
  EXIT=0「无新增漂移」→ tamper 上游示例对齐结论维持 verified。
- `gate:close --quick` 52/52（本批同工作区实测）。

**边界**：显式清单宁可少抓——「交付判定 ✅ 达成」条件性表述未立规则；将来若真出现 27/27 全断言的运行，
须同批更新规则并留推翻链（规则 why 已写明）。

---

## 2026-11-11 批次 D284 · `{call <名>}` 过程名位注入面（D116 能力缺口清零）

**起点**：D116 单列的 4 条 callProcedure 真值（0/4，已知边界）。真机取证（2026-11-10，
BenchmarkTest00590 @HSQLDB 2.7.4）：`{call X}` 交给 CALL 语句而 CALL 接受**任意值表达式**——
名字位实际是表达式位。基线（标识符）报 `object not found`、`1/0` 报
`SQLDataException: division by zero`（异常类不同）、`CONCAT(CHAR(90),CHAR(81))` **200 回显 ZQ**
（`hideSQLErrors=false` + `printResults` 回显结果值 ⇒ 双通道成立）。

**改动**：
- 新增 `server/src/engine/detectorSupport/callProcName.js`（第 14 个检测器，D257 契约接入）：
  **echo 通道**（6 位 [a-z0-9] 随机标记、右结合嵌套 CONCAT/CHR，两轮回显 + 对照无 ⇒ 命中；
  载荷关键词全大写 ⇒ 反射造不出标记，构造性反射安全）+ **eval-err 通道**（`1/0` 除零签名
  出现而未知标识符对照不出现；固定错误页由「签名也出现在对照页 ⇒ 压制」覆盖；刻意不做
  页面相似度比较——模板化错误页 95% 同构会压死真阳性，开发中实测抓到该误设计）。
- `scan/detect.js`：参数名点零命中后链第三步（orderByKey → keyBool → callProcName），
  随 `testParamNames` 生效，预算 4 请求/点。
- `run.mjs`：pass 判据升级 `callSafeFp===0 && callVulnHit===callVulnTotal`；acceptance.mjs
  解析兼容 + call 真值披露字段；cases.json note 口径更新。
- 守卫同步：detectorContract.guard SUPPORT_DETECTORS 3→4；测试 `server/tests/callProcName.test.js`
  10 例（双通道命中 / 固定错误页 / 盲档 / 签名过松 / 复跑不稳 / 反射目标 / CHR 变体 / XML 与值位零请求）。

**裁判证据**（`reports/过程名位注入-D284.md`）：
- 全量基线 74 条：**43/43 + 0/24 + 证据不足 0 + `{call}` 4/4 + 0/3**，零回归（与 D283 逐位一致）。
- 备案：嵌套 CONCAT 首版「整段再包层」产出 6 参形态，HSQLDB 真机报 unexpected token
  后改右结合链——判据载荷必须真机验证后再进判定。

**边界**：盲档不可见；无 CONCAT 方言（Derby）echo 闭合、error 通道不受影响；
**值位** `{call <param>}`（真实世界更常见）不在本批（名字位后链只覆盖「名字进 CALL 位」），
登记为后续项；4/4 不外推真实系统检出率。

---

## 2026-11-10 批次 D283 · Benchmark 环境复原 + 五裁判同轮全绿（11-09「缺环境」归因修正）

**起点**：`reports/外部靶场全面测试-2026-11-09.md` 判 Benchmark「⛔ 缺 JDK17（无 `javac`）+
源码目录不存在」，[D282] 边界留「补环境后须重跑 12 真值端点」。本轮实测：**查错了位置**——
D138 配方的全部前置原位完好（`D:\tools\jdk\jdk-17.0.2` 含 javac.exe、`D:\tools\maven\apache-maven-3.9.11`、
`.box-agent-scratch\BenchmarkJava-master` 含已构建 war、`~/.m2` hsqldb 2.7.4 + cargo Tomcat）。
11-09 误判来源：`where javac` 查不到（JDK 不在 PATH），真缺口只是**靶场进程没起**。

**改动**（无代码批次，证据 + 归因）：
- `reports/外部靶场复跑-2026-11-10.md`（新）：复现命令、五裁判结果、瞬态归因全链。
- `logs/unit-rerun-20261110.log`：全量单测复跑 TAP（4276/0 fail）。

**复跑结果**（`node scripts/labs.mjs --up=…` 一键起 7 靶，D144 脚本化替代 D138 手工配方）：
- Benchmark 三清单：子集 **43/43 + 0/24**、query **111/111 + 0/99**、header **33/33 + 0/34**
  ⇒ **187/187、0/157**，与 D138（2026-10-23）逐位一致，零回归；`{call}` 0/4 仍为已知边界。
  11-09 所指「12 真值端点」是 D115 子集，本轮 43 真值是其严格超集。
- 全量 acceptance：**24 PASS / 0 BLOCKED / 2 SKIP / 1 FAIL**，五裁判同轮全绿
  （Juice 2/2、VAmPI 2/2+0/5、DVWA 5/5、Benchmark 43/43+0/24、VulnLab 2/2+0/1）。

**单测 2 条瞬态翻面归因**（acceptance 唯一 FAIL，现场 `e2e/results/last-failure-unit.log`）：
`fetchUsing.test.js:233`（提取出 `5.7/40`）与 `:245`（越过终止符拖乱码）——单抽硬钉的时间
通道用例在全场第一棒 + 五靶场 JVM 预热噪声下各翻面一次。复跑全量 **4276/0 fail**、
单文件 ×3 **33/33** ⇒ 非确定性缺陷，与 [D280] 已登记 A2「错值单抽定生死」残余 flake 面同族
（方向相反：好实现被噪声翻红）。不修产品代码。

**台账复核**（§3.5 每批至少 1 条）：`benchmark-local-full-run-d138` ⇒ 维持 verified，
`lastReviewed` 2026-10-23 → 2026-11-10，`recheck_batch` 追加 D283（本轮即其 refute_cmd
原样复跑，数字逐位一致）。

**验证（可复现命令）**：见报告 §二/§三/§四（labs.mjs 起靶 + benchmark-lab 三清单 +
`node e2e/acceptance.mjs`）。

**边界**：VulnLab 是本机外部依赖（labs.mjs probe-only），换机复跑需自起否则如实 SKIP；
187/187 是合成靶场子集，不外推为通用检出率；首跑 2 条瞬态未改测试（加批内重抽属
[D280] 已知取舍，另立批次再做不迟）。

---

## 2026-11-09 批次 D282 · 布尔判据「OR 恒真」第三档（外部裁判漏检收口）

**起点**：外部靶场全面测试（`reports/外部靶场全面测试-2026-11-09.md`）发现 Juice Shop
`/rest/products/search?q=` 在 `q=test` 下 **4/4 确定性漏检**，`apple`/`orange`/`zzzz` 均检出。
真机取证：查询是 `WHERE (name LIKE '%q%' OR description LIKE '%q%')`，`test` 的基线命中
**只来自 description 支**；任何正确闭合都会注释掉那一支 ⇒ 真/假无差分且真侧必然不≈基线。

**改动**：
- `BooleanBlindDetector._orTruthHit` / `_orTruthHitSamples`：第三档「OR 恒真」判据，
  仅 `boundary-or` 对生效（假侧 ≤200B、真侧 ≥5× 假侧、差值 ≥1000B、真侧 >2× 基线）。
  **legacy 与鲁棒分支都要接**——CLI 默认 `rb=true`，只改 legacy 等于没修（本轮返工原因）。
- 复杂度按纪律拆方法（`_applyBooleanHit` / `_robustTrace` / `_matchBaselineOracle` /
  `_matchStatOracle` / `_orTruthEvidence*`），**未上调基线**（`_legacyDetect` 41→39、
  `_probeBooleanPairs` 26→24）。
- `e2e/juice-shop-lab/run.mjs`：新增同源复检点 `q=test`；通过条件收紧为
  **同源复检也须全检出**（原来 homologous 漏检不判红，缺陷因此长期不可见）。

**验证**：
- 新测试 `server/tests/booleanBlind.orTruth.d282.test.js` **5/5 绿**（legacy 2 反例 + 鲁棒 1 反例）；
  缺陷注入 4 处均恰一条红、按备份 `cp` 还原。
- **端到端注入**：关 `_orTruthHitSamples` ⇒ Juice 套件红（同源 1/2）；还原后绿。
- 真机四值全部检出；三外部裁判 3/3（误报 0 / 0/5 / 0，Juice 同源 2/2）。
- `gate:fast` 18/18、`typecheck` 0、`facts:check` 0、`eslint` 0、`complexity` ✅。

**边界**：只覆盖「OR 恒真→全表、恒假→近空」；小表（差值 <1000B）与非 OR 对 fail-closed 回退旧行为。
**Benchmark 未跑**（缺 JDK17 + 源码）⇒ 4 裁判回归不完整，后续补环境后须重跑 12 真值端点。

---

## 2026-11-09 批次 D281 · parseArgs 主链族拆分收口（D21 适配 + 接线守卫 + A/B 重新取证）

**起点**：D280 收口补记留下的唯一红——混合工作区 `gate:close` 54/55，
`configNested.cliDefaults.test.js:129` 报「flag 提取数异常（1，预期 >100）」。
D281（`server/bin/cli/args.js` +381/−236 把 parseArgs 主链拆 12 族，另带两个基线 JSON）
当时零登记、未提交；族内分支改成 `if (a === '--x') { …; return true; }` 后，
只认 `else if (a === '--x')` 的 D21 判据当场失效。本批单独收口，不混提。

**改动**：
- `server/tests/configNested.cliDefaults.test.js`：D21 改按「消费分支」取旗标——分支起始行
  + 该行确有 `return true` / `continue`；`if`/`else if` 同权，复合条件里的长名也收；
  行内去重、跨行保留（重复检测不失效）。实测 195 条消费分支 / **188 旗标 / 0 dup**。
  排除 `if (a === '--union-char') next();` 这类分支内二次比较（否则假红）。
- `server/tests/cli.parseArgsFamily.wiring.test.js`（新，3 条）：从源码取 **215 个长旗标**
  （188 字面量 + OPTIONAL_VALUE_FLAGS 表驱动去重），逐个走真实 `parseArgs` 断言不落
  `unknownFlags`；+ 分母守卫 + 「unknownFlags 收集本身有牙」的反例自证。
  防的是「族函数少调一次 ⇒ 几十个旗标静默失效」，与 D21「一旗标被两分支抢」互补。
- `server/bin/cli/args.js` 头注释：按 §3.5 **停用**「66 向量 × 112 键黄金快照逐字节一致」
  「族函数注释掉 ⇒ actionYaml.wiring / golden 双红」两句自述——仓库 `**/*golden*` 命中 0，
  无落盘产物、不可复现；原文保留并标注作废，另写本批替代取证口径。
- `docs/_claims-ledger.json`：复核 `waf-fingerprint-coverage`（运行期 62 家 / 156 matcher、
  双源对拍 8/8 绿、真机仍 ModSecurity 1 例）⇒ **维持 unverified**，`lastReviewed` → 11-09，
  `recheck_batch` 追加 D281 链。**不升 verified**：缺合法授权的商业云 WAF 真机样本。

**验证（可复现命令）**：
- `node --test server/tests/configNested.cliDefaults.test.js` → 7/7 绿（修复前 6/7 红）。
- `node --test server/tests/cli.parseArgsFamily.wiring.test.js` → 3/3 绿。
- **A/B 重新取证**：临时脚本同目录加载 `git show HEAD:server/bin/cli/args.js`（单链版）
  与当前族版，对 **215 旗标 × 436 向量**（逐旗标带值/裸旗标 + 组合/短名/equals/preset/
  空向量）逐字节 JSON 比对 **diff=0**，脚本跑完即删（`_d281-ab-tmp.mjs`、
  `server/bin/cli/_d281HeadArgs.js` 均已清理，`git status` 核对）。
- **两处缺陷注入复验**（注入 ⇒ 红，按 `/tmp/d281-inject-args.js.backup` 用 `cp` 还原，
  sha256 一致 ⇒ 绿，未反向 replace_all）：
  ① 两个族各插 `--phantom-dup` 消费分支 ⇒ D21 报重复旗标红；
  ② 一个族调用改 `else if (false)` ⇒ 接线守卫列出该族 10 个旗标落 `unknownFlags` 红。
- `node scripts/readme-flag-coverage.mjs` exit 0；台账 JSON 解析通过。

**边界**：A/B 只证明 `parseArgs` 纯函数级行为等价，不是真靶场 e2e，不外推到
`buildConfig`/引擎语义；接线守卫只证明「旗标被消费」，不证明下游行为正确。
D281 的 `gate:close` 必须在本批工作区（含新增测试）下取得，不得沿用 D280 纯工作区
的 55/55 数字。

---

## 2026-11-09 批次 D280 · 批内快门禁 gate:fast（分层第一档）+ timeDrift 错值归因

**起点**：全方面短板清单 P0 两条——A1 收口固定成本（一批到全绿 ≈1 小时：npm test
~10min + coverage ~3.5min + gate:close ~25min，批内每改一行都要等全量）；A2 时间盲注
校准用例的 flake 面（D242 三抽归因只盖「deadline 超时」形态，「错值」形态单抽定生死
——D279 收口 gate:close 首跑实测覆盖率插桩下翻面出 `8O36`）。

**改动**：
- `scripts/lib/gateFastPlan.mjs`（新）：受影响面推导**纯函数**——恒跑组 14 项
  （七道 guard + 预提交三道 + refs/greenguard/changelog-index/孤儿配置键，全部静态
  ≤1.5min）+ 按改动文件映射受影响组（src→import/命名命中的测试 + typecheck:server、
  scripts→自身 --selftest、前端→vitest + 前端类型、文档→facts/readme、清单→pack-check）。
  不变式：恒跑组 ≥10 项**不空转**；无映射的 src 改动必须出警告（不许静默跳过）；
  空改动集 = 全仓快检模式（恒跑 + 一致性检查，受影响组不能为空）。
- `scripts/gate-fast.mjs`（新）：执行器（失败即停 + 尾部输出 + 预算打标不判红）+
  8 组自证（映射行为 / 不空转 / 退出码传播 / 警告必出 / 自证入口反例活体判牙）。分层语义：pre-commit ≤1.2s
  → **gate:fast 预算 150s（超预算只打标不判红）** → gate:close ~25min（收口 authority，不被替代）。
- 接线三向：package.json `gate:fast`、gate-list.mjs 新增 `gate-fast:selftest`（**54→55 项**）、
  ci.yml + ci-local.mjs 同步（gateListWiring.guard ① 的三向判据当场抓住缺接线——
  gate:fast 还没上线就先抓了自己一次，判据有效性的活体证明）。
- `extractor.timeDrift.test.js`（D242 用例扩展）：「错值」形态并入同一套三抽归因——
  **请求数预算内**的错值先重抽，三抽有一抽真值 ⇒ 环境归因通过但**大声登记疑似翻面**；
  三抽全错 = 确定性污染 ⇒ 带全部错值红；请求数发散的错值不归因、原样红。

**验证**：
- gate:fast 自证 8 组绿；**当时**工作区（5 个改动文件）20 步 / **29.4s**（对比全量
  gate:close ~25min）——该数字只在那个改动集成立，不可外推（见本段末尾收口补记）。
- 上线过程中被自家恒跑组连咬三口（complexity 26>25 → 拆函数；deadcode 抓多余 export；
  refs 抓「本机有库里没有」）+ gateListWiring 抓缺接线——四连咬，判据有效性实测。
- timeDrift 判牙（prove-it）：绿路径 13/13 → 注入（摘掉重试计时重置）⇒ 当场红且落在
  更强分支「请求数发散 71>20 + 错值 8036\0\0\0\0」→ 恢复 13/13、extractor diff 干净。

**边界**：
- gate:fast 是**批内闸**不是收口闸：它红必须修，它绿不等于可以提交——提级仍以
  gate:close 55 项为准（输出尾行显式声明）。
- 错值归因的代价：真 bug 若恰好 1/3 概率翻面会被「疑似翻面」日志吞绿一次——与 D242
  deadline 形态同一取舍，靠 CI 日志可见性 + 其余 12 条时间盲注判据兜底。
- 预算 150s 只打标不判红：机器差异不该把「快」变成一道会红的门禁。

**收口补记（2026-11-09，D280 判据缺陷修复）**：

- **发现**：把改动集从 5 文件扩到 16 文件后实跑，`selftest:ci-local.mjs` 卡死 >240s。
  根因 `planScriptStep` 用「文件内容含自证旗标字样」判定支持自证，而 `ci-local.mjs`
  只是把一堆 `--selftest` 当 CI 命令字符串存着 ⇒ 整套 CI 被当成一步自证拉起
  （单跑 `timeout 75 node scripts/ci-local.mjs --selftest` 复现 exit 124、「模式：全跑」、
  typecheck 26.3s + lint 48.8s）。同形态第二例：`gateFastPlan.mjs` / `gate-list.mjs`
  是库模块，同样没有入口 ⇒ 顶层零断言 exit 0，**恒绿假自证**。
- **按 §3.5 停用旧口径**：分层预算硬承诺 / 自证组数 / 单轮步数耗时三处口径作废，
  AGENTS、TODO、CHANGELOG 四处重写为「8 组自证 / 预算 150s 只打标不判红」；旧数字
  保留并标注「当时、不可外推」，不删历史。
- **修复**：
  - `gateFastPlan.mjs`：`hasSelftestEntry` 逐行扫 + 跳过注释行 + 只认启动参数上的
    `includes/has('--selftest')` 调用形态；无入口只警告不映射；受影响组按 cmd 去重
    （原 docsLike + manifestLike 会把 `facts:check` 跑两遍）。
  - `gate-fast.mjs`：新增第 ⑧ 组自证，用 `ci-local.mjs` / `gateFastPlan.mjs` 两个真实文件
    做活体反例。复杂度守卫当场抓到 `selftest` 圈复杂度 17>15 ⇒ 按纪律抽
    `checkNoFalseSelftest()`，**未上调基线**。
  - `readme-flag-coverage.mjs`：快门禁又咬出 ⑯⑰ 假红——D281 注释里的
    `` `a === '--xxx'` `` 被 `parseCliFlags` 当成真旗标（该判据注释早声明「注释里的
    自证旗标示例一律不算」却没实现）。补注释行过滤 + 自证样本 `--phantom`；旗标数
    190→189，README / --help 零缺失。**未改动 D281 的 `args.js`**。
- **判牙（两处缺陷注入复验，均按备份还原 `cmp=0`）**：注入字符串包含判定 ⇒ gate-fast
  自证 4 条红（两个反例误映射 + 缺警告）；注入去掉注释行过滤 ⇒ readme-flags 自证报
  `["--alpha","--beta","--gamma","--phantom"]` 红。两处恢复后均绿。
- **验证**：`npm run gate:fast` **21/21 绿 / 123.4s**（恒跑 14 + 受影响 7，含
  `selftest:readme-flag-coverage.mjs`）；`readme-flag-coverage --selftest`、
  `readme-consistency`、`complexity-guard` 均 exit 0。
- **边界**：`tests:direct`（timeDrift 三抽归因）单步两次实跑 149.2s / 80.8s 波动，是
  本批预算的主要变量 ⇒ 150s 只打标不判红是对的，别改成会红的门禁，也别靠调阈值掩盖。
  工作区另有未登记的 D281（`server/bin/cli/args.js`），本批**不混提、不动它**。

**收口口径（2026-11-09 补）**：混合工作区（含 D281）下 `gate:close` 是 **54/55**——
`server-coverage` 里 `configNested.cliDefaults.test.js` 的 D21 判据报「flag 提取数异常
（1，预期 >100）」，根因是 D281 把 parseArgs 主链拆成 12 族后，判据正则依赖的
`else if (a === ...)` 形态消失 ⇒ 这是 **D281 的漏项**，不是本批缺陷。按「不混提、
不动它」，把 D281 的 3 个文件（`server/bin/cli/args.js`、
`docs/_complexity-baseline.json`、`docs/_dup-baseline.json`）备份到 /tmp 并恢复 HEAD 版，
在**纯 D280 工作区**下重跑 ⇒ `npm run gate:close` **55/55 全绿**（server-coverage
246.1s / lint 65.8s / typecheck 19.5s），验证后按 sha256 原样放回 D281。因此 55/55
只对 D280 独立集成立，**不能外推到含 D281 的工作区**；D281 需自行补 D21 判据适配
（同时认 `if (a === ...)` 与 `else if (a === ...)` 形态）后再收口。

---

## 2026-11-09 批次 D279 · 会话包装统一保留并加工 headRequest（TODO §10 静默降级收口）

**起点**：TODO §10（D36 撞见、挂账 30 天）——`withSafeUrl` / `withCsrf` / `withLoginFlow`
三个会话层 `return { request }` 把内层 `headRequest` 整个丢掉 ⇒ 配了任一会话开关后
`--null-connection` 的 HEAD 通道在 `sendHead`（egress.js:49）里**静默回退 GET**：扫描照样
出结论，但 HEAD 通道的省带宽语义失效、HEAD 不经任何会话加工，且没有任何东西变红——
本仓最典型的「能力没了而没有任何东西变红」形状。`withBearerRefresh`（D36）与
`withLiveCookies`（D198）已是正确形状，三个老包装是欠账。

**改动**：
- `safeUrlKeeper.js`：保活触发抽单缝 `maybeKeepAlive`，request 与 headRequest **共用同一
  计数器**（修复前 null-connection 模式下保活按构造从不触发）。
- `csrfKeeper.js`：headRequest 走同一套取页/挂 token/刷新计数；带 token 的 URL 作为
  **第一个实参**传给内层（HttpClient.headRequest 用显式 url 覆盖 opts.url，与 D32 同一教训）。
- `loginFlow.js`：HEAD 遇 401/403/登录跳转同样重登并重试一次；GET/HEAD 共享 inFlight 去重。
- 三个包装统一 `{ ...client, request, headRequest }`——裸视图其余字段（scanId/rate）不再被丢。

**验证**：
- 新增 `server/tests/sessionWrappers.headRequest.wiring.test.js` **13 条**（模块级 ①②③ +
  getScanClient 装配级，覆盖 TODO §10 验证口径①②）；缺陷注入复验：withCsrf 退回旧形状
  ⇒ 4 条当场红，恢复回绿。
- 口径③（真靶站）：`e2e/csrf-lab/e2e.mjs` 新增场景④（同靶复扫 + `nullConnection: true`），
  靶站侧计数为准：**HEAD 有效 6 / 无效 0**（修复前恒为 0），检出 union/error/boolean 照常；
  `python e2e/run-with-sandbox.py e2e/csrf-lab/e2e.mjs` 沙箱实测 exit 0。
- 影响邻域 `node --test` **100 pass / 0 fail**（新增判据 + csrfKeeper/safeUrlKeeper/
  loginFlow×3/bearerKeeper×2/scanClient×2）；行使同链的两个自足 e2e 复跑 PASS：
  `login-lab`（登录 15/15、A 检出 2 / B 反例 0）与 `bearer-lab`（6 场景全过）。
- 顺带修正 `scanClient.branches.test.js` 两条钉住缺陷副作用的实现耦合断言
  （`notEqual(v1.scanId, 's1')` 钉的正是「包装丢字段」这个 bug；改为行为级：safeUrl 分支
  断言保活 GET 经视图真实发出、csrf 分支断言首轮请求前先取 token 页）。
- 门禁抓到一次重构副作用：`cfg.refreshFreq` 成员读取进了孤儿键判据分母（入口真键是
  `csrfRefreshFreq`）——恢复解构后回绿；复杂度基线收紧（withCsrf 56→33 行 / 24→14，
  基线条目整条删除）。全量 `npm test` 收官 **4268 用例（4262 pass / 0 fail / 6 skip）**。
- `npm run gate:close` 全量 **54/54 通过**（首跑 53/54：server-coverage 里
  `extractor.timeDrift` 失败探针用例在插桩噪声下翻面出 `8O36` 错值——TIGHT 档 25ms
  余量贴边时序偶发，与本批模块无交集，复跑 0 fail；D242 三抽归因未盖「错值」形态，
  如实登记留观）。

**边界**：HEAD 与 GET 共用保活/刷新计数是**有意的行为变化**（「每 N 个扫描请求」本就含
HEAD；纯 GET 扫描计数序列不变）。e2e 场景④里 null-connection 元数据判定在该靶场不可决
（真假条件都改 CL ⇒ 对被弃用，D201 既定口径），结论落回 body 相位——本场景判据是
「HEAD 抵达且带 token」，不是「元数据判定命中」。`sendHead` 的回退分支保留（无 HEAD
通道的连接器兼容兜底）。

---

## 2026-11-08 批次 D278 · 审阅硬上限 4000→16000（真网关默认值复跑：先反证后修复）

**起点**：D275 把 D266 的显式配置采纳为默认值，但未用默认值重跑真网关。D278 第一轮按
D275 默认值实跑（dsh `127.0.0.1:8326` / `qodercn/dfmodel`，只设
`AI_GATEWAY_TIMEOUT_MS=600000`）：超时默认值未触发（10 请求全 200 / `finish=stop` /
266797ms），但 `五、修复方案` 章 **4696 字符** > 4000 审阅预算 ⇒
`reviewer:fix:too-long` ⇒ 审阅 **4/5** / `partial=true` / exit 1。
按 §3.5 先停用 D275 结论（标 `refuted`、旧数字保留），再改实现并复跑。

**改动**：
- `reportAiStepwise.js` 的 `STEPWISE_REVIEW_MAX_CHARS` 默认 **4000 → 16000**；硬上限语义
  不变（>16000 仍不送审、保留原章、标 `reviewer:<key>:too-long` + `partial=true`；
  显式 env 仍优先）。
- 新增 `server/tests/reportAi.stepwise.d278.guard.test.js` 4 条（默认值 / 4696 字章必须送审 /
  >16000 仍拒绝 / 显式值优先）；`run-mock.mjs` 不再注入 4000，改走默认值。
- runbook §5.4 + env 矩阵、user-guide、TODO/CHANGELOG 的 D275 段同步反证注记；
  台账 `ai-report-d275-defaults-and-full-review` → `refuted`，新增
  `ai-report-d278-review-cap-16000` → 复跑后 `verified`。

**验证**：
- 两轮同一命令，唯一变量 = 审阅硬上限：

| 轮次 | 硬上限 | exit | 耗时 | writer | 审阅 | partial | failedSteps | 请求 | tokens | 报告 |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | 4000 | **1** | 266797ms | 5/5 | **4/5** | true | `reviewer:fix:too-long` | 10 | 46937 | 35403B |
| 2 | **16000** | **0** | 348300ms | 5/5 | **5/5** | false | `[]` | 11 | 63263 | 51805B |

- 第二轮 5 章（1629/4071/5411/5413/6847 字符）全部完整送审；最慢单请求 96.3s，
  仍在默认单章 120s 内。证据：`e2e/ai-gateway-lab/results/D278-真网关默认值-2026-11-08.md`
  + 两份 JSON（第一轮反证 / 第二轮事实）。
- 目标 AI 链路测试 35 pass / 0 fail；`run-mock` 三模式 + `--selftest` 通过；
  `npm run gate:close` 按退出码收口。

**边界**：只对 dsh `qodercn/dfmodel` 成立，不代表公网 / 商业云模型；单轮实测，模型输出有
波动；16000 能覆盖本轮全部章节，不保证所有模型/目标都不超限，>16000 仍如实标 `partial`。
套件只验链路事实，不判文风质量；扫描结论不变。

---

## 2026-11-08 批次 D277 · 分步链路有界并发（P1：慢网关整场耗时 / 默认串行零行为变化）

**起点**：D266 真网关实测 12 个请求串行 **484s**，其中 writer/reviewer 各 5 章是主要耗时；
章节之间互不依赖，但 D259 的实现是逐章 `await`，慢网关上整场时间线性叠加。
另一方面，网关可能有 per-user 并发限制（D255 实测 429），不能默认并发。

**改动**：
- `reportAiStepwise.js` 新增 `normalizeStepwiseConcurrency()`（非法值→1，上限 4）与
  内部 `mapPool()`（有界并发、结果按输入顺序返回；limit≤1 退化为串行）。
- writer 5 章 / reviewer 5 章改走 `mapPool`；**默认 `concurrency=1` 与旧行为逐字等价**。
  并发下失败披露（`failedSteps`）与拼装顺序仍按章节顺序，不随完成先后漂移。
- `ReportAI.js` 读 `AI_REPORT_STEPWISE_CONCURRENCY`（默认 1）；`aiReportLimits()` 与
  `GET /report/ai/limits` 回显 `stepwiseConcurrency`；`stepwise.concurrency` 随结果落盘。
- 429/5xx 换 key 在并发下是「尽力而为」：可能多冷却一个 key，但失败仍逐章披露，
  绝不把没产出记成成功。
- 文档 / 前端类型：runbook 环境矩阵、user-guide、README、`docs/api.md`、
  `src/shared/apiClient.ts` 同步。

**验证**：
- 新增 `server/tests/reportAi.stepwise.concurrency.guard.test.js` **5 pass / 0 fail**：
  归一化边界、默认串行峰值=1、并发 2 峰值=2 且结果按序、失败披露按序、超预算不送审按序。
- `e2e/ai-gateway-lab/run-mock.mjs` 增加 `stepwise-concurrent` 模式（mock 每请求延迟 25ms）：
  legacy/stepwise 并发峰值 **1**、并发模式峰值 **2**，两模式均 11 请求（1/5/5）、
  `partial=false`、0 泄漏；`--selftest` 仍通过。
- `npm run gate:close` 按退出码收口（见 CHANGELOG）。

**边界**：并发只改变**调度**，不改变「失败不冒充成功」；默认串行，未在真网关上验证
并发 2 的收益与 429 风险（D266 的网关未重跑）。「有界并发/流式」中的**流式**本批未做：
当前分步模式已把长 prompt 拆短，流式属于独立传输层改造，另立批次评估。

---

## 2026-11-08 批次 D276 · AI 报告确定性 mock 网关 CI 套件（P1：真网关套件长期 SKIP 的替代判据）

**起点**：D275 把 P0 缺口收口后，AI 报告链路的可执行判据仍分两半：
① `ai-gateway` 套件（`run.mjs`）依赖真网关 + 真模型，CI 里**长期 SKIP**；
② D258 的 `mock-hang` 只模拟「长 prompt 挂起 / 短 prompt 秒回」一种形态。
三角色流水线、分步 5 章撰写 + 5 章审阅、D275 脱敏与确定性边界章节、usage/trace
累加，在无真网关环境下**没有可执行判据**——「代码写了」不等于「链路跑得通」。

**改动**：
- 新增 `e2e/ai-gateway-lab/mock-gateway.mjs`：按 prompt **开头前缀**分类的确定性网关
  （analyst / writer / reviewer × legacy / short / stepwise），返回确定性 JSON / Markdown /
  审阅文本 + usage；未知前缀 → HTTP 500（分类漂移不会被静默放行）；支持
  `failRole` / `failMode` 注入失败路径。
- 新增 `e2e/ai-gateway-lab/fixture.mjs`：`run.mjs` 与 `run-mock.mjs` 共用的报告 fixture
  与泄漏词表（`FIXTURE_SECRETS`），避免两份各写一份导致泄漏判据静默失效。
- 新增 `e2e/ai-gateway-lab/run-mock.mjs`：临时端口起 mock，**异步 spawn** `run.mjs`
  （`spawnSync` 会阻塞父进程事件循环 ⇒ 子进程连不上 mock，实测 ETIMEDOUT 零请求），
  断言 legacy 3 请求（1/1/1）、stepwise 11 请求（1/5/5）、prompt 零泄漏、
  `<目标Host>` 存在、边界 marker + 标题 + `结论口径` 行、stepwise 每请求 ≤1200 字符、
  `partial=false`、usage/trace 累加。`--selftest` 用构造泄漏 / 缺边界 / 未知 prompt /
  reviewer 空响应四条失败路径自证判据能红。
- `run.mjs` 同步加严：正文边界章节（marker + 标题 + verdict）恒断言；
  usage/trace 仅在 `AI_GATEWAY_EXPECT_USAGE=1` 时断言（真网关可能不返回 usage）。
- 接线：`gate-list.mjs` 增 `ai-mock` / `ai-mock:selftest`（52 → **54 项**）；
  `ci-local.mjs` 与 ci.yml lint job 各加两条；`gateListWiring.guard.test.js` 新增 ①d
  判据（e2e 入口型门禁必须在 ci.yml 与 ci-local 各被执行）+ 自证。

**验证**：`node e2e/ai-gateway-lab/run-mock.mjs` 通过（legacy 3 请求 / stepwise 11 请求 /
0 泄漏 / 最大 stepwise user prompt 1058B）；`--selftest` 通过；
`gate-close.mjs --selftest` 54 项；`gateListWiring.guard.test.js` 6/6 pass。

**边界**：mock 是**行为模拟**，只证明链路事实（请求分类、脱敏、章节数、边界章节、
usage 累加），**不证明模型输出质量或报告文风**；真网关结论仍以 `run.mjs` 为准。
D266 的「默认超时在慢网关上可 PASS」仍是 unverified，本批不改变该结论。

---

## 2026-11-08 批次 D275 · AI 报告链路 P0 收口（脱敏 / 超时 / 结论口径 / 完整性）（已完成本机验证，真网关待复跑）

**起点**：D266 真网关 PASS 靠的是**显式配置**（单章 120s / 整场 600s），代码默认仍是
单章 60s / 总闸 300s / REST 硬编码 120s；AI 报告链路另有四处 P0 缺口：
① 脱敏只遮路径，host / query 值 / 注入点原始参数值仍原样外发；
② `factsJson` 超预算时直接 `slice` 出**半截 JSON**，模型拿到的是坏输入；
③ reviewer 只审**前 980 字符节选**却记「✅ 已审阅」；④ 报告缺 verdict / 未验证面 /
未覆盖面时，AI 正文没有任何强制口径，容易被引用成「未检出」。

**改动**：
- **脱敏（[D275]）**：`AI_REPORT_MASK` 开启时 host → `<目标Host>`、路径 → `/***`、
  query 值 → `***`、注入点 `originalValue` → `***`；分步模式共用同一套 `valueForPrompt()`。
- **超时契约**：`resolveRequestTimeoutMs()` 统一 REST / CLI（默认 600s）；
  `AI_REPORT_TOTAL_TIMEOUT_MS` 默认 600s、`AI_REPORT_STEPWISE_TIMEOUT_MS` 默认 120s；
  新增 `GET /api/scan/:id/report/ai/limits` 回显生效矩阵；前端 AI 调用 `timeout: 0`
  （不再由客户端先掐断服务端预算）。
- **结论口径（引擎确定性章节）**：新增 `reportAiFacts.js` —— 从报告字段生成
  verdict / validity / 未验证面 / 未覆盖面 / 爬取降级 / 定库告警 / triage 事实；
  正文末尾固定追加 `<!-- engine-boundary -->`「结论口径与覆盖边界」章节（**不是模型生成**）；
  三类 prompt 都带口径提示；缓存指纹包含边界事实。
- **完整性**：`fitJson()` 任何预算下都返回**合法 JSON**；`finish_reason=length`
  的非空截断按失败处理（进短重试）；`trace` / `usage` 逐请求落盘（网关不返回 usage 时为
  `null`，不伪造 0）；**半成品 / 未过审结果不写缓存**；UI 对 `partial` / ⚠️ / `cached`
  显示显式提示。
- **分步链路**：审阅预算默认 4000 字符，**预算内送全文**，超预算章节不送审并标
  `reviewer:<key>:too-long` + `partial=true`（绝不用节选审阅冒充全文）；
  ⚠️ **[D278] 已反证**：真网关实测 `五、修复方案` 章 4696 字符 > 4000 ⇒ 审阅 4/5 /
  `partial=true`；4000 预算已上调为 **16000**，详见 D278 段；
  429/5xx 换 key/端点一次并把新 cfg 留给后续章节，空响应/超时不换 key。
- **文档 / 台账**：README / `docs/api.md` / `docs/user-guide.md` /
  `docs/AI-网关-runbook.md` 同步；D266 台账 caveat 更新（默认值已采纳但未真网关复跑）；
  新增 `ai-report-d275-defaults-and-full-review`（**unverified**）。

**验证**：服务端 AI 链路测试 **94 pass / 0 fail**（新增 `reportAi.boundary.guard`、
`reportAi.stepwise.d275.guard`）；前端 `reportExport.test.tsx` **9 pass**；
`gate:close` 按退出码收口（见 CHANGELOG）。

**边界**：**没有重跑真网关**——默认值能否在 dsh `qodercn/dfmodel` 上 PASS 仍属
unverified；本批只证明代码路径与判据有牙，不证明模型输出质量。P1/P2（mock 网关 CI 套件、
有界并发 / 流式、外部靶场扩展）另立批次。

---

## 2026-11-08 批次 D274 · 全方面质量收口（已完成，见 CHANGELOG）

**起点**：§3.5 结论台账待复核条目无机器判据；CI 前置步骤红时缺根因回显；TODO [D272] 段待办过期。

**改动**：复核 `waf-fingerprint-coverage`（运行期 62 家 / 156 matcher、双源对拍 8/8 绿、真机仍 1 例 ⇒ **维持 unverified**）+ `lastReviewed` / `reviewNote`；`quality-ledger.mjs` 加 `validateClaims()` 与 6 组缺陷注入自证（首跑抓到 2 条真实台账缺口，补数据不放宽判据）；`ci.yml` 失败现场补 recall 基线 FAIL 行；TODO / CHANGELOG 补段 + [D272] 收口指引。

**验证**：`--selftest` 12 条判据、`--check`、`gate:close` 按退出码收口；台账渲染未变。

**边界**：**不推送**（D273 复跑 run `42405625629` 仍在进行）；不把构造样本 100% 当真机命中率；Benchmark CI 化 / AI 报告真网关 / 补独立真值形态属独立批次，不在本批硬修。

---

## 2026-11-08 批次 D273 · CI 首跑 failure 归因与稳定性收口（已完成本机验证，待 CI 复跑）

**起点**：D272 首跑 run `42397466577` = **failure**，唯一红 job = `acceptance`
（`128480567920`）。VulnLab 启动步骤全绿，但 Recall-lab 前置步骤 `orderby` 漏 boolean
⇒ `exit 1` ⇒ 验收门禁**根本没跑**，25/27 从未测成。D272 的「首跑尚未跑 / 预期 25/27」作废。

**改动**：`ci.yml` Recall-lab 加有界重试（最多 2 次，`must` 判据一字不改、连续失败仍
exit 1、重试次数打进日志）；DVWA apt 兜底包名动态化（收 D271 遗留）；
CHANGELOG / TODO / README 补作废链，24/27 仍为唯一现行口径。

**验证**：本机 `recall.e2e.js` 连跑 3 次均 exit 0（95 请求 / 2.1s 检出 boolean，
与 D270 首跑一致）；从 ci.yml 抽真实 run 体做缺陷注入，三路径退出码
`ok=0 / fail-once=0（第 2 次通过）/ always-fail=1`；`npm run gate:close` 按退出码收口。

**边界**：重推后 CI 复跑、验收门禁真跑完才能证实 25/27；重试不吞真回归；
Benchmark（JDK+mvn）与 ai-gateway（外部 LLM 网关）仍属独立 / 长期 SKIP。

---

## 2026-11-08 批次 D272 · VulnLab 接入 CI 验收（已完成本机验证，待 CI 首跑）

> ⚠️ **本段待办已由 [D273] 收口**：CI 首跑 run `42397466577` 实测 **failure**
> （Recall-lab 前置步骤红 ⇒ 验收门禁未执行），「预期 25/27」作废；详见 D273 段与 CHANGELOG。
> 下方原文保留作推翻链（归档 ≠ 删除）。

**起点**：[D271] 后 CI 24/27，VulnLab 长期 SKIP。根因不是「没起靶场」而是 [D162]
记录的「CI 上 SQLite 种子未生效 ⇒ 自证探针无差分 ⇒ 静默 SKIP」，且 run.mjs 会自己
clone 第三方仓库。

**改动**：新增 `scripts/ci-vulnlab.mjs`（pin `34d3abb1` 下载 + 备 data/ + 起 php -S +
真值探针双确认）；`ci.yml` 加「启动 VulnLab」步骤与 `VULNLAB_DIR`，`--require-labs`
加 `vulnlab`；`scripts/lib/labs.mjs` 加 probeOnly spec，`scripts/labs.mjs --selftest`
补判据；CHANGELOG/TODO 补段。

**验证（本机等价，同一条命令起停）**：up exit 0（真值探针 9334B→10473B，+12.2%）→
`e2e/vulnlab-lab/run.mjs` exit 0（复用已跑实例；真值 2/2、修复档误报 0/1、三档真跑）→
stop exit 0、8135 端口 closed；`labs --selftest` 12 条绿、`node --check` 三份均 0。

**边界**：**CI 首跑盯红**，预期 24/27 → 25/27；首跑绿后按 §3.5 更新 README 现行口径表
（24/27 数字作废、旧数字保留）。Benchmark（JDK+mvn+HSQLDB）与 ai-gateway（外部 LLM
网关）未纳入；本机 PHP 8.3 与 CI PHP 8.5.4 路径不同，跨平台结论以 CI 为准。

---

## 2026-11-08 批次 D271 · CI 首跑口径更新（24/27）（已完成，见 CHANGELOG）

**起点**：[D270] 首跑 run `42389845492` 于 00:43 全绿（0 红 job），acceptance job
`128457549166` 实测 **24 PASS / 0 FAIL / 3 SKIP = 24/27**；README 的 [D269] 现行口径表
仍是 CI 22/27，属过期口径（§3.5）。

**改动**：README 新增 [D271] 现行口径表、[D269] 表降级为历史快照（原文保留）；
CHANGELOG/TODO 补段 + 作废链；`ci.yml:776` 注释把 PHP 8.3.6 更正为实测 8.5.4；
`changelog-index --write` 重生成索引（54 → 55）。

**验证**：`npm run gate:close` 按退出码收口；数字全部来自 CI acceptance job 日志
`:811-812`（`24 PASS / 0 BLOCKED / 0 FAIL / 3 SKIP`、`套件范围：24/27`）。

**边界**：不改判据 / 阈值 / 引擎 / 测试；`ci.yml:785` 的 `php8.3-mysql` 兜底包名
写死属遗留（本轮 mysqli 已存在未触发，换版本缺扩展会显式红），本批未改；
剩余 3 个 SKIP 需 JDK+mvn / PHP 靶场 / 外部 LLM 网关，属独立批次；
`README.en.md` 未同步，与 [D269] 一致。

---

## 2026-11-07 批次 D270 · DVWA 接入 CI 验收（已完成本机验证，待 CI 首跑）

**起点**：5 个 SKIP 里 DVWA 与「数据泄露实证」同源（后者的 SKIP 条件就是「DVWA 不可达」）。

**改动**：新增 `scripts/ci-dvwa.mjs`（up/stop/check；pin `a1978a2f` 下载 + 建库 +
`php -S` + setup token 单引号抓取 + 就绪探测，配置全走 getenv）；`ci.yml` acceptance
新增「启动 DVWA」步骤（mysqli 缺失先 apt 兜底再硬红，timeout 8 分钟），并把 `dvwa`
加进 `--require-labs`。

**验证（本机等价，同一条命令起停）**：`ci-dvwa up` exit 0；DVWA 真值 **5/5**、
同源 1/1、impossible 零误报；数据泄露实证 exit 0（**11 个真库名 / 209 请求**）；
双 stop exit 0 收干净；YAML 解析 + ciWorkflows.guard 5/5 + 七道守卫全 0 + eslint 0。

**边界**：只接 DVWA；VulnLab / Benchmark / ai-gateway 未纳入（环境成本或不可行）。
CI 首跑盯红，预期 acceptance 从 22/27 → 24/27；README 现行口径表待首跑后更新。

---

## 2026-11-07 批次 D269 · 验收覆盖口径修正（已完成，见 CHANGELOG）

**问题**：README 把 26 套件时代的「26/26 全绿」写成现行基线，而套件数已 27，
CI 实测 22/27、本机两轮合计 24/27，都不存在 27/27 全断言。

**改动**：README「验收门禁」段新增现行口径表（CI 22/27 + 5 SKIP 原因；本机 24/27 +
3 SKIP），明确「不得宣称 27 套件全绿」；原 26 套件段降级为历史快照（原文保留）；
CHANGELOG/TODO 补段。

**验证**：`readme:check` 与 `gate:close --quick` 按退出码收口；数字全部来自本轮实测
（CI run 42384071091 日志 + 本机 9 PASS / 15 PASS 两轮）。

**边界**：只修正表述，不扩大 CI 覆盖；收 5 个 SKIP 需给 CI 加 PHP/JDK/LLM 网关，属独立批次。

---

## 2026-11-07 批次 D268 · 工作区产物归档 + 忽略规则防复发（已完成，见 CHANGELOG）

**要求**：用户「把工作区那 16 个脏产物归档/清理」。

**处理（归档不删除）**：12 个已跟踪 results 波动 → 备份 12 文件 + 36KB patch 到
`.box-agent-scratch/archive-2026-11-07/` 后 `git checkout --` 恢复；
`.dsh-vision-router/`（428K，截图缓存）与 `data/`（71K，引擎台账，零跟踪文件）→ 移入同一归档目录；
3 份 `external-judge-2026-11-0{4,6,7}-d156.md`（VulnLab 证据，与已入库同格式）→ 入库；
`.gitignore` 新增 `/data/` 与 `.dsh-vision-router/`（自检命中 :271/:272）。

**验证**：17 项脏 → 只剩本批 4 个文件；`gate:close --quick` 按退出码收口。

---

## 2026-11-07 批次 D267 · macos-latest Server tests 假红修复（已完成，CI run 42384071091 全绿）

**问题**：CI `test-matrix (macos-latest)` 长期红，唯一失败用例
`--data-dir 相对路径按当前工作目录解析`。

**根因（CI 日志实证）**：actual `/private/var/...` vs expected `/var/...` —— macOS 的
`/var` → `/private/var` 符号链接；`chdir` 后 `process.cwd()` 是物理路径，测试却用字面
`tmpRoot` 拼期望值。Windows/Linux 无此差异 ⇒ 本机长期假绿。

**改动**：只改 `server/tests/scanLedger.dataDir.test.js`，期望值改用 `chdir` 后的
`process.cwd()`（用例语义即「按当前工作目录解析」）；生产实现零变化，断言未放宽。

**验证**：本机 4/4 绿；junction 等价环境敏感性复验「旧断言红 / 新断言绿」；
改测试文件后重采 facts；`gate:close` **52/52 全绿**；推 CI 后 **run 42384071091 全绿**
（macos step 12 Server tests = success、整 run = success，11 个应跑 job 全绿）
⇒ **master push CI 首次全绿**（D265/D266 两轮均因本条判 failure）。

**边界**：本机 win32，macOS 结论已由 CI 复跑确认；不覆盖 macos 之外的未知平台差异。

---

## 2026-11-07 批次 D266 · AI 报告真网关闭环口径固化（已完成，见 CHANGELOG）

**要求**：用户确认「开始」立 D266 批次，把 D266 实测出的推荐配置固化进现行文档与结论台账。

**改动**（docs + 台账，未改生产代码/测试/阈值/断言）：`docs/AI-网关-runbook.md` §5.4
（推荐配置 + 最小复现命令 + `min(调用方, 总闸)` 依据 + 边界）；`e2e/ai-gateway-lab/results/`
三份入库证据；`docs/_claims-ledger.json` 新增 1 条 verified + 复核 1 条 unverified；
`docs/质量台账.md` 与 CHANGELOG 索引由脚本重生成；TODO/CHANGELOG 补段。

**验证**：`ai-gateway` 套件 exit 0（5/5 审阅、`partial=false`）；CLI × DVWA exit 2 且
AI 报告 `partial=false`；DVWA 官方真值 exit 0（5/5、0 误报）；CLI 闭环 11/11 检查 true；
`labs --stop` exit 0；`stale-claim-check` exit 0；全量 `gate:close` 按退出码收口。

**边界**：默认配置仍不成立（需显式 env）；`qodercn/dfmodel` 网关显示名未标 v4.1；
只测 DVWA low 档 `id@url` 一个注入面；未测公网目标与商业云 WAF 授权样本。
推翻链（D264 旧归因作废）见 `e2e/ai-gateway-lab/results/D266-真网关实测-2026-11-07.md`。

---

## 2026-11-07 批次 D265 · v1.3.2 发版（已完成，见 CHANGELOG）

**要求**：用户确认「发 v1.3.2」。
**改动**：`npm run version:fix` 把 10 处版本号 1.3.1 → 1.3.2（含 Cargo.lock 本仓条目、
`.claude-plugin/plugin.json`、`server/package.json`、两个 lock 顶层及 `packages[""]`），
`version:check` 10/10 一致；CHANGELOG/TODO 补段 + `changelog-index --write`。
**验证**：`gate:close` 52/52 全绿；`release:check` 干净工作区 + tag↔版本对齐通过；
提交与 tag 推送后由 CI 发版链产出公开 Release。
**边界**：本机 win32 未构建桌面包 / Docker 镜像；macos-latest Server tests 红灯另案；
无真实公网目标与商业云 WAF 授权样本。

---

## 2026-11-07 批次 D264 · 死代码门禁自证 Linux 假红修复（已完成，见 CHANGELOG）

**问题**：CI `lint` job 的「死代码门禁自证」在 ubuntu-latest 上长期红，本机 Windows 全绿。
**根因**：判据把路径归一到 ROOT 之下，自证样本却放 `os.tmpdir()`（项目外绝对路径）。
Linux 下 `dynTargets=tmp/dc-XXX/x.mjs` 与 `exp.file=/tmp/dc-XXX/x.mjs` 对不上 ⇒ ⑥⑦⑨ 判红；
Windows 因盘符被拼进相对路径而歪打正着。用 `path.posix`/`path.win32` 双端最小复现钉死。

**处置**：样本改到 ROOT 内 `.box-agent-scratch/`，以项目相对路径传参；新增第 ⑩ 条自证
钉住「项目内 + 相对路径」。生产判据逻辑零变化，原 9 条断言一字未改。

**验证**：Node 22 / Node 24 各 10/10 绿；posix 模拟匹配 true；缺陷注入（改回绝对路径）
→ ⑩ 判红 exit 1，`cp` 还原字节一致后 10/10 复绿；`gate:close` 52/52 全绿。
**边界**：本机 win32，Linux 结论还需 CI 复跑确认；macos-latest Server tests 红灯另案。

---

## 2026-11-07 批次 D263 · AI 报告整场总闸 + 半成品口径修正（见 CHANGELOG）

**要求**：用户「开始修复吧 ai 报告超时怎么回事，说人话」。

**真因（源码级）**：`server/src/services/aiReportCli.js` 把 600000ms 传给
`generateAiReport`，`ReportAI.js` 把它 **/3 当「每步」超时**（200s）；而流水线有
analyst 三级降级 + 每级短重试 + 分步 5 章撰写/5 章审阅 ≈ 十余步 ⇒ **没有真正的整场上限**，
慢推理网关实测挂 10m32s 无退出码（zcode-proxy `glm-5.3-flash`）。
另：`stepwise.partial=true` 时回退整篇的 reviewer 成功仍写「✅ 已经过安全审阅」，
与半成品事实矛盾（D262 落盘产物实证）。

**改动**（未放宽任何检出判据）：
- `ReportAI.js`：新增 `AI_REPORT_TOTAL_TIMEOUT_MS`（默认 300s）+ 纯函数 `clampToBudget`；
  所有 LLM 请求共享 deadline，单步超时裁到剩余预算；耗尽抛带 `budgetExhausted` 的明确错误，
  `runAnalystStage` / `runLegacyStages` / `reportAiStepwise.js` 立即停止降级、重试、逐章空转。
- `partial=true` 时 `reviewNote` 统一改为「报告不完整」，`ai-report.md` 头部与
  `ai-report.json` 同源，不再出现「✅ 已过审」的半成品。
- `help.js` / `docs/AI-网关-runbook.md` / `docs/CLI-本地网关-外部靶场实测-2026-11-06.txt`：
  补总闸说明，更正 D262 里**无效的** `STEPWISE_TIMEOUT_MS` / `SHORT_RETRY_TIMEOUT_MS`
  （源码只认带 `AI_REPORT_` 前缀），旧文按推翻协议保留并标注作废。

**验证**：新增 `server/tests/reportAi.budget.guard.test.js` 5 条（慢网关 607ms 收口、
不再发降级请求、半成品口径、非分步零回归）；AI 单测合计 62/62；lint / typecheck /
七道守卫及自证 / 预提交三道 / readme 双向核对全绿；`facts` 刷新后 `gate:close --quick` **49/49**。
**缺陷注入复验**：剪掉总闸后判据 exit 1 判红，用备份还原后 5/5 复绿（`cmp` 字节一致）。
**真网关 e2e**：同一条 zcode-proxy `glm-5.3-flash` 链路（D262 曾挂 10m32s），
总闸压到 30s 后 **42s 明确报「AI 报告总预算耗尽」**，扫描结论不变、靶场收干净。

**边界**：链路单测不替代真网关 e2e；真网关能否出完整报告仍以
`node e2e/ai-gateway-lab/run.mjs` 退出码为准。总闸只管「不再挂死」，不承诺报告变完整。

**收口补记（2026-11-07）**：全量 `gate:close` 首轮 51/52（`server-coverage` 判红：新增 guard
含 `?query` 导入未登记排除名单），按 D260 契约把 `reportAi.budget.guard.test.js` 登记进
`EXCLUDED`（5 → 6 个），文档口径同步后复跑 **52/52 全绿**。阈值与断言未动。

---

## 2026-11-06 批次 D262 · CLI × 本地网关 × 外部裁判靶场（已完成，见 CHANGELOG）

**要求**：用户「cli 操作这个项目，用本地网关打靶场，最后给结论；要外部靶场，
不能自己搭靶场自己验证」。本批只实测 + 落盘，不改代码/测试/阈值/断言。

**靶场**：`digininja/DVWA` 第三方官方源码（PHP 8.3 + MariaDB 10.11，`e2e/dvwa-lab/README.md`
定义的外部裁判 3 号），真值来自官方 low/high/impossible 源码。**非本仓 mock / node:sqlite /
mock-hang**。`labs.mjs --up=mariadb,dvwa` 起，「起→测→--stop」同一条命令，两次都收干净。

**外部真值**：`node e2e/dvwa-lab/run.mjs` exit 0 —— 真值漏洞 **5/5**、同源复检 **1/1**、
安全端点误报 **0**、证据不足 **0**；impossible 两端点 185 / 197 请求后 0 检出。

**CLI 三次真扫**（`node server/bin/cli.js`）：

| 组 | 网关 / 档位 | exit | 事实 |
|---|---|---|---|
| A | Ollama `qwen2.5:0.5b` / low | 2 | 3 条（union/error/boolean）@ `id@url`，High，113 请求；AI 报告 18s / 4877B / **5/5 章审阅 ✅ / `partial=false`** |
| B | dsh `deepseek-v4-flash` / low | 2 | 扫描结论与 A 逐字一致；AI 报告 89.5s / 1962B 但 **`partial=true` / `fallback=legacy` / 审阅 0 章 / 未过审** |
| C | 官方 impossible 安全档（A/B，无 AI） | 0 | `no_vulnerability_detected` / 0 漏洞 / **187 请求** / validity ok |

**结论**：CLI 在外部官方靶场上真检出真漏洞、同路径官方安全档零误报；本地两条网关都接进
`--ai-report` 并真实出稿，但**只有 Ollama 出完整报告，dsh 是半成品不得当完整报告引用**。
AI 成败不改扫描结论（D205）。三份报告均如实声明 `uncoveredSurfaces=[path, forms]`，
**不得外推全局检出率**。凭据检查：AI 报告里 `PHPSESSID|security=low` 0 命中；
dsh 那份 CVSS 是模型自评，PoC 判据才来自引擎。

证据：`docs/CLI-本地网关-外部靶场实测-2026-11-06.txt`、runbook §5.3 补注、CHANGELOG D262。

---

## 2026-11-06 批次 D261 · 本地 LLM 网关真 HTTP 复跑（已完成，如实登记 FAIL，见 CHANGELOG）

**要求**：用户「用本地的网关测试」。本批只做实测与落盘，不改代码/测试/阈值/断言。

**探活**：Ollama `:11434` 200（2 模型）、dsh `:8326` 200（250 模型）在线；
A/B zcode-proxy 8080 / 18080 不可达。属只读探活，未起任何常驻进程。

**结果**：官方 `e2e/ai-gateway-lab/run.mjs` 7 组，判据=退出码。
- Ollama `qwen2.5:0.5b`：非分步 **exit 0 / 11990ms**、分步 **exit 0 / 16838ms**
  （writer 5 章 / 审阅 5 章 / `partial=false`）—— D259 分步链路在最终代码上零回归。
- dsh `trae/glm-5.3-flash`：分步 / 非分步各 **exit 1**，三轮降级全在 analyst 20s 超时；
  放宽分步单步到 60s 仍红（短重试的 20s 是另一个变量）。
- dsh `deepseek-auto/deepseek-v4-flash`：2048 tok **exit 1**（`finish_reason=length` 空内容）；
  4096 tok / 90s **exit 1** 但流水线跑完 498555ms、落盘 2434B、writer 5 章、
  **审阅 0 章 / `partial=true` / 未过审** ⇒ §5.2 加严判据正确判红，没把半成品当 PASS。

**真因**：诊断探针用真实 468 字符分步 prompt 实测 —— `trae` 39.95s 返回 777B 合法 JSON
（复测 70s 超时，上游波动）、`deepseek-v4-flash` 24.5s 返回 630B 合法 JSON。
网关链路与模型都可用，瓶颈是**推理型档位首 token 延迟 + token 预算**，不是链路缺陷。

**边界**：**不得宣称 ai-gateway 在 dsh / glm-5.3-flash 上已 PASS**；
A/B 生产网关仍未复跑；0.5B 不判文风；未放宽任何断言。
证据：`docs/本地网关-真HTTP验证-2026-11-06.txt` + runbook §5.3。

---

## 2026-11-06 批次 D260 · 服务端覆盖率门禁确定性收口（已完成，见 CHANGELOG）

**起点**：D259 留「本地 `gate:close` 51/51 全绿、CI `Server coverage gate` 红」——第 5 次
「门禁只活在别处」。D259 归因「多进程 coverage 合并口径」但三条修法都没拉回 73.18% < 74%。

**推翻链**：D260 初版「把补测搬进同进程」实测**仍 exit 1 / 73.18%**，假设作废。
最小样本双版本复现真因：**任意进程加载 `?query` / `#fragment` 模块实例 ⇒ 同一源文件的
多进程快照不再 union**（Node 22 随机跳、CI 的 Node 24 稳定取单快照）；去掉后缀即稳定 union。

**交付**：`scripts/server-coverage-gate.mjs`（排除名单双向校验 + 7 条自证 + dry-run）；
`server/package.json` 两条覆盖率脚本委托该包装；`gate-list` **51 → 52 项** +
`gate-close --selftest` 必备项；runner `spawnSync` 缓冲放大到 64MB 并加自证（首轮
51/52 的 1.11MB TAP 被默认 1MB 掐断）；`gateListWiring` 新增 ①c 三向接线；`facts-sync`
把「全量用例数」与「覆盖率测量集」拆开采集；AGENTS / ci.yml / ci-local / 两份测试注释同步。

**验证**：`npm run gate:close` **52/52 全绿**；最终 `test:coverage` **exit 0**（480 文件 /
4141 用例 / 0 fail / `95.43 · 81.78 · 89.62`）；Node 22 与 Node 24 两版各自 `exit 0`；
三处缺陷注入（改门禁名 / 未排除文件加 `?query` / 降 runner maxBuffer）均先红、备份还原后全绿。
证据：`docs/覆盖率门禁接线-D260.md` + `docs/覆盖率门禁-D260-真机记录-2026-11-06.txt`。

**边界**：阈值 85/74/77 与 include `src/**/*.js` 一字未改；排除的 5 个文件仍在
`npm test` 全量执行；81.78% 只代表校准后测量集，不是能力提升声明。

---

## 2026-11-06 批次 D259 · ReportAI 分步短 prompt（长报告拆成多轮短请求）（已完成，见 CHANGELOG）

**起点**：D254/D255 真网关实测的长 system+user 报告 prompt 挂起是**输入长度**问题
（短 prompt 4.1s 返回）。D258 的做法是「失败之后补一发短重试」——仍要先挂 100s，
且短重试只有一发、丢掉 SRC 模板与逐条判据。TODO D254 的下一步候选 ③
「让 ReportAI 支持分步短 prompt（把长报告拆成多轮短请求）」即本批。

**交付**：

1. `server/src/services/reportAiStepwise.js`（新，纯函数）：5 章章节表、短 prompt 构造
   （统一 `【分步` 前缀 + 1200 字预算）、逐章短审阅、按序拼装、缺章占位。
2. `ReportAI.js`：`AI_REPORT_STEPWISE=1` opt-in。分步时 analyst **首轮即短 prompt**
   （三级降级 / D258 短重试语义保留），writer 逐章 5 次短请求、reviewer 逐章 5 次短请求；
   原整篇流水线抽成 `runLegacyStages()`，非分步路径逐字不变。
3. 事实保真：writer 事实包与 `buildWriterPrompt` 同源（脱敏、参数名、提取数据、
   引擎实测判据），PoC 章额外带原始 payload 与 `poc_verify`，不因拆章丢 D205 约束。
4. 失败语义：单章失败 ⇒ 显式「未由模型产出」占位 + `partial=true` + `failedSteps`，
   **不编造、不冒充全文审阅**；全部章节失败 ⇒ 回退整篇流水线并登记 `fallback='legacy'`。
   `result.stepwise` 与 `ai-report.json` 如实落盘。
5. `e2e/ai-gateway-lab/mock-hang-gateway.mjs` 识别 `【分步` 前缀（识别不到就把分步请求
   也挂起，失败方向安全）；`run.mjs` 加分步专属判据（**加严**，非分步恒 true）。
6. `server/tests/reportAi.stepwise.guard.test.js`（新，9 条）+ `docs/AI-网关-runbook.md` §1/§5.2
   + `docs/ai-分步短prompt-真HTTP验证-2026-11-06.txt`（真 HTTP 原样记录）。

**验证**：新 guard 9/9、既有 AI 报告相关 34/34、`typecheck` 0、改动文件 `eslint` 0；
**真 HTTP 四条**（判据=退出码）：mock-hang 分步 462ms PASS / 非分步基线 6160ms PASS
（与 D258 的 6172ms 一致）、真实 Ollama `qwen2.5:0.5b` 分步 29966ms PASS
（5/5 章审阅、partial=false、正文 12354B）/ 非分步基线 6246ms PASS。
缺陷注入复验见 CHANGELOG 同批次。收口结果见 CHANGELOG。

**边界**：分步**不省时间**（11 次推理串行和），换的是「不再卡死在长 prompt」；
0.5B 是链路级模型，不判文风质量。**glm-5.3-flash 生产网关本轮仍无可用 key，未复跑**，
不能宣称 `ai-gateway` 套件在 D254/D255 那两个网关上已 PASS。

**⚠️ 遗留（D260）**：CI-only 的 `cd server && npm run test:coverage` 仍 **exit 1**
（branch 73.18% < 阈值 74%）。本地 `gate:close` 51/51 但不含这一项。本批不放宽阈值，
已补无 query 链路测试、把新增分支收进纯函数模块、做归因实验，均拉不回；
根因是全量多进程 coverage 合并口径。详见 CHANGELOG 同批次「未收口」段。

> **[D260 收口，旧口径作废]** 真因已由最小样本定位为「`?query` 模块实例让多进程快照
> 合并退化成单快照」，不是「补测不足」；上面「补测 / 归因实验」两条路线均标记作废，
> 原文保留不删（推翻链）。修法与证据见 `docs/覆盖率门禁接线-D260.md`。

---

## 2026-11-06 批次 D258 · analyst 阶段短 prompt 重试（D255 断点修正，真 HTTP 已验证）（已完成，见 CHANGELOG）

**起点**：D255 把短 prompt 重试挂在 writer/reviewer，但双网关实测（545s）证明三级降级
**全在 analyst 阶段失败** —— 流水线根本走不到后两步，重试等于没挂。D255 收尾时已登记
「需先给 analyst 也接短重试」。

**交付**：

1. `ReportAI.js`：分析阶段抽 `runAnalystStage()`（原三层嵌套 try/catch 收敛为
   角色表 + 循环，D205 的「分析角色全挂」错误文案逐字保留）；**主角色与两级降级
   全部走 `callWithShortRetry`**。
2. `buildShortAnalystPrompt()`（新）：只留「参数 + 每漏洞关键事实」，仍要求
   `vulns` / `overall_risk` 同一份 JSON 结构 —— 否则重试成功也会被
   `validateAnalysisJson` 判非 JSON 而降级，等于白重试。
3. `ANALYST_SYSTEM` / `ANALYST_FALLBACK_SYSTEM` 提为常量（原来三份字面量）。
4. `server/tests/reportAi.shortRetry.guard.test.js` 扩 4 条：analyst 短重试成功、
   短重试也失败后降级、三级全失败如实报错、开关关闭时走原降级。
5. `e2e/ai-gateway-lab/mock-hang-gateway.mjs`（新）+ `docs/ai-短重试-真HTTP验证-2026-11-06.txt`：
   确定性复现「长 prompt 挂起、短 prompt 秒回」，无需外部 key。

**验证**：单测 11/11；真 Ollama 网关套件 8.17s PASS（正常路径零回归）；
mock-hang 网关 6.17s PASS（三阶段首轮全 abort、三次短重试全成功）；缺陷注入
（去掉 analyst 短重试）→ 3 条红，还原后全绿。收口见 CHANGELOG。

**边界**：glm-5.3-flash 生产网关本轮无可用 key，未复跑；mock-hang 是行为模拟，
只证明链路/超时/重试语义，不证明真实模型的输出质量。

---

## 2026-11-06 批次 D257 · 检测器统一契约（执行器 + 判定/提取算子，13 个检测器接入）（已完成，见 CHANGELOG）

**起点**：`docs/架构对标-GitHub-SQLi-项目-2026-11-06.md` §6 第二条「执行器 / 匹配算子接口化」
（nuclei `Executer` + `Operators`），D256 收尾时已登记为「后续 D257」。

**交付**：

1. `server/src/engine/detectorSupport/detectorContract.js`（新）：`MATCH_KINDS`（8 类）/
   `EXTRACT_KINDS`（4 类）、`defineDetectorContract()`（构造期校验 + 冻结）、
   `assertDetectionResult()`（pointId/technique 一致、命中必须有证据+载荷、
   未结论必须与命中互斥且带原因）、`executeDetector()`（统一出口 outcome）。
2. `Detector` 基类：`constructor(technique, contract)` + `run(ctx)` 统一执行入口；
   错误码 `DETECTOR_CONTRACT_INVALID=6012`。
3. 13 个检测器声明契约（9 个编排总图条目 + xmlParamName/orderByKey/keyBool +
   LDAP/XPath 子类继承）；`detect.js` 主循环、三条补充探针、二阶/非 SQL 补充趟
   全部改走 `runDetector()`（生产检测器经 `run()` 校验，测试替身退回 `detect()`）。
4. `strategyOrder.js` 每条一阶检测器补 `layer`，导出 `FAST_TECHNIQUES` /
   `SLOW_TECHNIQUES`；`detect.js` 不再手写 FAST/SLOW 数组（修前「表里有、调度里没有」
   会静默不跑）。
5. **抓到并修掉真实缺陷**：`InlineQueryDetector` 两条「未结论」路径只写 evidence、
   不置 `inconclusive` ⇒ 网络失败被记成已测阴性且不进 `unverifiedSurfaces`；
   `catch` 到的网络层异常同病。现三条路径均标未结论（非网络异常仍按「无内联通道」）。
6. `server/tests/detectorContract.guard.test.js`（新，10 条）+ Inline 守卫扩 3 条断言
   + 1 条新用例；`docs/检测器统一契约-D257.md`（新）。

**验证**：新 guard 10/10、Inline 9/9；缺陷注入两次（错误算子类别 → 1 红；
删 `inconclusive` → 2 红），还原后全绿；七道结构门禁 + typecheck + lint 绿；
收口结果见 CHANGELOG 同批次「收口结果」段。

**边界**：算子声明是能力声明，不等于判定算法强度；NoSQL `catch` 与 KeyBool
`_bodyOf` 仍把网络失败折成未命中（补充面，未在本批一并改），引用其阴性结论时需知道。

---

## 2026-11-06 批次 D256 · 方言声明化（已完成：gate:close 51/51，见 CHANGELOG）

**起点**：`docs/架构对标-GitHub-SQLi-项目-2026-11-06.md` 第一条建议「新方言可声明化」。
落码时读码发现原报告口径半错（已在该文档 §8 保留原文并标注作废）：
**payload 早在 E5-2 就已声明化**（`payloads/registry.json` 681 条，对标 sqlmap `<test>`），
真正硬编码的是 `DialectSqlBuilder.js` 431 行里的 18 种 DBMS 方言知识。

**交付**：

1. `server/src/engine/payloads/dialects.json`（新，真源）：18 个方言条目 +
   `aliasPatterns` / `driverDialects` / `highFreq` / `defaults`；含别名、伪表、标识符
   引号、NULL 安全表达式、UNION 包裹模板、串接符、尾注标记。
2. `DialectSqlBuilder.js` 退化为纯解释器（约 200 行）：所有导出**签名与行为零变化**，
   下游 30 个引用文件零改动；输入清洗函数保留在 JS。
3. `server/tests/dialectRegistry.guard.test.js`（新，5 条）：源码无 `case '` /
   无字面量方言字典、数据完整性、字面量期望等价性、**加一个 GuardDB 数据条目即
   自动获得查表型能力**、未知方言安全回落。
4. `docs/方言声明化-D256.md`（新）：迁移对照、历史真引擎取证归档、诚实边界。
5. 缺陷注入复验：`Oracle.fromDummy` 注入错值 → 1 条判据变红；备份还原后 5/5 绿。

**验证**：既有 6 份方言单测 **80/80**（846 行校准判据，未放宽）、新 guard **5/5**、
`lint` / `readme:check` 绿；收口后 `typecheck` 绿、`facts:check` 绿、
**`gate:close` 51/51**（详见 CHANGELOG 同批次「收口结果」段）。

**⚠️ 并发撞车（用户需知）**：本批次开工时 `grep D256 TODO.md CHANGELOG.md` 为空，
故按规则取 D256；落码过程中检测到**另一会话**新建
`server/src/engine/scan/strategyOrder.js` 并改 `ScanManager.js`，注释也写 `[D256]`
（正是架构对标的第三条「策略显式优先级」）。本批次已先落盘 TODO/CHANGELOG 占号，
请对方顺延；两边都不要动对方文件。
**✅ 已解决**：用户确认另一边停止；对方在停止前已把 `ScanManager.js` /
`strategyOrder.js` 与 `arch-guard.mjs` 第 ④ 条编排总图判据写完（本体/自证均绿），
typecheck 的 3 条 TS2350 随之消失。本批已统一暂存并收口。

**后续**：D257 = 执行器/匹配算子接口化（nuclei `Executer` + `Operators`）；
策略优先级已由并发会话在 D256 同名推进，勿重复实现。

---

## 2026-11-06 批次 D255 · ReportAI writer/reviewer 短 prompt 重试（部分完成：真网关端到端仍 FAIL，见 CHANGELOG）

**起点**：A/B 双网关（glm-5.3-flash）`ai-gateway` 套件 11-06 实测 `exit 1 / 665s`——
analyst 出稿，writer/reviewer 返回空内容，落盘「报告撰写角色暂不可用 /
安全审阅角色暂不可用」。`docs/llm-gateway-capability-2026-11-05.txt` 的决定性实验
证明长报告 prompt 挂起、短 prompt 4.1s 返回。

**交付**：

1. `ReportAI.js`：`callWithShortRetry` —— writer/reviewer 首次「空内容 / 超时」失败时
   用压缩短 prompt 再试 1 次；429 / HTTP 错误仍走原降级；成功路径零变化；
   `AI_REPORT_SHORT_RETRY=0` 可关。
2. `result.shortPromptRetries` + `ai-report.json` 如实披露「哪些角色的短重试真正生效」；
   reviewer 短重试的审阅基于截断节选，引用 ✅ 口径时必须同看该字段。
3. `server/tests/reportAi.shortRetry.guard.test.js`（7 条判据：短 prompt 长度、
   writer/reviewer 重试成功、超时、重试也失败不伪造、429 不重试、开关、
   落盘披露）+ 缺陷注入复验（`isShortRetryable` 恒 false ⇒ 4 条判据变红，
   备份还原后全绿，未用反向替换）。
4. 真网关 e2e 结果见 CHANGELOG 同批次条目；**单测不代替真跑**。

**边界**：这是失败路径的降级补救，不是「长 prompt 能用了」。B **单网关同 key** 诊断里
短重试一次都没触发，但该配置没有第二个端点可切，**不能外推到双网关**。
改代码后的 A/B 双网关套件已补跑：**exit 1 / 545s，短重试仍未触发**；
双网关观察层真时序证明 **429 确实被切换到 B**（D254 生效），
但 B/A 对长报告 prompt 均 100s 超时 ⇒ 三级降级全在 **analyst 阶段**失败，
流水线没走到 writer/reviewer。**D255 的短重试挂错位置**，需先给 analyst 也接短重试。
口径修正与推翻链见 CHANGELOG 同批次条目。未 PASS 就如实登记，不放宽任何断言。

---

## 2026-11-05 批次 D254 · ReportAI 多网关真分担（套件端到端仍 FAIL，见 CHANGELOG）（部分完成）

**已做**：`resolveEndpoints` + `AI_REPORT_API_BASE_2/_3`（key↔端点配对）、
429 冷却可配、`run.mjs` 双网关注入与 2048 tokens、判据 6/6、生产单网关零变化。
双网关套件实测 **429 连环消失**。

**未解决（如实）**：三角色各 140s 超时。30s 短超时实验证明长 system+user 报告 prompt
含/不含 SQL payload **都挂起**，短 prompt 4.1s 返回 ⇒ 网关/上游模型侧问题，
不是项目代码。需网关侧排查或更换模型；`ai-gateway` 套件在这两个网关上仍 FAIL。

**下一步候选**：① 换不受此限制的模型/网关 ② 网关侧查长 prompt 排队
③ 让 ReportAI 支持「分步短 prompt」（把长报告拆成多轮短请求）。

---

## 2026-11-05 批次 D253 · CLI 外部靶场兼容性：执行失败不再判绿 + 阴性结论摘要补全（已完成，见 CHANGELOG）

**起点**：用户授权跑外部裁判靶场后实测 6 场景（证据 `docs/cli-compat-external-labs-2026-11-05.txt`）。
`--param-filter=path` 删光点位报错却 `exit 0` + 产出 0 洞报告；终端摘要不显示
`verdict=inconclusive` 与 4 个 `uncoveredSurfaces`。

**交付**：
1. `server/src/services/scanExit.js`（新）：`scanExitCode` 执行失败 1 / Critical·High 2 / 其余 0，
   两条 CLI 入口同源；`ScanManager` 异常分支把 `executionError` 写进 `report.summary`。
2. `cli.js` 抽 `exitForSingleScan` 并在**输出前**拒绝失败扫描（不再打印 0 洞 JSON）；
   `one-click-scan.mjs` 的 `rejectFailedScan` 跑在落盘/判红之前，
   `printConclusionDisclosure` 补 verdict + 未覆盖注入面。
3. 抽方法守住复杂度基线：`ScanManager.start` 66→63 行、`cli.js::main` 104→101、
   `one-click::main` 63→62；**未上调任何基线**。
4. `server/tests/scanExit.guard.test.js` 4 例（含缺陷注入复验 + 两入口接线同源）。

**验证**：真靶场 4 场景（两入口 exit 1、P1 摘要、Juice 回归 1 命中）；
`complexity:guard` 绿；`gate:close` 51/51。

**边界**：不改检测判据、不放宽断言；`--test-path` 默认关闭（D154）保持。
DVWA / Benchmark / 公网靶场仍未测。

---

## 2026-11-05 批次 D252 · MCP 客户端连接兼容性（真 stdio 矩阵，11/14 → 14/14）（已完成，见 CHANGELOG）

**起点**：`docs/agent-装载.md` §五 的「宿主矩阵未实测」。`agent:check` 只核清单/技能/`.mcp.json`
静态一致，`mcp.server.test.js` 只跑一条最规整的握手 —— **清单一致 ≠ 宿主连得上**。

**交付**：
1. `scripts/mcp-client-compat.mjs`：14 个宿主画像真 spawn `node server/bin/cli.js mcp`，
   挂住 = 超时 = 红，结果落 `logs/mcp-compat/compat-matrix.json`；
   `--selftest` 用 4 个坏 server 夹具 + 修前行为注入自证判据。
2. **修前实测 11/14**（证据 `docs/mcp-compat-baseline-11of14.txt`），三处真实不兼容：
   `resources/list`·`prompts/list` 回 error；`id:null` 请求被当通知吞掉 ⇒ 宿主挂死；
   `notifications/*` 误带 id 时误回响应。
3. `protocol.js`：通知按「无 id 字段 / method∈notifications/*」判定（不再按 falsy）；
   三个空能力面回空清单；`instructions` 按协商版本裁剪（2024-11-05 不回该字段）。
   真正未知方法仍 `-32601`。
4. 接线：`mcp:compat` / `mcp:compat:selftest` 进 gate-list（**49→51 项**）、gate-close must、
   ci.yml、ci-local.mjs、pre-commit，三向核对成立。

**验证**：矩阵 **14/14**；`mcp.server.test.js` **10/10**（含真 SQLite 靶场 e2e）；
selftest 5 条注入判据各自变红；`gate:close` **51/51**。

**边界**：客户端形态仿真（真子进程 + 真协议字节），**非** Claude Code / Cursor 真机插件装载；
真机缺口仍在 §五 如实保留。JSON-RPC batch 只保证不挂住，不承诺 batch 语义。

---

## 2026-11-04 批次 D203 · 非 SQL 通道补齐（LDAP / XPath）（缺口 30→28）（已完成，见 CHANGELOG）

**起点**：底账 D203 组两项 P2 gap（检测器 + payload 面零实现）；原有非 SQL 补充趟只有
nosql / graphql / ssti 三类。

**交付**：
1. `LDAP_FILTER_PROBES` / `XPATH_PROBES` 两表（primary + confirm 真/假对）；
   `_detectBooleanProbes` 从 NoSQL 抽出成单源，新 `LdapXpathInjectionDetector` 继承复用，
   `supplementalRuns._runNoSql` 按 kind 分派 —— 默认 kinds 不变，默认行为零变化。
2. `--ldap` / `--xpath` 三入口（CLI / `--config` / REST `noSql.kinds` 白名单），
   旗标语义为收窄 kinds，不新增顶层配置组。
3. 15 条守卫测试；help / README / api.md / user-guide（旗标数 179→181）/ 底账同步。

**验证**：新增 15/15、NoSQL 与配置回归 70/70；底账 `--check`/`--selftest`/`--write` 绿，
缺口 30→28（P2 3→1）；`npm run gate:close` 49/49。

**诚实边界**：仅单元级桩靶场，无 LDAP 目录服务 / XPath 真机 A/B；底账记 `ok` 只指
入口与检测器已存在，不得外推检出率或「与 sqlmap 语义等价」。

---

## 2026-11-04 批次 D251 · pre-commit 三道门禁接进收口（43→49 项）（已完成，见 CHANGELOG）

**起点**：D202 提交时 `gate:close` 43/43 全绿、pre-commit 却因 `error-contract-guard`
抓出 5 处裸 Error 而红。逐项对账 `.husky/pre-commit` 的 13 道门禁后发现缺口不止一道：
`error-contract` / `module-loadable` / `version-sync` 三道都只在钩子与 CI 跑；
`version-sync` 连 `ci-local.mjs` 也缺。这是「门禁只活在别处」的第 4 次重演。

**交付**：
1. `gate-list.mjs` 表驱动接进三道 + 各自证（6 项，43→49），避免同构字面量推高
   duplication 基线；`gate-close.mjs` 自证 must 名单同步（删任一项即红）。
2. `ci-local.mjs` 补 `version-sync` 两条，`gateListWiring.guard.test.js` 三向核对成立。
3. AGENTS.md 沿革/手写清单/漏项次数、ci.yml 注释、质量台账（49 项）、CHANGELOG 同步。

**验证**：gate:close --selftest 通过（49 项）、三向核对 4/4、`npm run gate:close` 49/49。

**边界**：不改判据阈值、不抬基线；CI 的 cargo / coverage / 靶场重活不进收口清单属有意分工。

---

## 2026-11-04 批次 D202 · 强制面与编码四项（缺口 33→30）（已完成，见 CHANGELOG）

**起点**：底账 D202 组——`--os`(P2) / `--encoding`(P2) / `--charset`(P3) 零入口，
`--fingerprint` 仅 `part:--banner`。共同点：自动推断错了使用者没有显式覆盖手段。

**交付**：
1. 四旗标（3 值型缺值硬拒 + 1 布尔），CLI / `--config` / REST 三入口齐备；
   校验单源在 `src/config/forcedSurfaces.js`，REST 包装在 `scanGuard/forcedSurfacesGuard.js`，
   **不进 `BACKFILL_SCALAR_KEYS`**（D199 实测的宽松兜底与严格校验冲突）。
2. `--encoding`：`decodeResponseBody` 第三参数显式字符集，覆盖 header/meta；
   axios/undici 两通道 + `finalizeAxiosResponse` 同源，经 `egressOpts` 透传。
3. `--charset`：`charsetRanges.js` 把候选字符按码值合并成 ≤8 段，
   `blindExtractor` 类探测逐段试（默认区间与旧行为逐值等价），全不中回退全区间二分。
4. `--fingerprint`：`summary.fingerprint` 汇总已采集信号（不主动探测、不猜 OS），
   写入放在 `finalizeSideEffects`（`finalizeReport` 贴复杂度基线）。
5. `--os`：CLI `udfInstall` 传 `platform` 覆盖 UDF dll/so 选择 + 指纹标注；
   命令模板仍按 DBMS 推断（边界见 CHANGELOG）。
6. 测试 `server/tests/d202ForcedSurfaces.test.js` 13 条；底账 4 项改 ok、NOTES 清 4 条、
   PLAN 的 D202 组撤编 ⇒ **缺口 33→30，同名同义 121**；help/README/api/user-guide 同步。

**门禁红后的修法（未放宽任何判据）**：duplication 3229>3225 ⇒ 把 `scalarsCore` 的 8 行
`pickBool` 链改表驱动 → 3223；新校验函数圈 17>15 ⇒ 拆表；`finalizeReport` 顶线 ⇒ 移到
`finalizeSideEffects`。

**诚实边界**：`--os` 未做跨平台命令模板切换；`--fingerprint` 不主动探测 OS/Web；
`--encoding` 仅单元级 GBK 解码验证；`--charset` 只作用于字节/布尔提取类探测，提速未实测；
四项均无真靶场 e2e，不得外推为能力声明。

---

## 2026-11-04 批次 D199 · 协议形态与宿主钩子七件（缺口 40→33）（已完成，见 CHANGELOG）

**起点不是空白**：工作区留着并发会话的 8 个未提交文件（07:14–07:18 半写），
`server/src/engine/injection.js` 把 `} else if (paramDel) {` 插在 `const paramDel` 声明之前
⇒ 重复声明 + 块结构错乱，`node --check` 报 517 行 `Unexpected token 'export'`，
引擎整条不可跑；`--skip-waf` / `--alert` 只有参数面、零消费点；文档/测试/底账全未同步。

**交付**：

1. **修半写**：`paramDel` 声明上移、内层 `if` 去掉，恢复单链 if/else 结构；HEAD 版同文件
   `node --check` 通过、修复后通过，错误确由未提交改动引入（未回滚、未代并发会话提交）。
2. **`--skip-waf`**：`scan/detect.js` 跳过 WAF 指纹识别与主动探测阶段（`cfg.skipWaf === true`），
   只跳识别、不跳检测中的拦截判定与自适应重跑（wafAgg 为空 = 没识别出厂商的默认行为）。
3. **`--alert`**：新 `bin/cli/alert.js`。命中才触发；命令只认 argv 字面量，
   **不进 `--config` 档案 / REST 白名单、不插值任何目标数据**（命中条数与风险走两个环境变量）；
   512 长度上限 + 禁换行；fire-and-forget，失败只告警不改退出码。挂在
   `emitSingleScanOutput` 末尾 ⇒ **仅单目标模式**（批量 results 摘要形态未接，边界写进 help/README）。
4. **REST 双入口**：`KNOWN_CFG_KEYS` 6 键 + `BACKFILL_SCALAR_KEYS` 兜底 +
   `scalarsEgress.applyWireTogglesGuarded` 严格校验（布尔只认真布尔，否则 `1` 被收下却
   在引擎 `=== true` 处失效 = 静默假阴性；两个正则串启动期预编译）。`alert` 刻意不在 REST 面。
5. **可测性抽取**：`http/retryOn.js`（compileRetryOn / shouldRetryOnStatus）、
   `http/transport.js` 的 `applyChunkedBody` 两个纯函数 + 剔注释的源码接线守卫，
   避免用全链路 mock 自证「重试了几次」。
6. **测试** `server/tests/d199WireToggles.test.js` 17 条：参数面 / 值型缺值硬拒 /
   非法正则 / config 档案边界 / REST 透传与严格类型 / egress 同源 / skip-urlencode 不编码 +
   **param-del 旧分支回归** / XML 不转义 / 爬虫排除 / 重试判据 / 分块流 / --alert 安全边界。
7. **文档与底账**：help +11 行、README 参数表 + 协议形态行、user-guide 边界与旗标数 175→178、
   `docs/api.md` +3 行；parity 7 条 gap→ok、NOTES 清 7 条、PLAN 的 D199 组撤编
   ⇒ **缺口 40→33，同名同义 117（53%）**，产物已重生成。

**推翻链（本批两条旧口径作废）**：
① README「sqlmap 桥接参数（非原生）」把 `--skip-urlencode` / `--null-connection` 写成
「自有引擎不消费」——D201 起前者已错、D199 起后者也错，已改并在原行标注作废日期；
② `sqlmap-parity --selftest` 写死 `gapP1 >= 1`（隐含「永远至少有一个 P1 缺口」），
D250 把 P1 清零后本批实测假红（P1=0/P2=5），改成结构不变量 `gap>0 && P1+P2+P3==gap`
（分类被清空/漏记仍会红）。

**结果**：新增测试 18/18；`npm run gate:close` **43/43**；facts 终值服务端 4100 用例
（4094 pass / 0 fail / 6 skip）、徽章 4671。facts 重采 3 次（DNS 抖动 / BACKFILL 真冲突 /
死代码去 export），逐次原因见 CHANGELOG。

**诚实边界**：`--retry-on` / `--chunked` / `--skip-waf` 无真机弱网·IDS·WAF A/B（单元级语义已钉）；
`--chunked` 仅 HTTP/1.1 字符串体，h2 通道原生分帧无此开关语义；
`--skip-urlencode` / `--skip-xmlencode` 会破坏 query/XML 结构完整性，风险由调用方自担；
`--alert` 仅单目标模式、命令由用户显式给出且不经任何目标数据插值。

---

## 2026-11-04 批次 D201 · 传输形态收口：`--http2` 检测链路接通 + `--http1` 互斥 + `--null-connection` 快判相位（缺口 43→40）（已完成，见 CHANGELOG）

**动机**：底账 D201 组的三件半成品——`--null-connection`（sendHead/matchNullConnection 挂在
Detector 原型上**零调用点**的死代码）、`--http2`（config 只被 crawler/TargetParser 消费，
注入请求走 opts.http2 而无人传）、`--http1`（引擎只有 http2 开关）。底账原文就写着
「真做要接进检测器并复核判据，不是纯接线」。

**交付**：

1. **`--http2` 检测链路接通**：`http2` 进 egressOpts 受治清单（EGRESS_KEYS + buildEgressOpts
   一行）——治理测试钉「三通路同源」，检测/提取/指纹/爬虫同一协议形态；CLI 参数 +
   REST 白名单（REST 侧 http2 早已透传）。undici agent 本就在 per-scan 客户端构造期就绪，
   缺的只是请求级 opts 判据。
2. **`--http1`**：显式压回 HTTP/1.1（可覆盖 `--config` 档案里的 http2:true，argv > 档案
   既有优先级）；与 `--http2` **互斥硬拒**（双给启动即报错——收参数不生效是红线）。
3. **`--null-connection` 快判相位**：新 `_nullConnDetect`（detect() 不在复杂度基线，可干净
   接入；GRACE=0 的存量相位一行未动）。判据按底账要求复核：基线 2 次 HEAD **自身一致**
   才可信（动态页元数据在抖 → 立即弃用元数据模式）；真假对用 `matchNullConnection`
   （状态码/Content-Length 与基线可区分）；真偏离 + 假不偏离 → 命中；假也偏离的对弃用；
   **元数据不可决 → 自动落回 body 相位**——「不可决 ≠ 不可注入」，绝不为提速牺牲检出
   （body 级防线：稳定差异/反射甄别/WAF 拦截页比对在 HEAD 模式不适用，方法头注释写明）。
   sendHead/matchNullConnection 两条死代码由此转正。
4. **测试**：新 booleanNullConn.test.js 6 条（HEAD-only 出结论且零 GET / 全一致落回 body /
   基线抖动弃用 / 三旗标进 config + 互斥 / egress 透传 / 解析不误收）+
   治理/白名单/注册表回归 26 条全绿。
5. **文档与底账**：help 网络段 +3 行、README 网络行 + 传输形态专行；parity 3 条 gap→ok、
   NOTES 清 3 条、PLAN 的 D201 组撤编（`--unstable` P3 并入 D204 长尾）——**缺口 43→40，
   同名同义 110（50%）**。

**结果**：受影响 5 套件 32/32；底账重生成（分母 222 不变）。
诚实边界：`--null-connection` 的元数据判定无真机 A/B（单元级语义已钉；真机提速幅度
取决于目标动态噪声，留待有授权目标时实测）；`--unstable`（弱网重试策略）留守 D204 长尾。

---

## 2026-11-04 批次 D250 · D198 收尾：利用后清理 `--cleanup` + 本地痕迹 `--purge`（缺口 45→43）（已完成，见 CHANGELOG）

**动机**：D198 剩下的 P1/P3 两项——`--cleanup`（授权测试的 OPSEC 刚需：清掉 UDF /
注册表写 / 落盘文件）与 `--purge`（本机台账、审计与日志）——此前只有写副作用台账的
登记层与 REST 清理端点，CLI 完全无入口；而 REST 清理把**全部**撤销都发给 os-shell，
`DROP FUNCTION` 被当系统命令执行必然失败（失败不静默，但清理从未成功过）。

**交付**：

1. **CLI `--cleanup`（P1）**：撤销配方读自写副作用台账（`file_write` / `udf_install` /
   `reg_write`），与利用**同门同上下文**（`EXPLOIT_ENABLED=1` + `--authorized` + 注入点）；
   无登记项时如实说明（不假装清了什么）。`stacked_dml` 的反向语句同样可清。
2. **CLI `--purge`（P3）**：不要求 `-u`、不发包，入口拦截（与 `--version` / `--list-tampers`
   同形态，不占 `main()` 复杂度基线）。范围＝本地台账根目录（扫描快照 report.json/html/md +
   poc/、写副作用、auth.jsonl 审计）与引擎日志；`reports/` 导出目录与 `--session-file` 不碰。
   非交互必须显式 `--yes`（不可静默删审计与快照）。
3. **写前登记补全**：`registryWrite` 记 `reg_write`、`udfInstall` 记共享库 `file_write`
   + 每个函数 `udf_install`（撤销 = 幂等 `DROP FUNCTION IF EXISTS`）；`ctx.scanId` 在 CLI
   与 REST 两条上下文里都透传（此前 REST 手工入参即使带 `scanId` 也不登记 = 写了没账）。
   注册表撤销给显式配方 `reg delete "<键>" /v "<值>" /f`——`target` 是 `hive\key\value`，
   默认推导会把整串当键路径；无配方时如实进 `irreversible`，不猜。
4. **REST 清理通道路由修复**：抽出 `cleanupChannel(kind)` 单点判定——SQL 类
   （`udf_install` / `stacked_dml`）走 sql-shell，文件/注册表走 os-shell；CLI 与 REST 共用，
   不再两处各写一份判断（旧实现全走 os-shell，DROP FUNCTION 必失败）。
5. **测试 13 条**：新增 `cli.cleanup.test.js` 11 条（args 消费与带值拒绝 / 三种写前登记
   （含注册表撤销 `/v` + `/f` 语法）/ 通道路由 / 双闸拒绝 / 空台账如实说明 / purge 的
   `--yes` 与 best-effort），`sideEffectLedger.test.js` 补 2 条（`cleanupChannel` 路由 +
   `reg_write` 无配方不猜默认键路径）。实跑 11/11、25/25 绿。
6. **底账与文档**：`sqlmap-parity` 两项 gap→ok、D198 计划组撤编；缺口 **45 → 43**
   （P1 **1 → 0** / P2 12 / P3 **32 → 31**），同名同义 105 → 107，产物已重生成；
   help / README / `docs/api.md`（通道路由 + `scanId` 透传）/ user-guide 旗标数同批同步。
7. **顺带收账**：`udfInstall` 抽出 `loadUdfHex` + 两个写前登记函数，复杂度基线
   82 行/36 圈 → 75/32；`main` 105 → 104（exploit 分支收进 `runPostScanActions`），
   `complexity:baseline` 已下调（只减不增）。

**结果**：受影响 2 个测试文件 25/25 绿；gate:close 43/43（详见 CHANGELOG）。

**诚实边界**：
- `--cleanup` 只清**已登记**的写副作用；os-shell / form_write 标不可逆（不假装能清），
  且本批只有单元级验证——**没有真机 MySQL/MSSQL 跑通一次 UDF 安装→DROP 的完整回路**。
- `--purge` 按设计删除本地台账**快照**（含 report.json/html/md）与 auth 审计；`reports/`
  导出目录与用户指定会话文件不动。执行前务必确认 `SQLI_LEDGER_DIR` 指向的目录。

---

## 2026-11-04 批次 D200 · Windows 注册表面接线：CLI 7 旗标 + REST 3 端点 + 引擎 registryDelete（对标 sqlmap --reg-*）（已完成，见 CHANGELOG）

**动机**：sqlmap 对标底账（D197）缺口 52 项里性价比最高的一组——7 条 P2（`--reg-read/add/del`
+ `--reg-key/value/data/type`），引擎 `registryRead`/`registryWrite` 早已实现只差入口。
按既定顺序（底账 D200 组）开工。

**交付**：

1. **引擎补真缺口**：`registryDelete`（`master..xp_regdelete`，按值名删除，仅 MSSQL）——
   底账 NOTES 曾记「registryWrite 的删除形态已实现」，**实测 registry.js 只有 read/write**，
   删除通道是本批新补（已在底账 NOTES/批次记录中纠正该误记）。
2. **CLI 7 旗标**：全部走 `OPTIONAL_VALUE_FLAGS` 表（parseArgs 复杂度基线 224 行存量债只许
   持平，主 if 链零增长）；三操作旗标带值 = 键路径速记（对标 sqlmap `--reg-read [key]`）；
   走 `runExploitRegistry` 入口，与 `runExploit` **同门同上下文**（EXPLOIT_ENABLED 双闸 +
   authorized）。
3. **runExploit 瘦身重构**（complexity-guard GRACE=0 的合规解法）：「门 + 上下文」留
   `runExploitCore`，旧动作链逐字搬进 `dispatchExploitAction`（REPL 分支返回哨兵），
   注册表分发独立 `dispatchRegistryAction` + `normalizeRegistryArgs`；main() 的
   exploitMode 判定收进模块级 `isExploitMode`/`isRegistryOp`（行数不变、复杂度净降）。
   复杂度基线 min 更新：runExploit 移出存量债、main 107→105。
4. **REST 3 端点**：`/api/exploit/reg-read`（读类，scope 声明即可）、`/api/exploit/reg-add`
   与 `/api/exploit/reg-del`（写类：显式 scope + `confirmDestructive:true`，删除不可逆与
   os-shell 同档）；引擎侧再拒非 MSSQL。路径用**字面量**直写 + `regRouteHandler(spec)`
   共用骨架——readme:check ⑭ 以「代码注册路径」为真源核对 README API 表，工厂收参数
   会让路径对核对器不可见（本批实测被抓后改形）。`docs/api.md` 同步 3 端点 +
   「四条动作端点→七条」「写类加严清单」两处口径（⑭b）。
5. **测试 11 套件 87/87 绿**：引擎 `xp_regdelete` 语句与不可逆标注（takeover 补 2 条）、
   CLI 门/分发/参数面 9 条（新 `cli.registryOp.test.js`，prototype patch 零网络）、
   REST 门/参数面 4 条（新 `exploitRoutes.registry.test.js`，含 6005/1007/INVALID_PARAM
   判码）、args 解析 1 条（unknownFlags 不误收）；三入口一致性、capabilities、udf/oracle/
   fileWrite/dbmsExtend6 全量回归无破损。
6. **文档与底账**：help 利用操作段 +7 行、README 利用通道行 + 注册表专行 + 端点表 3 行、
   api.md 三端点节；`sqlmap-parity.mjs` 7 条 gap→ok、NOTES 清 7 条、PLAN 的 D200 组撤编
   （`--dbms-cred` 并入 D204 长尾）——**缺口 52 → 45**，同名同义 98 → 105。
7. **收口三门的真实经过**（都有牙齿）：
   - **duplication +3**：真凶不是注册表函数——是 Exploiter.js 的 `prototype.X = X` 机械
     挂载链（与 httpClient/Detector/ScanManager 同形，加一行 = 3 对新滑窗）。registry.js
     顺手抽了 `sendXp` 共用骨架；挂载链改 **Object.assign 表驱动**后清掉 47 对历史债
     （3272→3225，基线已收账）。循环写法还会让 checkJs 跨文件丢原型成员（typecheck
     TS2339 ×5），Object.assign 恰好两头都解。
   - **typecoverage**：api 覆盖率曾因无标注 lambda 掉到 67.1% < 基线 67.3%——args 参数面
     提为带 JSDoc 的具名函数（67.4%）；中途瞬态 67.5% 收进基线后又回落，按「不收瞬态」
     还原基线，不虚增。
   - **typecheck**：normalizeRegistryArgs 的 JSDoc 联合类型需 `error !== null` 单元判别
     才收窄（真值判断不行——`error: string` 含空串）。

**结果**：受影响 11 套件 87/87；复杂度基线 min 收账（runExploit 移出存量债、main 107→105）；
duplication 基线 3272→3225；底账重生成（分母 222 不变）；gate:close 43/43。
诚实边界：CLI/REST 的注册表操作**没有真机 MSSQL 验证**（引擎 xp_reg* 通道有单元级
语句断言；真机验证需 xp_reg* 已启用的授权 MSSQL 目标，与利用面其它通道同口径）。

---

## 2026-11-04 批次 D249 · arch:guard 接进收口清单 + 判据自证（D247 留观盲区收口）（已完成，见 CHANGELOG）

**动机**：D247 留观项——arch:guard 只跑 pre-commit 与 check:all，不在 gate:close 里 ⇒
「gate:close 41/41 全绿 ≠ arch 绿」当日就实测过（TargetParser 1241 行超 1200，被 pre-commit
拦下）。D145 greenguard「门禁只活在别处，收口看不见」同一形态第三次重演，按纪律钉死。

**交付**：

1. arch-guard.mjs 补 `--selftest`（12 条判据：注入一次性 fixture 直接调内部函数，finally 整目录
   清除并自证无残留——若被中断残留，下一次真跑 arch:guard 会红，可见方向的安全失败）：
   行数维度 6 条（软上限 / 硬上限不认基线 / 基线内膨胀 / 容差内入台账 / 已瘦身 / 字节维度独立
   生效——payloadRegistry「983 行 167KB」教训）+ 循环依赖 2 条（A⇄B 互导检出、cycleKey
   规范化契约与方向无关）+ console 3 条（log 命中定位、error=错误上报合法、行注释剔除；
   非生产目录不命中）+ 清理自证 1 条。
2. **已知盲区显式钉住而非顺手改规则**：写 selftest 时 fixture 实测暴露「单行块注释
   `/* console.log */` 仍被命中」（现行规则只剔除行注释 `!startsWith("//")`）。按「不为绿而
   改判定语义」纪律，把现行契约钉进自证——未来若修规则，此处会红提醒同步；块注释内被注释掉
   的调试代码靠基线吸收。
3. gate-list.mjs 接进 `arch` + `arch:selftest`（41→43，快门禁区）；gate-close.mjs 自证 must
   清单同步；质量台账重生成（项数 43）。
4. **AGENTS.md 三处同步**：项数沿革（D249 起 43 项）、手写清单「六道→七道门禁」（brace 组加
   arch）、「已漏七次」→「已漏八次」并补 D249 条目（含 D145 greenguard 同形态第三次重演的
   归因）。

**结果**：selftest 12/12 绿；gate:close 43/43（含新 arch 两项）。
**claim 复核 ×2**（§3.5 每批至少 1 条；D248 属补登记批未做，本批一并补）：
`tamper-parity-names`（`npm run tamper:parity`：官方 84/84、缺失 0，exit=0）与
`echo-strip-variants-coverage-d119`（16/16 pass）两条 verified claim 的 `refute_cmd` 实跑复核通过。
**遗留不变**：62 条 WAF 指纹真机命中率仍 unverified——需商业云 WAF 授权样本（外部采集，
见 docs/WAF-真机样本采集-runbook.md），非本机批次可收。

---

## 2026-11-04 批次 D248 · 工作区遗留补登记：4 真 bug + P1 尾批（有界匹配/落盘脱敏/REST 缺省/表单门控/windowsHide）（已完成，见 CHANGELOG）

**动机**：与 D247 同形态——工作区躺着 2026-11-02~11-03 两天的**未登记**改动
（49 文件 +519/−261），无批次号、无 CHANGELOG。先逐文件通读 diff 定性，确认含
**4 处真 bug 修复**后补登记并收口。

**交付**（按主题）：

1. **真 bug ×4**：
   - CLI `-r/--request-file`、`-l/--log-file`、`--check-tor` 三条 if 与后续 else-if 链被
     `optionalKey` 断开，已消费的 token 被二次判读落进 unknownFlags ⇒ `-r` 恒被硬拒
     （detect-surface-lab 8 个抓包导入用例全部 exit 2）。补 `continue` + cli.unknownFlags 测试。
   - boundary 候选缺「无引号 + 裸 `)`」档 ⇒ `WHERE id=({v})` 数值括号包裹点 boundary 全落空、
     门控探针 `2 AND 1=1-- -` 括号未闭合语法错、真假响应恒等 ⇒ 整点静默漏报（与「无注入」同形；
     random-battery seed=708844500 c02-paren 实测）。补候选 + 不变量⑦ guard 测试；
     battery 复跑 12/12（missByShape 清空）。
   - liveCookies 的 mtime+size 缓存被「同 tick 同尺寸改写」击穿（Windows 时钟粒度 ~15.6ms，
     外部进程同 tick 换等长 sid ⇒ 旧会话发给目标，并发 full-suite 实测 freshness 拿到 sid=V1）。
     改为「刚写入 50ms 内绕缓存」，常态仍走缓存；测试用 `utimesSync` 钉死 mtime 确定性复现
     （不靠 sleep/竞态）。
   - oobReceiver 测试写死 19001-19006 端口被宿主占用（WorkBuddy 沙箱自身监听 19004 ⇒
     EADDRINUSE 让整条服务端套件红）。改 `freePort()` 每次向系统申请。
2. **[P1-PERF] 大响应有界匹配扩面**：scanValidityGuard / WafIdentifier / blockProfile /
   ErrorDetector / NoSqlInjectionDetector 五处热路径改 `hasBoundedMatch`（4xx 拦截页、指纹响应、
   基线正文、SSTI/GraphQL 回显判定，正文可达 10MB）；新增 largeBodyBounded.test.js——
   每例构造 2MB 正文、签名放窗口外末尾，钉住「窗口轮转没有把全正文扫描退化成只看前 512KB」且不误报。
3. **落盘/导出凭据脱敏补口**：`redactPointsForDisk`——cookie/header 注入点的 originalValue
   本身就是会话凭据（此前只删 target.cookieParams，点位数组仍把原文写进 report.json，
   真实 blackbox-lab 扫描复现）；ReportGenerator 导出管道与 CLI `--format json`（旧实现裸
   `JSON.stringify` 绕过脱敏管道）同口径打码，点位 id/location/param 保留（仍能说明「测过这个点」）。
4. **[P1-CFG] REST 入口 enableExtract 缺省接单源**：`!!cfg.enableExtract` 硬编码 ⇒
   sharedDefaults 改默认时 REST 入口不跟着变；改 pickBool + defaults 兜底，guard 测试临时改
   单源断言 REST 缺省跟随（显式 true/false 均保留）。
5. **[P1-SAFE] 表单写门控约束进报告**：ScanManager.start 算 constraints 早于爬表单 ⇒ 报告首屏
   看不到「表单未测」；discover 收尾补写 `formGateConstraints` 进 `summary.constraints`
   （discover.pipeline 测试钉住），标注失败不影响扫描。
6. **windowsHide 弹窗修复**（用户三次反馈）：acceptance / run-all / ci-local / facts-sync 全部
   spawn 点补 `windowsHide:true`——win32 + shell:true 在无控制台宿主下逐门禁/逐靶场弹 cmd 窗口
   （40+ 条门禁 = 40+ 次弹窗）；只改进程创建标志不改命令语义。ci-local 顺带登记 ci.yml 新增的
   3 个 tag/dispatch 触发发布链 job（desktop-package/docker-publish/release：本机无 Rust/Docker/
   Release 权限，替代不了）。
7. **e2e 靶场与新安全默认对齐**：crawl-lab / detect-surface-lab / real-world-lab /
   second-order fixture 显式 `confirmFormWrites:true`（判据不变，只放行被测动作——不确认时
   formWriteGate 默认跳过非幂等表单，POST 表单用例 0 注入点、verdict=inconclusive）。
8. **产物与文档同步**：facts 三步一体（服务端 4034→4048 用例、badge 4606→4621、覆盖率微涨；全量套件 0 fail）、
   质量台账重生成、random-battery / detect-surface / acceptance 产物刷新；VulnLab 外部裁判 5 号
   （11-03）入库：low/medium 档全检出（union/error·High）、high 档（:id 参数化修复对照）零误报。

**结果**：受影响 9 个测试文件 75/75 绿；gate:close 41/41。
诚实边界：原始改动出自此前未署名的工作（同 D247 形态），本批做定性、补登记与收口。

---

## 2026-11-03 批次 D247 · 前端 P1-CFG 遗留收口：3 红清零 + 批次补登记（已完成，见 CHANGELOG）

**动机**：D246 跑收口清单在 facts 项暴露——工作区有一批**未登记**的 P1-CFG 前端接入
（UI 默认值接生成物真源 + 两护栏键 + 2 个新测试 + 2 个未跟踪脚本），带 3 个红测试、无批次记录。
《交付状态报告-2026-11-01》的 `git add -A && git commit` 若照做会把红测试一起提交。

**定性**：3 红全是**测试写死旧默认值**（enableExtract 翻转为 false / crawlDepth 收到 0 后场景没跟），
组件逻辑健全；standard 预设的身份声明「= DEFAULT_CONFIG 检测强度面」自证镜像该跟。

**交付**：scanPage ×2 场景重写（护栏双向保留：关=无框直发 / 开=必过确认框，零断言放宽）；
scanPresets standard crawlDepth 1→0 + 注释写明 [P1-CFG] 语义；i18n 双语 presetStandardHint 同步；
2 个脚本 git add 入库（ref-integrity 抓的就是 CI 断链）。**连带**：首次提交被 pre-commit arch:guard
拦截——TargetParser.js 1241 行超 1200（同源遗留的服务端半批 +85 行），按 D238 先例把 formWriteGate
函数族逐字迁出（1241→1170，27/27 + arch 绿）；**暴露门禁盲区：arch:guard 不在 gate:close 41 项里**
（gate:close 全绿 ≠ arch 绿），留观察。

**结果**：前端 579/579；facts:refresh 三步一体（README 6 处、服务端 4034=4027 pass/0 fail/7 skip）；
**gate:close 41/41** + arch:guard 绿。诚实边界：原始改动出自此前未署名的工作，本批只做收口并补登记。

---

## 2026-11-03 批次 D246 · 交接包收口：self-check 判据去过期化（228 冻结数 + 旧真源路径）（已完成，见 CHANGELOG）

**动机**：交付文档审查。实跑 `docs/pentest-handover/scripts/self-check.mjs` 实测 **8/10**
（README 与 PH-07 V2 均宣称 10/10）——交接包 v1.0-rc1（09-16 打包）已落后仓库 6.5 周。

**两处判据失守**：C4 冻结「tamper 注册数 = 228」（打包时点快照，实测 234，真漂移）；
C6 在 defaults.js 里 grep `ratePerSec: 10`（[P1-CFG] 起单一真源迁至 sharedDefaults.js，
defaults.js 仅转引，假阳性）——共性是判据钉在会漂移的载体上。

**交付**：C4 改钉结构不变量「plugins/ 文件数 = applyTampers.js 导入数 = 运行时注册数」
（234/234/234；正好覆盖 applyTampers.js 头注自曝的 registerMany 列表跳环先例），数量口径交回
README（readme:check 守卫）；C6 改读运行时真源 + 新增「defaults.js 不得写死 ratePerSec
字面量」漂移守卫；顺带修掉 C4 异步塞同步 helper、靠 run() 复制逻辑重执行兜底、228 字面量
两处维护的结构 wart。

**牙齿验证**：注入孤儿插件文件 → C4 精准红；真源改 11 → C6 精准红；还原后 10/10，exit=0。

**台账对齐**：达标验证报告「最终结论」checkbox 达成后长期未勾——已勾；`handover-v1.0` tag
按 VERSION.md 修订约定追补于 R3 达标 commit 3d63b7e（annotated，注明追补缘由）；白皮书
§3.5 / 能力矩阵 B3 散文的「228」改为指向 self-check C4 实测；review-engineerB.md 追加 E 节
（历史行不改）。VERSION 递增 v1.0-rc2；包文档内容基线仍是 09-16 审计，未重演全量能力审计
（诚实边界）。

---

## 2026-11-02 批次 D245 · 死代码 164 条清零（先把门禁的假阳性修掉）（已完成，见 CHANGELOG）

**动机**：D244 把「164 条未分类」挂出来时说「必须逐条读语义」。真去做才发现：**没有一条是真死代码**，
全是门禁的三类假阳性。

**三类假阳性**：① 动态 `await import(pathToFileURL(resolve(...)))`（57 条，e2e 主力形态，
静态正则完全看不见；按旧判据删 export 会让 25 个活符号断链）；② 再导出 `export { X } from './y.js'`
（10 条，删了源头 export 会 `does not provide an export named`，实测 298 个测试文件同时红）；
③ 模板字符串里的 `export function`（3 条，覆盖率校准夹具）。

**顺带修真 bug**：`coverage-calibration.mjs` 的夹具从 2026-10-13 起就没清过 ——
`finally` 里用了 ESM 不存在的 `require`，且 `process.exit()` 在 try 内直接终止进程跳过 finally。

**交付**：`collectDynamicImportFiles` + `toProjectRelative`；`export {...} from` 计入引用；
`export * from` 目标整份豁免；`server/bin` 纳入扫描面；自证 ⑥⑦⑧。

**结果**：基线 **164 → 0**；71 个多余导出降为模块私有（代码保留）、4 个 `@public`、7 个 `@dynamic`、
4 个重复导出/常量改内部引用；另 78 条属门禁假阳性（修判据后不再检出）。

**第二个扫描面缺口**：`server/index.js`（服务入口）不在 SCAN_DIRS 里，它 `import { reportAiRoutes }`
的引用看不见 —— 删掉具名导出后服务起不来。已把扫描面扩到整个 `server`（递归，跳过 node_modules）。

---

## 2026-11-02 批次 D244 · 基线收紧（修好「重建基线」这条路本身）（已完成，见 CHANGELOG）

**动机**：门禁长期挂着「可下调基线 20 条 / 可上调基线 3 处」告警无人执行。按纪律先问为什么
没人做 —— 结论是 `--fix-baseline` 根本跑不通，不是人懒。

**真缺陷**：`buildNextEntries` 的超硬上限判据不看 `old[key]`，把**已登记的历史债**当成
「新函数超硬上限」⇒ 只要仓库存在一条历史债，基线永久不可重建（实测误拒 103 条）。
第二处：重建路径漏了 `remapArrowKeys`，匿名函数行号漂移被记成「新增/删除」。

**交付**：判据改 `isOverHard(m) && prev === undefined`；查旧值走 remap；`removed` 扣掉被
remap 接管的旧键；自证 ⑫⑬（存量可写回且只减不增 / 漂移不计增删）。注入复验：
回退判据 → ⑫ 红（`REAL_EXIT=1`），还原后 13/13。

**结果**：`_complexity-baseline.json` 237 → 233（删 4 / 降 7），告警 20 → 0；
`_typecoverage-baseline.json` 三处上调，告警 3 → 0。

**未做（诚实边界）**：死代码 164 条**未分类**。`kind` 只能分「再导出 18 / 函数 94 / 常量 50」，
「死代码 or 脚本入口」必须逐条读语义 ⇒ 自动分组清单是假治理，移交独立批次。

---

## 2026-11-02 批次 D238 · cli.js 贴线抽取（结构减债）（已完成，见 CHANGELOG）

**动机**：cli.js 1175 行距 1200 上限仅 25 行（无容差）；循 scanRoutes 先例主动抽取。

**交付**：报告输出/落盘函数族（8 函数，~260 行）逐字搬移到 `cli/reportOutput.js`；
cli.js **1174 → 915**（余量 284）；三个测试导入符号按 args re-export 先例保持路径不变；
基线锚点随迁。受影响 15 套件 154/154 + 全量 0 fail。

---

## 2026-11-02 批次 D237 · request-budget 探针扩盲区（P2-3）（已完成，见 CHANGELOG）

**动机**：探针自认盲区——提取阶段与 CPU 消耗没有数字，盲区里的优化直觉无法立项。

**交付**：提取直连四路径（guessColumns/extractProof/extractInline/enumDatabases）
同款 stub 离线计数（安全页 = 无回显最坏场景，blindMaxLen=16 防长循环）+ 每阶段 CPU 计时；
明示仍不采样：extractAll 全链（需伪造 sm 不硬凑）、time/stacked/oob、WAF 重跑。
首跑：提取直连合计 35 请求，检测段 96 不变。

---

## 2026-11-02 批次 D235 · MCP 输出序列化瘦身（P2-1）（已完成，见 CHANGELOG）

**动机**：《卡死风险报告》P2-1 —— MCP 9 工具输出与 get_report(json) 全部 pretty，
消费方是 AI 代理，token 按字符计费。协议分帧不依赖内容格式（已核实），测试全 JSON.parse 零阻力。

**交付**：`text()` 与 get_report(json) 在 MCP 层统一 minify（REST 下载面与**全部落盘** pretty
保持 human-readable 语义）；AGENTS.md §4 枚举补齐 md/db-json；新增 minify 测试钉。
量化：30 份真实台账报告 **351,695 B → 238,025 B（省 32%）**。

**验证**：mcp.server.test.js 9/9；gate:close 41/41。

---

## 2026-11-02 批次 D236 · 事件循环滞后观测（暗区收口）（已完成，见 CHANGELOG）

**动机**：《卡死风险报告》§四.3——全仓零 perf_hooks，大 body 同步长条拖慢 REST/SSE 时
无日志无指标。本批补观测点：`core/eventLoopWatch.js` + `/api/health` 的 `eventLoop` 字段。

**交付**：monitorEventLoopDelay 周期采样 + 超阈值节流告警（首次超阈值立即告警——
真值表抓出首版会吞掉启动后 30s 内的首次卡顿）+ 优雅关闭接线。
真值表 / 受控滞后诱导（确定性驱动）/ 启停幂等 7/7；实跑冒烟测到启动期 32ms 滞后。

---

## 2026-11-02 批次 D243 · 失败取证补齐断言消息（已完成，见 CHANGELOG）

**动机**：D242 收口时 facts 首轮红、复跑绿，但 D225 取证只打 `not ok` 行（只有用例名）⇒
拿不到 `maxGap`/`elapsed`/`reqs` 就无法定因，只能盲调阈值。

**交付**：`scripts/lib/failureDetail.mjs`（`extractFailureDetails`：把 not ok 行与随后的
`error:` 行配对取出）+ facts-sync 接入（`↳` 前缀）+ 守卫 `failureDetail.guard.test.js`
（6 用例，命名带 guard ⇒ 进 wiring 段）。

**边界**：只取证不改判定；取不到就返回空串。守卫钉「error 离 not ok 超 20 行窗口 ⇒ 不串取」。

**验证**：6/6；注入窗口 20→30 → §D 红。

**CI #380 复验**：macos ✅、windows ✅（上轮被 fail-fast 连带 cancelled）、test-server ✅、
lint/audit/frontend/docker/release-smoke/sidecar-build/e2e-self-contained ✅。

---

## 2026-11-02 批次 D242 · CI 首跑红的修复（已完成，见 CHANGELOG）

**背景**：D241 推送后 CI #379 —— 14 个 job 里 12 绿，红的是 `test-matrix (macos-latest)`
的 Server tests；windows 因 fail-fast cancelled。这是 D230–D241 十二个批次**第一次走 CI**。

**证据**：`extractor.timeDrift.test.js:513` 失败，报「30000ms 内没跑完（已发请求 **4 个**）」。
正常要 ~50 个请求、每个 60~90ms ⇒ 7.5s/请求 = 慢了 100 倍 ⇒ **进程被冻结**，不是提取失控
（失控时请求数会暴涨，D64 实测 47→142+）。

**修法**：该用例原先无归因，改为 3 抽 + `reqs ≤ 20 ⇒ 环境冻结重抽`、`reqs > 20 ⇒ 原样上抛`、
3 抽全冻结 ⇒ `assert.fail`（不假绿）。

**验证**：本地注入 `failAfterMs: 100000` 制造确定性冻结 → 3 次「环境冻结归因，重抽」+
`assert.fail`；还原后 13/13。

---

## 2026-11-02 批次 D241 · 服务端测试并发标定 + `test:fast`（已完成，见 CHANGELOG）

**动机**：4005 用例在 20 逻辑核机器上只跑并发 3，欠并行。

**标定**（同条件四轮，均 4005/3998/0 fail/7 skip）：c3 **222.0s** → c6 136.1s → **c8 115.7s** →
c10 108.0s。取 8 落地（c8→c10 只差 7s，边际递减）。

**交付**：`server/package.json` 加 `test:fast`（并发 8）+ CONTRIBUTING 写明边界。
**不改默认 `npm test`**：CI 是 2 vCPU（并发 8 超配），且 D215 有 57 文件并发 `cancelled` 前科；
收口结论仍以并发 3 为准。

**⚠️ 边界**：稳定性只验证单轮。快档若遇 `cancelled`/端口冲突按「降一档」处理，不上调重试。

---

## 2026-11-02 批次 D240 · 测试 flaky 归因判据 + 真值表（已完成，见 CHANGELOG）

**动机**：同一份代码 TAP 轮 0 fail / junit 轮 1 fail —— `extractor.timeDrift.test.js`「修复①」
产出 `5/7.40`，而该抽 `maxGap=52ms` 低于 `STALL_MS=150` ⇒ 被误判成跟踪器失效。

**根因**：`maxGap` 只测事件循环**被堵**；CPU 被抢占时心跳照常、await 调度延迟被拉长，
余量照样被吃掉 —— 判据有盲区。

**修法**：判据抽成纯函数 `classifyDraw()`，加第二条证据 `elapsed > 20s 且 reqs ≤ 100`；
请求数上界保证「真失效（请求发散 47→142+）」不会走归因。两处重复归因循环合并为 helper。

**验证**：真值表 7 断言点（含「慢+请求数发散必须 bug」）+ 缺陷注入 2 处各红 + 该文件 13/13。

**⚠️ 诚实边界**：flaky 未复现（4/5 核负载各跑全量均绿、归因 0 次触发），
本批是「根因推断 + 真值表 + 注入」三重验证，不是「复现后修复」。

**同批测量**：全量 237s，其中 timeDrift 单文件 74.5s（31%，真实延迟模拟不可压）；
本机 20 核但并发 3（提高有端口竞争前科，留待独立标定）。

---

## 2026-11-02 批次 D234 · 「已作废口径」复述检测 + 收口 39→41（已完成，见 CHANGELOG）

**动机**：原计划做 CI 靶场化，先修 Docker —— `com.docker.service` Stopped 且无管理员权限、
`wsl.exe` 被沙箱黑名单拦截、日志显示 Linux VM 7h44m 未启动 ⇒ **Docker 本会话不可修**，
转为文档口径对账。

**查出腐烂 13 天**：`e2e/benchmark-lab/README.md` 仍写「参考靶场、不接门禁、真值 4/12」，
`e2e/README.md` 有两处重复过期行；实际 `acceptance.mjs:714` 早接了 benchmark（43/43 + 0/24），
`referenceOnly` 名单里从未有它。D115 已推翻、D130 只修主 README、10-22 的会话记录**记了没修**。

**交付**：两份 README + 台账 `claim`/`caveat` 修正（保留 4/12 作废快照）；
新增门禁 `scripts/stale-claim-check.mjs`（带 scope，避免误伤 dvga 的正确答案），
收口 **39 → 41 项**。自证抓出两个真问题：`main()` 忘传 filePath 导致**恒绿**、scope 过宽误伤 dvga。

**验证**：`--selftest` 漏报 5/5 抓、误报 7/7 放过；注入过期行精确报 1 处、还原即绿；`gate:close` 41/41。

**待用户**：安全中心移除 `wsl.exe` 黑名单 + 管理员启动 Docker Desktop，CI 靶场化才能继续。

---

## 2026-11-02 批次 D233 · 待复核 claim 对账 + P2-2 核查（已完成，见 CHANGELOG）

**动机**：§3.5 第 5 条「每批至少复核 1 条」—— D230–D232 三批都在做优化，一条没复核。

**复核**：`waf-fingerprint-coverage`（唯一 unverified）。**抓出口径错误**：evidence 写
「62 条 matcher」，实测是 **62 家厂商 / 156 条 matcher**（旧表述把厂商数当 matcher 数）。
对拍判据 20/20 绿；真机样本仍仅 ModSecurity 1 例，本机 Docker 返回 500 无法新增 ⇒ 维持 unverified。

**P2-2 核查结论：不做**。三处有风险的入口（`useServerHistory` / `loadReport` / `reconcile`）
**正确性问题都已防住**（`alive` 守卫 / `latestReportRequestId` / `reconciling` 闸 + scanId 二次校验），
剩下只是请求不取消的带宽浪费；统一注入 `AbortSignal` 要动 41 个调用点，收益不抵改动面。

---

## 2026-11-02 批次 D232 · ReDoS 审计 + 收口 37→39 项（已完成，见 CHANGELOG）

**动机**：P2-4。检测器正则跑在**目标可控**的响应体上，灾难性回溯 = 扫描器被目标拖死的 DoS 面。

**交付**：`scripts/redos-audit.mjs`（espree 静态打分排序 + worker 限时动态探测 + `--selftest`），
接入 `gate:close` 37→39 项、ci.yml/ci-local 三向接线、`docs/ReDoS-审计-2026-11-02.md`。

**结果**：446 文件 / **1047 条正则** / 静态候选 12 条 / 动态全部 **<1ms** / 0 条灾难性回溯。

**诚实边界**：动态只覆盖 3 种通用病态串，不等于「任意输入安全」；需特定前缀的靠人工复核；
`--param-exclude` 用户正则不在此列（作用于参数名非响应体）。

**同批结项 P1**：P1-2（`statSync` 6.7µs/次）、P1-5（24MB join 43ms 一次性）、
P1-1 剩余（无真实数据）—— 全部判为理论风险，不做。**P1 至此清零**。

---

## 2026-11-02 批次 D231 · 台账列表尾部块读（已完成，见 CHANGELOG）

**动机**：P1-1 治理路径同步全量 IO。实测真实台账索引 5.8MB / 15605 行，`GET /api/scans`
每次都全量 `readFileSync` + 15605 次 `JSON.parse` 才 `slice(-limit)` ⇒ 同步阻塞 30~40ms。

**交付**：`scanLedger.listScans` 尾部块读（1MB 起、4× 扩容、最坏退化全量），
UTF-8 截断首行丢弃，`limit<=0` 旧语义原样保留。实测 30~40ms → **1.7ms**。

**顺带降级**：P1-3（报告深拷贝）/ P1-4（终态 SSE 全量报告）经真实体量核对
（P50=9KB / P99=32KB / 最大 82KB）判为理论风险，本批不做 —— 改 SSE 协议要动前端与断线对账。

**验证**：守卫 14 用例（oracle 等价，含扩容/UTF-8 边界/limit=0）；缺陷注入 4 处，
其中 `TAIL_GROW=1` 抓出**初版扩容无终止条件会死循环**，已补退化分支并留为回归证据。

---

## 2026-11-02 批次 D230 · P0-1 攻坚：三条候选修法实测淘汰两条，落等价短路（已完成，见 CHANGELOG）

**动机**：P0-1（检测签名无长度闸）是交付后唯一留存 P0。报告建议「截断 512KB + 边界回读」，
本批先量再改，把该建议与另两条候选一起实测淘汰 —— 截断改判定语义（D225 静默假阴性同形）、
分块早停无收益（命中末尾反慢 1.31×）、字面量预筛负收益（142ms vs 35ms）。

**交付**：`engine/echoStrip.js` 两处逐码元等价短路 —— `stripLongestPrefix` 最短前缀早退
（10MB 20.5→0.5ms）、`normalizeEcho` 的 `&` / `%XX`+`+` 判据短路（29.0→3.9ms）；
整链 `stripEchoedPayload` 在 JSON 响应上 38.0→5.5ms（6.9×）。变体 indexOf 预判因实测无收益已回退。

**验证**：新守卫 `echoStrip.shortCircuit.guard.test.js`（oracle 等价 8322 组 0 差异 +
判据真值表 + 截断回显逐档）；缺陷注入 2 处各红 5/10、7/10；echoStrip 45/45；全量单测 0 fail。

**遗留**：`ERROR_SIG` 全量 match 的 35ms/10MB 判定为「不漏检的必要代价」，P0-1 据此降级关闭。

---

## 2026-11-01 批次 D229 · 交付闸收口：P0-3 卡顿修复 + ai-gateway 断言去模型依赖（已完成，见 CHANGELOG）

**动机**：交付前全量验收首轮 2 FAIL（fetchUsing 时序 flake 有案单跑复绿；ai-gateway 脱敏断言
查了模型非确定回显）；《卡死风险报告》P0-3 应修、P0-2 需降级修正。

**交付**：P0-3 落地（buildHaystack 先截后拼，逐码元等价，10MB 实测 7.7×，新增 4 项行为钉）；
ai-gateway 断言改为头部策略行（确定性）+ 超时余量；P0-2 降级修正（加载时一次性，非请求路径）。

**验证**：waf.blockSignature 23/23；ai-gateway 单跑通过；干净档全量验收 27/27 PASS；gate:close 37/37。

---

## 2026-11-01 批次 D228 · AI 报告网关端到端验收 + 本地网关 runbook + CI 靶场硬要求扩展（已完成，见 CHANGELOG）

**动机**：同日测试审计列出四缺口：① CI 靶场硬要求只覆盖 juice；② AI_REPORT 流水线只有
stub 单测，「本地网关 × 真报告」全链路无验收；③ 本地网关运维手册缺失；④ `--ai-report`
默认落点未进 .gitignore。

**交付**：① ci.yml VAmPI 双实例 docker 硬起 + `--require-labs=juice,vampi-vuln,vampi-safe`
（多值判据 D148 已有；CI 段首跑盯红；dvwa/benchmark 的 CI 化遗留，镜像/构建链不盲猜）；
② 新验收套件 `ai-gateway`（26→27）：真实 HTTP 网关跑完 ReportAI 全流水线，断言链路事实
（实调回声/元数据头 4/4/脱敏/落盘/审阅 ✅），未就绪 `[SKIP]` exit 0 不假绿，不判文风质量；
③ docs/AI-网关-runbook.md（Ollama/自建两形态、模型分档、运维坑）；④ .gitignore 加 `ai-report/`，
README/AGENTS 套件数同步。

**验证**：`acceptance --only=ai-gateway` 本机 PASS（实调 qwen2.5:0.5b×3 链回声、元数据 4/4、
落盘 6883B）；SKIP 路径（死端口）exit 0；`--require-labs` 多值与未知 id 拒绝路径本地实跑验证。

---

## 2026-11-01 批次 D225 · 交付前全量验收抓出「假通过阴影」漏检回归 + CRS auto 档方言分档

**动机**：交付前带靶场全量验收（8 靶场在线）实测 **2 FAIL**：Juice Shop 外部裁判真值
2/2 → 1/2（search 漏检），CRS auto PL1 技术位 7 < 基线 8。10-25 本机同验收全绿
（7f5df26 物证）⇒ 中间必有回归。CI 自 D223 起四连红全是台账/数字口径过期
（lint 前置把 test-matrix 拦下，套件从未在 CI 执行）⇒ 本机是唯一能跑这两个套件的环境，
回归无人守门——「跳过的套件不守门」再次应验。

**Juice 漏检：boundary pairDiff 的 OR 兜底「假通过」阴影（已修，c745c48）**

- 二分（7f5df26 绿 → HEAD 红，23 提交）钉在归并提交 3ade12e（66 批 squash，无法再细分）
  ⇒ 转逐请求取证：手动探针证明漏洞活着（`OR 1=1` 全表 / UNION 错配 SQLITE_ERROR 页），
  引擎 171 探针 0 命中 ⇒ 引擎侧。
- 机制两段：① 单探针阶段全落空——[PAIR-FIX] 同源，基线剥 `orig`、候选剥完整 payload，
  注入值兼作 legit 内容时（`apple_juice.jpg`）削量不对称（同一份 1617B 响应基线侧削 75B、
  候选侧 0B）⇒ 完美复现基线的 `%'))` 判「不相似」；② 兜底 pairDiff 里 D210 的 OR 兜底 +
  早退让低保真前缀 `'))` 假通过（OR 1=1 全表 34245B vs OR 1=2 空集 30B），
  正确前缀所在第二波没跑 ⇒ boundary=`'))` ⇒ 全通道静默。
- 修法：`_boundaryPairDiff` 差分命中后加**基线锚定分级**（真/假侧以 orig 口径剥离后
  ≈ 基线者立即胜出，仅差分者记兜底）。D210 ghost-user 场景锚定即中零额外请求；
  PAIR-FIX 回显场景走兜底与修复前一致。内层抽 `_boundaryPairProbe` 过复杂度门禁。
- 验证：boundary/boolean 7 文件 65/65（新增 2 用例钉死阴影与兜底语义）；
  Juice Shop 真机外部裁判恢复 **2/2**（复检 1/1、安全端点 0 误报）。

**CRS auto 7-vs-8：不是代码回归，是基线漏重校准 + 方言差（已按推翻协议处置）**

- 锚点在同一 MariaDB 上复跑 = 8 ⇒ squash 窗口内有变化；再取证：锚点的 num error 位
  命中 payload 是 **`1' AND GTID_SUBTRACT(...)`** —— 恰是 D211 定义的引号结构假阳
  （引号即刻语法错，函数从未执行）。D211 归因对照在 HEAD 上**正确拒绝**它（errdbg 物证：
  同款 payload attributed=false）⇒ HEAD 的 7 是**去假阳后的诚实数字**。
- MySQL 8 上 `GTID_SUBTRACT((SELECT version()),1)` 产生真实报错 ⇒ CI（mysql:8.0）
  post-D211 仍 ≥8（D222 实测）⇒ CI 权威数字不变。MariaDB 无 GTID_SUBTRACT
  （`FUNCTION does not exist` 不匹配 ERROR_SIG）、可检出的 extractvalue XPATH 错误
  被 CRS 拦在库外 ⇒ MariaDB 诚实 7 档（num/str/like/blind 的 boolean +
  str/like/orderby 的 error）。
- D222a 重校准只动了人工档（8→5），auto 档漏了——**auto=8（2026-09-19）是假阳膨胀数字**，
  本次推翻并按方言分档：`bits["1"].auto=8`（MySQL 8，CI 权威）+ `bits["1"].autoMariaDB=7`
  （物证入基线 JSON）；acceptance 断言按 waf-auto-check 打印的「数据库方言=」行选档，
  方言行/基线键缺失按更严的 auto 判（缺基线不当通过）。
- 验证：`acceptance --only=waf-auto` PASS（技术位=7 基线=≥7（mariadb） 安全误报=0）。

**交付链连带（本批次一并收口）**

- D223 起的四次 CI 红（lint：台账过期 / 数字口径）根因 = facts 重采后未重新生成
  台账与 README 对齐数字——本批次已修（bc660e4），并把「验收产物随手提交」纳入纪律。
- 本机无 Rust 工具链 ⇒ 桌面壳/便携包无法本地产出；发版链已由 D222 闭合
  （tag 推送 → CI desktop-package → release），本机不再需要 Rust。

**遗留**：本机 MariaDB 与 CI MySQL 8 的方言差今后会持续出现在「真库类」套件上，
凡新增此类套件，基线必须带方言标注（本批 waf-auto 是第一个）。

---

## 2026-10-31 批次 D224 · 测试基建的两类偶发红（D223 收口时的 `bad port` 追根）

**动机**：D223 收口跑 `wiring` 时红过一次：`[cause]: Error: bad port`
（`exploitRoutes.guards.test.js:67` 的 fetch），重跑即绿。偶发红比稳定红更伤 ——
它把「门禁绿」变成运气，而本仓的整套可信度就架在「门禁 + 台账」上。

**缺陷一：undici blocked-port（Windows-only，~0.025%/次 bind）**

| 项 | 实测 |
|---|---|
| 触发形态 | `listen(0)` 让内核挑端口 → 挑中 undici 的 blocked-port → fetch 报 `bad port` |
| 清单 | 78 项，全部 ≤ 10080（本机逐端口行为实测，不抄文档） |
| 为何 CI 从不红 | 临时端口区间 Linux 32768+ / macOS 49152+ ⇒ 不可能命中；**Windows 从 1024 起** ⇒ 可能命中 |
| 命中率 | 随机 bind 2 万次命中 5 次（2049/3659/4045/5060/5061） |
| 迁移面 | 20 个「既 listen(0) 又 fetch()」的文件 |

修法：`server/tests/support/listenSafe.js`（`listenSafe` / `listenAppSafe` / `bindServerSafe`）。
`bindServerSafe` 走「同一 Server close 后再 listen」——handler 不用重建，所以 20 个文件的
diff 都只有 1–2 行，下游 `server.address().port` 与 `server.close()` 一行没改。

**缺陷二：`auth.jsonl` 认领竞态（既有缺陷，非本批引入）**

- `auth.jsonl` 全进程共享单文件 + `node --test` 多文件并发 ⇒「读最后一行 == 我刚写的」不成立。
- **HEAD 上已复现**：同组合 10 轮失败 1 轮；修复后 12 轮 0 失败。
- 修法：`recordAuthEvent` 回传 `eventId`；新增 `findAuthEvents({eventId,…})`；两处断言改按 id 取回。

**验证**：23 文件 × 12 轮 0 失败；`listenSafe.test` 4/4；`authAudit.concurrent.test` 4/4
（含「旧写法必须取错」的自证）；两个新文件确认被默认测试发现收录。

---

## 2026-10-31 批次 D223 · 收口清单 ↔ CI 接线（8 个门禁「有入口、从不执行」）+ 台账收口

**动机**：`npm run gate:close` 在 HEAD 上红着，卡在 `quality-ledger`：`docs/质量台账.md` 的
数据快照停在 10-30T20:55，而 `docs/_facts.json` 已被 D221 重采到 10-31T11:45（服务端用例
3954→3955、覆盖率 90.8/79.26/83.98 → 90.83/79.25/84.01 三处全变）。台账是本仓对外宣称
「可核查」的那一页，它静默过期 = 门面数字与真源不一致。

**根因不是判据不灵，是判据从没在 CI 里跑过**。按 `scripts/lib/gate-list.mjs` 的 37 项逐条
核对 ci.yml 与 `scripts/ci-local.mjs`（含 `npm run <alias>` 展开），实测**8 个门禁脚本两侧
都没有执行**：

| 门禁 | 脚本 | ci.yml | ci-local |
|---|---|:--:|:--:|
| agent-manifest (+selftest) | `agent-manifest-check.mjs` | ✗ | ✗ |
| **quality-ledger (+selftest)** | `quality-ledger.mjs` | ✗ | ✗ |
| recipes (+selftest) | `recipe-pack.mjs` | ✗ | ✗ |
| changelog-index (+selftest) | `changelog-index.mjs` | ✗ | ✗ |
| pack-check (+selftest) | `pack-check.mjs` | ✗ | ✗ |
| portable-build:selftest | `build-portable.mjs` | ✗ | ✗ |
| portable-smoke:selftest | `portable-smoke.mjs` | ✗ | ✗ |
| labs:selftest | `labs.mjs` | ✗ | ✗ |

它们只在 `npm run gate:close` 里跑，而那是**手工**动作 —— 没人跑它时这些判据等于不存在。
「有入口、从不执行」是本仓登记过多轮的同一形态（e2e 靶场 D2 / greenguard D145 /
变异门禁 D94），这次的代价是**对外质量台账静默过期**。

**交付**：
- 13 条步骤接进 ci.yml 的 lint job + 15 条接进 ci-local 的 GATES（表驱动写法，
  避免 15 条同构对象字面量把 duplication 基线从 3272 顶到 3286 —— 基线只减不增）；
- 顺手补 ci-local 缺的 `readme:selftest`（此前只在 CI 有，同族缺口）；
- `server/tests/gateListWiring.guard.test.js`：三向判据（覆盖 / 不空转 / 自证）。
  ① 清单每项脚本必须在 ci.yml **与** ci-local 各被执行（注释里的脚本名不算、npm 别名要展开）；
  ② 两处引用到的 scripts/*.mjs 必须真实存在；③ 自证判据能红：删掉一行接线必须被抓出来、
  注释不得被当成接线、别名必须被展开。**变异已实测**：删掉 ci.yml 里 quality-ledger 两行 ⇒
  守卫红 2 项并精确点名。
- `docs/质量台账.md` 重新生成（wiring 文件数 70→71、服务端用例 3955）。

**踩到的连带（守卫发现真问题，不是误报）**：把 pack-check / build-portable / portable-smoke /
labs 接进 ci.yml 后，`ciWindowsOnly.guard.test.js` 立刻红 —— 它们此前**从不在 CI 执行**，
所以从未进入「ci.yml 会跑的本仓脚本」扫描面。23 处 `C:\Windows` / `D:/tools/...` / `.exe`
字面量被点名。逐条核过平台路径 + 用**把 `process.platform` 打成 `'linux'`** 的包装脚本实跑
三个 selftest（labs 11+4 条、build-portable 14 条、portable-smoke 7 条，全部 exit 0）后
按其规定姿势（`regKey()` 生成锚点，不手抄）登记进 KNOWN_SAFE 并写清理由。

**验证**：`gate:close --quick` 由 19/35 推进到 34/35（仅 lint/typecheck 属 --quick 跳过项）；
`wiring` 435 用例、`duplication` 3268（基线 3272）。

---


CI 自 D169 起全红（run #323–332），`desktop-package`/`release` 连锁 skip——这就是
v1.1.0/v1.1.1 两个 Release「0 资产」的机制。本批逐 job 取证（lint/acceptance/e2e 的
CI 日志经 API 拉取 + 本地 bisect）：

1. **lint（CI-only）**：`dbDrivers.js` 静态 `await import('ibm_db')` 在干净 checkout 上
   TS2307——作者本机装过 ibm_db（D189 实测遗留）才一直绿。改变量间接 import，
   运行期 catch 兜底不变（directMode 13/13）。
2. **signed-api-lab A2**（bisect 钉在 357f367/D211）：丢的「检出」是引号 payload 打在
   **数值上下文**上的 `unrecognized token`——extractvalue 在 SQLite 不存在、payload 函数
   从未执行，正是 D211 定义的引号假绿，归因拒绝**是对的**；但 endpoint 本身可注入，
   加密通道让引擎看不到明文上下文 ⇒ 数值模板发不进去 ⇒ 静默假阴。沿用 D211
   「升级靶点形态」先例：`/api/enc` 改字符串上下文，payload 真正执行到 extractvalue ⇒
   `no such function`（payload 特异），无害变体合法不报错 ⇒ 归因放行。A2 恢复检出 3 条。
3. **real-world-lab**（同钉 D211，A/B：D211^ 全绿 / D211 崩溃）：两处叠加缺陷——
   ① `/panel`、`/admin/panel` 的参数化读 await 裸奔，目标库报 stack_depth 后 reject
   逃逸成 unhandledRejection 杀进程；② PGlite 的 stack_depth 是**粘性**的（探针实测：
   第一条失败的就是无害参数化 INSERT，且此前无任何深查询经 db.query 报错；归因探针
   开 ⇒ wedge、关 ⇒ 全绿，三次复现），真实 PG 按语句恢复不会 brick。修法：裸 await
   收进 try/catch（坏库降级 500）+ db 门面在 stack_depth 时复位实例重试（模拟真实 PG
   语义，提高靶场保真度）。归因探针开启下 12 场景全 PASS。

**遗留（均已立案，待专项取证，不盲改）**：

| 项 | 现有证据 | 下一步 |
|---|---|---|
| **api-range scope 竞态漏请求** | 全量 run-all 第二轮：`越界扫描不得向靶站发出任何请求，实得 1 个 {"/wafnum":1}`（首轮 49/49 全过，随机复现）。**这是授权边界类** | 复跑抓现场 → 查扫描级 scope 登记/回收与首个请求的时序窗（scopeGuard D91 体系），独立批次修 |
| **battery paren 形态漏报** | 两轮 missByShape 全落 paren（11/12 → 10/12，随机种子 441065871 等）；疑似 D211 归因对 `)` 闭合族的误杀（D212 说覆盖元组族，需对 paren 逐例验证） | 固定种子复现 → 抓 paren 命中 payload 与变体的响应对 → 判「归因误杀」还是「用例真值不可观测」 |
| **waf-lab configA 零检出** | **[D221 已定案]** bisect 钉在 D212；D207 物证证明旧 configA 1/1 = 引号结构假阳（GTID_SUBSET 从未执行）；modsecurity_crs 档拦 union/同义式/extractvalue 族/information_schema ⇒ A=0 是诚实结果。前置重校准为 tamper 侧 ≥1（A3 回归守护由专项 e2e 承担）；compare-real 实跑 EXIT=0「tamper 确已绕过 WAF ✅」 | 已关闭；残留风险（A3 代理守护弱化）见 CHANGELOG D221 |
| redteam-lab 本机启动失败 | env.mjs 起 D:/mysql 于 3306 等待超时（与 run-all 沙箱争用嫌疑）；CI 侧该靶场不跑 | 本机环境问题，CI 无影响；需要时把 env.mjs 端口可配 |
| **[D223 暂缓] dotenv 18 / nanoid 6** | 落地实测 2 用例红（extractor.timeDrift 慢漂移提取 30s 超时 / liveCookies 文件新鲜度通道）——回退到 16.6.1/5.1.16 后 19/19 恢复，因果坐实 | 与大 5 个 major（React19/MUI9/TS7/Vite8/Express5）同批逐例取证 |
| **[D222 已定案] CI waf-real 人工挂链 A/B 5/8** | 无需 Docker——套件用进程内 crs-engine.js + 沙箱 MySQL，本地完美复现 5/5。bisect+D210 物证：丢失的 3 个 error 档全是引号结构假阳（GTID_SUBTRACT/JSON_KEYS 从未执行，evidence 全是泛化 "SQL syntax"，对照串同签名被 D211/D212 正确拒绝）——与 compare-real/configA/battery paren 同源的第四实例。PL1 基线重校准 8→5（诚实档：boolean×4 + orderby error 过归因对照），详见 CHANGELOG D222 | 已关闭；CI 下轮全绿验证 |
| **[D222] CI Windows runner 的 artifactDrift（CRLF 类）** | 同 run：test-matrix(windows) 挂「产物即判据」——GitHub Windows runner 默认 core.autocrlf=true ⇒ checkout 物化 CRLF ⇒ 字节级比对必炸（与本机同源，本机已改 false） | workflow 的 Windows 测试 job 在 checkout 后加 `git config core.autocrlf false && git rm -q --cached -r . && git reset -q --hard`（或等效 renormalize 步骤） |
| 加密通道上下文盲区 | 密文叶子只能按密文形态选模板（A2 在字符串化之前无法布尔检出） | 能力项：request-script 解密钩子回传明文基线供上下文探测，另立批次 |
| PGlite 粘性 wedge 的 wasm 机理 | 复位包装已吸收后果；内部机理（疑似 longjmp 后栈基线漂移）未证 | 有 PGlite 内部证据时再挖，不阻塞 |

---

## 2026-10-31 批次 D211 · error 判据区分「谁引起的报错」（已完成，见 CHANGELOG）

已交付：`buildHarmlessQuoteVariant()` + `ErrorDetector._quoteAttributed()`
——命中后补发「无害引号变体」（引号前缀 + 注释后缀、去掉注入载荷），两者引发**同一条**签名才拒绝。
约束：只在**已命中**后补发 ⇒ 未命中点零开销；单/双引号都覆盖（只认单引号会让双引号闭合模板绕过）。

验证（真 PG 靶场，非 mock）：新裁判点 `/profile?name=1` 三连 A/B ——
修复前 `error@de9d0cb9`×3（假阳）→ 修复后 `-`×3（0 命中）；3 个真漏洞点全命中、2 个安全点全 0。
单测 10 例；缺陷注入复验通过（禁用对照 ⇒ ① 转红，②③ 仍绿）。

**遗留（按优先级）**：

| 项 | 说明 | 建议批次 |
|---|---|---|
| **其它 DBMS 的裸 OR 模板** | 12 个库的 `boolean[6]/[7]` 仍是裸 OR（MSSQL/Oracle/DM8/ClickHouse/DB2/Sybase/Firebird/Informix/H2/Access/HSQLDB/MonetDB）；已带注释后缀的是 MySQL/MariaDB/TiDB/Derby 与 **[D214] PostgreSQL/SQLite**（真 PG/SQLite 靶场复现后同源修复，PG 另删掉扩容区两条逐字节重复）。理论缺陷同 MySQL（多条件目标上裸 OR 恒假），但**无目标证据** ⟹ 不改。所需证据见 CHANGELOG D213 ③ | 拿到目标证据时 |
| **error 判据升级到 sqlmap 口径** | 现判据仍是「响应里有没有 SQL 错误签名」；sqlmap 的 error-based 要求**报错中回显取数结果**（payload 内 `<result>` 占位符匹配）。**尚未做**，属较大改动，需先有「不升级就误报」的目标证据 | 有证据时 |
| 外部真站 btnSubmit 漂移 | testfire 三连仍有 1/3 偶发 boolean 命中；手工 curl 证明该参数三种 payload 响应恒为 8360 字节、完全无差异 ⇒ 归因于外部网络/目标侧（平均延迟 64–110 秒、大量超时重试），**非判据缺陷** | 网络恢复后专项 |

**已证伪 / 已兑现（本批关闭，勿再重复投入）**：

| 项 | 结论 |
|---|---|
| boundary 候选丢弃逻辑 | **前提不成立**。hook `probeBoundary` 实测：`/s?q=1`（LIKE）⇒ `"'"`、数值点 ⇒ `""`，均正确。原 TODO 描述的现象源于目标侧无差异 |
| error 通道跨轮复核 | **已由 D211/D212 覆盖**。归因对照即其复核；D212 后 testfire 三连 error 命中归零 |
| SecondOrder / InlineQuery 同源风险 | **已有等效判据**。`SecondOrderDetector` 路径 B 用「报错指纹变化 + 阴性对照恢复基线」，与 D211 归因同源，无需推广 |

---

## 2026-10-30 批次 D210 · 闭合前缀探测诊断（已完成，含一处回滚，见 CHANGELOG）

已交付：`_boundaryPairDiff` 的 OR 兜底（AND 优先/命中即早退，空基线目标才多一组请求）+
`boundary.orPairDiff.test.js` 3 例（含一条**缺陷钉**：AND 能区分的目标当前仍回退空串）。
回滚：offBaseline 候选差分（能探出 `'` 但把 error 假阳放大到 4/4/2）。

**遗留（按优先级）**：

| 项 | 说明 | 建议批次 |
|---|---|---|
| **error 判据不区分「谁引起的错误」** | 只要响应含 SQL 错误签名就判命中 ⇒「参数本身带引号就报错」的目标被判成注入。实测 `btnSubmit=Login' AND extractvalue(…)-- -` 返回 8360 正常页、零语法错误，扫描器却报 `error`。修法：同参数的无害引号变体（`'`、`'-- -`）与 payload 变体成对发，只有 **payload 特异引起**错误才算命中 | **D211（优先）** |
| boundary 候选丢弃逻辑 | `_boundaryCandidateProbes` 只收「相似于基线」的候选，真正闭合的 `'` 因 `AND 1=1` 改变页面被丢弃 ⇒ 修复方案（offBaseline 差分）已验证可行，等 D211 完成后再启用 | D211 之后 |
| 目标抖动仍在 | 回滚后真机 1/2/2（run1 漏 uid/passw）。D206 的跨轮复核只覆盖 boolean，error 没有复核，error 假阳会挤占时间片 | 与 D211 同批评估 |

---

## 2026-10-30 批次 D209 · OR 布尔模板补注释后缀（已完成，见 CHANGELOG）

`uid` 漏报已闭合：真机三连从 1/1/1 → **2/2/2**（`uid` + `passw` 都稳定）。
根因是 MySQL（dbms 未识别时的回退模板集）与 Derby 的 boolean `[6]/[7]` 是**裸 OR**
（`{ORIG}' OR '1'='1`），被后续 `AND passw=…` 续接后因 AND 优先级恒假 ⇒ 空基线兜底对静默失效。
已补 `-- -`，并删掉 MySQL 数组末尾两条从未被投放的重复副本（主库 1769 → 1763）。

**遗留**：

| 项 | 说明 |
|---|---|
| 其余库的裸 OR 模板 | PG / Oracle / MSSQL / SQLite / H2 / Access 等的 `[6]/[7]` 同样缺注释后缀，但各自 SQL 上下文不同（是否允许 `-- -`、查询里是否本来就没有后续 AND），**须逐个靶场验证后再改**，不盲改 |
| `_boundaryPairs` 的 OR 对未被真机验证过 | 该函数只在 `point.boundary` 非空时生效；testfire 的 boundary 是空串，所以这条路径**至今没有真机证据**，只有单测覆盖。下次在「闭合前缀可探测」的靶场（如 DVWA）上补一次 |
| `point.boundary` 为空的上游原因 | testfire 上闭合探测全落空（`'`/`")` 等候选都没命中），但手工 `testuser'` 明显改变 SQL 行为——疑似闭合探测的判据过严。未查，记待办 |

---

## 2026-10-30 批次 D207 · UNION 错误页甄别（已完成，见 CHANGELOG）

已交付：`_probeBody` 增加内容级甄别（响应体命中 `SQL_ERROR_SIG` ⇒ `echoed=false`），
修掉「Derby/JSP 把 SQL 报错渲染成 200 普通页 → 错误页里的 `SQLISCANNER40` 被当成回显列」的假 union。
`injection.echoCols.test.js` 8/8（含反向对照防过度收紧），缺陷注入复验 1 红。真机三连 union 假命中消失。

---

## 2026-10-30 批次 D206 · 布尔命中跨轮复核（已完成，见 CHANGELOG）

已交付：`_recheckPair`（命中后跨轮一致性）+ `_pairHasMeaningfulDiff`（主轮/复核轮同口径）
+ `booleanBlind.recheck.test.js` 5/5（缺陷注入复验 3 红）。
**效果**：同一目标连跑三次 5/2/1 条 → **2/2/2**（`passw` 3/3 稳定）。
**推翻**：D205 说「`btnSubmit` 疑误报」作废 —— 它以 `error` 技术命中、payload 单个引号就能
打断 SQL，说明该参数真被拼进 SQL；boolean 不稳是会话漂移，不是不存在注入。

**遗留（按优先级）**：

| 项 | 说明 | 建议批次 |
|---|---|---|
| **union / error 无复核** | 仍是抖动源：`uid` 的 union 三次只出现一次；run1「回显列 40（列数 41）」有**反射嫌疑**（payload 里的 `SQLISCANNER40` 可能只是被页面原样回显，不是 UNION 执行结果）。需查 union 的反射甄别并按同一模式加复核 | D207 |
| **有状态接口的会话漂移** | `testuser/testpass` 是可登录凭据，扫描期登录成功会改变后续所有响应。本轮只做到「不稳就不报」，根治要扫描期会话隔离（每轮重建/清 cookie） | D208（需设计） |
| 报告缺完整可执行请求 | writer 未按模板输出 `Host/Content-Type/body`，只有 payload + 路径 + 判据。属 prompt 工程 | D207 |
| **Derby 报错型不稳** | `testuser'` 直接回显 `Syntax error: Encountered ")"`，但三次只有一次判成 `error`（另两次靠 boolean 捞回）。签名模板 `payloads/index.js:391` 已有 Derby 模式 → 属命中不稳，与 union 同批处理 | D207 |
| `one-click-scan.mjs` 未接 `--ai-report` | 它有自己的参数表，不复用 `parseArgs`；已在 user-guide 标注边界，是否接需决定 | 待定 |

---

## 2026-10-30 批次 D205 · AI 报告 CLI 入口 + 判据透传（已完成，见 CHANGELOG）

已交付：`--ai-report [dir]`、开扫前预检、`summarizeTrace` 判据透传、`AI_REPORT_MASK`、
空响应守卫（含 `max_tokens: 4096` 在 reasoning 模型上必爆的修复）。
遗留项已并入上面的 D206/D207，本段仅留档。

---

## 2026-10-30 批次 D197 · sqlmap 对标底账 + 首批 CLI 面接线（全方面补齐的「刻度尺」）

**动机**：任务要求「对比 sqlmap 全方面补齐」。已有五轮对标全是散文（无分母、无逐项状态、
不防过期），两个方向的失真都实测到了：已闭环仍列（`--parse-errors`/`--hpp`/Digest·NTLM）与
「引擎已实现、CLI 无入口」被漏判成「未实现」（`--no-keep-alive`/`--drop-set-cookie`/
`--null-connection`/`--http2`）。先立机器可核对的底账，再按它接线。

**本批**：`scripts/sqlmap-parity.mjs`（生成 `docs/_sqlmap-parity.json` + `docs/sqlmap-对标底账.md`；
分母＝sqlmap 1.10.7 `-hh` 实测 222 项；六态分类；三条防过期判据；`--refresh` 报上游漂移）+
接线三项（`--no-keep-alive` / `--drop-set-cookie` / `--list-tampers`）+
`disableKeepAlive` 纳入受治出口清单（修「config 里有、opts 里没有」这类真缺陷）+
`server/tests/sqlmapParity.guard.test.js` 9/9。

**优先队列（**计划**，批次号落地时按本地 git log 顺延；缺口沿革：D197 立账 52 → D200 后 45 → D250 后 **43**（P1 **0** / P2 12 / P3 31），同名同义 107）**：

| 建议批次 | 主题 | 缺口项 |
|---|---|---|
| D198 | ✅ 已完成（D198 两项 + D250 收尾） | `--load-cookies`(P1) `--live-cookies`(P2) `--cleanup`(P1) `--purge`(P3) 均已落地 |
| D199 | 协议形态与宿主钩子 | `--chunked`(P2) `--skip-urlencode`(P2) `--retry-on`(P2) `--crawl-exclude`(P2) `--alert`(P2) `--skip-xmlencode` `--skip-waf`(P3) |
| D200 | ✅ 已完成（7 项 `--reg-*` 已接线，长尾只剩 `--dbms-cred` 并入 D204） | `--reg-*` ×7(P2) `--dbms-cred`(P3) |
| D201 | 传输形态收口（把「只做了一半」的三项做完：检测链路 h2 / HTTP1 回退 / HEAD 快速判定） | `--http2`(P2) `--null-connection`(P2) `--http1` `--unstable`(P3) |
| D202 | 强制面与编码（推断错了就没救的几项） | `--os`(P2) `--encoding`(P2) `--charset` `--fingerprint`（OS/Web 面） |
| D203 | 非 SQL 通道补齐 | `--ldap`(P2) `--xpath`(P2) |
| D204 | 长尾 P3（26 项，见底账 §二 D204） | `--proxy-file`/`--proxy-freq`/`--tor-type`/`-t`(P2)/`-v`/`--comments`/`--sql-file`/… |

**待推进（仍未关闭）**：
- 上游选项面会动：`--refresh` 每次跑都会报新增/删除；本批已见 sqlmap 1.10 新增的
  `--graphql`/`--ldap`/`--nosql`/`--xpath`/`--ssti`/`--live-cookies`/`--base64`/`--abort-on-empty`/
  `--union-values`/`--retry-on`/`--results-file`/`--repair`/`--skip-heuristics`/`--disable-hashing` 等 ——
  **底账的分母必须随之更新**（改 INVENTORY_TEXT 后跑 `--write`）。
- 底账不覆盖「同一旗标的语义深浅」：例如 `--technique` 我们支持 `BEUSTQ` 字母语法而 sqlmap 的
  偏门写法（`A`＝all）未对齐；这类差异要么补实现、要么写进对应 NOTES，不能默认「同名即同义」。
- 短名专用面只收了 13 个（`-d/-l/-m/-r/-g/-c/-o/-p/-s/-t/-v/-z/-hh`）；`-U/-D/-T/-C/-X/-A/-H/-f/-a/-b/-s` 等
  带值的短名靠长名归属（本仓均有长名），未单独计分母 —— 若要对齐 sqlmap 的**短名脚本可移植性**，
  需要另立一项：把本仓缺的短名别名逐一对齐（当前 `-f` 本仓是 `--format`，与 sqlmap `-f`＝fingerprint 冲突）。

---

## 2026-10-29 批次 D189 · DB2 直连驱动 + 审计方言（IBM Db2 v11.5.8.0 容器真机端到端）

**动机**：D187 后审计方言只剩 DB2 没有驱动句柄。检测侧 `DialectSqlBuilder` 早有 DB2 方言，
直连审计面补齐后两侧对齐。ibm_db 内置 IBM clidriver 数百 MB，**不进 server 依赖**
（防回退 D182 包体瘦身），按用户自备模式：未安装抛 `DIRECT_DRIVER_UNAVAILABLE`（6011），不静默回退。

**本批**：`Db2Driver`（`db2://user:pass@host:50000/db`，`DB2_PASSWORD` 兜底，回调式 API 归一化）+
`db2://` scheme 推断 + `DB2_CHECKS` 四项（version / current-user /
**instance-authority（high，SYSPROC 表函数）** / dbadm-holders（medium））+ `--help`/README/审计口径同步。

**证据（2026-10-29，容器 ibmcom/db2:latest = DB2 v11.5.8.0 @ VMware Ubuntu 24.04 VM）**：
- 属主 db2inst1：`summary={"total":4,"pass":3,"fail":1,"unknown":0}`，instance-authority 如实
  **fail(high)**（SYSADM 经组授予：`d_user='*'`、`d_group='Y'`）；
- 低权 db2fenc1：`{"total":4,"pass":4,"fail":0,"unknown":0}`，四项查询 PUBLIC 可读、无假 unknown；
- 实测校准两处「不猜」：实例级权限不在 `syscat.dbauth`（SQL0206N 现场实证），走
  `SYSPROC.AUTH_LIST_AUTHORITIES_FOR_AUTHID`；`d_user='*'` 不算持有；
- CLI 端到端真机证据：`-d "db2://..." --audit` ⇒ exit=2、`audit.ran=true dialect=db2`、
  `vulns=[error]`（error 通道真机命中，直连真库走完整检测链）；
- 单测 `auditChecks.db2.test.js` 6/6（真机输出作夹具）；关联套件 25/25 零回归。

### 待推进（仍未关闭）

- `auditChecks.db2.test.js` 最后一条「未装不静默回退」负例：装了 ibm_db 的本机会走真连接
  （clidriver 默认 ~30s 超时）才报错——判据本身两种环境都过，但耗时差异大；可改为
  stub `import('ibm_db')` 收敛耗时（需模块注入点，暂不为此扩面）。
- VM/docker 底座是本机手工搭的（VMware Ubuntu 24.04 + docker-ce + DaoCloud 加速）：
  CI 无 DB2/VMware，沿用 D186/D187 的「真机输出作夹具 + 本机真机证据」口径；
  若 CI 有实例可补 skip 型真机用例。

---

## 2026-10-28 批次 D188 · 验收可复现性（靶场供应物耐久 + VAmPI 自播种 + 离线判据）

**动机**：D187 提交后按要求补跑 `npm run acceptance`，连中三处与产品代码无关、但会让门禁
「红绿取决于本机环境」的缺陷：① VAmPI 进程在监听但 DB 空表（官方 app.py 只建空库，须调
`/createdb`）⇒ 外部裁判 2 号 FAIL，Node 24 undici 解析 500 断连还直接崩进程；②
`httpClient.protocol.test.js` 的 8 条 URL 改写/重定向判据走真实 SSRF 校验，离线 DNS 失败即 8 fail
（同一条 acceptance 两次 0 fail / 8 fail）；③ 靶场供应物默认在 `%TEMP%\verify-labs`，被清理/AV
清空时三裁判静默 SKIP（工作树里上一批未提交的迁移即为此）。

**本批**：
- 供应物迁移：`scripts/lib/labs.mjs` 默认 `repoRoot/.verify-labs`（`VERIFY_LABS` 覆盖）；DVWA 增加
  `index.php`/`login.php` 服务性前置；VAmPI 增加 `seedPath: '/createdb'`；
- `scripts/labs.mjs`：启动后自动播种（node:http，20s），失败判未就绪——「端口在听」≠「靶场可用」；
- `e2e/vulnlab-lab/run.mjs`：LAB_DIR 三候选解析（env > 仓内 > TEMP），按低档 PHP 存在挑选；
- `server/tests/httpClient.protocol.test.js`：stub egress 校验，判据不依赖公网 DNS；
- `server/tests/waf.semanticIntegrity.test.js`：`randomboundary` 退出 12 件稳定名单（随机边界的
  未闭合注释只在抽到 `/*` 时出现，两次 acceptance 分别 0/1 fail），改为固定坏/好样本验判据；
- **编号撞车说明**：工作树里未提交的 `[D187]` 标记改为 `D188`——D187 已由 Oracle 批次提交占用。

**证据**：
- 离线：protocol 测试 8/8（修复前 8 fail）；`waf.semanticIntegrity` 5 连跑 15/15；
  服务端全量 **3871 用例 3867 pass / 0 fail / 4 skip**；
- `labs.mjs --up=vampi-vuln` → `已播种 /createdb`；`/users/v1/name1` 由 500 转 200；
- `gate:close` **35/35**；`npm run acceptance` **25 PASS / 0 FAIL / 1 SKIP**
  （唯一 SKIP = Juice Shop 构建缺失；VAmPI 转 PASS、Benchmark 43/43、红队 19/19）。

### 待推进（仍未关闭）

- ~~随机型 tamper（`randomboundary` 等）的语义判据应按**样本级**判~~ **[D190 已关]**：
  `auditPlugin` 改两种子探测 + 固定种子 8 样本最坏情况判危，randomboundary 稳定进名单、
  全审计可复现；其余 Math.random 插件自动走多样本路径（接入 `ctx.rng` 可得确定性，暂无必要）。
- `%TEMP%\verify-labs` 旧供应物仍在的部分机器上会被继续使用（`VERIFY_LABS` 可指回）；迁移脚本未做。
- 外部裁判 1 号 Juice Shop 仍缺 `build/app` 供应物（本批未重建）。

---

## 2026-10-28 批次 D187 · Oracle 审计方言 + `-d` 驱动推断（关闭三处待推进；顺带修「打假库出真结论」）

**动机**：D184/D185/D186 的「待推进」都留着同一条——`--audit` 未覆盖 Oracle（检测侧 `e2e/oracle-lab`
早有真机 26ai Free）。开工前按 §3.5 先复核用法，当场抓到一个更严重的问题：`-d "mysql://..."` **不传**
`--driver` 时，CLI / REST / 模型层三处都把 driverType 写死 `memory` —— 实际打的是内存自检桩，
报告照常出 High（`dbmsVersion=5.7.25-sqlite-sim`、`audit.dialect=sqlite`）。
「打假库出真结论」正是本仓最反对的「中间层自报成功、无人校验外部事实」，本批一并修。

**本批**：
- `OracleDriver`（oracledb thin，server 依赖已内置）：DSN
  `oracle://user:pass@host:1521/service?privilege=SYSDBA`，`ORACLE_PASSWORD` / `ORACLE_PRIVILEGE`
  兜底；`OUT_FORMAT_ARRAY` 归一化对齐既有驱动契约；`getDriver` 内置 oracle 分派；
- `dsnFields` 解析 `?privilege=`（其它方言忽略；无参数零回归）；
- `ORACLE_CHECKS` 六项 + `CHECKS_BY_DIALECT` 注册（⑤ 只读判据自动覆盖）：version / current_user /
  **oracle-sysdba（high，ISDBA）** / oracle-dba-role（medium）/ 默认 profile 口令校验（medium）/
  **oracle-directory-priv（high，CREATE ANY DIRECTORY → UTL_FILE 文件读写）**；
- **[缺陷修复]** `createTarget` 新增 `normalizeDirectDb()`：未显式声明 driverType 时按 DSN scheme 推断；
  CLI（`args.driverType || 'memory'`）与 REST（`String(b.driverType || 'memory')`）去掉写死默认；
  `--help` 的 `--driver` 列表同步为 memory|sqljs|sqlite|mysql|pglite|mssql|oracle；
- **[门禁卫生]** `eslint.config.js` 补 `.verify-labs/**`：本机靶场第三方源码/venv 被 `npm run lint`
  吃进 907 条噪音（`document is not defined` 等），让门禁红绿依赖本机磁盘；`lintScope.guard` ③ 钉住。

**证据（2026-10-28，本机 Oracle AI Database 26ai Free 23.26.3.0.0 / FREEPDB1）**：
- SYS SYSDBA 端到端（**未传 `--driver`**）：
  `audit.ran=true dialect=oracle summary={"total":6,"pass":2,"fail":4,"unknown":0}` ——
  version=`Oracle AI Database 26ai Free Release 23.26.3.0.0`、current_user=SYS、
  sysdba/dba-role/password-verify/directory-priv 四项如实 fail；同轮直连扫描 `union`+`error`
  双命中（`vulns=2`，exit=2）；
- 低权账号（仅 `CREATE SESSION`）：`{"total":6,"pass":5,"fail":0,"unknown":1}` ——
  `dba_profiles` 不可见（`ORA-00942`）如实标 unknown 并带 reason，**不计入 pass**；
- A/B 复核「静默回退 memory」修复：同一条 `-d "mysql://root:root@127.0.0.1:3306/sqli_lab"`，
  修复前 `driverType=memory` / `5.7.25-sqlite-sim` / `audit.dialect=sqlite`；
  修复后 `driverType=mysql` / `10.11.19-MariaDB` / `audit.dialect=mysql`（3 项审计真跑）；
- 单测：新增 `auditChecks.oracle.test.js`（8 条 judges/DSN 判据）；关联套件 12 文件 **85/85** 绿。

### 待推进（仍未关闭）

- ~~`--audit` 仍缺 DB2~~ **[D189 已关]**：DB2 审计方言落地（ibm_db 用户自备 + 容器真机双形态验证），
  六方言至此齐（PG/SQLite/MySQL·MariaDB/MSSQL/Oracle/DB2）。
- 低权账号看不见 `DBA_PROFILES` 是真实权限边界（该条必 unknown）；要覆盖需用 DBA 账号连接，
  报告口径已写明「unknown ≠ 通过」，不另造降级。
- Oracle 真机未进服务端测试套件（CI 无 Oracle 实例），沿用 D186 的「真机输出作夹具 + CLI 真机证据」
  口径；若后续 CI 有实例，可补一条 skip 型真机用例。

---

## 2026-10-27 批次 D183 · 棘轮重锚（把已兑现的改善锁进门禁基线）

**动机**：六道守卫是「存量只许持平或下降」的棘轮，但基线不重锚，已兑现的改善就锁不住——
每次跑门禁都在提示「可下调基线」（complexity 30+ 条）/「可上调基线」（typecoverage 4 个目录）/
「已消失，可从基线中移除」（deadcode 2 条），提示本身不生效。

**本批**：三道基线重锚，全部走 `--fix-baseline`（complexity 按 D180 设计需显式 `--force` 收录存量硬超限）：
- complexity：240 → **237** 条（`fileWrite` / `fixBaseline` / `prefilter::<arrow@225>` 已重构达标、退出豁免），
  13 条下调（`parseRequestFile` 函数体 124→103 行、`buildTools` 圈复杂度 81→72 等）；
  103 个存量硬超限按 min(旧,当前) 原样保留——先拆分再重锚的纪律不变；
- deadcode：清掉 2 条失配条目（`dbDrivers` 的 PgDriver / SqlJsDriver 已不存在），164 条与实测对齐；
- typecoverage：core 50→50.9 / engine 31.5→36.5 / api 29.6→31.5 / services 25.8→40.7（%）。

**证据**：三道门禁 + selftest 全绿；`gate:close` **35/35**（2026-10-27）；途中顺带复验了 D180 拒绝路径
（不带 `--force` 时 over-hard 拒绝且零副作用，理由与 selftest ⑥⑦⑧ 断言一致）。

### 待推进（仍未关闭）

- 103 个存量硬超限函数（scanRoutes/sanitizeStart、exploitRoutes 等）仍是基线内技术债；拆分属重构批次。
- duplication 3272 块顶在基线（最大头是词表类数据表互相重复，已有数据表豁免口径）；要收这块需先立豁免判据。

---

## 2026-10-27 批次 D186 · MSSQL 直连驱动 + 审计方言（SQL Server 2022 真机端到端）

**动机**：审计方言表只有 PG/SQLite/MySQL/MariaDB；SQL Server 的检测侧早已 verified
（e2e/mssql-lab 三通道）但直连面连驱动都没有（getDriver 对 mssql 只会报「未注册」）
——审计对 SQL Server 无从谈起。

**本批**：
- `MssqlDriver`（mssql 包已在 server 依赖里）：TCP 直连 + 无凭据时 Windows 集成认证，
  query 归一化对齐 PgDriver/MysqlDriver 契约（recordset.columns 取列序）；getDriver 内置 mssql 分支；
- `MSSQL_CHECKS` 三条（version / current_user / **sysadmin 判定**——MSSQL 语境下比 FILE 权限
  更致命的高危形态）；CHECKS_BY_DIALECT 注册（⑤ 只读判据自动覆盖新方言）；
- dsnFields 顺手修一个真缺陷：hostname 此前不做 percent-decode
  （LocalDB 形态 `(localdb)%5C实例` 原样返回）——现在统一解码；
- 真机：本机 SQLI 服务停着且非管理员无法启动，改用 **LocalDB（同源 SQL Server 2022 引擎）**：
  .NET SqlClient 建库表 + 開 TCP 口受阻后，用本地 TDS 桥（TCP⇄命名管道，临时取证工具
  不入仓）完成端到端 CLI `--audit` 直连真实引擎出全量报告。

**证据**：
- 端到端：`audit.ran=true dialect=mssql {total:3,pass:2,fail:1,unknown:0}`——version=2022 RTM
  16.0.1000.6、current_user=audit_probe、**mssql-sysadmin fail**（真实高危形态：注入即全实例接管）；
  同轮直连扫描出 union+error 双命中（exit=2）；
- 检查项 SQL 先经 .NET SqlClient 在同引擎逐条实跑核实（version/identity/sysadmin=yes）；
- 单测 6 条（judges 用真机输出作夹具 + dsnFields LocalDB 形态 + 空结果不静默通过），
  连同 audit/dbDrivers 全量 **35/35** 绿。

### 待推进（仍未关闭）

- audit 未覆盖 Oracle / DB2（无驱动句柄；Oracle 检测侧已有真机靶场 e2e/oracle-lab，审计通道待接）。
- 本机 SQLI 命名实例服务停止中，恢复需管理员一次（net start MSSQL$SQLI），恢复后可用 65039 端口
  做 DSN 直连复核（runbook 见 e2e/mssql-lab/results/README.md）。
- LocalDB 实例 sqli-audit 与 TDS 桥脚本留在 .box-agent-scratch（取证可复现，不入仓）。

---

## 2026-10-27 批次 D185 · WAF 真机报告引擎标签实测化 + 纯 MySQL 8.0.28 审计真机验证

**动机（现场抓到）**：waf-real 报告头**硬编码**「真实 MySQL 8.0.28」，而 MYSQL_PORT 默认 3306 上本机
站着的是 MariaDB 10.11 靶场——今天 acceptance 再生成的报告继续印 8.0.28，实连引擎却是 MariaDB：
引擎声明与实连引擎脱钩，违反 §3.5「对外结论与事实同源」。另：tamper-live 预检失败提示写死
`--port=3307`，与配置默认 3306 矛盾。

**本批**：waf-verify.mjs 落盘前实连查询 `SELECT version()`，JSON `db` 字段与 md 头改印实测版本
（措辞「靶场（MySQL 协议引擎，实连实测）」，连接失败降级「version 未知」不把报告写坏）；
tamper-live 提示改为随 MYSQL_CONF.port 同源；顺带把 D:/mysql 便携真 MySQL 8.0.28 拉到 :3307
跑通纯 MySQL 审计真机（关闭 D181/D184 遗留「纯 MySQL 无单独真机」）。

**证据**：
- 纯 MySQL 8.0.28：audit.ran=true，3 项全执行（version=8.0.28 / root@localhost / FILE fail）；
- 标签修复：PL1 重跑 off=8/on=8 与基线零漂移，报告头改印实测
  `10.11.19-MariaDB @ 127.0.0.1:3306/sqli_lab`；pl3 重跑数字同前（全拦 0 命中，与 §三
  「PL3/PL4 全零」一致），两份 diff 均仅头部行；
- 审计口径.md「MySQL / MariaDB」段升为双真机已验证（含两轮实测块）。

### 待推进（仍未关闭）

- audit 未覆盖 Oracle / DB2（无驱动句柄；Oracle 检测侧已有真机靶场，审计通道待接；SQL Server
  已由 D186 补齐）。
- waf-real 历史存档（本批之前的报告）印的 8.0.28 无法追溯当时实连引擎；本批起口径永真。

---

## 2026-10-27 批次 D184 · 直连 DSN 凭据修复 + MySQL 系审计真机验证 + registry 式安装判据

**动机**：对真机 MariaDB 跑 `--audit` 当场暴露：DSN userinfo（`mysql://root:***@host/db`）被静默丢弃，
驱动拿默认 root + 空密码握手报 `auth_gssapi_client`；sqlmap `-d` 语义就是 userinfo 内嵌凭据。
顺带收编两条遗留：D181「MySQL 三检查项无真机验证」、D182「registry 式安装端到端需用新包重跑」。

**本批**：`dbDrivers.dsnFields()`（DSN → 结构化字段；显式 > DSN > 驱动默认，无 userinfo 零回归）
+ `MysqlDriver` database 透传 + `scripts/pack-install-check.mjs`（干净目录真装真跑，selftest 5 夹具；
需网络故不进 gate:close，定位发版前体检，写进 release-process §2）+ 审计口径/release-process 同步。
途中被自家门禁抓两次（见 CHANGELOG）：复杂度棘轮抓 getDriver 变胖 → 抽 mergeDsnFields；
重复代码门禁抓 run()/selftest 照抄 → 抽 `scripts/lib/packCheckCommon.mjs` 公共件。

**证据**：单测 14/14（新增 dbDrivers.dsn.test.js 9 条）；真机 MariaDB 10.11.19 审计 3 项全执行
（version / current_user / **FILE 判 fail**）；pack-install 实跑 1.14 MB → 真装 53.4s（185 依赖）
→ 树干净 → exit=2 命中 3 条。途中被自家门禁抓一次：初版把合并循环写进 getDriver，
形态-7（防基线虚高）当场红（39→43 行）——按棘轮纪律抽成 mergeDsnFields() helper 后复绿。

### 待推进（仍未关闭）

- 纯 MySQL（非 MariaDB）仍无单独真机；audit 未覆盖 Oracle / SQL Server / DB2。
- pack-install-check 依赖网络，只在发版前手工跑（release-process §2 已写入口径）。

---

## 2026-10-26 批次 D182 · npm 包体瘦身 + 解包后可跑性判据

**动机**：无 `files` 白名单 ⇒ `npm pack` 27.1 MB（含 `tests/` 与运行期 `ledger/`）；且「发出去的包能不能跑」
从来没有判据，而本仓反复栽在「本机好好的，拿出去少个文件」。

**本批**：`server/package.json` 加 `files: ["bin/","src/","index.js"]` + `scripts/pack-check.mjs`
（体积上限 / 必备资产 / 禁止条目 / 解包真跑 + 6 夹具 selftest）+ 进 `gate:close`（33→**35 项**）。

**证据**：27.1 MB → **1.14 MB**；pack-check 实跑「解包后 --help 正常、直连扫描 exit=2、命中 3 条」；
selftest 6/6；gate:close 35/35 全绿。

### 待推进（仍未关闭）

- **仍未发布 npm**：`private: true` 属发版决策；技术侧（体积 / 内容 / 可跑性）已就绪。
- ~~`npx` 走 registry 装依赖的端到端~~ **D184 已关闭**：`scripts/pack-install-check.mjs` 真装真跑全绿
  （1.14 MB 包 → 干净目录安装 → exit=2 命中 3 条），写进 release-process §2 发版前体检。
- 无公共镜像（GHCR 未推）。

---

## 2026-10-26 批次 D181 · `--audit` 跨 DBMS 只读安全配置审计

**动机**：扫描答「能不能注入」，交付还要答「库本身有多松」。sqlmap 2026-10-19 收编 `--audit`；
本仓只有「凭据风险标注」，缺配置面。

**本批**：`engine/auditChecks.js`（PG 7 / SQLite 3 / MySQL 3，数据驱动）+ `engine/audit.js`
（执行器，unknown 单列计数）+ `scan/auditPhase.js`（接线，finalize 前）+ `DirectConnector.getDriverForAudit()`
+ 报告 `audit` 段与 Markdown/HTML 小节 + CLI `--audit` + docs/审计口径.md。

**证据**：单测 6 例；**真机 3 例**（PGlite 真 PG 18：7 项全执行、超管 fail、审计前后数据与 schema 不变；
sql.js 真 SQLite：外键默认关判 fail、开 pragma 后转 pass）；CLI 端到端 total=7/pass=3/fail=4/unknown=0；
反向：不带开关无 audit 字段、HTTP 目标写「需要直连」。

### 待推进（仍未关闭）

- **MySQL 三条检查项无真机验证**：本机无 MySQL，状态只能 unknown；补验证要一台真 MySQL。
- 未覆盖 Oracle / SQL Server / DB2（无驱动句柄）；未产出修复脚本（只陈述事实）。
- 未接 REST/MCP（与 `--payload-file` 一致，仅 CLI + 直连）。

---

## 2026-10-26 批次 D180 · `--fix-baseline` 写盘安全化

**动机（现场踩到）**：超硬上限存在时，`--fix-baseline` 先写盘再 exit 2 ⇒ 拒绝执行却把基线
从 242 条/657 行写成个位数。已从 git 恢复并手工删两条失效键。

**本批**：`planBaseline()` 纯函数化（判定先于写盘）+ 两条拒绝规则（over-hard / 基线腰斩）
+ 原子写（temp + rename）+ 拒绝时零副作用；自证 5 → **8 条**（⑥⑦⑧）。

**证据**：`--selftest` 8/8、guard 绿（688 文件 / 240 条基线）、`gate:close` 33 项全绿。

### 待推进（仍未关闭）

- **D181 `--audit`（跨 DBMS 只读配置审计）**：顺延。设计要点已定：复用直连驱动，
  **PGlite（真 PG 18，WASM）与 sql.js（SQLite）可做真机验证**；MySQL/MSSQL/Oracle 无真机则只能
  标「模板适配」并写进 `summary.dbmsEvidence` 的同类 caveat。检查项（只读）：版本、超管账户、
  口令加密方式、public schema 写权限 / 文件权限模型、危险函数可执行性。
  验收：PGlite + sql.js 两引擎各一轮真值断言；无驱动时明确「不可用」而非静默跳过。
- `--fix-baseline` 拒绝路径尚无端到端夹具（现在靠纯函数自证 + 代码时序保证）；要真跑需可注入
  的基线路径（`--baseline <path>`），属工具改造，非本批范围。

---

## 2026-10-26 批次 D179 · 配方包 + 自定义条目高危池缺口修复

**动机**：单 CVE 快响是流量入口；payload 散用会「不知道对应哪个洞 / 验证口径只存在作者脑子里 /
顺手写 DROP 当证据」。把配方做成目录即单元 + 字段即契约 + 校验器即闸门。

**本批**：`recipes/`（规范 docs/配方包规范.md + demo 配方）+ `scripts/recipe-pack.mjs`
（check/export/selftest 11 夹具）+ 进 `gate:close`（31→**33 项**）+ 台账/INDEX/文档同步。
**并修掉一个真缺口**：自定义条目的 `'; DROP TABLE` 此前能绕过高危池硬门（`isDestructivePayload`
只认同串/id）；现在合并时打 `_custom` + 语句判据 `hasDestructiveSql()`，内置判定不变；
单测 ⑰ 钉住，文档口径同步更正。

**证据**：recipe check/selftest 绿（11/11）；export 2 条；靶场 A/B 基线 exit 2 / 带配方 exit 2（集合一致）/
安全对照 exit 0；customPayloads 17 例全过。

### 待推进（仍未关闭）

- **没有真实 CVE 配方**：闸门就位（demo 禁止带 cve），等真机验证证据再收录。
- 配方未接 UI/REST；未做外部订阅（拉清单≈目标发现，红线）。

---

## 2026-10-26 批次 D178 · 质量台账（对外可核查的一页）

**动机**：31 项门禁 + 28 条 claim 台账 + 26 套验收只存在于内部输出，外部看不见；竞品都在喊
evidence-bound 但没有可核查台账（`docs/竞品对标-2026W44.md` §二）。

**本批**：`scripts/lib/gate-list.mjs`（清单单一真源，gate-close 改为 import + 重名自证）+
`scripts/quality-ledger.mjs`（真源 → `docs/质量台账.md`；`--check` 手改即红；`--selftest` 6 条判据）+
接进 `gate:close`（29→**31 项**）；AGENTS §3/§3.5、release-process、en-quickstart、docs INDEX 同步。

**证据**：台账 2150 字符、`--check` 绿（31 项）；手改「575→999」→ `--check` exit **1**，还原 → 0；
`gate-close --selftest` 31 项 / wiring 68；台账数字与真源一致（验收 26 套件、靶场 42、覆盖率
91.71/80.38/85.17 vs 阈值 85/74/77、claims 28=20+7+1）。途中修掉「只数出 12/26 套件」的漏算。

### 待推进（仍未关闭）

- **未发布成网站**：只以仓库内 Markdown 存在；要对外挂 Pages 需先定发布链路（避免再开未验证面）。
- 台账未含「外部裁判」逐套件结果（现在只有套件总数）；要按裁判列明细得先有机器可读汇总。
- 台账未含 `acceptance` 最近一次实跑时间（facts 只采测试与覆盖率）。

---

## 2026-10-26 批次 D177 · 可复现件 `--repro-check`

**动机**：「报告里有 High」≠「这条 High 能稳定复现」；poc.curl 只是一条能跑的请求，
会话失效/WAF/抖动会让它第二次就变样。缺的是「两次重放是否一致」的判据。

**本批**：`services/reproPack.js`（归一化 + repro.sh + expect.json + 文件名安全化）+
`services/reproCheck.js`（replayVuln → annotateRepro → writeReproPack）+ CLI `--repro-check [dir]`
（出报告前重放；走 httpClient 护栏；三重判定 reproduced/single_hit/unreplayable，带 reason）；
help/one-click/README/user-guide/AGENTS 同步。

**证据**：靶场 A/B `/items?cat=1` → 3/3 reproduced（len 504/253/437）、`/blog?id=1` → 0 命中 0 脚本；
**跨秒重放（间隔 1.2s）仍 3/3**（易变时间戳剔除生效）；单测 8 例。
途中修掉两个假绿：① PoC 惰性挂载未先 attach ⇒ 全 unreplayable；② 响应体字段是 `data` 不是 `body`
⇒ 哈希恒为空、判据退化成只看状态码。

### 待推进（仍未关闭）

- `repro-*.sh` 本机未实跑（这台 Windows 无 bash；生成器/转义有单测覆盖，需 WSL/Git Bash 或 Linux CI 实跑一次）。
- 「单次命中」缺真机样本（只有单测 + 假通道）；找含随机内容的靶场补一条。
- 未接 REST/MCP（MCP 侧最自然的位置同样并入 `get_report`）。

---

## 2026-10-26 批次 D176 · 修复回路 `--fix-prompt`

**动机**：报告给人读，但扫描后的下一步常是「交给编码代理去改」——缺「改哪/怎么改/改完怎么验」。

**本批**：`services/fixPrompt.js`（9 通道 why+改法+复测命令，未知通道兜底；inconclusive 先声明口径）
+ CLI `--fix-prompt [dir]`（索引 + 逐条 md，不自动改代码）+ `--help`/one-click/README/user-guide/AGENTS 同步。

**证据**：单测 7 例（含 safeName 真缺陷：`..` 留在文件名里 → 已修）；靶场 A/B
`/items?cat=1` exit 2 / 3 条 / 3 份提示词，`/blog?id=1` exit 0 / 0 条 / 仅索引。

### 待推进（仍未关闭）

- 批量模式（`-m`）不逐目标生成；REST/MCP 未暴露该产物（MCP 侧下一步并入 `get_report` format 枚举）。
- 提示词只覆盖「通道级标准改法」，不含框架特化（如 MyBatis `${}`、Django `.raw()`）——需真实诉求再补。

---

## 2026-10-26 批次 D175 · agent 装载面（能力有 ≠ 装得上）

**动机**：MCP 9 工具（D43）齐全，但宿主里装不上——没有插件清单/技能说明/`.mcp.json`，
只有 AGENTS.md 里一段要手抄的 JSON；三者漂移（版本、工具名、越界话术）无任何判据。
外部信号：`topic:claude-skills` 近 25 天新建 2,728 仓（`docs/竞品对标-2026W44.md` §二）。

**本批**：`.mcp.json` + `.claude-plugin/plugin.json`（版本与 `server/package.json` 同源）+
`skills/sqli-scan/SKILL.md`（9 工具名 + 三条硬口径 + 红线）+ `scripts/agent-manifest-check.mjs`
（11 类反向夹具自证）。接线：`agent:check` 进 `gate:close`（27→**29 项**）与 pre-commit 2f；
AGENTS §3/§4.1、README MCP 行、release-process/quickstart 项数同步；新增 `docs/agent-装载.md`。

**证据**：`agent:check` 绿（9 工具）；`--selftest` 11/11；真仓双向变异（技能漏工具名 / 版本漂移
→ exit 1，还原 → 0）；MCP `tools/list` = 1 行 9 工具；`npm pack` 27,237 KB +
`npx --package <tgz> sqli-scan --version` → `1.2.0` exit 0。

### 待推进（仍未关闭）

- **未发布 npm**（两个 `package.json` 仍 `private: true`）：发布前必须先做 `files` 白名单——
  当前 tarball 27 MB（含测试与产物），发出去等于每次 `npx` 都拉全量。
- **宿主矩阵未实测**：只验了 `.mcp.json` 形态；Claude Code 插件装载与 Cursor 未跑真机，
  版本差异需记进 `docs/agent-装载.md` §五。
- **无公共镜像**：`Dockerfile` 只在本地，未推 GHCR。

---

## 2026-10-26 批次 D174 · 多键拼接判据扩到 JSON 键名

**动机**：D169（form）/ D173（query）之后，同判据的第三个载体还差 JSON body 键名
（`Object.keys(req.body)` 拼进 WHERE）。盲档实测 0 检出。

**本批**：`KEY_CARRIERS` 加 `json`；post-pass fallback 补 json；证据文案按载体区分。
靶场新增 `/api/json-filter`（含 `/safe/` 与 `-blind` 变体）。A/B：不含 json → 0 检出；
补上 → 1 条命中、对照 0 误报。测试 +2（并把「不接」的边界从 JSON 改到 XML）。

### 待推进（仍未关闭）

- XML 元素名（carrier='xml'）**结构性不接**本判据：NameChar 不允许空格/逗号，本判据的载荷
  形态（`{k} = 'x' OR 1=1-- `）在元素名位置上不合法 —— 由 D105 的算术位移探针单独覆盖。
- `buildJsonKeyRequest` 改名后**键序会变**（删旧键、新键追加到末尾）。对「只看第一个键」
  的后端，注入键可能不是被拼进 SQL 的那个 —— 本次靶场按「全部键拼接」实现，属常见形态；
  只取首键/尾键的后端未验（已登记）。
- 三个载体（form/query/json）共用同一 `-- ` 注释假设：后端若用 `?` 占位符参数化**值**而
  键名后无固定后缀（`WHERE ${keys.join(' AND ')}`），本判据仍需单独验证。

---

## 2026-10-26 批次 D173 · 多键拼接判据扩到 query 参数名

**动机**：D169 的判断只接了 `carrier='form'`；同一形态在 URL query 上也存在
（`?name=alice&go=1` → `WHERE name = 'alice' AND go = '1'`），而 query 载体此前只有
orderByKey 序数差分（WHERE 位置只会语法错误）⇒ 盲档 0 检出。

**本批**：`formKeyBool.js` 泛化为 `keyBool.js` / `KeyBoolDetector`，`KEY_CARRIERS = {form, query}`；
判据本身不变；构造沿用 `buildParamNameRequest`（只改已有键）。post-pass fallback 放宽到
`form || query`。A/B：收回 `{form}` → 0 检出；恢复 → 1 条命中、对照 0 误报。测试 +2。

### 待推进（仍未关闭）

- **JSON 键名（carrier='json'）刻意未接**：改 JSON 键会改变序列化引号/转义语义，
  与「改 URL/表单键名」不同，需要单独验证（当前在单测里钉成「零请求跳过」）。
- 该判据要求「键名后面跟着固定后缀」（` = '值'`）。若后端把键名单独拼成
  `WHERE ${keys.join(' AND ')}`（无固定后缀），`-- ` 之后无可吞内容，仍需单独验（D169 已登记）。
- query 键名的多键形态依赖目标 URL 里**已有**该参数（`buildParamNameRequest` 不新增键）；
  `--param-mine` 挖出的隐藏参数会进值通道，是否会生成键名点未验。

---

## 2026-10-26 批次 D172 · SPA 的 XHR 端点路径段注入

**动机**：D170 修了站内链接的路径面；浏览器捕获的 **XHR/fetch 端点**是另一半，而且
SPA 上它是主发现面——接口端点常是 REST 形态（`/api/orders/5`，无 query），原实现只抽
query 键 ⇒ 0 个注入点。

**本批**：端点合并抽成 `_mergeEndpointTarget`（静态资源过滤在合并层再做一遍 + `viaBrowser`
标记），与爬取链接共用整场 path 预算（8）。真 Chromium 端到端验证：靶场新增 `/spa`
（空壳 + `fetch('/api/users/5/orders')`），A/B 实测关闭端点路径点 → 0 检出；恢复 →
2 条命中（union@5 / error@5，报告里 actionUrl 指向端点、viaBrowser 可见）。
测试 +4；全套探针 28 用例全绿。

### 待推进（仍未关闭）

- 预算 8 是拍的值：SPA 端点数量通常远多于链接，真实站点上可能需要按端点数量自适应
  （例如 ceil(端点数/10)），当前是硬顶。
- 浏览器爬取的 endpoints 里含**带 hash 的 URL**（`#/route`），`_discoverPathPoints` 只看
  pathname，hash 路由的段不会被测——SPA 的 hash 路由形态（Vue Router hash 模式）未覆盖。
- 端点的 path 点同样只在 `--test-path` 显式开启时生成（与主目标同语义），未做"SPA 自动开"。

---

## 2026-10-26 批次 D171 · 表单 `<select>` 字段采集

**动机**：`--forms` 的表单解析只认 `<input>`/`<textarea>`；筛选/排序表单的注入面经常就在
下拉值上（`sort`/`status`/`id`），缺它时这类表单只剩按钮字段 ⇒ **0 个注入点** ⇒ 报告写
「未检出」。实测日志 `[发现] 0 个注入点`。

**本批**：`_collectSelects` 按浏览器语义取值（优先 selected，否则第一个带 value 的选项），
input 同名优先，无 value 的 option 跳过。A/B 实测：去掉采集 → 0 检出；恢复 → 3 条命中、
安全对照 0 误报。靶场新增 `/select-filter-page` + `/api/select-filter` + 安全对照；
全套探针 26 用例全绿；测试 +5。

### 待推进（仍未关闭）

- `multiple` 多选 `<select>` 只取第一个值（浏览器会提交多个同名键），未验证。
- 无 `value` 属性的 option（浏览器提交文本）刻意跳过：要覆盖需先确认文本里的空格/中文
  怎么编码，否则注入点会发畸形报文。
- `<select>` 出现在**爬取页**（非入口页）时，依赖 crawlForms 开启才解析——行为与 input 一致，
  未单独测。

---

## 2026-10-26 批次 D170 · 爬取链接的路径段注入（--test-path 覆盖面）

**动机**：D154 的 `--test-path` 只作用于主目标 URL；爬取产出的站内链接只抽 query 键，
REST 形态的链接（`/api/users/5/orders`，无 query）于是产出 0 个注入点 ⇒ 路径面在爬取
路径上整体缺失。

**本批**：每条爬取链接额外走 `_discoverPathPoints`（与主目标同一套段分类），点带 actionUrl；
整场最多 8 个爬取路径点（预算）。`_mergeCrawlFindings` 复杂度一度 18（>15），按纪律把单链接
合并抽成 `_mergeLinkTarget`。A/B 实测：上限改 0（旧行为）→ 0 检出；恢复 → 2 条命中。
靶场新增 `/path-links` + `/safe-path-links`，24 用例全绿；测试 +4。

### 待推进（仍未关闭）

- 预算 8 是拍的值，不是从真实站点链接分布算出来的；要调需要先有「爬取链接数分布」样本。
- `--crawl-browser` 的 endpoints（XHR）同样只抽 query —— 无 query 的 XHR 端点（如
  `/api/orders/5`）仍不会被建路径点。同一族的另一半，下一批可收（注意 SPA 端点数量大，
  预算要更严）。
- 爬取路径点不参与 `--param-filter path` 之外的筛选语义验证（与主目标同源逻辑，未单独测）。

---

## 2026-10-26 批次 D169 · 多键拼接形态的字段名注入（盲档补判据）

**动机**：D166 覆盖了字段名进 **ORDER BY** 的形态；同一族的另一半是「全部字段名拼进
WHERE」（动态筛选构造器，值转义/参数化、列名来自字段名）。

**先排除、再补**：
- 错误可见的目标上这条形态**已被既有通道命中**（error@name / error@go）——首版假设
  「需要新增键探针」被实测推翻，靶场用例保留作回归。
- 盲档（错误被吞成「没查到」）才是真缺口：通用布尔载荷 `{k} AND 1=1-- -` 里 varchar
  列名被当 0 ⇒ 恒真恒假都是 0 行；orderByKey 的序数差分在 WHERE 位置只会语法错误。

**本批**：新增 `detectorSupport/formKeyBool.js`（仅 carrier='form'）：`{k} = 'x' OR 1=1-- `
vs `OR 1=2-- `，未知列对照不自证即放弃，复核轮稳定才落槌；接在 orderByKey 之后跑。
**行注释必须是 `-- `（带尾空格）**：`/* */` 吞不掉固定后缀（实测两页反转），`-- -` 在
Derby 上 Lexical error。实测盲档 0/1 → 1/1；靶场 22 用例全绿；测试 +4；
复杂度基线只重锚两个匿名箭头（值原样）。

### 待推进（仍未关闭）

- 该判据假设「字段名后面跟着固定后缀」（如 ` = '值'`）。若后端把键名单独拼成
  `WHERE ${keys.join(' AND ')}`（键名本身就是完整表达式，后面没有固定后缀），
  `-- ` 之后无可吞内容 —— 语法仍成立（注释在末尾），但 `{k} = 'x'` 这一半会改变语义，
  需要单独验证；当前靶场没有这种形态。
- 只覆盖 multipart（carrier='form'）；query 键名的多键拼接形态未验（query 键改名等价于
  改参数名，语义不同，单独评估）。
- 盲档判定依赖「两页可区分」；目标若把「有结果/无结果」渲染成同一页（前端渲染型），
  仍会漏 —— 与所有布尔通道共面的边界。

---

## 2026-10-26 批次 D168 · 页面表单 enctype=multipart 的发送形态

**动机**：multipart 的第三处入口。D159 修了 `-r` 抓包，D166 修了字段名，剩下的
`--forms` / 爬取路径发现的 `<form enctype="multipart/form-data">` 仍按 urlencoded 提交 ⇒
只认 multipart 的上传端点 415 ⇒ 字段从未进业务逻辑（静默假阴性）。编码类型只写在标记里，
没有请求头可读，所以一直没人接。

**本批**：`_parseForms` 记 enctype → 点带 `formEnctype` → 发送侧无声明头时据此按 multipart
重建（复用 buildMultipartBody，文本字段与按钮伴随字段保留）。A/B 实测：改回旧行为 0 检出，
恢复后 3 条命中；靶场新增 `/form-upload` + `/api/form-upload` + `/safe/form-upload`，18 用例全绿。
测试 +4。

### 待推进（仍未关闭）

- 表单里 `<input type="file">` 的 **filename** 注入面在爬取路径上仍未建点（D159 只覆盖
  `-r` 抓包带来的 fileParts）。要补需要从 HTML 表单推断文件名占位，语义上不如抓包可靠。
- `<select>` 字段仍不采集（D112 注释里注明，取值需解析 selected option）。
- 表单 enctype 只认 `multipart/form-data`；`text/plain` 表单（`enctype="text/plain"` 是浏览器
  的一种合法但罕见的提交格式）目前按 urlencoded 发 —— 真实站点极少，先不接。

---

## 2026-10-25 批次 D167 · 函数存在性定库（blind 档补第三条通道）

**动机**：D157 让 Derby 在「有报错」时能定库，但 `blind` 场景（目标吞报错、只有两态页面）
三引擎仍 `定库=null`：报错签名没材料、时间向量对 H2/HSQLDB/Derby 都不可用（H2 的 SLEEP 是
毫秒且按纪律不进盲探，另两家无延时原语）。定不出库 ⇒ 注释符/提取/payload 族全按默认选。

**本批**：新增「函数存在性」通道（`DBFingerprinter._fingerprintByFunction`）：
- 独占函数放进恒真条件 → 布尔差分（真/假基线可区分才适用）；
- 负向对照自证（不存在的函数不得≈真基线，防"报错页被渲染成正常页"）；
- 探针必须≈真基线且≠假基线；
- 三条表达式真引擎验过：H2 `H2VERSION()`、HSQLDB `DATABASE_VERSION()`、Derby
  `SYSCS_UTIL.SYSCS_GET_DATABASE_PROPERTY(...) IS NULL`；
- 回显必须 strip（否则每条探针正文不同）；**注释符按库选**（Derby 不收 `-- -`，裸 `--` 可以）。

**实测**：`NO_WAF=1 node e2e/multi-engine-lab/verify.mjs` → 三引擎 blind 场景全部定库
（此前全 null）；断言行全绿。测试 +4。

### 待推进（仍未关闭）

- 只覆盖 H2/HSQLDB/Derby 三家（有「独占且恒真」函数的库）。MySQL/PG/MSSQL/Oracle 走
  回显/报错已经够，不需要；剩下的模板库（DB2/ClickHouse/…）没有真引擎可验，不硬加。
- 表达式全部写死在 `FUNCTION_FINGERPRINTS`：新增库要同时给出**他库会报错**的证据，
  否则这条通道会变成误定库源（本批用真引擎交叉验证了三条）。
- `{BD}` 闭合前缀若为空（数值语境）没问题；字符串语境下 `'` 闭合 + `AND` 也验过。
  但 **ORDER BY / LIMIT 等非值位置**不适用（那里没有布尔真值语境），属结构性边界。

---

## 2026-10-25 批次 D166 · multipart 字段名注入面 + 一条跨载体挂死修复

**动机**：`--test-param-names` 的宿主已有 query（D93）/ JSON 键（D103）/ XML 元素名（D105）/
ORDER BY 固定后缀（D106），唯独 multipart 表单没有 —— 而「上传+排序+筛选」的表单页是
multipart 最常见形态，后端把字段**名**当列名拼 SQL 时值注入扫不到。

**本批**：
- 发现：`testParamNames` + multipart 目标 ⇒ 每个文本字段建 `carrier='form'` 的 paramName 点
  （`isMultipartTarget` 两处查 CT：`--header` 与 `-r` 的 auth.headers）。
- 构造：`buildFormNameRequest` 改名不改值、boundary 取自声明头、name 引号转义。
- 判定：复用 orderByKey 序数差分（`{名}, 1-- -` vs `{名}, 9999-- -`）。
- **同时修的真 bug**：`buildInjectionRequest` 只在 Detector 层分流 paramName，指纹/边界
  直接调它 ⇒ `data:{}` + multipart CT ⇒ axios 自造另一个 boundary ⇒ 目标等数据到超时。
  现在入口按 carrier 分流（这条对所有 paramName 载体生效，不止 form）。
- 靶场：`/api/form-sort` + `/safe/form-sort`；真值 0/1 → 1/1、0 误报；全套 16 用例全绿。

### 待推进（仍未关闭）

- 文件字段**名**暂不建点（改名后目标多半直接丢弃该 part，改了等于没测）。
- 判定仍依赖「序数越界是错误」的方言语义：MSSQL/SQLite/Oracle 把裸整数当常量 ⇒ 诚实假阴性
  （与 D106 同一刀口，未变）。
- 若后端把**整个字段集合的键**拼进 SQL（如 `WHERE ${keys.join(' AND ')}`），单字段改名的
  探针语义会变（多一个键而不是改一个键）——当前不覆盖，需要一个「增键」变体，单独评估。

---

## 2026-10-25 批次 D160 · `-r` 声明 JSON 但 body 非法时显式告警

**动机**：D159 修完 multipart 后顺手查了同一条入口的另外两路。JSON 这一路是：抓包声明
`Content-Type: application/json` 但 body 解析失败（截断/ jsonp / 多段拼接）时，
`applyBodyToArgs` **静默返回** ⇒ 0 个 body 注入点 ⇒ 扫描照常跑完、报告写「未检出」，
与「这个站没有注入」同形。属「静默假阴性」族。

**本批**：解析失败且 CT 含 json ⇒ 显式告警（前 60 字预览 + 「未检出不代表没有注入」）。
非 JSON CT 行为不变（urlencoded 启发式仍兜底）。测试 +1。

### 待推进（仍未关闭）

- 只告警、不阻止扫描。要不要升级成 exit 1（像「筛光点位即报错」那样）需要先评估：
  抓包里 CT 写错是常见误标，硬拒会让整批 `-l` 扫描中断。倾向保持告警。
- `body` 是 JSONP（`callback({...})`）时可以直接剥壳再解析 —— 目前只告警。属低优先级。

---

## 2026-10-25 批次 D159 · `-r` multipart 保真 + 文件字段 filename 注入面

**动机**：`-r` 是实战最常用的入口（Burp 抓到什么测什么）。这条路上有两层静默失效：
① `applyRequestFile` 把 multipart 目标降级成 urlencoded（理由写的是「引擎不支持发
multipart」，但 2026-09-22 起 `buildMultipartBody` 已能发）⇒ 只认 multipart 的上传接口
415/400 ⇒ 注入值从未进业务逻辑；② 文件字段的 filename 被当文本字段内容发，`filename=`
属性消失 ⇒ 「上传接口把文件名落库后再拼 SQL」这个形态从未被注入过。

**本批**：
- 解析器：文件字段单列 `fileParts`（name/filename/contentType），不混进 bodyFields。
- `-r` 接线：保留 multipart CT 与 fileParts；文本字段仍走 bodyParams。
- 发现：每个 filePart 建一个 `fileField` 注入点（注入 filename）。
- 发送：`declaredHeaderValue` 同时看 headerParams 与 auth.headers（否则 `-r` 的 CT 找不到，
  报文会变成「urlencoded 实体 + multipart 声明」）；multipart 按真实结构重建，filename
  内的 `"` 转义。
- 靶场：`e2e/detect-surface-lab` 新增 `/api/upload`（只认 multipart、filename 拼 SQL）+
  `/safe/upload`；`-r` 真值 0/1 → 1/1、安全对照 0 误报；14 用例全绿。
- 推翻链：`requestFile.importWiring.test.js` 两条旧断言（三字段全进 body / 必须丢 CT）
  按新事实改写，旧结论与原理由保留在测试注释里。

### 待推进（仍未关闭）

- **文件二进制内容不重放**：重建时报文里文件部分为空（filename 保留）。若某目标把
  「文件内容」也拼进 SQL（极罕见），本批不覆盖——真要覆盖得先定「用哪个内容注入」，
  属产品决策。
- **多文件字段 + 字段顺序**：重建顺序是「文本字段在前、文件字段在后」，与原始抓包顺序
  可能不同。FastAPI/Express 一类按名字取值的目标无影响，**按下标取值**的目标会错位——
  需要抓包保留原始 part 顺序才能修，单独一批。
- `paramMine` 仍跳过 multipart 载体（help 已注明），本批没有改它。
- REST 入口（`POST /api/scan/start`）没有 fileParts 字段：面板用户不能上传抓包文件，
  与 CLI 能力仍不对称（评估是否值得开口）。

---

## 2026-10-25 批次 D157 · 报错定库补三 Java 引擎（Derby 从「定不出」到 `定库=Derby`）

**动机**：`docs/优化底账-2026-10-18.md` P1-13（HSQLDB/Derby 定库通道失效）。真机靶场
`e2e/multi-engine-lab`（真 JDBC 内存库，NO_WAF=1）实测：Derby 三场景检出正常但
`定库=null（未识别）`——报错原文 `Syntax error: Encountered "\'" at line 1, column 31.`
里没有 "Derby"，而 `ERROR_SIG_BY_DBMS` 只认品牌词/驱动类名。H2/HSQLDB 同形态，只是靠
UNION 版本回显才定出来（盲注档同样 null）。

**本批**：
- 补三库解析器句式签名：Derby `Encountered … at line N, column M` + `ERROR 42Xxx`；
  HSQLDB `unexpected token: … in statement [...]`；H2 `Syntax error in SQL statement`。
  **裸 `unexpected token` 刻意不收**（JS `Uncaught SyntaxError: Unexpected token '<'` 会误判 HSQLDB）。
- 修 `FINGERPRINT.Derby` 误报源：去掉 `\bjava\b`（`Server: Java/1.x` 会被判成 Derby ⇒ 错方言 payload）。
- 测试 +3（三库真报错定库 / JS 报错不判 HSQLDB / 裸 Java 不判 Derby）。
- `e2e/multi-engine-lab/verify.mjs` `expectDbms`：Derby `null → 'Derby'`（正向漂移按该文件
  注释要求的流程改，README 覆盖面一栏同步）。
- 实测：`NO_WAF=1 node e2e/multi-engine-lab/verify.mjs` → `derby … 定库=Derby`、断言行全绿。

### 待推进（仍未关闭）

- 盲注档（无回显、无报错）三库仍 `定库=null` —— 报错签名救不了没有报错的场景，要另做
  时间向量/函数存在性探针（Derby 无原生 sleep，需 LIKE 重运算类方案，成本高，单独评估）。
- 同批发现的 `FINGERPRINT.H2` 裸 `H2`（`/(org\.h2|Syntax error in SQL statement|H2)/i`）
  仍靠 ±160 字符报错上下文兜底，是否收紧到句式级需一次误报语料回归（DVWA docs 页那种 `<h2>` 已剥标签，但纯文本 "H2" 仍可能命中）。
- CRS PL1 档定库仍不达（UNION 哨兵被吞，与本次无关）；把「回显被打掉时报错签名能否兜底」做成
  modsec-live 的一个新断言，可验证 WAF 下这条新通道是否还有效。

---

## 2026-10-25 批次 D156 · 外部裁判 5 号：VulnLab（W43 对标排队项落地）

**动机**：D152 对标矩阵排队项。VulnLab（[hediwen831-star/vulnlab](https://github.com/hediwen831-star/vulnlab)，
更正：初版对标文档误记仓库名 Cryshana/Micro-Bench，clone 404 实证后修正）带来前四位裁判
都没有的形态：**同一应用里的三档实现**（low 直拼 / medium 可绕黑名单 / high 参数化修复），
修复档即误报诱饵，真值来自对方 benchmark/manifest.yaml（非本仓断言，对方 CI 52 条绕过
断言守护）。

**本批**：
- `e2e/vulnlab-lab/`：runner 自拉自收（未 clone 自动 `git clone --depth 1`；Windows 共享
  php.ini 被 DVWA 锁 MySQL 形态 ⇒ `php -n -d extension=pdo_sqlite` 独立加载不改共享 ini；
  已在跑则复用）⇒ **CI ubuntu 自带 php 即可真实执行**，非环境性 SKIP。
- 验收 25 → **26 套件**（acceptance + run-all + README/AGENTS 口径同步）；防缩水判据：
  三档必须各自真跑并打印请求计数，请求 <25 或结论不可信 = 证据不足不通过。
- 实测（2026-10-25 本机）：low 3 条（union/error/boolean）· medium 1 条（error 打穿黑名单）
  · high 修复档零误报（127 请求，verdict=no_vulnerability_detected）—— 真值档 2/2 漏检 0。

### 待推进

- VulnLab 其余 12 个场景（XSS/LFI/SSRF/反序列化等）超出本仓 SQLi 定位，不做；
  若做 NoSQL/SSTI 补充趟的对照可另评估 ssti/unserialize 场景（排队，低优先）。

---

## 2026-10-25 批次 D155 · body 通道按声明的 Content-Type 判定（扁平 JSON API 不再静默 0 检出）

**动机**：`--body` 的通道判定（D… [JSON-BODY-FIX 2026-09-20]）刻意「只有真含嵌套才走
`jsonBody`，扁平一律 bodyParams(urlencoded)」—— 那条保守规则是对的（表单目标不能被
顺手改语义），但它只对「**没声明** Content-Type」成立。声明了 `application/json` 却仍按
urlencoded 发，是另一件事：只吃 JSON 的目标直接 415/400，注入值从未进业务逻辑 ⇒
扫描正常跑完、报告写「未检出」。`e2e/detect-surface-lab` 的 `/api/json`（只认 JSON）实测：
`--method POST --body '{"id":1}' --header 'Content-Type: application/json'` → **0 检出**。

**本批**：
- `resolveBodyChannel(parsed, declaredContentType?)`：声明 JSON（`application/json` /
  `text/json` / `*+json`，大小写与 charset 不敏感）且 body 是对象/数组 ⇒ 走 `jsonBody`。
- 新增 `declaredContentType(args)`：`--header` 与 `-r` 抓包 headerObj 合流读 CT，只读不改筛选。
- CLI 播报改成分因（「声明的 Content-Type 是 application/json」/「检测到嵌套 JSON」）。
- 测试 +3（声明 JSON 扁平 → jsonBody 且叶子点=id / `+json` 与 charset 变体 / 未声明与
  非 JSON 声明逐位零回归）。**既有 4 条扁平 body 用例继续守着「没声明就按 urlencoded」**。
- 靶场扩到 12 用例（新增 `json-body` 真值 + `json-body-safe` 参数化对照）。

### 待推进（仍未关闭）

- REST 入口（`POST /api/scan/start`）没有这层判定：调用方传 `bodyParams` 时仍按 urlencoded 发。
  是否要加 `contentType` 字段属于接口面变更，单独评估（REST 用户本来可以直接传 `jsonBody`）。
- `-r` 抓包里 CT 为 `application/json` 但 body 是**非法 JSON** 的场景：目前 `bodyToJsonString`
  返回 null（不回填 body），扫描会跑「无 body 点」—— 应该显式告警而不是静默，下一批处理。
- multipart 里的 file 字段（filename 注入）仍只按空值占位，未作为注入面。

---

## 2026-10-25 批次 D154 · 路径注入面扩展（多段路径中间段 + 数据后缀段）

**动机**：`--test-path` 自 2026-09-16 起只取「最后一个非空段，且含点即判静态资源」。
用真 MariaDB 建的检测面探针靶场 `e2e/detect-surface-lab/` 实测，该口径对两类真实载体
**0 检出且不报错**（与「这个站没洞」同形）：
- `/api/users/5/orders` —— REST 最常见的形态，中间的 id 永远不是点位（只测末段 `orders`）；
- `/api/item/5.json` —— `\.[a-z]+$` 把整段当静态文件跳过 ⇒ 0 个注入点。
同形态安全对照（真参数化 `?`）0 误报 ⇒ 这是漏检，不是「本来就测不到」。

**本批**：
- `TargetParser._discoverPathPoints()` + 纯函数 `classifyPathSegment()`（新口径：
  末段必测零回归 / 中间段只测含数字的数据段（精确指定仍用既有 URL `*` 标记，P3 短路优先）/
  `v\d+` 版本前缀排除 / `.json/.xml/.do/.action/.csv/.yaml/.yml` 只换前缀保留后缀 /
  静态资源与未知后缀跳过 / 每目标上限 6 点）。
- `injection.js` 路径分支按 `pathSuffix` 保留后缀（去掉后缀即 404，注入值不会进业务逻辑）。
- 测试：`headerPathPoints.test.js` 新增 7 例（多段中间段 / 纯路由段跳过 / `.json` 后缀保留 /
  静态与未知后缀 / `*` 标记 / 上限 / pathSegment 下标）。原 4 条路径用例逐条保持通过。
- 靶场：`e2e/detect-surface-lab/`（真 MariaDB，10 条用例 = 4 类载体 × 真值/安全对照 + 2 条基准），
  实测 **修复前 5/5 漏检 → 修复后 10/10 通过、0 误报**；接进 `e2e/run-all.mjs` 与
  `npm run lab:surface`。
- 钉住的既有能力（本批实测，不改代码）：矩阵参数 `;cat=` 与重复 query 键（后端取末值）
  当前**已能检出**，不是缺口 —— 一并写进靶场，防止以后回归时无人发现。

### 待推进（仍未关闭）

- 中间段的「非数字 slug」（`/product/widgets-xyz/orders`）仍不测：纯启发式会把
  `/api/v1/users` 这类路由段一起烧掉（每点约 100-300 请求）。要覆盖得先有「路由 vs 数据」
  的更强判据（如按同名段在多个 URL 里是否恒定）—— 单独一批，别混进来。
- `--crawl`/`--crawl-browser` 发现的 URL 目前只进 query/body 面，不自动扩 path 面
  （`testPath` 是全局开关，爬到的 URL 会跟着测，但没做按 URL 的预算分配）。
- 路径点的请求量随段数线性增长（最多 6 倍），`--test-path` 大扫描时建议配
  `--smart`/`--skip-static` 收敛；是否要在 `--advise` 里给出提示待评估。

---

## 2026-10-25 批次 D153 · MCP get_findings 附 nextSteps 代理建议（agentic 方向试水）

**动机**：D152 对标排队项「agentic 化」的第一步——代理最常见的错是**把报告读扁**
（inconclusive 当没洞/未验证面当测了没洞/误报未裁决就外报），把 AGENTS §2 的读错模式
翻成 `get_findings` 的机器可消费建议字段。

**本批**：
- `services/nextStepHints.js` 纯函数（7 类建议，只引用既有披露不造新结论）；MCP
  `get_findings` 附 `nextSteps`；单测 8 例 + MCP 测试扩展；README/AGENTS 同步。
- 门禁驱动重构：nextStepHints 一类一函数；tools.js 抽 `findingsPayload`
  （buildTools 265→249）；complexity 基线**重锚**两箭头键（行号漂移，值原样，diff 可审）。

### 待推进

- agentic 深水区（自主侦察→决策→复测循环）仍不做：属宿主侧策略，本仓先保持「建议字段」
  形态积累代理调用数据，等真实用法反馈再决定要不要内置循环。
- 其余照旧：nuclei 模板生态调研、外部裁判 5 号（见 D152 待推进）。

---

## 2026-10-25 批次 D152 · 竞品对标落盘 + 判红口径可配（`--fail-severities`）

**动机**：对标 2026-W43 GitHub 同类热点后，本仓已覆盖绝大多数头牌能力（逐项核实见
`docs/竞品对标-2026W43.md`）；唯一小而真实的缺口 = nuclei `-severity` 式**分级判红口径**
（退出码判红等级此前写死）。

**本批**：
- `--fail-severities <子集>`（一键扫描）：显式判红口径，普通/diff 两模式统一生效；
  不传 = 既有语义原样。单一真源 `services/diffGate.js`（`parseFailSeverities` +
  `decideDiffExit` 扩展），低于口径的新增披露不判红，`manifest.gate.failSeverities` 落盘。
- 测试 `diffGate.test.js` 9 → 16；README / CI-集成.md 第五节 / AGENTS §1.1 / help 同步。

### 待推进（对标排队项，见吸收矩阵）

- **nuclei 式模板化检测规则生态**（YAML DSL + 社区规则订阅）：✅ 调研收口（2026-10-25，
  `docs/nuclei模板生态可行性调研-2026-10-25.md`）——「payload 池外置化」最小形态已存在
  （`--payload-file`，追加式+高危门管辖+硬校验）；格式兼容与开放订阅**不做**
  （matcher 旁路会稀释差分判定的误报证据链）；分发生态以「受控配方包」形态留档，
  出现真实用户诉求再立项。
- **Vigolium 式 agentic 编排**（自主侦察→决策→复测循环）：MCP 9 工具已是代理可驱动的
  形态，自主循环属宿主侧策略；可先在 MCP 加「建议下一步」提示字段试水。
- **第三方评测基准靶场做外部裁判 5 号**（[评测基准仓库](https://github.com/hediwen831-star/vulnlab)
  ，机读 PoC + 修复对照）：✅ 已落地（D156，见顶部批次条目）。

---

## 2026-10-24 批次 D151 · workflow 门禁再补一条：顶层 permissions 必填（最小权限进代码）

**本批**：
- 判据：每个 workflow 必须显式写顶层 `permissions:`（对象 / `read-all` / `write-all`），形态非法也报。
  理由：不声明时 token 权限取决于仓库设置 ⇒ 权限不由代码决定、无法评审。
- **当场抓到**：`ci.yml` 15 个 job 都没有顶层 permissions ⇒ 补 `permissions: contents: read`
  （checkout / upload-artifact / audit 够用；`docker-publish`(packages: write) 与
  `release`(contents: write) 的 job 级声明保持不变）。`codeql.yml` 本就声明了。
- 测试 5 条（新增缺 permissions / 形态非法 2 例）；facts 因测试文件内容变化重采（数字不变）。

### 待推进（仍未关闭）

- permissions 只判「有声明 + 形态合法」，**不判最小化程度**（哪个 job 其实不需要那项权限）——
  真要判需要按 job 逐个核对用到的 API，属人工评审范畴；目前的护栏是「默认最小 + 提权必须写在 job 上」。
- 三个新 job（`desktop-package` / `docker-publish` / `codeql`）仍无首跑记录；结构已静态守住。

---

## 2026-10-24 批次 D150 · workflow 门禁补两条（timeout 必填 / 硬编码凭据）

**动机**：D149 立了 workflow 结构判据；本批补「成本」与「凭据」两类同样只能出事后才知道的判据。

**本批**：
- `timeout-minutes` 必填：不写默认上限 **360 分钟**。判据上线**当场抓到 9 个 job 缺超时**
  （lint / test-frontend / test-server / test-matrix / tamper-waf-matrix / docker /
  docker-publish / release / audit）⇒ 已补齐 45/25/30/45/20/20/20/20/15（2–3× 余量，不卡紧）。
  另判非法值（0 / >360）。
- 硬编码凭据扫描（ghp_ / github_pat_ / AKIA / sk- / 私钥块），`${{ secrets.X }}` 表达式不算（反向护栏）。
- 测试 4 → 5 条；facts 重采（前端 575/67、服务端 3749、徽章 4320）。

### 待推进（仍未关闭）

- timeout 取值是**估算**（参照既有 job 的超时与实测运行时），不是从 CI 历史分布算出来的；
  首次 push 后可按真实耗时收紧（判据本身会守「必须写」这条）。
- 仍只判结构：job 的业务语义（该跑什么、跑多久算合格）由各自门禁守；CI 的**运行**结果
  仍需一次 push/tag 才能验证（`desktop-package` / `docker-publish` / `codeql` 无首跑记录）。

---

## 2026-10-24 批次 D149 · workflow 结构门禁（新增守卫 + 条件性版本豁免）

**动机**：4 个 workflow 的结构错误只有 GitHub 才知道（push 才红，本地无从验证）；结构却是静态可判的。

**本批**：
- `scripts/lib/workflowLint.mjs`：`runs-on` 缺失 / `needs` 断链 / 空 `steps` / 空步骤 /
  `uses`+`run` 同写 / 未钉版本 action / 可复用 job 误写 `runs-on` / 没有 `jobs`。
- `server/tests/ciWorkflows.guard.test.js`：8 条规则各有反例自证 + 仓库全部 workflow 0 问题 +
  收集非空 + 「YAML 重复 job 名必须解析失败」。守卫自动进 wiring 收集（67 → **68**）。
- **判据抓到真事**：`dtolnay/rust-toolchain@master` 未钉版本（CI 注释里论证过的有意选择）
  ⇒ 做成**条件性豁免**：允许不钉，但必须同时给 `with.toolchain`，缺了就报。

### 待推进（仍未关闭）

- 只判**结构**，不判业务语义（哪个 job 该跑什么由各自门禁守）；workflow 的**运行**仍只能在
  push/tag 后由 GitHub 验证（`desktop-package` / `docker-publish` / codeql 三个 job 尚无首跑记录）。
- 若将来加多文件 workflow，`workflowLint` 的规则可直接复用（已按「吃已解析对象」设计，可合成样本单测）。

---

## 2026-10-24 批次 D148 · 验收前置靶场体检（`--labs-only` / `--require-labs=`，判据与 labs.mjs 同源）

**动机**：`labs.mjs` 解决了「靶场没起没人告诉你」，但**验收自己**仍只会把没起的靶场摊成 SKIP/BLOCKED。

**本批**：
- `scripts/lib/labs.mjs` 新增 `judgeLabs(rows, required)` 纯函数（只认「正在监听」，
  「可拉起但没起」也算没达标）；`labs.mjs --require=` 改为复用同一份判据（删掉内联的同口径过滤）；
  `labs --selftest` 8 → **11 条**。
- `e2e/acceptance.mjs`：`--labs-only`（只体检后退出）、`--require-labs=ids`（硬要求，开跑前 exit 2
  并给出 `--up` 处置）、默认只在有靶场没起时多打一行提示。
- README 验收段补两个入口的用法。

### 待推进（仍未关闭）

- CI 侧仍跑不到这些外部靶场（无 MySQL/PHP/Java 靶场 provision），因此 `--require-labs` 目前只在
  本机/自建 CI 有意义；若要进 GitHub Actions，需要先给 job 起靶场（或把外部裁判整套跑在容器里）。
- `--up` 的从零拉起已在 D147 实测（4 个靶场）；MariaDB 首次冷启路径仍未在空机验证。
- 其余照旧：`desktop-package` / `docker-publish` job 首跑、云 WAF 样本、远端推送。

---

## 2026-10-24 批次 D146 · 发布链与社区工程（tag → Release / ghcr / SBOM / 自动化）

**动机**：D145 之后代码可交付，但“外部能不能拿到”仍是最大缺口：远端 release 零资产、
Docker 只构建不推送、无依赖机器人/CodeQL、无 issue/PR 模板、英文资料只有摘要。

**本批**：
- `ci.yml` 新增三个 tag 触发 job：
  - `docker-publish`：推 `ghcr.io/<repo>:vX.Y.Z` / `X.Y.Z` / `latest`，带 provenance + SBOM
    （**仅 linux/amd64**：arm64 未验证，不做多架构假声明）。
  - `release`：下载 `desktop-package` 产物，生成 CycloneDX SBOM（前端/引擎）与
    `SHA256SUMS.txt`，创建/更新 GitHub Release 并上传全部资产。
  - 复用既有 `desktop-package` 构建，不重复跑 Tauri。
- `.github/dependabot.yml`：npm（根 + server）、cargo、github-actions 每周。
- `.github/workflows/codeql.yml`：JS/TS 静态分析（push / PR / 每周）。
- 社区模板：issue（bug/feature）、PR 模板、`CODE_OF_CONDUCT.md`。
- 文档：`docs/en/quickstart.md`（英文安装 / CLI / CI / REST / MCP / Docker / 边界）、
  `docs/release-process.md`（升版本、验收、tag、CI 产物、回滚）。

**验证**：工作流 YAML 可解析；`ref-integrity` 全绿（新增引用均指向已入库路径）；
`gate:close` 27/27。

**未做**：实际打 tag / 推送 / 创建 Release（需显式授权）；Docker arm64；Windows 代码签名 /
macOS notarization；Action Marketplace 上架。

---

## 2026-10-24 批次 D145 · 交付阻断修复（D144 收口 + 门禁/沙箱/i18n/审计）

**动机**：2026-10-24 全方面交付评估实测出的红项（不是新增能力）：D144 工作树 lint/deadcode 红；
已提交的 HEAD 被 CI lint 的 greenguard 判红而 `gate:close` 看不见；MySQL 沙箱在「已初始化未 provision」
的 datadir 上必然超时并泄漏 3308（run-all 12/12 级联失败）；首页缺 `home.recentScansDesc`；
server 运行时依赖 4 high / 1 moderate（README 的 0 漏洞徽章已失真）。

**本批**：
- **D144 收口**：移除 `scripts/labs.mjs` 未使用导入；`planLab` 收为模块内函数；Windows 下 `.cmd`
  经 shell 启动（Node 24 直接 spawn 会 EINVAL）；benchmark-app 启动等待 45s → 180s（实测 ~80s）。
- **greenguard**：识别委托给 `failWith()` 的非零退出路径（D143 的 build-portable 因此被误判 only-exit-0）；
  自证从 1 条扩到 3 条（纯 exit(0) 仍检出 / 正常与委托不误报）；接入 `gate:close`（25 → **27 项**）
  与 AGENTS §3（并记为「已漏七次」的第七次）。
- **MySQL 沙箱**：新增「初始 datadir（root 无密码 + datadir 属本沙箱）」身份判据 —— 原判据只认
  sandbox 账号，而账号在启动成功后才 provision，导致 `--init` 在自己的 `do_start` 处必然超时；
  启动等待 45s → 120s（`SANDBOX_START_TIMEOUT` 可覆盖）；超时必收尸；
  `--stop` 改用 PowerShell 命令行定位（`tasklist /V` 不含命令行，原来永远 0 命中）。
  自证 4 → 7 条（新增 E 初始 datadir / F 复用初始 / G 超时收尸）。
- **UI**：补 `home.recentScansDesc`（zh/en）+ `src/tests/i18n.keys.test.ts` 守卫（全量 638 个 `t()` 键）。
- **依赖**：`npm audit fix` + `overrides: @azure/msal-node@^7.1.1`。上游 `@azure/identity@4.14.0`
  仍锁 `msal ^6` 且无兼容修复版；override 后 server audit 0，`require('mssql')` 正常。
  **边界**：mssql 的 AAD 交互式授权路径无 Azure 环境可测（服务端凭据流不受该公告影响）。

**验证**：`gate:close` 27/27；server 3744（3740 pass / 0 fail / 4 skip）；frontend 575/575；
`npm audit --audit-level=high` = 0；sandbox `real-mysql-lab` 11/11（启动 3.7s，退出后 3308 释放）；
`labs --up=benchmark-app` + `benchmark-db` → `https://127.0.0.1:8443/benchmark/` = 200。

**未做**：远端推送（本轮只做本地提交；origin 与本地历史分叉，推送需单独确认）。

---

## 2026-10-23 批次 D144 · 靶场体检/拉起脚本化（`labs.mjs`）+ 判据进收口清单（24 → 25 项）

**动机**：25/25 依赖 6 个外部服务，起法此前只在 TODO 散文里、路径本机硬编码；而没起的靶场在验收里
**只表现为 SKIP/BLOCKED**（假绿温床）。

**本批**：
- `scripts/labs.mjs` + `scripts/lib/labs.mjs`：`--check`（体检，`--require=ids` 变硬要求）、
  `--up[=ids]`（拉起，pid 记 `.box-agent-scratch/labs-pids.json`）、`--stop`（只停自己起的）、
  `--list`（配方 + 可覆盖的环境变量）、`--selftest`（纯判据 8 条）。
- npm scripts：`labs:check` / `labs:up` / `labs:stop` / `labs:list`；README 验收段补用法。
- 修 `readOpt` 只认 `--flag value` 导致 `--require=nope` 被**静默跳过**的问题（实测反例暴露）；
  补 `hasFlag`（含「`--u` 不等于 `--up`」前缀护栏），自证 +3 条。
- `labs:selftest` 接入 `gate:close`（24 → 25 项）、`must` 名单与 AGENTS §3。

### 待推进（仍未关闭）

- `--up` 只实测过「已在跑 ⇒ 不重复拉起」这条路径；**从零拉起整链**（尤其 Benchmark 的
  `cargo:run` 与 MariaDB 首次启动）本轮未在空机上验证 —— 换机器时按 `--list` 配方核对。
- 靶场是长驻手工态（本机当前 8 项全 ✅）；CI 跑不到这些外部靶场，靠 acceptance 的 SKIP 如实披露。
- 其余照旧：`desktop-package` job 首跑、Docker 镜像、云 WAF 样本、远端推送。

---

## 2026-10-23 批次 D143 · 交付件判据收敛到单源 + 自证进收口清单（22 → 24 项）

**触发**：D142 之后 `duplication` 由 3272 涨到 3274（超基线）、`deadcode` 抓到 1 个新导出 —— 两个红都是真问题，
不是噪声（判据两份实现、跨模块不可见的导出）。

**本批**：
- 新增 `scripts/lib/portable.mjs`：Tauri 命名约定 / manifest / 探活 / 选项解析 / 失败与跳过 /
  自证 harness + 两组自证用例，**收敛为单一来源**；`build-sidecar` 的 D128 版本冒烟改用同一个探活
  （此前探活有三份实现）。
- 两个便携包脚本补 `--selftest`（11 + 7 条判据），并接进 `gate:close`（22 → **24 项**）、
  `must` 名单与 AGENTS §3 手写清单。
- `targetTriple` 去掉 export（只有本模块用）；`deadcode` 回到基线 166/166。

### 待推进（仍未关闭）

- `desktop-package` CI job 首跑仍需一次 tag/手动 dispatch（有网环境）。
- 便携包链路在收口清单里只跑 **selftest**；真冒烟（要壳 + sidecar 产物）由 `package:portable`
  与 CI job 承担 —— 若将来想让本机清单也覆盖真冒烟，需要把「壳 release 构建 2m15s」的耗时纳入权衡。
- 其余照旧：Docker 镜像、云 WAF 样本、远端推送。

---

## 2026-10-23 批次 D142 · 便携包组装/冒烟固化为脚本 + CI 桌面交付件 job

**本批**：
- `scripts/build-portable.mjs`（离线）：校验壳/sidecar 产物 → 按 Tauri 约定落成 `sqli-engine[.exe]`
  → 带 README/LICENSE + `manifest.json`（逐文件 sha256）→ 打 zip；任一步失败**非零退出**。
- `scripts/portable-smoke.mjs`：**干净解压**后启动，断言壳拉起 sidecar + 版本一致 +
  `authEnabled=true`，再清理进程与临时目录；非 Windows 输出 `[SKIP]`（不计通过）。
- npm scripts：`dist:portable` / `dist:portable:smoke` / `package:portable`。
- CI 新 job **`desktop-package`**（windows-latest，**仅 tag/手动**）：构建前端 + sidecar →
  `npx tauri build --bundles nsis`（有网 ⇒ 产出官方安装包）→ 组装便携包 → 冒烟 → 上传产物。
- 判据有牙（本地实测）：sidecar 故意不改名 → 冒烟 exit 1 且报出命名约定；正常包 → exit 0、0 残留。

### 待推进（仍未关闭）

- **CI 的 `desktop-package` job 尚未真跑过**（首次会在下一次打 tag 或手动 dispatch 时验证；
  本地无网跑不了 NSIS）。若它红了，先看两处：`build:sidecar` 在 windows runner 上的 SEA 冒烟、
  以及 `tauri build` 的 NSIS 工具链下载。
- `dist-portable/` 已进 .gitignore（内含 92 MB sidecar）；交付件由 CI artifact 或仓库外目录承载。
- Docker 镜像（本机无 docker；CI 的 docker job 覆盖）、真实商业云 WAF 授权样本、远端推送。

---

## 2026-10-23 批次 D141 · 免安装便携包（portable zip）+ 干净解压冒烟

**背景**：官方安装包需联网下载 NSIS，本机不通 ⇒ 产一个**离线可交付**的绿色包，且**干净解压后冒烟**。

**做法与产物**（仓库外，不入库）：
```powershell
$dst='D:\projects\sqli-v1.2.0-portable-win-x64'
Copy-Item <repo>\src-tauri\target\release\sqli-scanner.exe            "$dst\sqli-scanner.exe"
Copy-Item <repo>\src-tauri\binaries\sqli-engine-<triple>.exe          "$dst\sqli-engine.exe"   # 改名，壳按此名找
Compress-Archive "$dst\*" "$dst.zip"        # 38.7 MB（解压后 105.7 MB）
```
**冒烟**：解压到临时目录 → 启动 → 壳拉起 sidecar → `/api/health` = `1.2.0`
（`versionSource=env:ENGINE_VERSION`、`authEnabled=true`）→ 退出无残留。

### 待推进（仍未关闭）

- **NSIS/WiX 官方安装包**：需能联网的环境跑 `npm run package:win`（本机 `%LOCALAPPDATA%\tauri`
  为空、github.com 不可达）。
- Docker 镜像（本机无 docker/podman）、真实商业云 WAF 授权样本、`v1.2.0` 推送。
- 便携包目前是「手工组装」；若要进 CI，需把组装与干净解压冒烟固化成脚本 + job
  （本批因产物放仓库外、且无安装包链路，先手工留证）。

---

## 2026-10-23 批次 D140 · Cargo.lock 纳入版本互校（8 处 → 9 处）

**背景**：D139 跑完 `tauri build` 后 `Cargo.lock` 冒出一处改动——本仓包版本从 `1.1.1` 被
cargo 改写成 `1.2.0`。即 D127 的 8 处互校**漏了这份副本**，不真跑 cargo 就永远发现不了
（同一形状第三次复现：同一事实多份副本、缺一道互校）。

**本批**：`version-sync` 增加 `src-tauri/Cargo.lock（本仓包）` 判据（只认 `name = "sqli-scanner"`
之后的 version）+ 一例 selftest；目标数 8 → 9。判据：`version:check` 9/9 一致、selftest 6/6、
`gate:close` 22/22。

### 待推进（仍未关闭）

- 版本号互校仍**不覆盖文档里手写的版本号**（CHANGELOG/README 的历史段落刻意保留旧数字，
  不算漂移）；若将来要给「文档当前版本」立判据，需先定义哪些段落属于「当前」。
- D139 的其余待推进照旧：NSIS 安装包、Docker 镜像、云 WAF 样本、远端推送、靶场重拉配方。

---

## 2026-10-23 批次 D139 · 桌面壳 release 构建 + 真机冒烟 + MCP 手测

**背景**：评估里「桌面端零验证」「MCP 真机未验」两块一直挂着。本批补上（**代码未改动**）。

**本批实测**：
```powershell
# 壳 release 构建（不打包 installer）
npx tauri build --no-bundle        # Finished release profile in 2m15s → src-tauri\target\release\sqli-scanner.exe（12.9 MB）
# 真机冒烟：壳 → sidecar → 引擎
Start-Process src-tauri\target\release\sqli-scanner.exe
#   壳自动拉起 sqli-engine 子进程，引擎监听 127.0.0.1:4567
curl http://127.0.0.1:4567/api/health
#   → {"version":"1.2.0","versionSource":"env:ENGINE_VERSION","authEnabled":true,"exploitEnabled":false,...}
# MCP stdio 手测
'{"jsonrpc":"2.0","id":1,"method":"initialize",...}' | node server/bin/cli.js mcp
#   → protocolVersion 2024-11-05 · serverInfo.version 1.2.0 · 9 个工具
```

**真机确认的三件事**：① 壳能拉起/管理 sidecar；② D128 的第二道保险（Rust 注入
`ENGINE_VERSION`）在真实链路上生效（`versionSource=env:ENGINE_VERSION`）；③ 壳注入的一次性
token 生效（`authEnabled:true`，public 的 `/api/health` 仍可读）。冒烟后进程已清理。

### 待推进（仍未关闭）

- **NSIS 安装包未产出**：本机无 tauri 打包缓存（`%LOCALAPPDATA%\tauri` 不存在），NSIS 工具链要联网
  下载而 github.com 不可达 ⇒ 只到 `sqli-scanner.exe`（12.9 MB）。有网环境跑
  `npm run package:win` 即可产出安装包。
- **Docker 镜像**未构建（本机无 Docker）。
- **真实商业云 WAF 授权样本**（台账唯一 unverified 条目）。
- **`v1.2.0` 推送**（本机到 github.com:443 不通；bundle 已备）。
- 本机靶场是临时进程，重启后需按 D134–D138 的配方重新拉起（MariaDB 3306、DVWA 8099、
  VAmPI 5000/5001、Juice 3199 用 Node 22、Benchmark 9001+8443；3308 遗留沙箱 mysqld 待清）。

---

## 2026-10-23 批次 D138 · 本机起 OWASP Benchmark → 全量验收 25/25 全绿（0 FAIL / 0 SKIP）

**背景**：D137 后只剩 Benchmark 一个 SKIP。本轮发现本机已有它的源码与构建产物
（`.box-agent-scratch/BenchmarkJava-master`、`benchmark-db`；JDK17 在 `D:\tools\jdk`，
Maven 3.9.11 在 `D:\tools\maven`，`~/.m2` 里 hsqldb 2.7.4 与 cargo 的 Tomcat 都已缓存），
**不需要连 GitHub**。

**复现（照抄）**：
```powershell
$java='D:\tools\jdk\jdk-17.0.2\bin\java.exe'
$hsql="$env:USERPROFILE\.m2\repository\org\hsqldb\hsqldb\2.7.4\hsqldb-2.7.4.jar"
$bj='<repo>\.box-agent-scratch\BenchmarkJava-master'
& $java -cp $hsql org.hsqldb.Server --database.0 "file:$bj/target/db/benchmark.db" `
  --dbname.0 benchmarkDataBase --port 9001            # 必须常驻（antrun 的 fork 会被回收）
$env:JAVA_HOME='D:\tools\jdk\jdk-17.0.2'
cd $bj; mvn cargo:run -Pdeploy -Dspotless.apply.skip=true      # https/8443 自签
$env:BENCHMARK_BASE='https://127.0.0.1:8443/benchmark'
node e2e/acceptance.mjs --only=benchmark              # 或三清单全跑：BENCHMARK_CASES=.../cases-query.json
```

**结果**：基线 43/43 + 0/24、query 111/111 + 0/99、header 33/33 + 0/34 ⇒ **187/187、0/157**；
全量 acceptance **25 PASS / 0 BLOCKED / 0 FAIL / 0 SKIP（exit 0）**。

### 待推进（仍未关闭）

- **仓库外才能验的三件事**：真实商业云 WAF 授权样本、Docker 镜像与桌面打包、`v1.2.0` 推送
  （本机到 github.com:443 不通）。
- 本机依赖一旦重启需重新起靶场：MariaDB 3306、DVWA 8099、VAmPI 5000/5001、
  Juice Shop 3199（**Node 22**）、Benchmark 9001 + 8443；3308 有一份遗留沙箱 mysqld 待清。

---

## 2026-10-23 批次 D137 · 推翻「Juice Shop 本机不可复现」（24 PASS / 0 FAIL / 1 SKIP）

**背景**：README/TODO/`docs/verification-2026-10-22-full-sweep.md` 都写着 Juice Shop
「本机不可复现（需完整 Angular 构建，无法只部署 API 层），4 轮尝试失败」。本轮把它跑起来了，
**旧结论按 §3.5 作废**（台账 `juice-shop-runnable-local-d137`）。

**三个真实根因**：
1. 解压出的源码树**缺整个 `data/`**（partial 解压）——重解压 `juice.tar.gz` 恢复 228 条；
2. 前端依赖必须**扁平**装：`npm install` 崩 `null.matches`；`pnpm`（strict）报
   `Cannot find module '@codemirror/state'`；`npx pnpm@9 install --shamefully-hoist` + `ng build` 通过；
3. 必须跑 **Node 22**：Node 24 在 Windows 下扫搜索路由触发 libuv `fs-event.c:72` 断言，
   **进程当场崩**（裁判侧只见 ECONNREFUSED）；引擎的 validity-guard 正确判为「结论不可信」。

**复现（照抄）**：
```powershell
cd $env:TEMP\verify-labs; tar -xzf juice.tar.gz              # 恢复 data/
cd juice-shop-20.3.0\frontend
npx --yes pnpm@9 install --shamefully-hoist --no-frozen-lockfile
npx ng build --configuration production                     # 约 42s
cd ..; node_modules\.bin\tsc.cmd --ignoreDeprecations 6.0    # 根目录编译 build/
$env:PORT='3199'; <node22>\node.exe build/app                # Node 22，不要用 24
JUICE_BASE=http://127.0.0.1:3199 node e2e/acceptance.mjs --only=juice-shop
```

**结果**：Juice **2/2 真值、0/4 误报**；全量 **24 PASS / 0 BLOCKED / 0 FAIL / 1 SKIP（exit 0）**。

### 待推进（仍未关闭）

- 唯一 SKIP：**OWASP Benchmark** 未在本机起靶场（需 JDK+Maven+cargo，且源码要从 github.com 拉，
  本机到 github.com:443 不通）；单独复跑证据仍是 178/178、0/149。
- 真实商业云 WAF 样本；Docker 镜像与桌面打包；`v1.2.0` 推送。

---

## 2026-10-23 批次 D136 · 本机再补 VAmPI 裁判（23 PASS / 0 FAIL / 2 SKIP）

**本批**：外部裁判 2 号 VAmPI 在本机起真靶场（上游源码 + 现成 venv）。
两处踩坑写进配方，避免下次重复：

```powershell
$venv = "$env:TEMP\verify-labs\vampi-venv\Scripts\python.exe"; $src = "$env:TEMP\verify-labs\VAmPI-master"
$env:tokentimetolive='7200'      # 官方默认 60s ⇒ 整轮扫描中途全 401 ⇒ 真假恒等（假阴性）
Start-Process $venv -ArgumentList 'app.py' -WorkingDirectory $src -PassThru -NoNewWindow   # 5000 漏洞实例
Invoke-WebRequest 'http://127.0.0.1:5000/createdb'                                          # 建库灌种子
$env:PYTHONPATH=$src; $env:PORT='5001'; $env:vulnerable='0'
Start-Process $venv -ArgumentList 'D:\projects\sqli-scanner\e2e\vampi-lab\run_port.py' `
  -WorkingDirectory $src -PassThru -NoNewWindow   # 5001 参数化对照（cwd 与 PYTHONPATH 都要给源码目录）
```

**结果**：VAmPI **2/2 真值、0/5 误报、证据不足 0、Bearer 5 端点未测 0**；
全量 **23 PASS / 0 BLOCKED / 0 FAIL / 2 SKIP（exit 0）**。

### 待推进（仍未关闭）

- ~~2 个 SKIP：**Juice Shop**（需完整 Angular 构建产物，本机 4 轮未起）、
  **OWASP Benchmark**（需 JDK17 + Maven + cargo + HSQLDB）~~：**D137 已推翻 Juice Shop 那条**
  （本机真跑通、2/2 检出，真因是源码树缺 `data/` + 前端依赖需扁平装 + 必须跑 Node 22）；
  仍剩 Benchmark 一个 SKIP（其单独复跑证据已有 178/178、0/149）。
- 真实商业云 WAF 样本；Docker 镜像与桌面打包；`v1.2.0` 推送（需能出网的环境）。

---

## 2026-10-23 批次 D135 · 本机补齐 DVWA 裁判与数据泄露实证（22 PASS / 0 FAIL / 3 SKIP）

**背景**：D134 后只剩「外部裁判未起 + 数据泄露实证环境不满足」这类 SKIP。本批把本机**能起的起起来**：
真 DVWA（PHP 8.3 + 宿主 MariaDB 10.11）→ 外部裁判 3 号 + 数据泄露实证两条同时转绿。

**本机复现配方（下次直接照抄）**：
```powershell
# 1) 宿主 MariaDB（该 datadir 里已有 dvwa / sqli_lab / redteam_lab / param*-lab 等靶场库）
D:\tools\mariadb\mariadb-10.11.19-winx64\bin\mariadbd.exe --defaults-file=D:\tools\mariadb\data\my.ini `
  --port=3306 --secure-file-priv=D:/tools/mariadb/files --console
# 2) DVWA（config.inc.php 从 .dist 拷贝；env 驱动，关鉴权、默认 low）
$env:DISABLE_AUTHENTICATION='true'; $env:DEFAULT_SECURITY_LEVEL='low'
$env:DB_SERVER='127.0.0.1'; $env:DB_PORT='3306'; $env:DB_DATABASE='dvwa'; $env:DB_USER='root'; $env:DB_PASSWORD='root'
D:\tools\php83\php.exe -S 127.0.0.1:8099 -t <DVWA-master>
# 3) 验收
$env:MYSQL_HOST='127.0.0.1'; $env:MYSQL_PORT='3306'; $env:MYSQL_USER='root'; $env:MYSQL_PASSWORD='root'
$env:MYSQL_DATABASE='sqli_lab'; $env:WAF_GATE_PL='1'; $env:DVWA_BASE='http://127.0.0.1:8099'
node e2e/acceptance.mjs
```

**结果**：外部裁判 3 号 DVWA **5/5、0 误报、0 证据不足**（四形态）；数据泄露实证**成立**
（真库名 9 个、139 请求、3 条漏洞）；全量 **22 PASS / 0 BLOCKED / 0 FAIL / 3 SKIP（exit 0）**。

### 待推进（仍未关闭）

- 3 个 SKIP：Juice Shop / VAmPI / OWASP Benchmark 未在本机起靶场（VAmPI 有现成 venv 与源码，
  Juice 有已构建产物，Benchmark 需 JDK+Maven+cargo —— 属「起靶场」工作量，非能力缺口）。
- 真实商业云 WAF 样本；Docker 镜像与桌面打包；`v1.2.0` 推送（需能出网的环境）。

---

## 2026-10-23 批次 D134 · 环境路径/依赖不再伪装成能力退化（fileops 目录判定 + 红队 BLOCKED）

**背景**：本轮把全量 acceptance 在本机真跑起来（宿主 MariaDB 10.11 + 真 MySQL 8.0.28 沙箱），
最好结果 **20 PASS / 0 BLOCKED / 0 FAIL / 5 SKIP**。过程中抓到两个把环境记成能力的真缺陷——
与 D126「缺表被写成漏检」同形，按同一纪律修。

**本批**：
- `e2e/lib/fileopsPaths.mjs`（+5 例自证）：按 MySQL 语义解析可用目录（NULL 禁用 / '' 不限制 /
  '/dir/' 限定必须用它），优先级 显式 env > 实例自报 `@@secure_file_priv` > tmpdir 兜底。
- `e2e/fileops/exploit-{file-read,file-write}.e2e.mjs`：接入上述判定并**把目标路径打在 pre 行**。
  实测宿主限定目录下：fileWrite `{wrote:true,verified:true,via:"union"}`、fileRead 回读一致，
  `方式=宿主实例`（不再依赖沙箱重试）。
- `e2e/udf-lab/mysql_sandbox.py`：stdout/stderr 切 UTF-8 + replace，修掉 GBK 控制台下 `⚠`
  触发的 UnicodeEncodeError（它会把「沙箱重试」整条自愈链路崩成 BLOCKED）。
- `e2e/lib/redteamVerdict.mjs`（+8 例自证）+ `e2e/redteam-lab/env.mjs` + `acceptance.withRedteamLab`：
  靶场库不可用 ⇒ `[BLOCKED]` 显形（不再记成 0/19 检出率 0%）；env 输出改为捕获（原 `stdio:'ignore'`）。

### 待推进（仍未关闭）

- 数据泄露实证（extract-proof）仍需 DVWA @8099 起靶场；本轮未跑。
- 真实商业云 WAF 样本、OOB 真机（缺 PG）、Docker 镜像与桌面打包：同上。
- 沙箱实例 3308 有一份**上一会话遗留的 mysqld**（身份探测不认，`--start` 会拒绝复用并提示
  `--stop/--destroy`）；换机器或复跑沙箱套件前先清掉。
- `v1.2.0` 仍只在本机；推送需能出网的环境。

---

## 2026-10-23 批次 D133 · v1.2.0 发布复验（四项旧未决销账 + 全量验收 + 外部裁判）

**背景**：v1.2.0 tag 已在本地，但发布证据还停在 1.1.x/D121–D124；README 的
16 PASS / 6 FAIL / 3 SKIP 快照里还有 4 项能力级未决。本批在真 MySQL 8.0.28/10.11 上复跑，
把「未验证」从「发布阻断」降为「已补证/仍属环境边界」。

**本批实测**：
- 报告契约：`python e2e/run-with-sandbox.py e2e/contract/report-contract.e2e.mjs --drop-dir`
  → **8/8**，显式 UNION 点 union 通道检出（旧 FAIL 作废）。
- CRS PL1：`acceptance --only=waf-real,waf-auto` → **off=8/on=8、auto=8、误报 0**（旧 4/8 作废）。
- fileRead/fileWrite：MySQL 8.0.28 沙箱（`secure_file_priv` 限定目录）→ **均 PASS**；
  fileWrite `{wrote:true,verified:true,via:"union"}`，文件系统侧含标记。
- 全量 acceptance：**17 PASS / 0 FAIL / 8 SKIP**（8 SKIP 中外部 4 + fileRead/fileWrite 已单独补跑；
  OOB 真机缺 PG、数据泄露实证环境不满足仍未验证）。
- 外部裁判 v1.2.0：Juice 2/2、VAmPI 2/2+0/5、DVGA 1/1、DVWA 5/5、Benchmark 178/178+0/149
  ⇒ **187/187、0 误报**；证据 `e2e/results/external-sweep-2026-10-23-v1.2.0.md`。

### 待推进（仍未关闭）

- OOB 真机（PG COPY TO PROGRAM）与数据泄露实证：环境不满足，未验证。
- 真实商业云 WAF 样本仍缺；CRS 8/8 是仓库内执行器口径，不是云 WAF 绕过率。
- Benchmark 占 187 里的 178；`{call <过程名>}` 4 条真值未检出（已知边界）。
- Docker 镜像未构建/冒烟（本机无 Docker）；桌面打包未在本轮验证。
- `v1.2.0` 目前只在本机；推送/远端 tag 需单独授权（GitHub 443 曾不可达）。
- vitest 3→5 升级仍按独立批次处理（覆盖率口径需重定，不混进发布批）。

---

## 2026-10-23 批次 D127–D132 · 发布收尾

**背景**：`docs/release-readiness-2026-10-23.md` 逐项实测出 6 项 P0 + 5 项 P1；
本批把能从代码侧修的全部修掉，剩下的（依赖外部 MySQL/CRS 环境的）如实留在下面「待推进」。

**本批**：
- D127 提交 D125/D126 未提交工作（含未跟踪实现）→ version-sync 判据 3 处 → **8 处**
  （server/package.json + 两个 lock 的顶层与 `packages[""]`）→ 1.1.1 → **1.2.0**；
  台账两条失效 `refute_cmd` 修正。
- D128 sidecar 版本戳（SEA asset 内嵌 package.json + 解耦解析器 + 冒烟断言；
  Rust 侧 `ENGINE_VERSION` 第二道保险）；顺带修 build-sidecar 的 CJS bundle 新鲜度判据
  （只看目录 mtime ⇒ 会复用旧 bundle）。
- D129 `release-check` 在 CI 真跑（原来只跑 selftest）；greenguard / gate-recorder /
  coverage-calibration / readme-flag-coverage selftest 接线进 CI；`npx eslint` → `npm run lint`。
- D130 README 竞品表按 D102 重判（14/19、0/7）、Benchmark 按 D115/D117（178/178、0/149）、
  删 09-20 历史快照改 25 套件实测表、en README 17→25、AGENTS 口径同步。
- D131 fileWrite `wrote` 只由回读验证置位（新增 attempted/unverified）。
- D132 `sideEffectLedger` scanId 校验 + 浏览器出站闸门 + `npm audit fix`（server 0 漏洞）
  + CLI `-V/--version` + SECURITY.md 依赖状态与浏览器例外如实登记。

### 待推进

- ~~**CRS PL1 4/8 vs 基线 8/8**~~：2026-10-23 复跑 **off=8/on=8、auto=8、误报 0**
  （`acceptance --only=waf-real,waf-auto`，真 MySQL 10.11）。旧 4/8 数字作废。
- ~~**显式 UNION 注入点的 union 通道漏报**~~：2026-10-23 report-contract **8/8**，
  `union 技术应被检出` 通过（沙箱 MySQL 8.0.28 + schema 自愈）。旧 FAIL 作废。
- ~~**fileWrite 真闭环**~~：2026-10-23 MySQL 8.0.28 沙箱复跑 PASS
  （`{wrote:true,verified:true,via:"union"}`，文件系统侧含标记）；fileRead 同步 PASS。
  宿主 `secure_file_priv=NULL` 时验收仍 SKIP，属环境边界而非能力缺口。
- **vitest 3 → 5 升级**：已实测尝试并**回退**（2026-10-23，证据见下），不是"没时间做"。
  - 依赖可解：`vitest@5.0.5 + @vitest/coverage-v8@5.0.5 + @types/node@^24` 安装成功，
    功能面 **574/574 全过**、根包 `npm audit` → **0 vulnerabilities**（清掉 2 critical + 2 moderate）。
  - 两个卡点：① **覆盖率口径整体下移约 8pt**（statements 93.16 → 84.73、lines 91.5 → 87.3，
    低于既有的 88/88 阈值）——这是 v5 覆盖率语义变化，不是代码退化；按本仓纪律
    「不为变绿放宽校准阈值」，需要先按新口径重测再一次性重定基线（属独立批次）。
    ② 本地单跑耗时 90s → **242s**（v5 的模块隔离/导入统计变化；CI 并行档未测）。
  - 复现：`npm i -D vitest@5.0.5 @vitest/coverage-v8@5.0.5 "@types/node@^24"` →
    `npx vitest run`（过）→ `npx vitest run --coverage`（阈值红）。
  - 下次做这件事的顺序：先升 v5 → 用新口径重测覆盖率 → **同一批**重定 `vitest.config.ts`
    阈值与 `docs/_facts.json` → 再评估 CI 耗时；不要只改阈值。
- **Docker 镜像未实测**：`.dockerignore` 已排掉 `src-tauri/`、`e2e/`、`logs/`、`reports/`
  等 GB 级目录（D132），但本机无 Docker ⇒ 镜像构建与容器内冒烟仍未跑过；CI 的 `docker`
  job 会兜这一层，首次推送后看它。
- **远端历史**：本地比 origin/master 多 50+ 提交且 `origin/master` 在本地已 gone；
  推送前需确认 force-push 策略与 tag 归属（v1.2.0 只在本地打过）。

---

## 2026-10-22 批次 D126 · 验收前置 schema 自愈

**背景**：全方面验证里 `pentest-lab` 8/11、`real-mysql-lab` 3/11，报告写成「真值漏检」。
同代码同机器 A/B 证明是**测试库缺表**（空库 1/11 与 3/11；有表 11/11 与 11/11）——
环境缺失被伪装成引擎退化，门禁红得指错方向。

**本批**：
- `e2e/lib/sqliSchema.mjs`：`probeSqliSchema` / `ensureSqliSchema` / `schemaVerdict` /
  `assertSafeDbName`（库名白名单）。
- 四处共用：`init-db.mjs`、`pentest-lab/verify.mjs`、`real-mysql-lab/verify.mjs`、
  `acceptance.mjs` MySQL 前置（自愈/失败都写进报告前置行）。
- 单测 11 例 + 缺陷注入复验；空库跑两套件 → 2 PASS / exit 0。

### 待推进

- **MySQL 8.x 方言复验**：本轮只在 MariaDB 10.11 跑通 11/11；CI 的 MySQL 8.x 未同口径复跑。
- **其他套件的隐性数据依赖**：`blackbox-lab` / `fullchain-lab` 等同样假设库里有表，
  是否要一并接 `ensureSqliSchema` 需逐个确认（它们登记为参考靶场，暂不动）。
- **fileWrite 的 `wrote` 置位条件**：本轮未改（环境侧是 `secure_file_priv` 目录不匹配；
  但「未验证落盘却置 wrote」仍应单独修，见验证报告 P0-4）。

---

## 2026-10-22 批次 D125 · 人工裁决（finding triage）

**背景**：真实渗透交付需要「人确认/误报/接受风险」的标注，而报告只有引擎命中；
顾问在外表另记一份，复扫后必然漂移。

**本批**：
- `services/findingTriage.js`：稳定指纹 + `<ledger>/triage.json` 原子存储 + `attachTriage`。
- `PATCH /api/scan/:id/findings/:findingId/triage`；报告查看/导出/MCP 统一合并。
- CSV/MD/HTML 增裁决列与汇总；SARIF `properties.triage` + 误报 external suppression。
- Web UI 裁决控件（状态下拉 + 备注 + 保存）与卡片芯片；zh/en 文案。
- 测试 6 + 3；浏览器实操确认/误报两态；typecheck/build/i18n/gate 全绿。

### 待推进

- **批量裁决**：按技术/风险/参数批量设置（当前逐条）。
- **裁决审计**：记录操作者与变更历史（当前只存最后状态 + updatedAt；多用户部署前必须补）。
- **MCP 写入**：MCP 目前只读裁决（`get_findings` 透传）；是否暴露 `set_finding_triage`
  需先定授权边界（代理不应替人做交付结论）。
- **跨实例存储**：当前单进程原子写；多副本部署需外部 KV/DB + 并发控制。

---

## 2026-10-21 批次 D124 · 覆盖范围披露（未覆盖面 + 浏览器降级进报告）

**背景**：报告写 `no_vulnerability_detected` 时，用户分不清「测了没洞」与「压根没测」。
两处事实只活在日志/配置里：① 默认 `level=1` 只测 URL query + POST body
（cookie/header/path/表单四类面从未进入检测）；② `--crawl-browser` 在 playwright/浏览器
不可用时静默降级为 HTTP 爬虫，SPA 的 XHR 接口面整体丢失——而 playwright 在
`devDependencies`，生产 `--omit=dev` 必然触发。

**本批**：
- `scan/discover.js`：`uncoveredSurfaces(config)` + `annotateSurfaceCoverage` ⇒
  `summary.uncoveredSurfaces` / `uncoveredSurfacesHint`（带开启方式，随开关收缩）。
- `TargetParser.js`：降级时记录 `target.crawlBrowserFallback` ⇒
  `summary.crawlBrowserFallback` / `crawlBrowserHint`（点明 SPA 接口面可能未发现）。
- 两字段都只在事实成立时出现；未开启/浏览器可用时不写，避免假警示。
- 测试 7/7（降级替身 2 + 未覆盖面 5，含真实 `ScanManager` 端到端）。

**外部核验**（2026-10-22）：5 裁判 187/187 无回归，新字段 8/8 场景无假阳性
（Juice/VAmPI/DVWA/DVGA + Benchmark header），acceptance 4 PASS。证据
`e2e/results/external-sweep-2026-10-22-post-d124.md`。

### 待推进

- **playwright 依赖位置**：本批只做披露；生产部署 `--omit=dev` 仍会降级。候选：
  移到 `dependencies`/`optionalDependencies`，或在启动横幅显式告警（两者可并存）。
- **真实 SPA 复现**：降级阳性路径目前由本地替身制造，未在真实 SPA 目标上复现。
- 未覆盖面清单目前是配置级静态判定；`--crawl-browser` 实际发现到的接口面未参与
  「覆盖/未覆盖」的动态核算（若后续要精确到「本次发现了多少面、测了多少面」需另立批次）。

---

## 2026-10-21 批次 D123 · 「未验证注入面」显形（P0 第一件事：WAF 场景给正式结论）

**背景（用户视角的缺口）**：问「能当真实渗透工具用吗」时，最该补的不是检出率，而是
**目标挂了 WAF 时能不能给严肃结论**。现状是：整体健康、局部注入面被吃掉 ⇒ 报告写
`no_vulnerability_detected`，不说「有 N 个面根本没送达 payload」。

**根因（实测）**：`detect.js` 的 `fullyTestedPoints.add(point.id)` **无条件执行**——403 拦截
不抛错 ⇒ 被拦的点也算「跑完」。`validity` 是整轮级、`verdict` 只在整轮不可信时翻转，
看不见中间态。

**本批**：
- 新增 `scan/unverifiedSurfaces.js`：按注入面摊开 + 生成结论句。
- `detect.js`：`blockHitsSnapshot` / `attributePointBlocks` ⇒ `point.blockedRequests`（点级归因）。
- `scanRunner.js`：`annotateUnverifiedSurfaces` / `buildVerdictNote` ⇒ 未验证面**进 verdictNote**。
- `AGENTS.md` §2 判读表补一行（代理最容易读错的第四件事）。

### 待推进（本批之后，按原顺序）

- **P0 剩余**：真实云 WAF 授权样本采集（`docs/WAF-真机样本采集-runbook.md` 已就绪，缺真实流量）。
  没有它，WAF 侧仍只能给「可解释结论」，给不出绕过率。
- **P1**：真实形态样本（SPA / 签名接口 / 网关重写 / GraphQL variables）替换 Benchmark 权重。
- **P2**：18 库分层里 DM8 / TiDB 提到真引擎验证。
- ~~**顺带**：`playwright` 在 `devDependencies`，生产部署（`--omit=dev`）时 `--crawl-browser`
  静默回落 HTTP 爬虫 —— 应在启动横幅显式告警。~~ **D124 已把降级事实写进报告**
  （`summary.crawlBrowserFallback`）；依赖位置仍未改，生产部署仍会降级 → 见 D124 待推进。
- **环境债（D123 发现）**：Node v24.18.0 / Windows 下含 HTTP 服务端的测试文件在**进程退出**
  触发 libuv 断言（`win/async.c:94`），整个文件被判 fail 而用例全过；`git archive HEAD` 隔离
  复跑同样崩溃 ⇒ 运行时缺陷，待评估 Node 版本或改用 `--test-isolation` 规避。

---

## 2026-10-21 批次 D122 · 外部靶场全量复跑（5 裁判同轮）

**背景**：D121 之后五个外部靶场的结论分散在各自旧报告里，且汇总口径**已过期**：
`external-judge-sweep-2026-10-21.md` 写「DVWA 4/4、VAmPI 安全 0/2、合计 185」，而
D113 当天给 DVWA 加了第 5 个真值点（medium 盲注 POST）、给 VAmPI 加了 3 个 Bearer
安全端点 —— 当日 d113 运行的实测结果就是 5/5（该 `.log` 按 `.gitignore` 不入库；
数字内联在 `e2e/dvwa-lab/results/external-judge-2026-10-20-dvwa.md`）。汇总没跟上，属**口径腐烂**。

**本批**（不改引擎代码，只重搭靶场 + 复跑 + 修口径）：
- 五个靶场全部在本机**从零重搭**：Juice Shop v20.3.0（含前端构建）、VAmPI 双实例、
  DVGA、DVWA（PHP 8.3 + MariaDB 10.11）、OWASP Benchmark（JDK17 + Maven + HSQLDB + cargo）。
  补齐 `e2e/vampi-lab/run_port.py`（README 引用但目录内缺文件）。
- 同轮全量复跑：**真值 187/187 可打穿、安全端点误报 0、证据不足 0**。
  其中 Benchmark 按三份清单全量跑（query 210 → 111/111 + 0/99；header 67 → 33/33 + 0/34；
  基线 74 → 43/43 + 0/24），与 D117 的 178/149 逐条吻合。
- `acceptance --only=juice-shop,vampi,dvwa,benchmark` → **4 PASS / 0 FAIL / 0 SKIP**。
- 口径修正（§3.5：保留旧数字并标注作废）：DVWA 真值 4→5、VAmPI 安全分母 2→5、
  合计真值端点 185→**187**；D121 前「只补跑 DVGA、其余沿用旧证据」的说明作废。
- 证据：`e2e/results/external-sweep-2026-10-21-full.md`（数字内联，不依赖日志）、
  `e2e/dvwa-lab/results/external-judge-2026-10-21-dvwa-rerun.md`；台账新增
  `external-judge-sweep-2026-10-21-5judges`（verified），并给 `external-judge-dvwa-d112`
  补 5/5 与复跑证据。

### 待推进

- `{call <过程名>}` 4 条真值仍未检出（已知边界，单列不计入 178）——P0 ② 仍在。
- Benchmark 仍占 187 里的 178：外部样本**严重不均衡**，别拿 187/187 说「通用检出率」。
- DVGA 要转稳定门禁，前置仍是「靶场需手动起 + 只有 1 个 GraphQL 真值端点」。

---


## 2026-10-21 批次 D121 · GraphQL 查询串内联值位注入（P0 ① 收口）

**背景**：D114 外部裁判 DVGA 真值点 `pastes(filter)` 0/1 —— 旧 JSON 叶子通道把**整个
`query` 字符串**替换成 payload，GraphQL 解析层直接 400，注入值从未进 SQL；D120 修完
表单路径后，它仍是唯一未打穿的外部真值点。

**本批**：
- 新增 `server/src/engine/graphqlInline.js`：GraphQL 查询串词法扫描（双引号字面量/
  转义/注释；block string 跳过）+ 编码与按区间替换。边界：只处理内联字面量，
  variables 走既有 JSON 叶子通道，裸 `application/graphql` 不支持。
- `TargetParser._collectGraphqlQueryLeaf`：`query` 字段像 GraphQL 时只生成
  `carrier='graphql'` 的内联字面量点（如 `query.filter`），不再回退整串点；同名字面量
  以 `param[2]` 区分；数组路径 `0.query.filter` 可用。
- `injection.buildGraphQLBodyRequest`：clone `jsonBody`，只替换目标字面量，保留查询
  骨架/其他字段；基线逐字不变。`_resolveJsonParent` 复用于 JSON 叶子路径（抽出
  `applyJsonBodyInjection`，`buildInjectionRequest` 圈复杂度 91→78）。
- `prefilter.skipStaticPoints`：GraphQL 点不参与同值去重（`field(a:"x", b:"x")` 只测
  一个会静默漏另一个），仍参与静态哨兵。
- 回归：`server/tests/graphqlInline.injection.test.js` 12 例（发现/构造/转义/多字面量/
  batch/variables/非 GraphQL `query` 零回归/区间失效）+ `graphqlInline.scan.test.js`
  2 例（本地同构靶场 + 真 `ScanManager`：检出且安全点零误报）。

**外部实测**：`DVGA_BASE=http://127.0.0.1:5013 node e2e/dvga-lab/run.mjs` 连续 3 轮：
真值 **1/1**（union/error/boolean，98 请求）、安全 `search(keyword)` **0 误报**
（124 请求）、无 filter resolver 0 点/0 请求结构对照、证据不足 0；证据
`e2e/dvga-lab/results/external-judge-2026-10-21-d121.md`。台账：
`external-judge-dvga-d121` verified；`graphql-inline-injection-gap` /
`external-judge-dvga-d114` refuted（旧 0/1 保留作历史）。

**边界**：单端点样本，不外推 GraphQL 通用覆盖率；block string / 裸
`application/graphql` 未覆盖；DVGA 仍为参考靶场，不接 acceptance/run-all。

### 待推进

- **DVGA 转稳定门禁的前置**：靶场需手动起（Python 依赖）+ 只有 1 个真值端点；
  要接 CI 需容器化或补多端点样本，否则只是「参考证据」。
- **P0 ② `{call <过程名>}`**：Benchmark 4 条真值未检出（327 条有效覆盖之外单列）。
- **P0 ③ 发现阶段签名爬虫 + 外部裁判进 CI**：`--request-script` 尚未用于 crawler；
  外部裁判多数 optional，CI 不稳定。

---

## 2026-10-21 批次 D120 · 表单伴随字段 + GET 表单 url 点（接手并发会话未提交工作）

**背景**：DVWA low `/vulnerabilities/sqli/` 真机自测暴露 D112 的**第二条路径**（那次修
`--body` 生成点，这次是表单爬取）：① 按钮/提交控件没采集 ⇒ `isset($_REQUEST['Submit'])`
不成立 ⇒ 查询不执行；② GET 表单生成 body 点 ⇒ axios 发 GET 不带 body ⇒ 参数没发出去。
两者都表现为「响应恒等于基线」的静默 0 检出。

**本批**：接手并发会话工作区里未提交且语法不合法的 `TargetParser.js`（最小语法救援：
`_parseForms` 多一个 `}`，把 textarea 采集踢出循环、`return forms;` 掉到类层级），
不改其设计意图；`_parseForms` 拆 `_collectInputs`/`_collectTextareas`（44→23 行），
两处「表单→注入点」收敛为 `_pushFormPoints`；复杂度基线三条同步下调；
crawl/forms 测试同步新语义并新增「按钮进 formValues 但不生成注入点」用例。

**真机 A/B（DVWA low，本机复现）**：修复前 `actionUrl=…/sqli/#`（无 Submit、无 query）、
verdict `no_vulnerability_detected`（0 条，退出码 0）；修复后
`actionUrl=…/sqli/?id=&Submit=Submit#` + `formValues={Submit:"Submit"}`、verdict
`vulnerability_detected`（**3 条**，退出码 2）。

**验证**：服务端全量 3691 例 0 fail；表单/爬取 46/46；复杂度守卫通过；三个外部裁判
复跑零回归（Juice 2/2+0/4、VAmPI 2/2+0/5+Bearer、DVGA 0/1 按设计红）。

### 待推进

- ~~**P0 ① GraphQL 内嵌注入点**（`graphql-inline-injection-gap`）~~：**D121 已完成**
  （DVGA 1/1，连续 3 轮；`carrier='graphql'` 内联字面量点）。
- **`<select>` 采集**：取值需解析 selected option，场景较少，按需补。
- DVWA 靶场起法已固化在 `e2e/dvwa-lab/README.md`；本机资产 `/d/tools/{php83,mariadb,jdk,maven}`。

---

## 2026-10-21 批次 D119 · 回显剔除变体矩阵化（P0 ②）

**背景**：外部靶场自测中 DVGA 抓到的假阳性（JSON 转义回显未被剔除）是回显剔除这条线的
**第 5 次同族复发**（09-16 URL/HTML 实体 → 09-17 SQL/反斜杠 → 10-20 JSON 转义）。
每次都是「抓一个补一个、只测那一个」，其余形态继续漏。

**本批**：`echoStrip.js` 抽出 `echoVariants()`（变体清单 + 逐形态实测出处写进 JSDoc），
补 Unicode `\uXXXX` / 双重 URL / base64 / 截断型回显最长前缀剔除（阈值 16）；
新增 `server/tests/echoStrip.variantsMatrix.test.js` 16 例矩阵契约，
§A2 钉住「变体生成器必须覆盖矩阵全部形态」。
修了首版两条假绿用例（base64 probe 用编码串、截断长度覆盖关键字全字）。

**实测**：矩阵 16/16；缺陷注入（摘 4 个新形态）→ 4 条红、还原 → 16/16；
回显/报错通道相关测试 59/59 绿（`errorParse` 因并发会话半写 TargetParser 而红，非本批）。

**台账**：`echo-strip-variants-coverage-d119`（verified）。

### 待推进（P0 ① 未动）

- ~~**结构化文本内嵌注入点**（GraphQL / batch / 嵌套 JSON）~~：D121 已完成 GraphQL
  查询串内联字面量（DVGA 1/1）；batch 数组路径与 variables 通道有测试，但其他结构化文本
  （如 GraphQL block string）仍未覆盖。
- 矩阵后续形态候选（未实测到，不进矩阵）：XML 属性回显、十六进制转义、各语言特有转义。

---

## 2026-10-19 批次 D108 · Collaborator-Everywhere 式背景 OOB 哨兵（P1-5 收口）

**背景**：P1-5 —— interactsh（D87）已就绪，但 OOB 仍是 opt-in 通道：risk=1 技术门控剔除 OOB、
被预筛选/静态判定跳过的点、以及根本没生成注入点的请求头，全程零 OOB 标记 ⇒ 无回显目标静默假阴性。

**本批**：新增 `scan/oobSentinel.js` 背景哨兵——向「选定技术没覆盖的面」（跳过点 / `headerParams`
未生成头点 / 配置常见头 / 未测完点）播撒 OOB token，任一回连即确认无回显注入；`oobWaiters.js`
共享 `waitForAnyTokenIn`（三方同接口）；命中清掉 `noInjectionPoints` 误导标记；CLI `--oob-background`
+ REST `guardOobBackground` 净化；默认关（零行为变化）。

**实测**：真 oast.pro 链 `e2e/oob-interactsh-lab` 场景 A+B 全过（场景 B：无 query + 头传参 +
技术不含 oob → header 面回连检出 1 条）；单测 15 例；gate 全绿。

### 待推进（从 P1-5 拆出）

- **P1-6 自建协作端一键部署**：公共协作端回连记录归运营方；自建 docker-compose（公网域名 +
  DNS 委派）仍待做（底账 P1-6 原文）。
- **哨兵面穷尽化**：当前只保证「每个面一次机会」（预算封顶轮转），预算内未轮到即不播撒；
  若未来要「穷尽每个面 × 每库」，需按请求预算调 `maxRequests`（上限 200）。

---

## 2026-10-18 批次 D107 · tamper 手写字面量扫描收口（P1-4 收口）

**背景**：台账「25 个复杂插件未迁 walkLiterals」系 D57 时点快照。逐文件重审实况：手写引号
状态机共 7 个 —— 白名单 4 个 + 3 个因变量名（inQuote/inStr）逃过守卫 grep。

**本批**：`literalWalk.js` 新增 `maskLiterals`（长度保持打码）；if2case / ifnull2casewhenisnull
（字面量内 `IF(`/`IFNULL(` 不再被误改写）与 plus2concat / plus2fnconcat（转义引号、双引号、
注释三类误改修正）共 4 个迁移；守卫扩到四变量全集 + 剥注释比对，白名单 4→3。
A/B 42 例差 8 处（全为修正向）；上游 doctest 7/7；tamper 三门禁全绿。

### 待推进（从 P1-4 拆出，均已白名单点名）

- **literalWalk 反引号/块注释扩展**：space2comment 五态机（反引号 + `/* */`）与
  space2morehash 两遍扫描要迁 walkLiterals 需先把抽象扩到反引号/块注释语义（独立批次）。
- **scalarselectinline 逃逸启发式**：hasClosingQuote/isEscapeQuote 与 8 轮收敛是定制语义，
  维持现状；若未来引号判据再出事，应以 quoteScan 扩展真源而非就地打补丁。

---

## 2026-10-18 批次 D106 · paramName「ORDER BY 固定后缀」形态（P1-2 收口：序数差分探针）

**背景**：P1-2 —— `WHERE ${k} = ?` 属可注释形态（D93 覆盖）；键名拼进 ORDER BY 位置且后跟
固定尾部语法（`ORDER BY ${k} DESC`）时既有通道全盲（真 MySQL 靶场实测：三通道 64 请求零
检出）。布尔载荷退化为常量排序（§M 老坑）、UNION 在 ORDER BY 之后语法不可表达。

**能力**：`detectorSupport/orderByKey.js` 序数差分验证器（P1=`{k}, 1-- -` 合法序号 vs
P2=`{k}, 9999-- -` 序数越界报错；分化 + 复核轮；反射剥离零误报；只对标准赛道零命中的
非 XML 参数名点补测，已命中点零开销）。

**实测**：param-name-lab 扩 `/colsort`（`ORDER BY ${k} DESC`）三判据：
`sortVuln=1 sortParamNameHit=1 sortOff=0 sortSafe=0`（修复前零检出）；acceptance 1 PASS；
单测 21 例（+D106 三）。

### 待推进

- **XML 元素名在 ORDER BY 位置**：`{tag}, 9999` 非法 NameChar ⇒ 序数探针不可承载；
  候选=错误差分通道（合法名触发/不触发错误页），与 P1-1 错误差分余项同族，需错误可控靶点。

---

## 2026-10-18 批次 D105 · XML body 元素名注入面（P1-1 收口：算术位移探针）

**背景**：P1-1 余项（D103 留的 XML 元素名面）。NameChar 不允许空格/引号 ⇒ 布尔/UNION 载荷
发出即畸形报文（不以畸形报文换检出）；底账建议的算术位移方案本批落地：B=`tag`、
P0=`tag-0`（恒等）、P1=`tag-1`（位移），判据 P0==B ∧ P1≠B + 复核轮，归类布尔差分族
（technique='boolean'），专用验证器不进通用检测器赛道、WAF tamper 重跑亦排除。

**实测**：param-name-lab 扩 XML 三判据（`xmlVuln=1 xmlParamNameHit=1 xmlOff=0 xmlSafe=0`，
安全端点零误报、开关语义真实），acceptance 1 PASS / 0 FAIL；单测 18 例（D93 三 + D103 七 + D105 八）。

### 待推进

- **错误差分通道**（P1-1 余项转挂）：字符串列上 `tag-0` 恒等因隐式数值转换不成立 ⇒ 当前诚实
  假阴性；可评估错误差分（合法名触发/不触发 SQL 错误页/状态码差异）作第二判据族，
  需先造错误可控靶点（不靠错文回显）。
- **ORDER BY 位置形态**：`ORDER BY ${tag}` 拼接无固定值参照，位移探针不适用；另立形态探针。
  （[D106] query/JSON 键名侧已落地序数差分探针；XML 元素名侧仍待错误差分通道。）

---

## 2026-10-18 批次 D104 · CI macos 提取器判据抖动响应（墙钟 → 请求预算双护栏）

**背景**：D103 推送（run 276 = `39130198438`，`13a9f873`）macos 腿红：`extractor.timeBaseline.test.js`
「慢目标上从不延迟」用例 15s 墙钟截止时已发 239 个请求——慢 runner 定时器抖动把「零额外延迟」
探针系统性读成恒真 ⇒ 判定链失控；墙钟红得不可解释（像 load 慢，实为失控）。windows 腿 fail-fast 连带取消。

**改动（仅测试护栏）**：`extractWithDeadline` 在墙钟之外加**请求预算护栏**（200ms 轮询，>100 判红，
消息含实测口径）。请求计数与 runner 快慢无关，是失控的直接证据：修复后单表达式提取实测
tb-ok=34 / tb-null=11，取 100 = 3 倍余量。反例自证：预算降 5 → total=7 即触发（先于墙钟）。
与 D96「故障②墙钟改请求预算」同一教训：不拿墙钟当唯一判据。

### 待推进

- 观察后续 3-5 次 CI macos 腿：若再出现「判定链失控」实况（预算护栏红或墙钟红），
  考虑把不变量下移产品侧（提取器自持请求预算），而非只在测试护栏兜底。

---

## 2026-10-18 批次 D102 · P0-5 台账收口（versioned 覆盖口径 + paramminer 同题对照）

**A · tamper versioned 族（覆盖口径关闭）**：上游 5 个示例的**默认件**形态差异保留 drift 点名
（默认链是否切换待真机 A/B）；上游形态由复刻件（*nospace / *open / *block）承载，对拍脚本 ALIAS
段机械比对 **5/5**（复刻件缺失/漂移直接判红，无豁免位）。台账 `tamper-versioned-parity` 改写为
覆盖口径 → verified；AGENTS.md §四行同步。

**B · paramminer（改写措辞 + 实测量化）**：新真靶场 `e2e/param-mine-lab`（隐藏参数 kw 只在字典里，
不在任何链接表单；开挖掘 3/3 检出、关挖掘 0、安全点 0，已接 acceptance 与 run-all）；同题对照
（redteam 口径：同参 `--level 2 --dbms=mysql`、各 3 轮多数决）：我方零告知 3/3；sqlmap 零告知
0/3、全告知 3/3 ⇒ 差异在**发现环节**。台账改写为「提供 sqlmap 所没有的主动发现能力」→ verified。

**顺带实锤（判定脚本自伤）**：redteam `sqlmap-bench.mjs` 裸词正则 + neg-AND 两处自伤 ⇒ 旧
`results-sqlmap-runs3.json` 的「sqlmap 16/19、6/7 误报」实际 **14/19、0/7**（重算文件
`results-sqlmap-runs3.rescored.json`；旧文件与 archive 纪要留痕不重写；bench 正则已修正）。

### 待推进

- 重跑 redteam-lab sqlmap-bench（需 PG 常驻 + env.mjs）刷新修正后 runner 的新基线（当前用重算文件佐证）。
- 同族审计：blackbox-lab `sqlmap-bench.mjs` 的「pos && !neg」在多参数混合日志上同样会反向误杀
  （本批只修了 redteam 侧）；`sqlmap-benchmark/run.mjs` 的 `hit` 口径一并复核。

---

## 2026-10-17 批次 D93 · 参数名注入点（`--test-param-names`，吸收队列 #7）

**缺口**：后端把 query **键名**拼进 SQL（`WHERE ${Object.keys(req.query)[0]} = ?`、键名当列名
的 `ORDER BY`），值参数化 ⇒ 值注入扫不到。

**三处接缝**：TargetParser 生成 paramName 点（`originalValue` = 键名本身）·
injection.js 改键名保值（基线保持原键名）· boundary 跳过闭合探测 · prefilter 不剪枝。

**实测（真 MySQL 靶场 `e2e/param-name-lab`）**：vuln=2（命中点全为 paramName）、
开关关闭=0、安全白名单点=0。单测 4 例。

### 待推进

- JSON/XML **键名**注入面（本批只做 URL query 键名）；
- [D103 2026-10-18] **JSON body 键名面已补**（`Object.keys(req.body)[0]` 当列名拼 SQL 同型；
  carrier='json' 键名点 + 改键保值构造 + lab 新增 `/colfilter-json` 三判据实测全过）；
  本项原「e2e/param-name-lab 接入 acceptance/run-all（当前需手动跑）」的描述自 D95 起已过时，随批更正。
- 余 **XML 元素名**面（P1-1 剩项）：载荷字符集受 XML NameChar 约束（布尔载荷含空格/引号
  ⇒ 发出即畸形报文）⇒ 需专门探针（算术位移/错误差分），另批。
- paramName 点的 union 通道在「键名后还有固定后缀」的拼接形态下可能被截断（本批靶点
  `WHERE ${k} = ?` 属可注释形态；`ORDER BY ${k} DESC` 这类尾部固定语法未覆盖，需另造靶点）。

---

## 2026-10-17 批次 D92 · D91 的两个遗留口子

**① REST 入口 auth.headers 夹击面**：CLI 侧 `--test-headers` 的注入点头会从 `auth.headers`
删除（251-261），REST（`sanitizeStart`）没有等价逻辑 ⇒ `auth.headers` 同名副本经
`mergeAuthHeaders` 覆盖语义把注入值顶回原值 ⇒ header 类注入点静默假阴性。
修复：`sanitizeStart` 补去重（非 cookie 头，大小写不敏感；cookie 不删，与 CLI 同口径）。
判据 4 例 + 变异验证（路径不可达 ⇒ 2 红）。

**② 红队判据 90%→100%**：18/19（95%）曾判 PASS，而那正是 D91 的真回归
⇒ 阈值容错把「漏整类注入点」吞成通过。`gate-check.mjs` 与 acceptance assert 同步收紧为
**全中 + 零误报**；注入 18/19 验证 ⇒ FAIL exit=1（旧判据 PASS）。

### 待推进

- Cookie 之外的**其他注入点形态**（url/body/header/二阶）与 auth 配置的交互是否还有同类
  夹击（本轮已覆盖 header 的 REST 路径；CLI 与 REST 的去重口径应长期保持一致，可考虑抽共享函数）；
- 商业云 WAF 真机样本（D89 遗留）、62 家其余 44 家外部对拍源；
- versioned 注释形态 —— **已关闭（D102 2026-10-18）**：上游形态由复刻件承载并纳入 ALIAS 比对 5/5，台账转 verified（覆盖口径）；默认链切换仍待真机 A/B。

---

## 2026-10-17 批次 D91 · Cookie 注入点静默假阴性回归修复（推翻协议落地）

**反证**：10-17 acceptance 红队 **18/19**（D11-cookie 漏），台账/README 却写 19/19
（证据 10-05 三轮，D11 当时全命中）⇒ 真回归。

**根因（抓包实证）**：`--header "cookie: uid=1"` 被存进 **headerParams + config.auth.headers 两处**；
cookie 注入点构造后请求头同时含 `cookie=uid=1`（原值小写）与 `Cookie=uid=<注入>`（大写）。
axios 1.20.0 的 `AxiosHeaders.set` 同名头**后写赢** ⇒ 原值在后 ⇒ 服务端永远收到原值 ⇒
124 个探针全打在未注入值上 ⇒ 门控真假恒等 ⇒ 「未检出」（与「这个站没注入」同形）。
引入点：`5db14b8` 升 axios 1.18.1→1.20.0；Node 22/24 与 D88 boundary 候选表均已对照排除。

**修复**：A 构造层 `injection.js` cookie 分支删所有大小写同名键后单键写入；
B 发送层 `requestContext.js` `mergeAuthHeaders` 的 auth.headers Cookie 同名且已有 Cookie 时跳过。
判据 `server/tests/injection.cookieHeaderCollision.test.js` 6 例，双向变异验证（删 A/B 各 1 红，还原即绿）。

**修复后实测**：D11 命中（union+error+boolean，61 请求）；红队 **19/19、0/7 误报**；
F18 上次 acceptance 的引擎崩溃码（0xC0000409）**未复现**，留观不立结论。

**台账**：`detect-benchmark-redteam-26` → **refuted**（旧 19/19 证据作废、数字保留）；
新证据另立 `-d91` 条目；README 四处口径（R2 表/sqlmap 对照表/验收表/D6 注释）按推翻协议更新。

### 待推进

- ~~全量 acceptance 复跑~~ **已完成（10-17 晚，分三批 `--only` 跑，避开全量 20 分钟单测预算）**：
  单测 PASS（3606 例 / 3604 pass / 0 fail / 2 skip）；MySQL 依赖 12 套件 **12/12 PASS**
  （含上午 BLOCKED 的刁钻靶场 11/11、检测回归 19/19、真 MySQL 11/11、报告契约 8/8、
  CRS 三件套、WAF A2/A3、批量隔离、登录编排）；红队 PASS（**19/19、0/7 误报**）。
  当次仍 SKIP 的 5 个为环境缺失（PG 5432 未监听、secure_file_priv=NULL、Juice Shop /
  interactsh 环境不满足）——**未覆盖即不计过，也不假装全量**。Juice Shop 已于
  2026-10-19 D109 补跑通过（2/2 检出、0/4 误报，见
  `e2e/juice-shop-lab/results/external-judge-2026-10-19.md`）。
- D91 类问题的**通用化排查**：还有哪些注入点形态会被 auth.headers 副本夹击（当前只修了 Cookie 同名）；
- 商业云 WAF 真机样本（D89 遗留）、62 家其余 44 家外部对拍源。

---

## 2026-10-20 批次 D118 · 「可提交报告」核验：修数据实证 + SQLite3 误报

**起因**：评估「一个目标 → 可提交报告」。真靶场跑一遍四件套后逐条打分，发现两个「做错了」：
① `--dbs` 拿到 payload 残片（回显 payload 使标记自匹配）⇒ 修为提取前 stripEchoedPayload；
② 静态文档页 `<h2>SQLite3 SQL Injection</h2>` 命中裸签名 ⇒ 报 3 条 High 假漏洞
⇒ 收紧 SQLite3 签名 + 补 SQLite 强特征。

**新增**：acceptance 第 25 套件 `extract-proof`（真库名，非残片）；errorSig 语料守卫。

**当前结论**：单目标（URL + 参数 + 认证）已能一条命令出可提交报告。

### 待推进（按优先级）

1. **表单点被预筛选误杀**（接「给域名自动爬」的最后一公里）：
   `node server/bin/cli.js -u "http://127.0.0.1:8099/vulnerabilities/sqli/" --forms --level 5
   --cookie "security=low; PHPSESSID=x"` ⇒ 发现 3 点、预筛选跳过 3/3、0 检出；
   同目标 `--method POST --body '{"id":"1","Submit":"Submit"}'` 检出 3 条。
   ⇒ 查 prefilter 对 body/form 点的判据（怀疑伴随字段或 method 处理）。
2. 表单 `method="GET"` 应生成 url 点而非 body 点（现按 body 发，靠 `$_REQUEST` 碰运气）。
3. 报告补「修复后复扫验证」字段（工单闭环用）。

## 2026-10-20 批次 D117 · Benchmark 注入面全量（query 210 + header 67）

**本批**：`cases-query.json`（210）+ `cases-header.json`（67）两套全量清单，独立于门禁基线
（基线 74 条已要 25 分钟）。

**实测**：query **111/111 + 0/99**（54s）；header **33/33 + 0/34**（20s，92~124 请求全打满）。
累计有效覆盖 **327 条：178/178 真值、0/149 误报**；call 7 条单列。四裁判合计真值 **187 个**。

**待推进**：
- 113 条 prepared/其它形态未纳入；若要跑，先确认「安全侧对照」的意义（它们本就是安全实现）。
- Benchmark 的 `{call}` 4 条真值仍是缺口（需新能力）。
- 门禁套件耗时：baseline 74 条 25 分钟（paramName 用例单条 194 请求）——若继续扩基线，
  需要先给 paramName 用例降预算或拆到夜间任务。

## 2026-10-20 批次 D116 · Benchmark 扩面 20 → 74 用例（参数名全量 + `{call}` 边界单列）

**本批**：清单落盘 `e2e/benchmark-lab/cases.json`（不再硬编码）+ 并入全部 57 条参数名形态
⇒ 74 条（真值 43 + 安全 24 + `{call}` 7）。

**实测**：真值 43/43、安全 0/24、证据不足 0、header 2/2、参数名形态 50/50 全检出；
`acceptance --only=benchmark` 1 PASS。

**口径修正**：`{call <过程名>}` 7 条单列（4 真值全未检出 = 已知能力边界，不计入分母；
3 条安全对照 0 误报 —— 边界不豁免误报）。

### 待推进

- **`{call <过程名>}` 注入面**（4 条真值未检出）：注入点是存储过程名，需要
  `CALL <payload>` 形态的探测（含 HSQLDB/MySQL 的 `CREATE PROCEDURE` 回显差异），
  属于新能力而非判据调整；接之前先评估误报风险。
- **query / header 形态继续扩**：池子里还有 query 真值 111 / 安全 99、header 真值 33 / 安全 34
  未纳入（当前优先做参数名形态的全量，因为它最容易被误判成漏检）。
- **官方 scorecard 对齐**：Benchmark 官方按类别加权出 CWE 覆盖率，本仓只做 sqli（CWE-89）
  子集，不追求 scorecard 分数 —— 若要对比必须写清口径差异。

## 2026-10-20 批次 D115 · 外部裁判 4 号：OWASP Benchmark ＋ 推翻 D114 的 4/12 结论

**背景**：前三号裁判都没有 **HTTP header 位置的注入点**。OWASP Benchmark（504 个 CWE-89
用例，官方 CSV 逐条标注真值）补这块，并带来「同族 A/B」能力。

**本批**：新增 `e2e/benchmark-lab/`（run.mjs + README + results 报告）；acceptance 增
`benchmark` 套件（第 24 个）；run-all / e2e/README 登记；README 套件数 23→24。

**环境打通**（全是坑）：JDK17（华为云）+ Maven 3.9（archive.apache.org）+ `-Dspotless.apply.skip=true`
+ **`-Pdeploy` 打包**（HSQLDB server / init 是 deploy profile 的 antrun execution；
缺了 = `Connection refused` 或 `object not found: USERS`）+ cargo 到 **https/8443 自签**。

**推翻链（D114 → D115）**：D114（并发会话）记「query 3/10、header 1/2，已知漏检缺口 ⇒
仅作参考靶场、不接门禁」。本批复跑 9/12，逐条查官方源码后定位：00037/00038/00039 是
**参数名注入**变体（`param = name`，要求值 === 类名）⇒ 按普通 query 参数发时 param 恒为空，
注入没进查询（基线/真/假响应字节全同）。改用 `?<payload>=<类名>` + `testParamNames` 后
**12/12 全检出**；台账 d114 置 refuted、新立 d115。

**实测**：真值 12/12、安全对照 0/8 误报、证据不足 0、header 面 2/2、`acceptance
--only=benchmark` 1 PASS / 0 FAIL / 0 SKIP。

**待推进**：
- 子集扩到全集（504 个 sqli）：每端点 60~150 请求，全跑约数小时；可分批（先 57 个参数名形态）。
- `{call` 存储过程用例（57 个）未纳入子集：需先确认引擎对 HSQLDB CALL 的支持面。
- Benchmark 的 XSS/命令注入等其它类别不在判据范围（本仓只测 SQLi）。

## 2026-10-20 批次 D113 · 外部裁判认证场景扩面（VAmPI Bearer + DVWA 盲注 POST）

**背景**：D112 之后外部裁判仍有缺口 —— ① 三个裁判全部匿名、无认证头，而 D91 的假阴性
正是认证链路形状；② DVWA POST 真值都带错误回显，缺「仅布尔可分」的盲注形态。

**本批**：
- `e2e/vampi-lab/run.mjs` 加「自注册→登录拿 `auth_token`」链路 + 5 个端点
  （官方 books `token_validator + filter_by` 带 Bearer 的安全端点 ×3；同一 Bearer 下
  users 拼接真值 ×2）。判据加 `Bearer 认证端点：N 个（未测 M）`（未测≠零误报）。
- `e2e/dvwa-lab/run.mjs` 加 `sqli_blind` medium 真值（盲注 POST），真值 4→5。
- 两个 acceptance 定向均 1 PASS / 0 FAIL / 0 SKIP。

**实测**：VAmPI 真值 2/2、同源 2/2、安全端点误报 0/5、Bearer 5 个全实跑；
DVWA 真值 5/5、误报 0、证据不足 0。三裁判合计真值端点 **7 个**。

**踩坑**：① VAmPI token 官方默认 60 秒过期（`tokentimetolive`）⇒ 扫描中途全 401 ⇒
真假恒等（假零误报）⇒ 起靶场必须设 7200；② Bearer books 端点被输入校验剪枝只发
5 请求（同款陷阱第三次）⇒ 显式 `validationSkip:false`。

---

## 2026-10-20 批次 D112 · 外部裁判 3 号：DVWA（PHP+MySQL 栈）＋ POST 伴随字段假阴性修复

**背景**：前两个外部裁判都是 SQLite + 非 PHP 栈 ⇒ 「检出率」只证明「在 SQLite 上能打」。
本机 2026-10-18 装好 PHP 8.3 + MariaDB 10.11 后 DVWA 首次可起（旧限制解除）。

**本批**：新增 `e2e/dvwa-lab/`（run.mjs + README + results 报告）；acceptance 增 `dvwa` 套件
（optional，未就绪 SKIP）；run-all / e2e/README 登记；README 套件数 22 → 23。

**实测**：真值 **4/4 检出**（sqli low GET / blind low GET / **blind high cookie 注入点** /
sqli medium POST 表单）；同源复检 1/1；安全端点 **0/2 误报**（官方 impossible 档，同路径 PDO
参数化，均打满 150 请求）；证据不足 0。sqlmap 1.10.7 同题：medium POST 4 类全中（55 请求），
cookie 注入亦检出。

**修复（真 bug，外部靶场抓出）**：POST 表单伴随字段被丢弃 ⇒ 静默假阴性。
`buildInjectionRequest` 用 `point.formValues` 重建 body，而它只有页面抓表单路径才赋值 ⇒
`--body` 生成的点请求体只剩注入点自身 ⇒ DVWA medium（以 `isset($_POST['Submit'])` 为开关）
124 条响应字节数全同 ⇒ 0 检出且不报错。修法：bodyParams 点自带完整表单快照
（`TargetParser._appendBodyParamsPoints`），只覆盖单键；守卫
`server/tests/bodyParamsCompanion.guard.test.js`（4 例含变异自证）。

### 待推进（外部裁判面继续扩）

- **OWASP Benchmark**：需 JDK17 + Maven，本机只有 TRAE 内置 JRE ⇒ 仍未接入。
- **VAmPI 其余面**：官方只此一处字符串拼接（`books`/`login` 走 ORM），扩不出更多 SQLi 真值；
  若要扩「带认证头的安全端点」（`/books/v1/{title}` 需 Bearer），需先解决 runner 传静态头。
- **DVWA 其余面**：本轮只覆盖 sqli / sqli_blind 两模块；`--forms` 自动抓表单路径
  （`crawl-lab` 已覆盖部分）尚未与 DVWA 交叉验证。
- **同源复检的通用化**：VAmPI / Juice Shop / DVWA 各 1 条；可考虑抽成 runner 公共能力。
- **外部裁判的「漏检即判红」口径**：三套件已统一（真值必须检出 + 安全端点打满 + 零误报），
  但 acceptance 全量跑时它们都是 optional（未就绪 SKIP）——CI 上从未跑过，需确认 CI 环境能否起。

---

## 2026-10-19 批次 D111 · 外部裁判 2 号：VAmPI（路径段注入 + 同形态 A/B 零误报）

**背景**：D88/D109 之后外部裁判仍只有 **1 个项目、2 个真值端点** ⇒「外部检出率」类结论
只是单数据点。TODO 点名的同族靶场（DVWA / OWASP Benchmark）本机无 PHP / MySQL / Docker，
起不来；改选 **VAmPI**（`erev0s/VAmPI`，官方定位即「评估第三方工具对 API 的发现能力」），
它补的是 Juice Shop 没有的注入点形态 —— **URL 路径段**。

**本批**：新增 `e2e/vampi-lab/`（run.mjs + README + results 报告）；acceptance 增 `vampi`
套件（optional，未就绪 SKIP）；run-all / e2e/README 登记；台账增 `external-judge-vampi-d111`。

**实测**：真值 **1/1 检出**（95 请求，boolean+union+error，`dbms=SQLite`）；同源复检 1/1；
安全端点 **0/2 误报**（123 / 144 请求，均打满）；证据不足 0；`acceptance --only=vampi`
1 PASS / 0 FAIL / 0 SKIP。sqlmap 1.10.7 同题检出（boolean + UNION 5 列 + SQLite，51 请求）。

**判据修正两处（真值归类错误，非代码 bug）**：
1. 良性输入 ≠ 安全端点（漏洞实例上 `/users/v1/name1` 仍是注入点）⇒ 改为「同源复检」，
   单列统计不并入真值分母；
2. 参数化实例的该点被输入校验剪枝只发 5 请求 ⇒ 显式 `validationSkip:false`，并新增
   「安全端点证据不足（请求<30）」计数要求为 0。

### 待推进（D111 时代的旧清单，DVWA 一项已由 D112 完成；其余并入上方 D112 待推进）

- ~~**DVWA**~~ **已完成（D112 2026-10-20）**：本机 PHP 8.3 + MariaDB 10.11 就位后接入，
  见 `e2e/dvwa-lab/`。剩余：**OWASP Benchmark** 需 JDK17 + Maven，本机只有 TRAE 内置 JRE；
  sqli-labs 目前仍是本仓自写 Python 复刻（真值自证）。
- **VAmPI 其余面**：官方只此一处字符串拼接（`books`/`login` 走 ORM），扩不出更多 SQLi 真值；
  若要扩「带认证头的安全端点」（`/books/v1/{title}` 需 Bearer），需先解决 runner 传静态头。
- **同源复检的通用化**：当前只 VAmPI 有；Juice Shop 也可加（搜索点换良性词），
  用来钉住「检出不依赖畸形输入」。

---

## 2026-10-18 批次 D90 · 写副作用登记与自动清理（P2-5）

**动机**：TODO 2026-10-10 盘点的 P2-5「写副作用无自动清理/回滚（只有
`docs/pentest-handover/05` 的人工条款 R5/R6）」。人工条款要求「记录全部副作用并清理」，
但**代码里没有对应物** —— 正是本仓反复治理的形状：承诺写在文档里，实现里没有。

真实后果：fileWrite 往客户服务器落的文件、os-shell 起的进程、udf 装的 DLL，
测试结束全留在目标上，报告里只有正文描述、**没有可复核清单也没有收尾动作**。

| 面 | 落地 |
|---|---|
| 登记 | `server/src/services/sideEffectLedger.js`：**写前**登记（写失败也留痕——「试过但没记」比「记了失败」危险），落 `ledger/<scanId>/side-effects.json` |
| 可逆性分档 | `file_write` 可删／`udf_install` 可尝试卸载／`stacked_dml` 仅在给了反向语句时可逆／**`os_shell` 标 `irreversible`**（起的进程无法保证收回，如实标注不假装能清） |
| 自动清理 | `buildCleanupPlan`（不执行）+ `cleanupSideEffects`（逐条回报 cleaned/failed/skipped/irreversible）。**失败不静默**，客户须知道哪个残留没清掉 |
| 接入 | fileWrite 写前登记（`recordFileWriteEffect`）；CLI `ledger side-effects <scanId> [--cleanup]`；REST `GET /api/exploit/side-effects`（只读）+ `POST /api/exploit/side-effects/cleanup` |
| 报告 | `sideEffectSummaryForReport`：让报告写出「写了什么/清没清」的可核对面 |

### 安全口径（不得绕过）

- 本模块**不新增任何写能力**，只登记与撤销既有能力已产生的副作用；
- **GET 只读**不需 EXPLOIT 门（与 `ledger show` 同口径）—— 关掉利用能力后运维仍须能查残留；
- **POST 清理与写类端点同门控**（EXPLOIT_ENABLED + 授权声明 + scope 声明）：
  清理会对目标再发一次命令/写请求，**必须不是绕过门控的第二条写链路**（已断言钉住）；
- **默认不自动执行清理**：扫描器「自作主张再动一次目标」比不清理更危险。

### 诚实边界

- 只登记**被显式调用**的写操作；不调用即无记录（不是全自动兜底）；
- 不做「回滚整个业务事务」（需目标侧配合），只清理**本工具自己留下的痕迹**；
- os-shell 类不可逆项在报告与 CLI 输出里显式列出，需人工确认。

### 过程中修正

- 测试首版用了错误的环境变量名（`SCAN_LEDGER_ROOT`，实为 `SQLI_LEDGER_DIR`）⇒ 登记表写进
  真实 `data/ledger` 造成用例互相污染（实测「2 !== 1」）。命名为准后已核验真实目录零残留；
- 复杂度棘轮拦下 5 处（我在存量函数里加逻辑）：按仓库纪律**拆函数**（抽出
  `readBackAndVerify` / `runOneCleanup` / `irreversibleRows` / `summarizeResults` /
  `runSideEffectsSubcommand`），最终 main 312→311 行、fileWrite 43→39 行，**未抬任何基线**。

---

## 2026-10-18 批次 D89 · WAF 指纹 × 第三方权威工具对拍（补台账 unverified 的外部证据）

**动机**：台账 `waf-fingerprint-coverage`（「62 个 WAF 指纹识别」）长期 unverified ——
真机只有 ModSecurity **1/62** 有样本，其余是「规则存在 + 判据单测」。本批补上**第三方权威对拍**。

**外部裁判**：wafw00f（EnableSecurity，6.5k stars，173 厂商插件）的 `matchHeader`/`matchCookie`
规则 = 各家**真实拦截页特征**，由第三方维护、非本项目编写。

### 口径（首版错过一次，已纠正——记下来防复发）

首版把 wafw00f 全 173 家都算进分母，得 25.8% —— **毫无意义**：未识别的大多数
（Baffin Bay / Anubis / CacheFly / Envoy…）本就不在本仓 62 家清单内，不识别是**设计子集边界**。
**口径错会把「范围小」误读成「能力差」**。纠正后只比「双方共有厂商」：18 家。

### 结果（同一批样本，修复前后）

| 时点 | 样本级 | 厂商级 |
|---|---|---|
| 修复前 | 45.7%（16/35） | 56%（10/18） |
| **修复后** | **100%（36/36）** | **100%（18/18）** |

### 修复内容（真缺口，非凑数）

- **cookie 通道形态**：Cloudflare `__cfduid`、FortiWeb `FORTIWAFSID`、Imperva `incap_ses`/`visid_incap`、
  Barracuda `BNI*`/`BN[IE]S_`、F5 BIG-IP APM 会话 cookie（`LastMRH_Session`/`MRHSession`/`F5_fullWT`/`F5_HT_shrinked`）、
  F5 ASM `TS<hex>=`
- **header 形态**：BinarySec `x-binarysec-*`、Bluedon `BDWAF`、Radware `x-sl-compstate`、
  Wordfence `wfWAF` 变体、网宿 `Powered-By-ChinaCache`、百度云加速 server 本体、360 `panyun`、BlockDoS server

### 判据固化

`server/tests/wafExternalParity.guard.test.js`（4 例）：离线快照（36 样本入库，CI 零外网依赖）
+ 正向对拍 + 零误报反向 + 反例自证。**双向变异验证**：删 Cloudflare `__cfduid` → 红；
删 Bluedon `BDWAF` → 红；还原即绿（逐字节一致）。

### ★ 过程中修掉两个「我自己的 bug」（不改就会得出错误结论）

1. **具体化器转义顺序错**：`\.`（字面点）在 `.`→`x`（通配点）替换**之后**才处理，
   把 `blockdos\.net` 变成 `blockdosxnet` ⇒ 永不可能命中 ⇒ 对拍显示「未识别」。
   实为**脚本 bug 被误读成产品缺陷**。
2. **口径含不可测项**：`denyall.py` 只用 `matchStatus`+`matchReason` 判定（无 header/cookie），
   本脚本不采集其样本却把它算进分母 ⇒ 低估命中率。已改为只统计「有 header/cookie 规则」的厂商。

### 诚实边界（不得越界引用）

- 「100%」只覆盖这 **18 家 × 36 样本**，**不是「62 家全能识别」**；
- 样本由 wafw00f 正则具体化构造，证明「同一份厂商特征我们认得」，**不等于真机必然命中**；
- 仍缺**商业云 WAF 真机样本** ⇒ 台账**据实维持 unverified**（内涵已从「只有规则+单测」
  升级为「第三方权威对拍 18 家 100% + 有牙守卫」，缺口缩小到具体一项）。

### 待推进

- 商业云 WAF（阿里云/腾讯云/Cloudflare 等）真机样本采集 → 才能谈转 verified；
- 62 家其余 44 家的外部对拍源（wafw00f 侧无对应插件）。

---

## 2026-10-18 批次 D88 · 第三方真框架靶场（外部裁判）+ 修复其抓到的真漏检

**动机**：本仓最硬的一类缺口——37 个 e2e 靶场除 `sqli-labs`（还是本项目自写的 Python 复刻，
真值自证）外**全部自建** ⇒ 检出率/误报率只有「自己出题自己判卷」的证据。
本批接入 **OWASP Juice Shop**（第三方活跃项目：Angular + Sequelize ORM + SQLite）作为外部裁判。

### ★ 首跑即抓到一条真漏检（本批最有价值的产出，不是设计意图）

| 项 | 内容 |
|---|---|
| 现象 | Juice Shop `/rest/products/search?q=` 存在可打穿 10 列的 UNION 注入，**本引擎 0 检出** |
| 外部裁判 | 同目标 **sqlmap 1.10.7 检出成功**（boolean-based blind + 确认 SQLite）⇒ 判我方漏检 |
| 根因 | 闭合候选表缺 `%'))` 档（**LIKE 上下文 × 双层括号**）。逐候选实测基线 1617 字节：13 个候选**全部落空**，唯 `%'))` 命中 |
| 失明链 | 候选全落空 ⇒ `point.boundary=''` ⇒ 门控探针退化为 `apple AND 1=1-- -`（谓词整条落在字符串字面量内）⇒ 真假响应恒等（都 30 字节）⇒ 门控判「不是注入」⇒ UNION/布尔通道**从未启动** ⇒ 报告写「未检出」（与「这个站没注入」同形） |
| 为何 OR 降级复判也没救回 | OR 复判同样依赖 boundary；boundary 为空时 `apple OR 1=1-- -` 也是恒空 |

**修法**：候选表 13 → 15（补 `%'))` 与 `%")`），并把候选表从**函数内字面量**提为导出常量
`BOUNDARY_CANDIDATES`（此前无任何测试能引用它 ⇒ 漏项可长期无人发现）。

**修复后**：boundary=`%'))` → 门控 `pass=true`（1617 vs 30）→ **检出 1 条**（布尔盲注 / CVSS 7.5 / param=q），
列数正确探到 10。与 sqlmap 同题结论一致。

### 新增判据

| 面 | 内容 |
|---|---|
| 靶场 | `e2e/juice-shop-lab/run.mjs`：真漏洞端点须检出 + 安全端点须零误报；已接入 `run-all` 与 `acceptance`（判据读文本，避开「退出码恒 0 = 永远绿」） |
| 守卫 | `server/tests/boundaryCandidates.guard.test.js` 6 例：钉**结构不变量**（LIKE 族括号层级成阶梯 / 两族对称 / 无重复 / 高频在前），而非单个字符串——补一个字符串只治一处，不变量才防同族复发 |
| 变异验证 | 删 `%'))` → 不变量①③红；删 `%")` → ②③红；还原即绿（逐字节一致） |

### 零误报证据（有意区别于「没测过」）

安全端点必须**带可测参数**——首版误用无参数路径（`/api/Products/1`），那时「0 检出」只是
「没测过」，不构成零误报证据。改后 4 个安全端点**各产生 124–174 请求**（真测过）且全部零误报。

### 环境说明（本机可复现路径）

Juice Shop 本机跑通链：codeload tarball（npm 上 `juice-shop` 已弃用）→ `npm install --omit=dev --ignore-scripts`
→ `npm rebuild sqlite3`（原生模块必须编译，否则启动报找不到 `node_sqlite3.node`）→
`frontend/` 单独 install + 关 production 字体内联（否则构建时联网拉 Google Fonts 失败）→
`tsc --moduleResolution node`（上游 TS 配置与其 devDep 版本不匹配）。
⚠️ 靶场是**外部项目**，不进本仓依赖；未就绪时套件 SKIP 并写明原因。

### 待推进

- ~~Juice Shop 登录绕过~~ **已完成（D109 2026-10-19：`POST /rest/user/login` 纳入真值清单，
  套件 2/2 + 0/4）**；密码重置等其余 SQLi 挑战点仍待纳入；
- 同族第三方靶场（DVWA / OWASP Benchmark）可后续补充，扩大外部裁判面。
  → **D111（2026-10-19）已补 VAmPI**（外部裁判 2 号，路径段注入形态）。
  → **D112（2026-10-20）已补 DVWA**（外部裁判 3 号，PHP+MySQL 栈 / cookie 注入点 /
    POST 表单；本机 PHP 8.3 + MariaDB 10.11 就位后接入）。外部裁判合计 **7 个真值端点**
    （Juice Shop 2 + VAmPI 1 + DVWA 4）。剩余：**OWASP Benchmark** 需 JDK17 + Maven。

---

## 2026-10-18 批次 D87 · OOB 外部隧道（interactsh 协议）—— 补实战缺口 P1-3

**动机**：TODO 2026-10-10 实战盘点的 P1-3。内置 `oobReceiver` 只监听本机，要求「目标能回连
扫描器」；真实授权测试里目标多在云上/NAT 后/跨网段 ⇒ 这条回连路径通常不通 ⇒ **无回显盲注
（OOB 是唯一可达通道）恒判「未检出」**，是与「这个站没注入」长得一样的静默假阴性。
interactsh 模式改为「扫描器主动轮询协作端」，**只要求扫描器能出网**。

| 面 | 落地 |
|---|---|
| 协议客户端 | `server/src/core/interactshClient.js`：**零依赖**手写（引擎不加运行时 npm 依赖）——注册（RSA-2048 SPKI PEM 明文 base64）/ 轮询 / AES-256-CTR（IV 前置）+ RSA-OAEP-SHA256 解 key / 注销 |
| 拓扑抽象 | `server/src/core/oobTunnel.js`：`local` 与 `interactsh` 两拓扑统一为「要地址 + 等 token」一个接口 ⇒ **检测器零分支**；默认仍走本地（零行为漂移） |
| 接线 | `OobDetector` / `scan/detect.js` / `scan/supplementalRuns.js` 改经 `oobTunnel`；`defaults.oob.interactsh` + REST `guardInteractsh`（主机名白名单，不放任意 URL）+ CLI `--oob-interactsh` + help |
| 文档 | README 能力速查补旗标（readme:check 逼出来的）、help、`--config` 档案键登记 |

**判据（离线 + 真机双层）**：
- 离线 `server/tests/interactshClient.test.js` 9 例（mock 协作端，进 CI 常驻）：解密往返 / 域名长度阈值 / 大小写归因 / 外会话记录必须丢弃（防误报）/ 逐服务器回退 / 超时。
- 真机 `e2e/oob-interactsh-lab/run.mjs`：自带**无回显**靶站（响应体无注入证据）→ 真实回连协作端 → 扫描器轮询取回 → **检出 1 条 OOB**、exit 0。已接入 `e2e/run-all.mjs` 与 `acceptance`（判据读文本，避开「退出码恒 0 = 永远绿」）。

**实测踩到的两条协议硬约束**（都写进了源码注释与测试，别当推理）：
1. **首标签长度 ≥ 33**（corrID 20 + nonce 13）：受控实验逐档递增，20/26/31/32 全失败、33/34/36 成功。
   服务端 DNS 侧 `SlideWithLength(chunk, GetIdLength())` 在标签上滑窗找 corrID，长度不足窗口落不下。
   ⚠️ **不过这道坎会表现为「偶发命中」**（本文件最初版本即如此），极易被误判成「公共服务器限流」。
2. **DNS 标签大小写不敏感** ⇒ 服务端 `storeMatch` 存下来恒为小写，而引擎 token 是 nanoid（含大写）
   ⇒ 不归一化则**隧道通了却恒不检出**（实测靶站回连 14 次、本地 received 恒 0）。两侧统一小写比较。

**诚实边界**：① 默认关闭（开启即对外发带外请求）；② 公共协作端（`oast.*`）的回连记录交给其运营方，**真实项目建议自建**，且 OOB 只回带 token、不回带数据本身；③ UNC/SMB 向量的 445 握手仍不在覆盖内（走 DNS 通道归因）；④ 自建协作端的一键部署脚本未做。

### 待推进

- collaborator-everywhere 式普遍外带（TODO 理论清单第 10 条）依赖本条已就绪，可另行排期；
- 自建协作端部署（docker-compose 一键）未做——公共端在生产环境不合适。

---

## 2026-10-16 批次 D86 · 引导三件套收尾 + 白屏可诊断性收尾（主体已提交 `5adac0c`；白屏修复部分见下）

用户对 D85 收尾时列的三个可选项回复「都要加上」，全部落地（对应 CHANGELOG D86 条目）：

| 项 | 落地 |
|---|---|
| 术语表扩充 | `help.glossary` 16→24 条（sidecar/token、--request-script、--postprocess、扫描预设、断点续跑、WAF 指纹、SSE 事件直播）；中英同步 |
| 浅色赛博 | `themeMode.tsx` `useThemeDataset` hook（`<html data-theme>` 同步）+ `index.css` 浅色变体（HUD 描边深青化、辉光/闪烁去除）；挂载点零 JSX 改动 |
| 引导回看 | `onboardingReplay.ts`（CustomEvent 通道）+ HelpCenter「重新查看新手引导」按钮 + OnboardingTour 监听——修掉 D85「文案承诺回看却无入口」的真缺口 |

- 引导延迟保持 1.5s（测试安全边际：engineGate waitFor 窗口 ~500ms，2 倍余量；不为看起来更快牺牲门禁）
- 自查修掉：条件调用 useEffect（Rules of Hooks）→ effect 内判空；事件常量误导出 → 去 export（deadcode）
- 验证：vitest 574/574 · typecheck 0 · lint 0 · 八守卫 + wiring 230 + readme/facts/refs/modules 全 0

### 同批次第二部分 · 白屏可诊断性收尾（2026-10-16 晚，即本仓 D86 收尾现场）

D85/D86 主体提交后，桌面 dev 白屏现场复盘发现**三个「白屏但无可见反馈」缺口**——本次修的是
「可诊断性」，不是新功能：

| 缺口 | 现象 | 修法 |
|---|---|---|
| vite dev 只听 `::1` | 本机 localhost 优先解析 IPv6，Tauri 桌面端 WebView2 按 IPv4 连 `localhost:5173` ⇒ 连不上，纯白板 | `vite.config.ts` 绑 `127.0.0.1` + `strictPort`；不开 0.0.0.0 |
| ErrorBoundary 只包页面出口 | App/主题/DisclaimerDialog/OnboardingTour 抛错 ⇒ 整树卸载 ⇒ 白屏无反馈 | ErrorBoundary 上移到 App 根，错误至少渲染出文案 |
| 引擎门禁只有转圈 | 引擎慢起与死掉同形 | 载入态补「正在连接检测引擎…」（`common.engineConnecting`，zh/en） |

诚实边界：前端改动无自动化判据，白屏消失的验证依赖真机 `tauri dev`（D75 已修起不来根因）。

### 待推进

- 桌面端真机安装验收（1.1.1 包仍是 D85 版；D86 改动需重新 `npm run package:win` 才进安装包——**当前包看不到回看按钮与浅色变体**）；
- 浅色赛博只覆盖了 D85/D86 资产（hud-frame/grid-floor/neon-text/caret/flicker）；TopBar 顶栏恒深色不受影响；
- 后续新功能落地时同步补术语表条目（防再次漂移）。

---

## 2026-10-16 批次 D85 · 桌面端赛博视觉增强 + 小白引导体系（已完成，已提交 71f6976+3bb5f3a，已推送）

**动机**：用户实测桌面端反馈——UI「太简陋」要赛博科技感；功能对小白不友好缺引导说明。
D80 已有赛博基底，缺的是**可读性引导体系**与资产纵深覆盖。

### 已落地

| 面 | 内容 |
|---|---|
| 帮助中心 | `src/components/HelpCenter.tsx`：右侧抽屉 3 Tab（快速上手 / 术语表 16 条带过滤 / 结果判读三表）；TopBar「?」入口 |
| 首启引导 | `src/components/OnboardingTour.tsx`：仅 Tauri + 首次启动，1.5s 延迟 4 步 Modal，`sqli_onboarded` 记忆 |
| 配置引导 | `InfoHint.tsx`（Tooltip/Popover 两形态）+ `scanConfig/SectionTitle.tsx`；16 分区全接入；`configHints.*` 中英同步 |
| 赛博资产 | `index.css` 7 项新资产（HUD 四角/切角/辉光/闪烁/光标/网格地面/状态点）；TopBar 版本角标 + HomeHero 终端风 + 首页三步卡霓虹化 + 报告判读速览 |
| 保基线拆分 | `EnginePicker` / `ReportResumeButton` / `ReportVerdictHint` / `HeroDecor`；ReportPage 325→284 行、圈复杂度 69→58 |

### 关键踩坑（代码注释 + CHANGELOG 均有记录）

1. 前端 `import package.json` → TS2307（include 挡根目录）⇒ vite `define: __APP_VERSION__` 注入；
2. vitest 不继承 define ⇒ `typeof` 守卫 + dev 兜底；
3. InfoHint aria-label 全文 ⇒ 与测试 `getByLabelText` 多重匹配 ⇒ 文案避让（测试不可改，facts 指纹）；
4. OnboardingTour Modal aria-hidden 挡桌面测试 ⇒ isTauri 门 + 1.5s 延迟。

### 待推进

- 桌面端真机视觉核查（打包后截图验收赛博资产在暗色下的实际表现）——需用户在本机跑 `npm run package:win` 后确认；
- 术语表后续可扩：随新功能（如 D52 postprocess）补充条目；
- 浅色模式未挂赛博资产类（按设计只服务暗色语义）——若用户要浅色赛博需另做对比度方案。

---

## 2026-10-12 批次 D52 · 响应解密扩展点 --postprocess（与 --request-script 对偶）

**动机**：`--request-script` 治「发不出合法请求」，D52 治对偶面「读不懂合法响应」——目标把响应体
加密/编码后返回时（AES 信封、自定义 Base64 变体、自研 RPC 序列化），检测层拿到的全是密文，
真/假条件的响应差异被加密抹平 ⇒ 报告写「未检出」。是与「这个站没有注入」长得一模一样的静默假阴性。

### 已落地

| 面 | 内容 |
|---|---|
| 引擎 | `core/responseTransform.js`：`assertResponseScriptPath`（白名单根 `RESPONSE_SCRIPT_DIR`，复用 assertScriptPath——后者加 envVar/label/invalidCode 三可选参数，缺省即原行为）；`applyResponseTransform` 只替换 data、fail-closed |
| 接线 | scanClient 最内层（与请求变换同层：safeUrl/csrf/login 都要看明文）；lifecycle 回收；ScanManager.start 硬失败 + constraints 写明判读基于解密后响应 |
| 入口 | CLI `--postprocess` + 档案键 + REST 白名单 + scalarsEgress 形状校验 + defaults；TUNING_NO_UI_KEYS 登记 |
| 判据 | `tests/responsePostprocess.test.js` 15 条，killer = AES-CBC 随机 IV 模拟 oracle：不配脚本 extractBoolean 诚实 null，配脚本正确提取；接线 GET/HEAD 两条；4 发缺陷注入全杀 |

### 设计口径（防后人改错）

1. **只换 data**：status/headers 是可信度判账（拦截/会话失效/5xx）的输入，脚本改不了——
   放行 status 覆写等于让脚本把一次 403 洗成 200。
2. **fail-closed**：脚本炸 ⇒ 该响应按失败处理（_send 记 null、重试/放弃，与网络失败同义）。
   绝不「解不动就用密文继续比」——那正是本扩展点要消灭的静默假阴性。
3. **挂最内层**：与请求变换同层。挂外层会让 safeUrl/csrf/login 各层读到密文
   （csrf 取页读 body 提 token 会直接失败）。
4. **边界**：只覆盖经 getScanClient 的扫描/检测请求（含保活/CSRF/登录），**不含**注入点
   发现阶段的爬虫请求（与 requestTransform 逐字一致的边界，文档不许含混）。

### 未验证（如实标注）

- **真机**：全部判据为离线 mock oracle（随机 IV 模拟 + 接线层 stub），未经真实加密目标验证；
  真机验证需自建加密响应靶场（归 e2e 下一轮）。
- **盲区**：脚本同步/异步、流式响应体、超大响应体的解密成本未测（mock 均为小体量字符串）。

---

## 2026-10-13 批次 D57 · tamper 字面量遍历收口（P1）

**动机**：73 个 tamper 插件各自手写 `inSingle`/`inDouble`/`inLine` 主循环，逐字重复。判据漂移（如 `isQuoteEscaped` 的奇偶性 vs 前一字符）已在 23 个文件中出过事（quoteScan.js 已修但循环仍在各插件重复）。

### 已落地

| 面 | 内容 |
|---|---|
| 共享遍历抽象 | `server/src/core/tamper/literalWalk.js`（新建）：`walkLiterals(src, {onText, onLiteral, onAbort})` —— 引号外/引号内两类语义统一回调；未闭合字面量 → onAbort 原样输出（继承 quoteScan.js:63-67 契约） |
| space2* 迁移 | 33 个简单 space2 插件改为 `walkLiterals` + `onText`（消除内联 inSingle/inDouble 循环） |
| 编码族迁移 | 15 个引号内编码插件（rot13/caesar/vigenere/atbash/xor 等）改为 `walkLiterals` + `onLiteral` |
| 迁移守卫 | `server/tests/tamperLiteralWalk.guard.test.js`（2/2）：已迁移插件不得回退 + 白名单防腐烂（25 个复杂插件待后续迁移） |
| 三闸等价 | `tamper:parity` ✅ / `tamper:examples` ✅ / `tamper-matrix` ✅ —— 迁移前后行为逐字不变 |
| 重复门禁复校 | 重复块 42660→41368（-1292，迁移消除重复扫描循环）；基线已更新 |
| 变异目标 | `scripts/mutation-check.mjs` TARGETS +1（literalWalk.js）；selftest 25 目标全绿 |

### 待推进

- 25 个复杂插件（if2case/randomcaseall/str2hex 等）尚未迁移——语义更复杂（多遍/条件分支），留作后续批次

---

## 2026-10-13 批次 D61 · 技术债闭环 + 可读性（P2）

**动机**：`server/src` 内约 25 处 TODO/FIXME/HACK/XXX 标记格式不一：有的裸 `// TODO 修一下`，有的带日期但无批次归属。没有门禁 → 新标记随意加、旧标记无人闭环。

### 已落地

| 面 | 内容 |
|---|---|
| 门禁 | `scripts/debt-guard.mjs`（新建）：统一格式 `// [TODO YYYY-MM-DD D##] 简述`；新增裸标记不在基线 → 失败；基线只减不增 |
| selftest | 4/4 全绿（裸标记→报出、合规→通过、基线删除→提示、基线内裸→豁免） |
| 基线 | `docs/_debt-baseline.json`（25 个标记，全部基线豁免） |
| 接入 | `ci-local.mjs` GATES + `package.json`（debt:guard/:selftest/:baseline）+ CI ci.yml + pre-commit hook |
| 守卫 | `server/tests/debtGuard.wiring.test.js`（6/6） |

### 待推进

- 9.4/9.5 25 处标记逐项闭环 + 注释校正（P2，需逐项人工审阅）

---

## 2026-10-13 批次 D60 · 覆盖率盲区 + 跳过可观测 + 阈值收紧（P1）

**动机**：`useServerHistory` 无直接用例（分支覆盖盲区）；跳过的测试被读成「通过」；前端阈值未按实测收紧。

### 已落地

| 面 | 内容 |
|---|---|
| 直接用例 | `src/tests/useServerHistory.test.ts`（新建）：成功/失败(Error)/失败(非 Error)/卸载后不 setState 四分支 |
| skipped 可观测 | `scripts/run-coverage.mjs`：解析 vitest 输出，skipped > 0 时打印醒目摘要（跳过 ≠ 通过） |
| 变异目标 | `scripts/mutation-check.mjs` TARGETS +1（useServerHistory.ts，frontend runner） |
| 文件修复 | `server/src/core/bearerKeeper.js`：修复内容重复追加导致的语法错误（585→293 行恢复原状） |
| 回归 | `cd server && npm test` 3548/3552 全绿（0 fail, 4 skip）；`test:coverage` 通过（91.18%/80.83%/84.13%） |

### 待推进

- 8.4 前端覆盖率阈值按实测收紧（esbuild 二进制缺失，无法跑 vitest，暂留）

---

## 2026-10-13 批次 D59 · 错误形态一致性 + 显式 any 收敛（P1）

**动机**：`server/src/api/**` 与 `server/src/services/**` 是对外契约层：裸 `Error` 不携带 `ErrorCode`，路由层无法映射响应码、消费方无法区分「参数错」与「目标不可达」。

### 已落地

| 面 | 内容 |
|---|---|
| 门禁 | `scripts/error-contract-guard.mjs`（新建）：受限目录裸 `Error` 必须为 0；非受限目录按文件计数与基线比对、只减不增 |
| selftest | 5/5 全绿（受限裸 Error→报出、AppError→通过、非受限超基线→失败、基线内→通过、下降→提示可下调） |
| 基线 | `docs/_errorstyle-baseline.json`（19 文件 39 处非受限裸 Error，只减不增） |
| 归零 | `scanLedger.js`（2 处→AppError: INVALID_PARAM/SCAN_ID_INVALID）；`ReportAI.js`（7 处→AppError: AI_REPORT_DISABLED/RATE_LIMITED/UNKNOWN/HTTP_TIMEOUT） |
| 接入 | `ci-local.mjs` GATES + `package.json`（errorstyle:guard/:selftest/:baseline）+ CI ci.yml + pre-commit hook |
| 守卫 | `server/tests/errorContractGuard.wiring.test.js`（6/6） |

### 待推进

- 7.5 生产显式 any 逐处评估与收敛（117 处 JSDoc `{any}`，medium 优先级）
- 7.6 eslint `no-explicit-any` 分阶段收紧（限生产 files，medium 优先级）

---

## 2026-10-13 批次 D58 · 死代码门禁 + 清理（P1）

**动机**：`getResponseTransform` 已导出但无引用；测试专用导出散落无标注。没有门禁管「导出是否有人用」——死代码静默积累，重构时漏删或误删仍被引用者。

### 已落地

| 面 | 内容 |
|---|---|
| 门禁 | `scripts/deadcode-guard.mjs`（新建）：符号收集（export function/const/class/default）→ 引用收集（import/require/namespace import）→ 差集 → 扣减用途标记（@public/@used-by/@test-only/@dynamic）与基线豁免 |
| selftest | 5/5 全绿（导出无人引用→报出、@public→豁免、namespace→豁免、基线裁定正/反两档） |
| 基线 | `docs/_deadcode-baseline.json`（162 个未使用导出，只减不增） |
| 清理 | `server/src/core/responseTransform.js::getResponseTransform` 加 `@public` 标注（registry getter，公共 API） |
| 接入 | `ci-local.mjs` GATES + `package.json`（deadcode:guard/:selftest/:baseline）+ CI ci.yml + pre-commit hook |
| 守卫 | `server/tests/deadcodeGuard.wiring.test.js`（6/6） |

---

## 2026-10-13 批次 D56 · 重复代码门禁 + 提取合并单核（P1）

**动机**：234 个 tamper 插件中 68 个含逐字重复的字符串扫描状态机；`scanHelpers.js` 有两份近似白名单合并（`mergeExtracted`/`mergeExtractedForResume`），注释自述 P0-FIX 两次栽在漏 `search`/`meta`。修一处漏另一处 → 静默缺陷。

### 已落地

| 面 | 内容 |
|---|---|
| 重复代码门禁 | `scripts/duplication-guard.mjs`（新建）：令牌级克隆检测（jsLexer token 化 + 标识符归一化 + FNV-1a 滚动哈希 + 精确比对 + delta 分组合并）；MIN_TOKENS=80（design 定 40，实测 500+ 文件仓 40 token 匹配过泛 10 万+，提至 80 聚焦显著重复）；跨文件检测 |
| selftest | 5/5 全绿（正/负/中性三档：等价复制检出、标识符归一化检出、单段不报、基线增长判失败、减少提示可下调） |
| 基线 | `docs/_dup-baseline.json`（新建）：42660 个跨文件重复块（只减不增） |
| 提取合并单核 | `server/src/engine/extractMerge.js`（新建）：`FIELD_TABLE` 字段清单单点化 + `mergeFields(target, src, {onConflict})` 冲突策略参数化；`mergeExtracted`/`mergeExtractedForResume` 变薄包装 |
| 等价性单测 | `server/tests/extractMerge.test.js`（12/12）：两策略与原函数行为等价 + 字段集一致性 + P0-FIX 回归 |
| 接线 | CI ci.yml / pre-commit / ci-local.mjs / package.json / 接线守护 `server/tests/duplicationGuard.wiring.test.js`（6/6） |

---

## 2026-10-13 批次 D55 · JSDoc 类型覆盖门禁 + 隐性 any 分批启动（P0）

**动机**：`server/tsconfig.json` 自述 `noImplicitAny` 3045 处未启用；`eslint.config.js` 显式关闭 `no-explicit-any`。编译器开关一时半会打不开，但「JSDoc 标注覆盖率」可以**独立于编译器开关**度量推进度。

### 已落地

| 面 | 内容 |
|---|---|
| 类型覆盖门禁 | `scripts/typecoverage-guard.mjs`（新建）：`measureCoverage`/`judge` + CLI；按目录批次度量 `@param`/`@returns` 标注率；基线只升不降、热点范围不得扩大、批次集合不得缩小 |
| 基线 | `docs/_typecoverage-baseline.json`（新建）：4 个批次（core 49.1% / engine 29.3% / api 21.9% / services 21.9%） |
| coverage-calibration 扩展 | `scripts/coverage-calibration.mjs` 新增 server 侧 `test:coverage`/`test:coverage:core` 阈值只读校验（存在 + `0<v<100`） |
| 接线 | CI ci.yml / pre-commit / ci-local.mjs / package.json / 接线守护 `server/tests/typecoverageGuard.wiring.test.js`（6/6） |
| 恒绿 | `greenguard-check` 通过 |

### 待推进

- **3.4 首批目录归零**：`server/src/services`（13 文件，当前 21.9%）补 JSDoc 标注——门禁基础设施已就位，标注工作留作下一轮推进，进度由门禁度量。

---

## 2026-10-13 批次 D54 · 复杂度热点拆分（P0）

**动机**：D53 门禁量化出的两个复杂度热点——`blindExtractor.js::extractBoolean`（271 行/复杂度 97）和 `BooleanBlindDetector.js::_robustDetect`（197 行/复杂度 41）——按**职责**拆分，保持对外行为与检测判据逐字不变。

### 已落地

| 面 | 内容 |
|---|---|
| extractBoolean 拆分 | 5 个子过程：`_resolveExtractPlan`（plan 解析+缓存检查）/`_extractLength`（长度二分+延伸）/`_extractBytesBitwise`（位平面提取，opt-in）/`_extractBytesBisect`（字节二分+字符集收窄）/`_finalizeExtract`（UTF-8 解码+整值复验+缓存写入）。`extractBoolean` 从 271 行降到 11 行（复杂度 5） |
| _robustDetect 拆分 | 3 个子过程：`_collectRobustBaselines`（基线采样）/`_buildRobustJudges`（动态块判定协作）/`_probeBooleanPairs`（真假对遍历+表决）。`_robustDetect` 从 197 行降到 20 行（复杂度 3） |
| scanHelpers | 2.3 确认：`mergeExtracted`/`mergeExtractedForResume` 分支下降由 D56 驱动；`publicTarget`/`hasData` 已在基线内且无劣化 |
| 定点单测 | `server/tests/blindExtractSubprocess.test.js`（5/5）：端到端提取/缓存命中/结构性不支持/位平面 opt-in/空值不缓存 |
| 变异目标 | `scripts/mutation-check.mjs` TARGETS 新增 `blindExtractor.js`（4 个测试文件）；`--runner=server --limit=1` PASS 无存活变异 |
| 基线 | `docs/_complexity-baseline.json`：260 个函数（+3 子过程 -1 extractBoolean +1 _probeBooleanPairs -1 _robustDetect = 净 +2） |
| 回归 | `cd server && npm test` 3494/3498 全绿（4 skip 环境缺依赖） |

### 设计口径（防后人改错）

1. **等价搬移**：仅移动代码位置到子函数，不改变任何逻辑、请求序列、判据或置信度写入时机。
2. **仅传数据不共享可变状态**：子过程通过 `plan`/`judges` 对象传参，无共享可变闭包。
3. **基线只减不增**：拆分后 `extractBoolean`/`_robustDetect` 退出基线（已降至限内），新子过程入基线（存量代码搬移）。

---

## 2026-10-13 批次 D53 · 函数级复杂度门禁 + 共享词法内核（P0）

**动机**：arch-guard 管**文件**体积、nesting-guard 管**嵌套深度**，但没有门禁管**函数**。
真实事故形态：文件不到 1200 行、嵌套不到 7 层，但某个函数体几百行、圈复杂度几十 ——
改它时"这个分支属于哪段逻辑"要靠滚动条确认，漏改一支的概率极高。本仓实测
`blindExtractor.js::extractBoolean` 单函数约 271 行；`scanHelpers.js` 仅 181 行却含
上百个分支点。文件级门禁对这类"单函数巨兽"完全无感。

### 已落地

| 面 | 内容 |
|---|---|
| 词法内核 | `scripts/lib/jsLexer.mjs`（新建）：导出 `lex`/`findFunctions`/`countBranches`/`effectiveBodyLines`；`nesting-guard.mjs` 的 `analyzeNesting` 改为复用 `lex`，输出逐字节不变（全仓 778 文件对比 IDENTICAL） |
| 复杂度门禁 | `scripts/complexity-guard.mjs`（新建）：`measureFunctions`/`judge` + CLI（检查/`--selftest`/`--fix-baseline`/`--json`/`--force`）；软上限 100 行/复杂度 15，硬上限 200 行/复杂度 25；基线内函数豁免硬上限、只许持平或下降 |
| 基线 | `docs/_complexity-baseline.json`（新建）：258 个存量超软上限函数入基线（含约 100 个超硬上限者，由 `--force` 收录） |
| 接线 | CI ci.yml（selftest + 检查各一步）/ pre-commit（0.9s）/ ci-local.mjs GATES lint 组 / package.json（`complexity:guard`/`:selftest`/`:baseline` + `check:all`）/ 接线守护 `server/tests/complexityGuard.wiring.test.js`（7/7） |
| 单测 | `server/tests/jsLexer.guard.test.js`（10/10）：模板串/注释里的 `{` 与 `if` 不计入、对象字面量不计深度、countBranches 各分支点、findFunctions 识别 function/类方法/箭头、effectiveBodyLines 剔除空行/注释行 |
| 恒绿 | `greenguard-check` 通过（无恒绿嫌疑） |

### 设计口径（防后人改错）

1. **保守识别**：`findFunctions` 不确定者计入 `unparsed` 不判定，避免把嵌套内函数误当外层长度。
2. **有效行数**为主判据（剔除纯空白/纯注释行）——纯注释行不代表职责复杂度。
3. **基线只减不增**：`--fix-baseline` 用 `Math.min(现测, 旧基线)`；超硬上限需 `--force` 才收录。
4. **新函数强制软/硬上限**：不在基线的新函数不得从超限起步（必须先拆分）。

---

## 2026-10-12 批次 D50 · --fetch-using=between（提取比较算子）

**上游归属更正（先读这个）**：本项原登记于「下一批候选口径」表，写作「`--fetch-using=between/in`（ghauri）」。
2026-10-12 对 ghauri **v1.0.5 与 `v1.0.1#dev` 两个 tag 整包取证**（codeload 下载 + grep）：
`--fetch-using` / `fetch_using` **0 命中**（仅 `fetch_using_error_based_vector` 方法名无关）⇒
**ghauri 没有这个参数**，原调研归属错误。能力本身有独立价值，按技术价值落地，**不称对标 ghauri**。

### 已落地

| 面 | 内容 |
|---|---|
| 引擎 | `resolveFetchUsing`（gt\|between，非法值抛错）；字节二分 BETWEEN 窄化；长度二分/延伸预检/时间通道同构 |
| 入口 | CLI `--fetch-using` + 档案键 + REST 白名单（scanConfigTuning 枚举校验）+ defaults |
| 收口 | TUNING_NO_UI_KEYS 登记；README/CHANGELOG 同步 |
| 判据 | `tests/fetchUsing.test.js` 11 条（含 WAF 过滤 `>` 模拟：gt 诚实 null、between 照常提取）；5 发缺陷注入全杀 |

### 关键设计口径（防后人改错）

1. **BETWEEN 上界必须取提取长度上限（lenCap），不能用当前段上界**：`x BETWEEN n+1 AND 255`
   在 x>255 时恒假 ⇒ 260 字符长值被判长度 0（开发中实测踩到）。用 lenCap 后
   `x ∈ (n, lenCap]` ⇔ `x > n` 恒成立，顶界语义交回 capped/延伸段。
2. **两模式收敛判定不同，别合并**：between 不变式 x∈[lo,hi] ⇒ `lo>=hi` 收敛（candidate=lo）；
   gt 不变式 x∈[lo,hi+1] ⇒ `lo>hi` 才收敛（candidate=hi+1）。gt 下 lo===hi 是未收敛中间态，
   误判会丢候选值。且收敛判定必须在窄化**之后**算。
3. **`in` 不实现（有证据地不做）**：`x IN (v1..vk)` 为假时只说明 x 不在名单内，无法定位到
   k+1 个缺口中的哪一个，驱动不了窄化；单值 IN 退化为相等判断（最坏 256 次线性扫描）。

### 未验证（如实标注）

- **真机**：between 全部判据为离线 mock oracle（确定性 + WAF 模拟），**未经真库靶场验证**；
  真机验证归 real-mysql-lab 下一轮（本机不起常驻进程是硬约束）。
- **边界**：等值验证（extractVerify）与 false 基准（1=2）仍用 `=`——`=` 被过滤时整条通道
  本就不要命，非本开关可救；blindBitwise 位平面路径无比较算子，天然兼容两模式。

---

## 2026-10-12 新增 · 推送前置链（只读盘点）与下一批候选口径

> 本轮**未落地任何代码**，只做仓库状态与 CI 取证（网络可用、本机无法 spawn 子进程期间的静态排查）。
> 结论：当前**唯一的前置动作是推送**，其余事项几乎全被它阻塞。登记在此防重复调研。

### 状态事实（判据与坑）

| 项 | 事实 |
|---|---|
| 远端真 HEAD | `1da1017` = **D39** ⇒ 本地 **D40–D46 共 7 个提交未推送** |
| 判同步**三不靠** | ① `refs/remotes/origin/*` 陈旧（fetch 不落 ref）；② `git ls-remote`（本机 PATH 上的 Git 缺 `remote-https`）；③ `git rev-list <远端sha>..HEAD`（API 建的 commit **sha 与本地不同** ⇒ 报 bad object）。**正解**：`curl api.github.com/repos/OWNER/REPO/commits?per_page=5` 取远端 HEAD 的 **message**，按提交标题对齐本地 `git log` |
| facts 状态 | `docs/_facts.json` 采集于 `2026-10-10T18:33:48Z`，其后 **13 个 `server/tests/*` 被改**（D40–D46）⇒ 指纹过期、README 徽章 3855 是旧数（README 与 facts 一致**只说明文档没漂移**，不代表数字是新的） |

### CI 两条红（run #206，push 触发）—— 已定位，非本机环境问题

| job | 红因 |
|---|---|
| `lint` | `facts:check` 报采集源已改动（`server/tests/lintScope.guard.test.js`）⇒ 指纹过期即 exit 1 |
| `test-server` | `lintScope.guard.test.js` 三条 `ERR_MODULE_NOT_FOUND: '@eslint/js'` —— CI 只装 `server/node_modules`，而 `@eslint/js` 在**根** node_modules ⇒ 守卫真加载 `eslint.config.js` 必崩。**D40 的修法（判据采集改静态文本解析）正对此，但从未被 CI 复验**（未推送） |

⚠️ **读 CI 徽章要分两种 skipped**（别混为一谈）：

- **run #206（push）**：lint + test-server FAIL ⇒ 依赖 `test-server` 的下游 job（`acceptance` /
  `release-smoke` / `sidecar-build` / `docker` / `audit`）**连锁 skipped** —— 这是上游失败的连带。
- **run #207（schedule）**：ci.yml 每个 job 都有 `if: github.event_name != 'schedule'` ⇒ 10 个 job 跳过，
  只剩 `tamper-waf-matrix` 与 `modsec-live`（两者 success）⇒ **run 结论 success（夜跑语义，不是全量绿）**。

⇒ **推论**：D39 接进 `acceptance` 的 `pentest-lab` / `api-range-lab` **在 CI 上一次都没真跑过**
（每次 push 都被上游 test-server 那条红连带跳过）。**只有推送且 lint/test-server 转绿后才有 CI 首跑**，
那才是 D39 真正的验收点。

### ⚠️ `test-server` 是整条 CI 的单点瓶颈（2026-10-12 静态排查得出）

`acceptance` / `e2e-self-contained` / `release-smoke` / `sidecar-build` / `docker` / `audit`
**六个 job 全部 `needs: [test-server]`**（其中前两个还叠加 `if != schedule`）。⇒ 后果：

1. `test-server` 一红 ⇒ **6 个下游 job 全部静默 skipped**，run 只报失败、看不出"半个门禁没跑"；
2. 实测从 run #200（D30 前后）到 #206，`test-server` 持续红 ⇒ 这 6 个 job **连续多轮从未真跑**
   （`acceptance` 里就含 D39 新接入的两套真靶场）；
3. 夜跑（schedule）里它们又因 `if` 跳过，只剩两个外部裁判 ⇒ **run 报 success**
   ⇒ **CI 徽章绿 ≠ 核心门禁绿**。读徽章必须看 job 明细。

**解锁顺序**：修 `test-server` → 下游 6 job 才会真跑 → 才有 acceptance / e2e 的真证据。

### D40 的修复已静态可证（无需跑 CI）

`server/tests/lintScope.guard.test.js` 已改为**从 `eslint.config.js` 的源码文本静态解析 `ignores`**
（该文件注释里写明根因：CI 的 `test-server` job 只装 `server/node_modules`，root 专属的
`@eslint/js` / `typescript-eslint` / `eslint-plugin-react-hooks` / `globals` 一个都没装 ⇒
从 server 侧 `import()` 根配置必然 `ERR_MODULE_NOT_FOUND`）。文件内已无对根 `eslint.config.js`
的动态导入 ⇒ **`@eslint/js` 那条红的根因已消除**，推送后应转绿（仍待 CI 复验）。

### 推送前的动作序列（顺序不可跳）

1. `node scripts/facts-sync.mjs --refresh --coverage`（一批只 refresh 一次）
2. `node scripts/facts-sync.mjs --fix`
3. `npm run lint && npm run typecheck && npm run test`
4. 提交走 **plumbing**（`git add` → `write-tree` → `commit-tree -p <base> -F -` → `update-ref`），
   **不要用 `git commit`**（本机 husky 曾让对象库损坏加剧、也曾删掉 `.git`）
5. `node scripts/push-via-api.mjs`（需 `GH_TOKEN`，幂等，约 2.5 分钟）

### CI 解锁战报（run #208–#210，2026-10-12）—— 近两周第一次拿到完整 CI 证据

解锁链：**推送（`0ff772c`→`8a8430d1`，11 个提交，全部 1703/1703 零失真）→ `test-server` 转绿
→ 6 个下游 job 首次真跑**。

| job | run #208 / #210 | 说明 |
|---|---|---|
| `test-server` | ✅ / ✅ | **D40 的修复（lintScope 守卫改静态文本解析）被 CI 复验成立** —— `@eslint/js` 那条红消失 |
| `test-frontend` | ❌ / ✅ | ❌ 是**真缺陷**：D41/D42 新增 5 个后端可达键没走收口二选一（`testParameter`/`paramExclude`/`paramFilter`/`ignoreCodes`/`randomize`），判据 ④ 报未登记、⑥ 报 43 ≠ 38。已登记进 `TUNING_NO_UI_KEYS`（覆盖型旋钮 ⇒ 调优类，非能力缺失）⇒ run #209 转绿 |
| `acceptance` | ❌ / ⏳ | 唯一红 = `[gates] 未知 API 路径返回 404 JSON`，实际收到 `text/html`。**根因是位置写错**：那段 `/api` 404 JSON 被包在 `if (existsSync(dist/index.html))` 里 ⇒ 有 dist 走 JSON（本机绿）、无 dist 落到 Express 默认 HTML（CI 红）。已在 dist 块之外无条件兜一层（提交 `a7793bb`） |
| `e2e-self-contained` | ✅ / ✅ | 挂了 22 天的老待查**销账**（见 §Y） |
| `release-smoke` / `sidecar-build` / `docker` / `audit` | ✅ | 都是首次真跑（此前被连带 skipped） |
| `lint` | ❌ / ✅ | ~~facts 过期（唯一剩账）：指纹 441 → 448 文件。需换会话跑 `facts-sync --refresh --coverage` + `--fix`~~ ✅ **已销账（2026-10-12 D47）**：本机 `node` 的 `child_process` 全程 EBUSY 是**有解法的** —— `NODE_OPTIONS="--require=D:/projects/_sqli-gitfix-2026-10-03/cp-pipe-shim.cjs"` ⇒ spawn 恢复，正规跑完 refresh+fix（6m41s）：前端 561、服务端 3373（3369 pass/0 fail/4 skip）、徽章 3930、指纹 448 文件。本机 `lint` exit 0。**⚠️ 记牢：下次再遇到"本机 spawn 不了"，先上 shim，别直接把活推给 CI** |

⚠️ 本机 `node` 的 `child_process` 全程 EBUSY（`execFileSync` 一律失败），三笔修复**均未经本地测试验证**，
判据全部交给 CI。**教训：不能本地验证时，就把"未经本地验证"写进提交信息，别假装验过。**

### 下一批候选口径（登记用，**不占批次号**；落地时按本地 `git log` 最新编号顺延）

| 方向 | 代价 | 验证口径 / 前提 |
|---|---|---|
| ~~`--fetch-using=between/in`（ghauri）~~ | S | ⚠️ **候选前提不实（2026-10-12 上游取证）**：ghauri v1.0.5 与 `v1.0.1#dev` 全仓 `--fetch-using`/`fetch_using` **0 命中**（codeload 整包 grep，仅 `fetch_using_error_based_vector` 方法名含 fetch_using，与 CLI 参数无关）⇒ **ghauri 没有这个参数**，原调研归属错误。能力本身（BETWEEN 窄化二分）仍有独立价值（比较算子 `>`/`<` 被 WAF 过滤时本仓 cls 类探测早已单方面依赖 BETWEEN 可用），**按技术本身价值落地为 D50**，不称"对标 ghauri"；`in` 不做（见 D50 节证据） |
| 参数名注入（SQLiDetector） | S | TargetParser 新增 location + buildInjectionRequest 换位（列名 / 排序名拼接场景） |
| 时间通道动态基线（BlindSQL） | S | 每靶点先测 N 条基线 RTT，阈值 = 基线 + k·σ；与 `autoDynamicBlock` 对偶（后者只管内容噪声） |
| `--postprocess` 响应侧解密 | S–M | 与 `--request-script` 对偶；加密响应目标现状是**静默比对失败**，价值 High |
| backslash-powered 变换探针 | M | prefilter 阶段前置探针族（`\`、`\\`、`%00`、引号族差分） |
| interactsh OOB | M | ⚠️ **需公网**：本机离线只能做协议 mock 单测 ⇒ 真机验证另起批次，**建议后置**（否则再留一条未验证账） |

---

## 2026-10-11 新增 · 同源项目优点盘点（吸收路线图）与批次 D41

> 应「吸取同类 GitHub 项目全部优点」的盘点：三路调研（sqlmap 全量参数面逐条比对
> `lib/parse/cmdline.py`；ghauri/jsSQL/DSSS/SQLiDetector/wafw00f/backslash-powered 等
> 同类工具的独有优点；nuclei/dalfox/ffuf/ZAP/semgrep/trivy 的工程化实践），每条都已
> 与本仓现状核对（README 已有项不重复推荐）。**本批 D41 先落地高价值低风险项**，
> 其余按批次排队如下。

### D41 已落地（2026-10-11）

| 项 | 内容 | 验证 |
|---|---|---|
| 参数筛选三件套 | `-p/--test-param`、`--param-exclude <re>`、`--param-filter <place>`（对标 sqlmap 同名）：TargetParser 收口（`engine/paramSelection.js` 单一归一化，CLI/REST/档案三路同源），筛光点位即硬拒并列出可用点位——0 点扫描不许伪装成「未检出」 | `tests/paramSelection.test.js` 19/19 |
| CLI 补接既有键 | `--retries`（0-5）/ `--http-timeout`（1s-60s）：引擎 `config.retry/timeoutMs` 与 REST 白名单早已有、CLI 一直缺入口 | 同上 |
| `--skip` 错位修复 | `buildConfig` 里 skipParams 映射嵌在 `csrfUrl` 块内——不配 `--csrf-url` 时 `--skip` **静默失效**（「传了没生效」红线；顺带踩实：缩进撒谎，`} ` 才是事实） | 同上（回归钉） |
| 配置档案 | `--config <file>` 预载（argv > 档案 > 默认，未知键硬拒）+ `--save-config <file>` 增量落盘可复扫（对标 sqlmap -c/--save + ffuf -config）。键注册表在 `bin/cli/configFile.js`（默认键 ∪ 动态键显式登记） | `tests/cli.configFile.test.js` 8/8 |
| AGENTS.md | AI 代理/CI 驱动契约：授权红线、CLI/REST 最小闭环、结果判读三陷阱、工程纪律（对标 dalfox/semgrep 的 agent-facing 文档实践） | 静态文档 |

### D42 已落地（2026-10-11，同日第二波）

| 项 | 内容 | 验证 |
|---|---|---|
| `--second-req <file>` | 二阶触发页整请求（对标 sqlmap 同名）：`-r` 同源解析器 → `secondOrder.triggerRequest {url,method,headers,body}`；`_trigger` 优先消费（幂等门 `resolveSecondOrderMethod` 照走、会话 cookie 合并照做），编排门与 URL 触发源并列；REST 闸 clamp + SSRF/scope 校验与 `secondUrl` 同级 | `tests/d42.sqlmapParity.test.js` 15/15 |
| `--ignore-code <codes>` | 忽略码不参与「拦截/会话失效/5xx」三本账（内容照常比对），按业务响应计账 + `counts.ignoredHits` 透出；`ScanValidityGuard.observe` 单缝 + scanRunner 透传 + CLI/REST | 同上 |
| `--randomize <params>` | 注入请求随机化指定参数（URL query/Cookie/请求头/表单伴随字段），注入点自身与传输关键头（Host/CL/CT/Authz/Cookie）永不随机化；JSON/XML body 不覆盖（诚实边界写在 help 与代码注释） | 同上 |
| `--dump-format` 接线 | `engine/dumpFormat.js` 四格式化函数与 27 条既有单测早已在、链路从未接通（Extractor 头部注释自证）——一键扫描产物层接通：有拖库数据时产出 `dump.<ext>`（csv 带 BOM 与 report.csv 同口径）；报告内嵌拖库区不变 | 同上 + one-click |
| `--verify`/`--no-verify` CLI 开关 | **勘缝发现第 1 条路线图项已被本仓超前实现**：`blindRobust.extractVerify`（每字节等值确认 + 完整值复验 + 失败重测，布尔/时间双通道，默认开）——本批只补 CLI 显式开关与文档口径 | 同上 |

**勘缝时的口径修正（防后人重复调研）**：ghauri `--verify` ≈ 本仓 `blindRobust.extractVerify`（更全）；
jSQL 多比特 ≈ 本仓 `blindBitwise` 位平面提取（8 位并行，MySQL/TiDB 族）；sqlmap `--charset`
思路 ≈ 本仓字符类收窄（cls-digits/cls-lower 探测）。这三条从队列销掉。

### D42+ 吸收队列（按 价值×可行性 排序；每批落地前先在 TODO 本节登记口径）

**检测可靠性族（ghauri 派）**

1. ~~**布尔/时间盲注字符复核 `--verify`**（ghauri）~~ —— ✅ **勘缝发现已被本仓超前实现**（`blindRobust.extractVerify`：每字节等值确认 + 完整值复验 + 失败重测，默认开），D42 只补了 CLI 开关（`--verify`/`--no-verify`）。
2. ~~**`--fetch-using=between/in`**（ghauri）~~ —— ✅ **已落地为 D50（2026-10-12）**：布尔+时间双通道 between 窄化，11 条判据 + 5 发缺陷注入全杀。上游归属已更正（ghauri 无此参数，见本节 D50 节）；`in` 不实现（IN 为假时无法定位区间）。
3. **多比特提取（jSQL Strategy 6）**：多值渲染目标 3 bit/请求。需先造「7 值 7 页」靶点，接缝同上。代价 M，价值 Med。
4. **时间通道动态基线**（BlindSQL）：每靶点先测 N 条基线 RTT，阈值=基线+k·σ，扫描中重标定。本仓 `autoDynamicBlock` 只管内容噪声，时延噪声还没有对偶物。接缝：time 探测标定段（`timeBlindCalibrate` 旁）。代价 S，价值 Med。

**发现/判定族**

5. ~~**wafw00f 式通用差分判定**~~ —— ⚠️ **勘缝发现大半已被本仓实现**：`WafIdentifier.activeProbe`
   本就是「良性 vs 恶意探针 → 状态码差分 → 拦截响应复用指纹 → 行为兜底」的 wafw00f 骨架，
   且 identify() 已带通用拦截页签名层（generic_block）。**D44 补齐了与 wafw00f 的剩余差距**：
   +xss/lfi 两向量（区分「SQLi 专项规则」与「全站拦截」）、Server 头差分（genericdetect 判据②）、
   **连接级阻断识别**（旧实现 `.catch(()=>null)` 把断连型 WAF 整个吞掉——真缺口，现重试一次后
   分类，防偶发抖动误报）、429 补进拦截码集、evidence 结构化透传；顺带补 `--active-waf-probe`
   CLI 旗标（扫描期主动探测此前只有 REST 入口）。未采纳：wafw00f 的 UA 差分（第④判据，需要
   再 +2 请求且国内设备命中率低，记为 non-goal）。
6. **backslash-powered 变换探针**（PortSwigger）：良性 vs 异常变换对（`\`、`\\`、`%00`、引号族）差分，先摸清服务端解码/归一化行为再选 tamper；顺带覆盖后端参数名爆破（差分响应）。接缝：prefilter 阶段前置探针族。代价 M，价值 High。
7. **参数名注入**（SQLiDetector）：注入点类型加「参数名本身」（列名/排序名拼接场景）。接缝：TargetParser `createInjectionPoint` 新 location + buildInjectionRequest 换位。代价 S，价值 Med。
8. **静态错误正则普查先行**（SQLiDetector 152-regex 形态）：error 通道前置一轮「1 payload × 正则库」的廉价相 0。本仓报错定库已强（`dbmsFromError` 带护栏），这条只做**排序**不做判定。代价 S，价值 Low-Med。

**OOB 族（对应本表 2026-10-10 盘点的 P1-3）**

9. ~~**interactsh 公网协作端客户端**~~ —— ✅ **D87 已落地并真机验证**（本机公网可达，未留未验证账）：`server/src/core/interactshClient.js`（零依赖手写协议，Node 内置 crypto + fetch；注册→轮询→AES-256-CTR+RSA-OAEP 解密→token 归因）；配置走 `config.oob.interactsh`，与 `oob.dnsOob` 并列；CLI `--oob-interactsh`。**整链真机**：`e2e/oob-interactsh-lab`（自带无回显靶站 → 真回连协作端 → 扫描器轮询取回 → 检出 1 条 OOB）+ 已接入 acceptance/run-all 与接线门禁；离线单测 `server/tests/interactshClient.test.js` 9 例（进 CI 常驻）。⚠️ 本批实测踩到两条**协议硬约束**，已写进源码注释与测试：① 首标签 = corrID(20)+nonce 必须 ≥33 字符（否则服务端滑窗匹配不到，表现为「偶发命中」）；② DNS 大小写不敏感 ⇒ 服务端记录恒小写，token（nanoid 含大写）必须归一化比较（否则「隧道通了却检不出」）。代价 M，价值 High。
10. **Collaborator-Everywhere 式普遍外带**：对所有未显式测的头/参数播撒 OOB 标记（非侵入），把 OOB 从 opt-in 通道变背景哨兵。依赖第 9 条先落地。代价 M，价值 Med。

**SQL 面补齐族（sqlmap 派，全部已核对本仓 args.js 确认缺位）**

11. ~~`--ignore-code <codes>`~~ —— ✅ **D42**（observe() 单缝 + ignoredHits 透出）。
12. ~~`--randomize <params>`~~ —— ✅ **D42**（buildInjectionRequest 出站随机化；JSON/XML body 不覆盖已如实标注）。
13. ~~`--second-req <file>`~~ —— ✅ **D42**（secondOrder.triggerRequest 全链路 + SSRF 同级校验）。
14. ~~`--dump-format` 接线~~ —— ✅ **D42**（一键扫描产物层接通 `dump.<ext>`；报告内嵌区不变）。
15. ~~`-b/--banner`、`--statements`、`--procs`、`-U <user>`、`--exclude <db>`：枚举面补齐~~ —— ✅ **D46**：
    三模式方言目录在 `extraction/sysQueries.js`（STATEMENTS_QUERY/PROCS_QUERY，全部硬上界
    20/100，SQLite 等结构性不支持方**诚实 null** 不回落 MySQL 语法）；`-U` 对 users/passwords
    做客户端聚合串过滤（双口径：用户段或完整 user@host 均命中；--privileges/--roles 只覆盖
    当前用户，-U 显式报错）；`--exclude` 与 excludeSysdbs 正交（点名排除优先）。钉在
    `tests/enumSurface.test.js`（9 条）。**诚实边界**：--statements/--procs 未在真机逐库验证
    （查询形态沿用 SYS_QUERIES 同族聚合惯用法，真机验证归 real-mysql-lab 下一轮）。
16. `--chunked`（Transfer-Encoding 分块发 body，WAF 不缓冲不检的真向量）、`--safe-post/--safe-req`（POST 保活）、`--load-cookies/--live-cookies`（会话接力）、`--crawl-exclude <re>`：各自代价 S，价值 Med。~~`--postprocess <file.js>`（响应侧解密，与 `--request-script` 对偶）~~ —— ✅ **已落地为 D52（2026-10-12）**：15 条判据（含 AES-CBC 随机 IV 模拟 oracle 的 killer 用例）+ 4 发缺陷注入全杀；真机验证待自建加密响应靶场。

**工程化族（nuclei/dalfox/ZAP/semgrep/trivy 派）**

17. ~~**原生 MCP server**~~ —— ✅ **D43**：`node cli.js mcp`（stdio NDJSON，零依赖），9 工具（run_scan/get_scan_status/get_findings/get_report/list_scans/stop/pause/resume/**preflight**），与 REST 同一条 sanitizeStart 白名单与 SSRF/scope 护栏；真靶场端到端 + stdio spawn 冒烟见 `tests/mcp.server.test.js`。AGENTS.md §4 已给宿主配置。
18. ~~**diff-aware CI 报告**（semgrep `ci` 语义）~~ —— ✅ **D45**：one-click `--diff-base <scanId|auto>`，
    diff 计算与 REST `/api/scan/:id/diff` 同源（scanDiff，键 location:param:technique）；
    新增发现 exit 2 / 存量仍在 exit 0 / 结论不可信或无基线 exit 1（不判红也不假绿）；
    产出 diff.json + manifest.diff。裁决语义钉在 `tests/diffGate.test.js`（9 条）。
    顺带修正 `docs/CI-集成.md` 一条陈旧断言（「官方 GitHub Action ❌ 尚无」——action.yml 早已在仓库根）。
19. **扫描计划文件**（ZAP Automation Framework 语义）：`--plan plan.json`（目标/认证/批次/阈值声明式可评审），配 autogen 模板与 schema。与 --config 的区别：config 是参数档案，plan 是**战役编排**。代价 M，价值 Med。
20. **发布信任链**：`release.yml` 上 SBOM + `actions/attest-build-provenance`（SLSA L2）+ cosign，README 写 `gh attestation verify` 验法。SEA 单二进制目前无第三方可验证来源。代价 M，价值 Med-High。
21. payload 包生态（nuclei-templates 形态：独立 packs 仓 + 安装器 + 校验门）、文档站（CLI 参考自动生成）、winget/scoop/brew 渠道、canary 通道、`--ai-triage`（AI 流水线扩展）：更后置，见工程化调研原文（本节只留索引）。

**明确不吸收**（与既有架构冲突，调研代理逐条点名过的）：MSF 运行时集成（--os-pwn/--priv-esc/--os-bof）、Windows 注册表族（--reg-*）、原生 `--eval`（红线：requestScript 的沙箱白名单架构）、GUI/TUI 向导（Web 面板已占位）、`--union-char/--no-escape`（P0-D3 高危区，args.js 已留拒绝提示）、Google dork 拉目标（ToS/脆弱）。

---

## 2026-10-10 新增 · 实战视角缺口盘点（渗透工程师口径）与批次 D32

盘点结论：工程纪律（门禁/真值链/口径）已足够厚，剩下的缺口集中在**入口层**——
「发不出合法请求」与「拿不到回调」，而不是检测算法。按「失效时是否让整场测试零产出」排序：

| # | 缺口 | 状态 |
|---|---|---|
| P0-1 | 加密/签名参数接口无扩展点（`sign=`、整参加密、timestamp+nonce） | ✅ **D32 扩展点 + 判据**，✅ **D34 真机闭环**（`e2e/signed-api-lab` 五场景三轮一致）；⚠️ 只覆盖**签名**形态，整包 AES / 防重放没有靶点（见本节第 7 条） |
| P0-2 | 认证只覆盖标准 HTML 表单登录（`loginFlow.js` 自承不做 OAuth/JWT 刷新/验证码/前端加密提交） | ✅ **D36 Bearer/Token 自动续期**（`bearerKeeper` + `--refresh-url` + 面板 + 真机 `e2e/bearer-lab` 六场景三轮一致）。仍不做：OAuth2 授权码流程 / SSO / 验证码 / 解析 JWT `exp` 做前瞻性续期（见下面 D36 节的账） |
| P1-3 | OOB 通道在真实目标上拿不到（`oobReceiver` 默认绑 127.0.0.1、DNS 需自建域+占 53；无 interactsh/Collaborator 对接） | ✅ **D87 已做**：`server/src/core/interactshClient.js`（零依赖手写协议：注册/轮询/AES-256-CTR+RSA-OAEP 解密）+ `core/oobTunnel.js`（本地/外部两拓扑统一抽象，检测器零分支）+ CLI `--oob-interactsh` + REST 白名单；整链真机 `e2e/oob-interactsh-lab` 实测通过。⚠️ 仍不做：自建协作端一键部署脚本、SMB 通道归因（UNC 走 DNS 通道，非 445 监听） |
| P1-4 | WAF 结论只有 CRS 一家（62 厂商指纹只做「识别」，推荐链无实测背书） | ⏳ 未做 |
| P2-5 | 写副作用无自动清理/回滚（只有 `docs/pentest-handover/05` 的人工条款 R5/R6） | ✅ **D90 已做**：`server/src/services/sideEffectLedger.js`（写前登记 + 撤销计划 + 自动清理）+ fileWrite 接入 + CLI `ledger side-effects` + REST `GET/POST /api/exploit/side-effects[/cleanup]`。⚠️ os-shell 类**不可逆**如实标注（不假装能清）；清理默认不自动执行 |
| P2-6 | 真实弱网下的召回衰减没有数（e2e 全跑本地回环） | ⏳ 未做 |

已在、**别再当待办推**的：批量 `-m`（含 Burp/HAR/Postman/OpenAPI 集合展开 + 共享限速桶）、HPP、
宽字节 `unmagicquotes`、multipart 收/发两侧、链接爬虫与 headless 爬取、csrfKeeper、SARIF/`action.yml`、
scope/SSRF 逐跳校验。

### D32 · 请求变换扩展点（P0-1）做完之后剩下的账

1. **⚠️ 没有真靶场证据。** —— ✅ **已补（2026-10-10 D34）：`e2e/signed-api-lab`**
   （真 SQLite + 真 md5 验签中间件 + 真 CLI 子进程，`deps: []` ⇒ CI 的 `e2e-self-contained` 自动收）。
   五场景 D/A/B/C/E 三轮逐字一致，实测表与结论见 `docs/请求变换脚本.md` §8。
   **阈值这两笔账的结果和预期不同，值得记**：
   · 原本想回答"8 / 2 该不该调"，实测回答的是"**这两个数不承载安全性**"——
     E 场景（正确签名 + 目标按关键字回 400）一次健康扫描里天然就有 **19 次**注入请求被拒，
     只数被拒条数的判据会当场误报；守住不误报的是 `injectOk===0` / `baselineOk===0` 那半边。
     ⇒ 8 / 2 保留，但角色改成"多快停手"（早停实测：C 用 11 条收摊，同目标健康扫描 83 条）。
   · 新增靶点时的前置检查（本批踩过）：**先确认 `prefilter` 不会把你的靶点判成"输入校验"**——
     第一版靶站用 `500 + {"error":"unrecognized token: X"}` 回显，两个靶点都被安全跳过，
     看着像"引擎 0 检出"，实际该修的是靶站（改成 sqli-labs 式 200 页内回显后即正常）。
   **仍未覆盖**：整包 AES 加密、timestamp+nonce 两种形态没有对应靶点（症状同、脚本写法不同）；
   `--request-script` 与 `--dbs`/`--dump` 等利用阶段的组合未测。
2. **`e2e/api-range-lab` 未加 `requestScript` 用例。** 接口靶场是这条链路唯一的「从 HTTP 入口进」
   的验证面；本批只在 `sm.start()` 一层测了失败闸门。
   验证口径：加两条 —— REST 传非法路径得 `code=6007` 且**不产生 scanId**；
   传合法路径且目标拒绝时报告 `summary.verdict='inconclusive'`（而不是 `no_vulnerability_detected`）。
3. **sqlmap 桥接侧没有等价能力**（同 §3 那批欠账的形状：内置引擎有、sqlmap 模式没有交付面）。
   需要定口径：`--eval` 是既有桥接参数、语义接近但不等价（`--eval` 只改 payload 字符串，不改整条报文）。
4. **面板字段无 UI 测试。** `ScopeSecuritySection` 新增的输入框没有组件级用例（前端契约测试只钉
   「面板键 ⊆ SCAN_CONFIG_KEYS ⊆ 后端白名单」，不钉渲染）。要么补一条渲染断言，要么按 §13 的
   口径明确记「UI 侧未覆盖」。
5. **`REQUEST_SCRIPT_DIR` 只做了目录包含判定，没做「脚本内容变更」留痕。** 台账里存了 sha256，
   但没有「同一个 scanId 的报告与脚本当前版本是否一致」的判据 ⇒ 事后改签名脚本，旧报告的 PoC
   可复现性无法证明。方向：把 sha256 与脚本副本一起进台账目录（体积要限）。
6. **注入点发现阶段的爬虫不经变换层**（D32 复核时发现，已写进 `docs/请求变换脚本.md` §7）。
   根因不是漏接线，是既有的客户端归属问题：`ScanManager` 构造时
   `this.parser = new TargetParser(this.httpClient)` 拿的是**模块级单例**，`LinkCrawler` 再继承它，
   调用时不带 `scanId` ⇒ 同一一路请求此前也**不受暂停闸与 per-scan 限速桶约束**
   （F1 那批修的是「经 `getScanClient` 的 ad-hoc 客户端」，这一路连 `getScanClient` 都不走）。
   后果：签名型 API 上 `--crawl` / `crawlForms` 爬不到东西（目标按非法请求拒），
   注入点发现只能靠 URL / `--body` / `-r` 抓包显式给出。
   改法（二选一，都要真机验证，别只让单测变绿）：
   ① 把 `TargetParser`/`LinkCrawler` 换成按 scanId 取视图（顺带把暂停闸与限速桶一起收进来，
      那是同一个断口的另一半）；② 不改，但在报告里把「发现阶段未签名 ⇒ 爬取结果为空
      **不代表**目标没有可爬的表单」写成显式标注。
   验证口径：带签名的靶点上，爬虫发出的请求必须**真的**带上签名（①），
   或报告必须能看见那句标注（②）；两者都没有就是第三个静默假阴性来源。
7. **只有签名形态的靶点，另两种症状没有**（D34 复核时明确）。—— ✅ **已补（2026-10-10 D35）**：
   `e2e/signed-api-lab` 现有三族（签名 / 整包 AES 字段级加密 / timestamp+nonce 防重放），
   加密族是「整个报文只有一个叶子是密文」的形状，防重放族带**靶站侧可证的防重放**
   （同一条合法报文连发两次，第二次必须因 nonce 被拒 —— 否则 A3 的"0 次复用拒"是白送的）。
   **本条挖出的真问题（比补靶点更值钱）**：加密族上 `transform_rejected` **永不成立** ——
   `validationGuardedSkipPoints` 的"输入校验甄别"会在 4 次同构 400 后把唯一的注入点剪掉，
   整轮只发 5 条请求 ⇒ `injectRejects` 永远到不了 8 ⇒ 结论照常落成「未检出」。
   即 D34 认定的"安全边际在 `injectOk===0` 那半边"这条结论，**前提是有足够样本**；
   单点 + 早剪的目标上判据不可达。
   修法（已做）：**启用请求变换时停用该剪枝** —— 在签名/加密目标上，
   "改一个字段连良性值一起被拒"恰恰是签名没覆盖/密文没重算的定义，不是输入校验拦截。
   差分单测钉住两侧（`prefilter.validation.test.js`：未启用仍 5 请求削减、启用则 2 探即保留）。
   ⚠ 没有降阈值来"修绿"—— 那会把 D34 的实测结论抹掉。
   **仍未覆盖**：`--request-script` 与 `--dump`（真拖数据）未测（本批只测了 `--dbs`/`--current-db`，
   SQLite 上 `--dbs` 语义本身不是重点，要回答的是"利用阶段的请求有没有被签名"，答案是拒 0 次）；
   防重放族的"nonce 复用 ⇒ 判被拒"只做了靶站自证，未做成扫描器侧场景。
8. **早停粒度是"点边界"，单点目标省不下预算**（D35 实测：`/api/tick?id=1` 单点时
   `transform_rejected` 成立后仍跑满 75 条）。`validity.shouldAbort` 只在
   `scan/detect.js` 的 scheduler 回调顶部判（每个点开始前），所以一个点内部无从打断。
   与 F1 那批"暂停只在点边界"是同一个形状。要不要给"签名被拒"加一层**通道边界**的早停
   （一个点内也有几十上百条请求，签名不匹配时全然是白烧）需要先定口径：
   验证口径 = 造一个单点加密目标，断言总请求数显著低于同形态健康扫描（现在这两个数是 5/86 与 75/83）。
9. **给 config 加键时，缺省值本身必须过一次入口校验**（D35 由 api-range-lab 抓到：
   `requestScript` 的"必须非空"撞上了它自己的默认值 `''`，而只有「单点重测/续跑」这类
   **配置回放**入口会撞上 —— 单目标扫描永远看不见）。
   现状：`configWhitelist.passthrough.test.js` 的探针值是**手写的合法值**，不测默认值。
   建议（未做）：给它加一条"逐键用 `defaults[key]` 再走一次 `sanitizeStart`"，
   这样任何"默认值与入口校验互相不认"在键写入当天就红，而不是等 e2e。
   已做的只是点状补测：`server/tests/requestScript.guard.test.js` 对这一个键钉了该性质。
10. **包装链上的三个会话层会把 `headRequest` 整个丢掉**（D36 做 bearer 续期时撞见；**✅ 已修，2026-11-09 D279**，见文末批次段）。
    `withSafeUrl` / `withCsrf` / `withLoginFlow` 都 `return { request }`，**不带 `headRequest`**。
    而 `engine/scan/scanClient.js` 里两处都按"有没有这个方法"决定行为：
    `const baseHead = typeof view.headRequest === 'function' ? … : null`（协议层包装）与
    F1 那批加的暂停闸（`if (typeof view.headRequest === 'function')`）。
    ⇒ 只要配了 `--safe-url` / `--csrf-url` / `--login-url` 任意一个：
    · `--null-connection` 的 HEAD 通道**静默退化成 GET**（`detectorSupport/egress.js` 的
      `sendHead()` 有 `typeof httpClient.headRequest !== 'function' → 回退 send` 的兜底，所以不报错）；
    · F1 的"暂停期间零发包"承诺对 HEAD 路径失效（因为 HEAD 路径没了）。
    危害不高（方向是"多发 GET"不是漏测），但形状是本仓最典型的一类：**能力没了而没有任何东西变红**。
    修法：四个会话层包装（含 D36 新增的 bearer 续期）统一返回 `{ ...client, request, headRequest }`，
    且 `headRequest` 必须走**同一套**加工（csrf token 要挂上、bearer 头要挂上、401/403 同样续期
    一次并重试）—— 只把方法名透传过去等于 HEAD 绕过加工，比现状更糟（现状是 HEAD 不存在、
    退回带 token 的 GET）。
    验证口径：① 三个开关各配一个，断言 `getScanClient(...).headRequest` 是函数；
    ② 断言 HEAD 实收参数里带着 csrf token / bearer 头（从内层视图捕获比对）；
    ③ `--null-connection` + `--csrf-url` 在真靶站上仍能检出（这条组合现在是静默降级）。

    ⚠ 状态更新（2026-10-10 D36）：**第四个包装（bearer 续期）没有复制这条缺陷** —— 它保留并加工
    `headRequest`（`bearerKeeper.test.js` / `bearerKeeper.wiring.test.js` 各钉一条，
    把 `typeof client.headRequest === 'function'` 改成常量会当场红）。
    所以本条现在只剩**三个旧包装**，修法不变（一起改，别留一条不一致的路）。

    ✅ **收口记录（2026-11-09 D279）**：三个包装统一 `{ ...client, request, headRequest }`
    且 HEAD 走同一套加工（safeUrl 计保活 / csrf 挂 token / login 重登重试，GET/HEAD 共享
    计数器与 inFlight 去重）。验证口径 ①②：`sessionWrappers.headRequest.wiring.test.js`
    13 条（模块级 + getScanClient 装配级）+ 缺陷注入复验（withCsrf 退回旧形状当场红）；
    口径③：`e2e/csrf-lab/e2e.mjs` 新增场景④，靶站侧计数 HEAD 有效 6 / 无效 0（修复前恒 0），
    检出 union/error/boolean 照常，沙箱实测 exit 0。顺带修正 `scanClient.branches.test.js`
    两条钉住缺陷副作用的实现耦合断言（`notEqual(scanId)` → 行为级判据）。

### D36 · Bearer/Token 自动续期（P0-2）做完之后剩下的账

1. ~~**`--login-url` / `--csrf-url` / `--safe-url` 三个包装仍丢 `headRequest`**~~（就是上面第 10 条，
   本批只保证新增的那个不丢）。危害方向是"HEAD 静默退化成 GET"，不是漏测。**✅ 已修（2026-11-09 D279，三个包装与 bearer 同形状收口，见第 10 条收口记录）。**
2. **面板只暴露三个子键**（`url` / `tokenField` / `refreshToken`）。`bodyFormat=form`、
   `body={client_id…}`、`headerName` / `headerTemplate`、`eager` 这五项目前只能走 REST/CLI。
   判据要不要接：`eager` 与 `bodyFormat` 是"目标形状"而不是"调优旋钮"，缺了它们那类目标配不上；
   接线成本是 NetworkAuthSection 再长一截 + `scanConfigSections.bindings` 各补一条。
3. **`expiredMidScan` / `neverAuthenticated` 都不中止扫描**（只降级结论）。
   与 `transform_rejected(kind=baseline)` 的区别是刻意的：后者"我们自己发出的东西不合法"，
   继续跑注定零产出；前者可能只是某个点位需要认证，其它点位仍可能是公开的。
   要不要加一条"整轮零业务响应即中止剩余点位"的预算闸门，需要先拿到真实分布
   （目前只有靶场里 71 条请求这一个样本，不足以定阈值）。
4. **`neverAuthenticated` 与 `blocked` 的分界靠"403 算业务响应"这一条约定**。
   用 403 表达令牌过期的目标（不少网关就是这么干的）落点是 `blocked` 而不是 `session_expired`，
   本批只在 `blocked` 的 advice 里加了一句指向续期的话。**更彻底的做法**是给 `blocked` 也做
   成因分支（WAF 特征 vs 令牌过期），但那要先有能区分的证据位（比如响应体里的
   `error="invalid_token"` / `WWW-Authenticate` 头），目前没实现。
5. **JWT `exp` 的前瞻性续期没做**（只在收到挑战后续）。文档里给的出路是 `eager: true`
   或自己写 `--request-script` 现算 —— 后者其实能覆盖，但需要脚本自己判 `r.url` 并给
   `/oauth/token` 也签名，这条组合没有靶点（signed-api-lab 与 bearer-lab 是两个靶场，
   没有"签名 + Bearer 续期"同时开的场景）。**这是本批留的最实在的一条空档**。
6. **`e2e/bearer-lab` 没有 `--request-script` 组合场景**（同上）。接线级证据有
   （`bearerKeeper.wiring.test.js` 钉了"续期请求也过变换层"），真机级没有。
7. **凭据有效期与扫描规模的关系没有量化输出**。报告会说"续期尝试 N 次失败 M 次"，
   但不会说"这轮扫描跑了多久、令牌在第几条请求失效"。交付时甲方问"你们的扫描会不会
   扫到一半掉登录"，现在只能靠 reason 文本反推。方向：`summary.validity.counts.refresh`
   已经在了，缺的是首次挑战发生在第几条请求（一个 int 就够）。
8. **`bearerRefresh` 没进 `docs/api.md` 的 `/scan/start` 示例**。核对过：api.md 里连 `login`
   都没有（`grep -n "login\b" docs/api.md` = 0 命中），所以这不是"本批漏了一条"而是
   **整张 config 键表在 api.md 里不存在** —— 现在的口径是"键的用法在各专题文档里"
   （`docs/Bearer令牌续期.md` §3 有完整 REST 形状与子键表）。要补的话应该补一张
   「config 键 → 所在专题文档」的索引表，而不是往示例里塞一个键。
   `refs:check` 只钉链接有效性，钉不住"新键有没有文档"。


## 2026-09-28 新增 · 接口靶场（`e2e/api-range-lab`）暴露出的待办

背景：新建的「HTTP 接口 × 真实靶场」套件（44 条用例 / 26 个端点）一轮就抱出 9 条接口层缺陷，
已随本批修复（详见 CHANGELOG 同日批次）。以下是**故意留在后面**的项，每项写清验证口径。

1. **History 页仍读浏览器 localStorage** —— ✅ **已修（2026-09-29）**：改为
   `useServerHistory()`（`src/hooks/useServerHistory.ts`）拉 `GET /api/scans`，经
   `shared/historyMerge.ts` 做「服务端 ∪ 本地」合并（同名条目服务端胜出做展示，**但保留本地
   快照引用** —— 续跑要读 `report.target.config`，服务端清单里没有报告全文）。
   来源以 Chip 明示：`服务端` / `进行中` / `仅本机`，改造后不再出现"换台机器历史就空了"。
   服务端取不到时**退回本地列表 + 如实提示**，不允许比改造前更差的白屏。
   顺带把服务端清单缺的 `riskLevel` 补上（台账 meta 新增 `highestRisk` 字段；老台账没这个字段
   ⇒ UI 显示"风险未知"，不猜不兜底 `Low`）。
   纯服务端条目不给删除按钮 —— 服务端没有 DELETE 端点，给了按钮点了没反应等于骗人。
   测试：`src/tests/historyMerge.test.ts`（7 条）+ `historyServerSource.test.tsx`（4 条）。
   **缺陷注入 3/3 杀**：组件不接服务端数据 ⇒ 3 条红；`riskLevel` 兜底成 `'Low'` ⇒ 2 条红；
   丢掉本地快照引用 ⇒ 1 条红。
2. **`/exploit/capabilities` 是手写清单** —— ✅ **已修（2026-09-29）**：新增 `capabilityIndex()`
   （`Exploiter.js`，由 `TAKEOVER_CAPS` 反向索引），路由改为 `...capabilityIndex()` + `matrix`，
   手抄数组删除；前端类型补 `matrix` / `enabled`。
   验证口径达成：`server/tests/exploitCapabilities.test.js`（5 条）—— 接口返回值必须逐条等于
   推导结果、推导与方言表双向自洽、关键能力钉真值、源码不得再手抄清单。
   **缺陷注入 2/2 杀**：关掉 `MySQL.fileWrite` ⇒ ③ 红；改回手写数组 ⇒ ①④⑤ 红。
3. **sqlmap 侧缺 `--file-write`，且 `/sqlmap/:id` 没有 diff/export** —— `capabilities.fileWrite`
   声明的是内置引擎的能力，走 sqlmap 模式拿不到同一交付面。
   验证口径：接口靶场在 `sqlmap.available=true` 的机器上补两条正向用例（真写文件、真导出）。
4. **暂停对两支 ad-hoc 客户端仍不生效**（`server/src/engine/scan/detect.js:478` tamper 链验证、
   `:505` 拦截驱动重跑）—— 它们绕过 `scanRunner` 的 ctxBase 包装直接 `getScanClient`。
   本轮把它们包进 `_wrapWithSignal` 会打断 `detect.orchestration.test.js` 的 fake-sm 契约
   （该测试断言客户端身份），故**保留原状**。
   验证口径：把暂停闸收到 `getScanClient` 返回视图上，同时让接口靶场的暂停用例对
   "开启 wafEvasion 自动选链"的目标也断言零流量；并复跑 orchestration 契约。
   —— ✅ **已修（2026-10-03，批次 F1）**：暂停闸下沉到 `getScanClient` 返回视图本身
   （request 与 headRequest 都过闸，`scanClient.js`）—— 不动 detect.js，orchestration 契约
   零改动，branches 测试的 fake 补 `_waitWhilePaused` no-op（契约显式建模）。
   验证三件套：① 单测 `scanClient.pause.test.js` 4 条（paused 挂闸 / HEAD 过闸 /
   cancelled 放行 / 源码钉住 ad-hoc 必经 getScanClient），缺陷注入杀；② 接口靶场新增
   `/wafnum`（只拦原始签名、放行 tamper 变换形态 —— 全拦光会让引擎「跳过自动重跑」、
   重跑根本不发生）+ 事件锚定用例（SSE 第一发 `point_testing(tamperRetry:true)` 后暂停，
   断言重跑路径零发包），16/16 PASS；③ 靶场级缺陷注入复验：撤闸重跑 ⇒ 该用例红（15/16）。
5. **台账无保留策略** —— ✅ **已修（2026-09-29）**：新增 `pruneLedger()` / `retentionPolicy()`
   （`server/src/services/scanLedger.js`），`SCAN_LEDGER_MAX`（条目数）与
   `SCAN_LEDGER_MAX_DAYS`（天数）可叠加，两维都未设 ⇒ **零淘汰**（默认值必须是不删东西）。
   `recordScan()` 写完后自动收敛一次；CLI 新增 `ledger prune --max=<N> / --days=<N>` 手动入口
   （无策略时 exit 2 拒绝执行）。
   **顺序刻意是「先原子重写索引、再删目录」**：看失败模式定的 —— 反过来的话，目录删成功而
   索引重写失败 ⇒ 列表里有、点开 404（半份数据，最坏）；现在的顺序下，索引已收敛而目录删除
   失败 ⇒ 磁盘泄漏 + 一条孤儿目录，列表干净且可重试。
   顺带治掉 `appendFileSync` 造成的**重复登记**（同 scanId 多行 ⇒ 列表出现两条同名条目）——
   重写索引时按 scanId 收敛成最新一行。
   测试 10 条，判据不采信 `pruneLedger` 自报的 removed，全部外加外部事实断言（目录存不存在、
   索引行在不在、`readReport` 是否真的返回 null ⇒ `/scan/:id/report` 走 404）。
   **缺陷注入 6/6 杀**：只删索引不删目录 / 不重写索引 / 缺时间戳伪装成最新 / 天淘汰方向反 /
   切断 recordScan→prune 接线 / 早退跳过去重 —— 各杀 1~5 条。
6. **`docs/api.md` 不在自动门禁里** —— ✅ **已修（2026-09-29）**：`readme-consistency.mjs`
   新增判据 **⑭b**，把 api.md 的 `#### \`METHOD /path\`` 标题集并入同一把尺子（判据会自动补
   `/api` 前缀、剥掉查询串）。**首跑即抓到 4 个真缺口**：`POST /scan/:id/pause`、
   `POST /scan/:id/resume`、`GET /scan/:id/diff`、`POST /exploit/sql` 都已上线但文档没写，已补齐。
   **缺陷注入 2/2 杀**：删掉 pause 标题 ⇒ 报漏写；加一个幽灵端点 ⇒ 报"不存在"。
7. **采集脚本与并发改动互相踩** —— ✅ **已修（2026-09-29）**：`--refresh` 现在在跑测试**前后各取一次**
   采集源指纹，不一致即报「**采集期间文件被改动，本次结果不可用**」+ 点名被改/新增/删除的文件，
   并**拒绝写盘**（不留下一次没人能复现的采集），退出码 1。
   实现：`scripts/facts-sync.mjs` 新增 `diffDigests()`（纯函数）+ `--selftest`（5 类形态自证），
   CI lint job 已加这一步。
   **真实验证**：采集到第 40 秒改 `server/tests/exploitCapabilities.test.js` ⇒ 报「被改（1）」+ EXIT=1 + 未写盘。
   ⚠️ 实验时先拿 `docs/api.md` 试了一次，**它不在指纹源里**（指纹源只有测试文件）⇒ 判据当然不报 ——
   验证前先确认改动对象真在指纹源里。
8. **`ciWindowsOnly` 登记表用行号做锚点，一天内漂了两次**（177→182→186、216→221→254），
   每次都要靠"自证③"红一遍才知道。改法：登记键换成**内容锚点**（如 `file:片段前 40 字符:kind`），
   或让守卫在报"登记项失效"时直接给出该 kind 当前的真实行号，省一次人工 grep。
   验证口径：在 `e2e/run-all.mjs` 顶部插 10 行注释 ⇒ 守卫应仍然通过（内容锚点不随行号移动），
   而删掉那两条 Windows-only 行 ⇒ 守卫必须红。
   —— ✅ **两种改法都已落地（2026-10-10 D34，内容锚点为正解）**。触发点是第四次漂移：
   本批只是**往 run-all 的 LABS 里加一个靶场**（+7 行）就把三个键全顶歪
   （152→159、225→232、318→325）—— 而这恰是最常见的正常操作，说明"每次上游插入都靠人记得核对"
   本身就是判据失效的形状。
   新键 `path:kind:内容锚点`（整行去空白后前 60 字符）；键由 `regKey()` 生成，
   登记表头写明「别手抄、别用行号」。同时把 §8 的两条验证口径变成**长期断言**（不只是文档里的期望）：
   · `自证⑤`：合成文件顶部插 10 行注释 ⇒ 同一处仍被豁免且登记项不陈旧；删掉命中行 ⇒ 登记项必须报「已不存在」。
   · `自证⑥`：同一锚点命中 2 行 ⇒ 必须报错（一张免检牌不许盖多处，否则新加的违规被静默放过）。
   · 真机复验（用一次性变异器跑完即还原，逐次断言替换命中数=1 且字节还原一致）：
     往 `run-all.mjs` 真加一行未登记的 `.exe` ⇒ ① 红；顶部真插 10 行注释 ⇒ 7/7 仍绿。
   —— ✅ **第二条改法已做（打印真实行号）；本条仍未结**：2026-10-10 复核又漂了**第三次**
   （195→225、263→318，外加 D30 新增的 152 一处未登记），已按真实行号重新登记并逐条核过代码
   （existsSync 前置 / 候选列表含 PATH 上的 python / `process.platform==='win32'` 守卫在上一行）。
   ⚠️ 值得记的是**它为什么没在 D30 当轮红**：`run-all` 不在 acceptance 的收敛集里，
   要等下一次全量服务端套件才撞上 —— 那时看着就像"新改动引入的"。
   ⇒ 内容锚点（第一种改法）仍是正解：行号锚点每次上游插入都要人记得去核对，这本身就是判据失效的形状。

---

## 2026-09-28 新增 · 真机 WAF 对拍（真库化后）的三个待办

背景：`e2e/waf-real/modsec-live.mjs` 已从「放行率」升级为**「打穿率」**（靶站接真 MySQL，
同一条样本要同时满足过 WAF **且** SQL 真执行并吐出证据）。CI run #97 首次出数，
数字与边界见 `docs/WAF-真机对拍-2026-09-28.md`。

1. **扩样本集** —— ✅ **已完成并取证（2026-09-28 第三轮，CI run #101/#102）**。
   根因定位：不是 WAF 强，是**样本与靶站形态不匹配** —— 靶站只有 `WHERE id = ${raw}`
   （数值无引号），而样本多为字符串上下文写法，拼进去是语法错误 ⇒ 只能算「抵达 SQL 层」。
   改法：样本自带 `ctx`，`CONTEXTS` 作为拼接模板单一来源，注入点扩到 3 种
   （`id = ${raw}` / `name = '${raw}'` / `id IN (${raw})`），样本 8 → 15 条，
   判据收紧为「报错也必须有注入标记」，CI 加 `MODSEC_MIN_UPPER=4` 闸门。
   **CI 实测：直连上界 1/8 → 7/15（闸门通过）；真机打穿 1 个（`unionvaluesrow` 2/15，
   其直连上界 7/15 ⇒ 2/7）；放行 PL1 24 / PL3 23；0 误拦。** ⚠️ 分母仍只有 7 ⇒ 依旧禁止
   对外声明绕过率。详见 `docs/WAF-真机对拍-2026-09-28.md` 第六、七节。
2. **查明「74 → 8」** —— ✅ **已结案（结论是「不许引用」，不是「查明了成因」）**。
   复查只拿到后两轮的报告产物（均为旧 8 条样本、上界 1/8、放行 8），**首轮（74/72）的产物已不在**；
   三轮之间样本集、镜像 digest、PARANOIA/阈值、放行判据（`status >= 400`）全部一致，
   剩下的唯一差别（靶站 echo vs db）又被第三轮数据证伪 —— `encode2hex` 在 db 靶站上必然产生
   MySQL 语法错误响应却仍 15/15 放行 ⇒ 出站数据泄漏规则（CRS `RESPONSE-951`）在本镜像下未生效。
   ⇒ **74 既不能复现也无产物佐证，两轮的放行数都不许引用**（README 已就地标注）。
   若日后要定性：在**同一次 CI 里并排跑首轮脚本版本与当前版本**，不要拿历史数字互相减。
3. **真机 × 真库 × 真实框架** —— ✅ **已做掉一半（2026-09-29 第四轮，CI 已取证）**：
   注入点从 3 种（WHERE 等值/枚举）扩到 **5 种**，补上搜索页 `LIKE '%q%'` 与列表页排序
   `ORDER BY ${sort}`（两者逃逸前提与前三种完全不同；PHP/Python 的差别只在字符串怎么拼，
   落到 SQL 是同一句 ⇒ 按 **SQL 拼接位置**划分而不是按语言）。
   **CI 实测：上界 7/15 → 10/19；新形态 4 条打穿 3 条（含 `ORDER BY` 的报错取数）；
   真机打穿插件仍只有 1 个 ⇒ 形态变多 ≠ 绕过链变多。** 详见
   `docs/WAF-真机对拍-2026-09-28.md` 第八节。
   ⏳ **剩余（下一步该做的方向）**：① 提「打穿链数」而不是再加形态 —— 现在分母已有 10，
   但过 WAF 的链只有 1 条，这是链侧能力问题，加形态解决不了；② 若要继续扩形态，
   剩下的候选是 `LIMIT ${raw}`（分页，`PROCEDURE ANALYSE` 在 MySQL 8 上是否可用需先验证）
   与 `HAVING`/`GROUP BY` 位置，价值与请求量要一起权衡。

---

## 2026-09-18 批次 · 定库与检出链路的回显污染（已修，留此防回归）

已修内容见 CHANGELOG「[Unreleased]」与 README「P1-F / P1-G」。这一批**没有新增任何能力**，
全部是把「已经在报『未检出』的地方其实根本没发对请求」挖掉：
r2 档黑盒 9/13 → 13/13，A3-like 从 time 变 union+boolean。

本批实测顺手暴露、**尚未处理**的四项（按性价比排序）：

### A. P1-D 的真实危害面比「20 处冲突」这句话更具体（H2 已修，余下待办见文末）
`node e2e/blackbox-lab/check-dbms-sig.mjs` 报 20 处 sig 冲突，其中**可执行**的那几条才是真风险
（冲突要成立，前提是「A 库的版本函数在 B 库上也能跑」）：
- `MySQL.sig = /^\d+\.\d+\.\d+(?!.*MariaDB).*$/` 会吞掉任何「裸三段版本号」回显 → 若别家库的版本串
  能从 MySQL 那条探针回显出来，就会被定成 MySQL（payload 族整体错配）。
  **但 2026-09-19 的真引擎实测把这条降级了**：MySQL/MariaDB/PG/TiDB/ClickHouse 五条探针各自带的 WRAP
  （`CAST(x AS CHAR)` 等）在 H2 / HSQLDB / Derby 三台上**全部报错、无标记回显**（18/18 echo=N），
  所以「MySQL 抢走别家裸版本号」在这三台上不可达。其余库（真 PG/CH/MSSQL）未测，不作断言。
  （H2 原本也被列进这条，实测**不成立**：H2 根本没有 `version()` 标量函数，见下方撤回。）
- `Sybase.sig = /(Adaptive Server|Sybase|ASE)/i` 的 `ASE` **没有词边界**，
  Oracle 的 banner「Rel**ease** 19.0.0.0.0」直接命中 —— 与 L46 那次 `Server: BaseHTTP` 含
  "ase" 误判 Sybase 是同一个坑（那次只修了 `FINGERPRINT` 头签名，DB_VERSION 与报错签名两处没同步）。

**2026-09-19 补（含一次撤回）：这条已从"理论冲突"进到实测，但我当时的归因是错的。**
先更正：我写过「H2 的 `version()` 返回 `2.2.224 (2023-09-17)` 命中 MySQL 的裸版本号 sig → 真 H2 被定成
MySQL」—— **这句是错的，实际测到的是定库失败（dbms=null），不是定成 MySQL。** A/B 数据（真 JDBC 内存库
H2 2.2.224，`{waf:false}` 才跑得通，见下）：
- 修复前（H2 在遍历末尾 + `func:'version()'`）：18 条探针**全部** `echo=N` → `dbms=null`。
  原因：H2 没有 `version()` 标量函数，而 MySQL 系 WRAP 用的是 `CAST(x AS CHAR)`，H2 直接报错 → 无标记回显。
  也就是说「MySQL 抢走 H2 版本串」这条路径在这台真 H2 上**根本不可达**，我把它当成了观测结果。
- 修复后（H2 前置 + `func:'H2VERSION()'`）：`verFp H2 echo=Y 取到值="2.2.224" sig命中=true` → `dbms=H2`。
- 反向确认（真 MySQL 8.0.28，blackbox-lab r2 三点）：`A1-numeric / A3-like / C2-blindtime` 全部
  `dbms=MySQL`、3/3 HIT、0 误报 —— 前置的 H2 条目不会抢 MySQL。

**已实施**（本批）：`server/src/engine/payloads/index.js` 的 `DB_VERSION.H2` 换成 exclusive 的
`H2VERSION()` 并排到 MySQL 之前（与 `extractionMaps.js:408` 早已用 `H2VERSION()` 对齐）；单测侧把
「假引擎能执行哪些探针表达式」显式建模（`boundary.echoTarget.test.js` 新增正/反两条 exclusive 守卫，
`fingerprint.mariadb.test.js` 的 mock 加 `supportedFuncs`）—— 不给这层，mock 等于「谁探测都回同一个
版本」，会把真实判据（跑不动 → 无回显）抹平，这正是刚才那次错误归因的来源。

- **验收口径（部分已达）**：真引擎 A/B ✅、真 MySQL 回归 ✅、相关单测 58/58 ✅。仍欠两条：
  1. `check-dbms-sig.mjs` 的 20 处冲突是 **sig 层**口径、不等于运行时误判数（脚本头已写明口径边界）；
     要报「可执行冲突」得补跨库可执行性矩阵，尚未做。
  2. 本批新暴露：`e2e/multi-engine-lab` **默认开着 CRS**，UNION 哨兵探针整条被 403 →
     版本回显定库通道在该靶场上从未执行（这就是为什么它"没现形"）。要么给 `verify.mjs` 加一档
     `waf:false`，要么在报告里写清"本靶场只覆盖 boolean 通道"。
  3. 同批实测：HSQLDB / Derby 两台在**关掉 WAF** 后仍 `18/18 echo=N → dbms=null`，即这两台的版本回显
     定库整条失效（各自的 WRAP/伪表问题，与 H2 无关）。README 的分层措辞（「3 种部分通道验证」）不用改，
     但"这三家的**定库**都可用"不成立：三台里只有 H2 现在能被版本回显定库。

### B. `binaryProbe` 的 `capped` 在长度链路上被忽略（**已修，2026-09-20**）
`docs/统一探测判据-设计.md` 3.3 明确要求「拿到 capped=true 不得当正常结果用」；
`engine/blindExtractor.js` `_binarySearch` 原先只 `return r.n + 1`，把 `r.capped` 丢了。

**修法（比原计划的「直接判失败」多一层，因为一刀切会打死正常长值 —— 实测挂了 2 个用例）**：
「顶到上界」有两种成因，探测层面无法区分，必须分层裁决：

| 位置 | 顶到上界的含义 | 处置 |
|---|---|---|
| 主段（hi=255） | 可能只是真实长度 ≥256（合法信号） | 只打 `ctx.blindLenCapped` 标记，交 `_extendLength` 预检 `>255` 裁决 |
| 延伸段（hi=maxLen，用户**显式**配了 `blindMaxLen`） | 用户已授权「最多提这么长」 | 按 maxLen **截断**提取（旧行为不变） |
| 延伸段（hi=maxLen=默认护栏 4096） | 用户没授权过这么长 → 判据失效 | **判失败**（-1 → 该字段提取返回 null） |

失败原因经 `ctx.blindLenCapped` 上浮，由 `scan/extract.js` 写进 `report.summary.constraints`
（「盲注长度探测失败：二分顶到上界 N 且响应差异不可区分」）—— 让「没提取到」不再被读成「目标没数据」。

**验证**：新增 `server/tests/blindLenCapped.test.js`（3 条）。缺陷注入（撤销延伸段终审）→
**只有第 1 条红**，且实际值是一整串 4096 个垃圾字符（直观展示伤害），另两条（显式
blindMaxLen 截断 / 真长值 300 字节延伸）仍绿 —— 三条各测一面，不是一红红一片。

### C. `--test-path` 的闭合候选在 404 段上是噪声（✅ 已修 2026-09-20）
实测 `/api/sleep` 开 `--test-path` 时，path 点拿到 boundary `%"` —— 13 个候选的响应全是同一张
404 页（Express 回显 URL），剔除回显后仍偶有同形判定。path 点本身没洞无所谓，但它会**触发**
整轮指纹/列数探测（每次 ~40 请求）。修法方向：path 点基线为 4xx 时不投放闭合探测（或指纹
提前 bail），既省请求也少一份误判来源。

**✅ 已按此方向修（`Detector.probeBoundary` 基线请求后早退）**：
- **语义论证**：闭合前缀回答的是「怎么跳出 SQL 字符串字面量」，前提是该路径**真的执行了 SQL**。
  路径不存在时后端没路由到查询代码，候选拿到的只是同一张错误页 → 噪声 boundary
  → 触发整轮指纹/列数探测打在一条不存在的路径上。**真存在注入的路径不会是 4xx**
  （要么 200 要么 5xx 报错），故早退不影响任何真实检出。
- **口径**：`kind==='path'` 且 `400 ≤ status < 500`，但**排除 401/403/429** ——
  鉴权/封禁是「路径存在但本次不带凭据」，限流是「稍后可能通」，都不等于路径不存在。
- **留痕**：写入 `point.boundarySkipReason`，报告/排障可解释「这里为什么没探测」。
- **验证**（`tests/boundary.echoTarget.test.js` 新增 4 条，全绿 9/9）：
  · 正向：path+404 → **只发 1 次基线请求**（旧行为 1+13），boundary 回退空串 + 留原因；
  · 反向：path+200 → 照常投放（不误伤真实路径点）；
  · 边界：401/403/429 不跳过；非 path 点（url/body/cookie/header）404 也不走此早退。
- **缺陷注入验证**：临时把早退条件改成恒 false → **只有正向那条变红**（8 pass / 1 fail），
  其余 8 条仍绿 → 证明测试真的钉住了该行为，而非陪跑。

### D. 靶场侧缺陷（✅ 已扫完并修复 2026-09-20）
`e2e/blackbox-lab/lab-app.mjs` 的 `/api/profile` 对 Cookie 值做 `decodeURIComponent`，收到
`%'` 这类非法转义就在 **async handler** 里抛 URIError → Express 4 不捕获 async 异常 →
该请求**永不应答**，把 D3 的整个测段拖成分钟级停顿（真值标定用 `uid=1` 碰不到，所以一直没暴露）。
已加 try/catch 并注明「改的是靶场不应无端挂连接，SQL 拼接形态一字未改」。

**✅ 2026-09-20 全仓扫完 —— 原「待办」的 4 个靶场经实测全部无需修改，但扫出另一处真中招**：

- 原点名 4 靶场实测**都已有防护**：`redteam-lab:190`、`pentest-lab:72` 都是
  `try { decodeURIComponent } catch { 保持原样 }`；`real-mysql-lab` 零 decode；
  `multi-engine-lab` 仅 `JSON.parse` 且已包 try。**「同一形态」这个预判不成立。**
- **真中招的是 `e2e/redteam-lab/lab-app.mjs` 的 `/shop/semi`（D15 靶点）**：
  4 处 `decodeURIComponent` **裸调**（同文件 187 行已备好 `decodeSafe` 却没接上——写了工具没接线）。
- **实测表现比原描述更微妙**：不是"永不应答"，而是被外层 `run()` 的 try 兜成
  **500 + `SQL_ERROR: URIError` 回显**。危害在于——D15 真值是 `tech=union`（测 `--param-del`
  切分），返回的却是「数据库报错」，**靶场亲手给扫描器的 error 通道喂了假信号**。
- **修法**：改用 `decodeSafe`（与 187-191 行既有容错语义一致；真实站点只认分号时也不会
  对已切好的片段二次 decode，失败即用原值）。
- **验证（实测报错文本变化）**：
  | payload | 修复前 | 修复后 |
  |---|---|---|
  | `id=1%` | `URIError` | `MySQL syntax ... near ''`（真 SQL 信号） |
  | `id=1%zz` | `URIError` | `Unknown column 'zz' in 'where clause'` |
  `URIError` 彻底消失，全部转为真实 MySQL 报错。
- **顺带实测的有效能力**：扫描器对不可达目标（155 次请求全无响应）正确给出
  `validity.status="unreachable"` + `reliable:false` + 具体 advice，**拒绝输出阴性结论** ——
  这是 `scanValidityGuard` 的真靶场级正面验证。

### E. 本轮**未跑**的门禁（诚实记录）
`npm run acceptance`（11 套件）没有整跑：`e2e/acceptance.mjs` 与多份 `results/*` 是另一批次
未提交的在制品，跑一次就会覆盖它们的产物、把两批改动混进同一份报告。
本轮实跑到的门禁：服务端全量单测（1885 用例 0 fail）+ 前端 315/315 + `tsc` 0 错 + eslint
0 error + blackbox-lab 两轮 + redteam-lab R1/R2。合入前请补跑 acceptance 一次。

**（2026-09-19 更新）这条已经不再成立**：那批在制品提交后（`381afdb`）acceptance 在本机连跑 3 次
—— 2 次 `11 PASS / 0 FAIL`，1 次 `10 PASS / 1 FAIL`（失败的是「服务端单测」里的 1 条用例，
单独连跑 4 次不复现，属偶发；失败现场当时没留下 → 已改为失败即落盘 `e2e/results/last-failure-<id>.log`）。
同一天还按 ci.yml 的 job 顺序做了本机等价全量跑（`npm run ci:local`，17 段：15 PASS / 1 FAIL / 0 SKIP，
唯一稳定红的是 G 条那个 concurrent-isolation）。

### F. README 的 WAF 绕过口径已经过期（**已重定为 8/8 并定位到规则号**，2026-09-19）
README 原写 2026-09-10 复测的 **tamper off 2/5 → on 10/5 技术位**、自动路径 **11 技术位**。
本批整跑 acceptance 一次 + 单独复跑两套件一次，两次都是 **on=8、auto=8**。量纲也修了：
`N/M` 那个分数把「技术位合计」和「场景数」混在一起（README 于是抄成「10/5」），现打印
「技术位合计 8（5 个注入场景，每场景可有多个技术位）」，`acceptance.mjs` 的解析同步跟上；
`waf-auto-check.mjs` 里写死的「人工 dash2hash 基线 = 10」改成从 `waf-real-report.json` 现读
（写死的对照数不会随被测代码变化，等于长期说谎）。丢的两格都在 `num` 与 `blind` 的 union。

**归因（逐条手工发探针：真 MySQL 8.0.28 × CRS，规则号可复核）**：

| 探针 | 结果 | 规则 |
|---|---|---|
| `1 ORDER BY n-- -` | 403 | 942460（4 连非词字符） |
| `1 UNION SELECT NULL,…`（尾 `-- -` / `-- ` / `#` 三形态都试） | **全部 403** | **942190**（PL1，`union\s*select` 短语）|
| `1 UNION SELECT 'SQLISCANNER…'` | 403 | 942200（单引号字面量） |
| `alice' UNION SELECT NULL,…#`（字符串上下文） | **200** | 未命中 |

> **[修正 2026-09-20]** 第 2 行原记「942361」，**归因有误**。四版探针（见 I 条）逐格复核后确认：
> 拦住数值点 union 的是 **942190（PL1）**，不是 942361（PL2）。942361 是 CRS 里更**松**的兄弟规则，
> 判据是「起始形状」，而 942190 判的是「union↔select 相邻」，后者更早生效、覆盖面更大。
> 这个修正影响到当时的猜测链（见下），但**不影响本条结论**（两格确实丢在 WAF 层）。

即：**同一条 UNION 探针，数值上下文被 942190 拦、字符串上下文放行**；而 `dash2hash` 只规整尾部注释符，
对 942190 无效。所以这两格不是"判据判错"，是**请求在 WAF 层就到不了数据库**。
本批改动已排除（把动过的 4 个引擎文件回退到 `ebc660a^` 重跑，结果逐字相同）。
至于 09-10 那次为什么算进过 10：`e2e/waf-real/results/` 不入库、旧报告没留档，**已无从核对**；
原有一条猜测（链含 `space2comment`，`/**/` 拆开相邻性）**已被 I 条实测推翻** ——
942190 带 `t:removeCommentsChar`，注释在匹配前就被删掉，`/**/` 拆相邻性对它**无效**。
所以"当时算进过 10"至今**仍无可靠解释**，如实留白，不再编因果。本条按「合理代价 + 口径下修」结案，
不做"退化了 2 位"的断言。正面把这两格拿回来另立 I 条 —— **I 条也已结案为「PL1 下拿不回，且原假设错误」**。

顺带记录一个门禁自身的假红（已修）：`acceptance.mjs` 的「服务端单测」套件按 TAP 汇总行取数，
但 node:test 的 reporter 选型随 TTY 探测漂移 → 本机子进程走管道时输出 spec 格式 →
四个数全 null → 报成「FAIL　null 条失败」。现钉 `--test-reporter=tap`，并在取不到汇总行时
明确报「门禁取数口径不符，非单测失败」。同一坑此前已在 `scripts/facts-sync.mjs` 咬过一次
（还咬过 3d63b7 那轮回流解析器），**第三处应该去 `run()` 里统一收口**，别再一处一处打补丁。

### G. concurrent-isolation 是**确定性红**（**已修，2026-09-20**）
`e2e/run-all.mjs` 曾稳定挂在这一套：现象是 PG 那条扫描正常（`dbms=PostgreSQL`、union 命中），
两条 MySQL 扫描**什么都测不到**（`dbms=null techs=[]`）—— 不是判据判错，是请求层面就没拿到可用信号。

1. **`e2e/concurrent-isolation/e2e.mjs` 建 MySQL 池写死 `port: 3306`**（还有 user/password），
   只读了 `MYSQL_PASSWORD` 一个变量；而 `run-all` 按 `deps:['sandbox']` 把它交给
   `run-with-sandbox.py`（沙箱在 3308，并注入 `MYSQL_HOST/PORT/USER/PASSWORD/DATABASE`）。
   「声明走沙箱」与「实际连宿主」自相矛盾。
   实测复现沙箱路径：写死 3306 时沙箱注入的**空口令**连不上宿主 → 退出码 2；改成读 `MYSQL_*`
   契约后沙箱下 PASS（3308，3/3 union 命中）。另加了环境自检（连不上 / 库内 0 张表 → 显式
   BLOCKED 退出码 2），避免再把环境问题判成「并发串扰」归给被测代码。
2. **CI 里永远抓不到**（`deps` 含 `pg`，CI 无 PostgreSQL）：原先缺依赖的靶场被 `run-all`
   直接过滤掉，**连 SKIP 都不显示** → 「通过 6 / 失败 0」看起来是全绿。现汇总新增
   「未跑（缺依赖，本轮零断言）」单列，计数行加 `未跑 N`。
   注：给 CI 补 PG service container 仍未做（那是另一条路，二选一即可，现已不靠它保证诚实）。

**顺带修**：`run-all.mjs --only` 只认空格形式 `--only 名字`，写 `--only=名字` 时
`indexOf('--only')` 返回 -1 → **静默退化成跑全部依赖齐全的靶场**（实测：想跑 1 个 0.5s 套件，
结果跑了 21 个含 77s 红队）。现两种写法都认，并打印「定向模式：只跑 X」。

### H. udf-lab step6 的归因文案会把人带偏（✅ 已修 2026-09-20）
`sys_eval('cmd /c echo <ASCII marker>')` 偶发捕获为空时，step6 的 note 固定写
「典型：Windows 本地化 whoami 的 GBK 输出」。marker 是纯 ASCII，这句话把人往编码方向带，
而实际形态是**输出捕获为空**。改成按实测分支给原因（空捕获与"不可字符化"是两回事）。

**✅ 已按此修（`Exploiter.myOsShell` 路径 2.5）**：
- echo 探针（纯 ASCII 数字 marker）从**单次**改为**最多两次**，用重试结果把三种成因分开：
  | 观测 | 归因 | 关键点 |
  |---|---|---|
  | echo 命中 + 原命令 null | 真·输出不可字符化 | note 明确写「该命令**自身**的输出编码，非探测通道问题」 |
  | echo 首空、重试命中 | 判据抖动（偶发空捕获） | **不写任何编码归因**（ASCII marker 不存在字符化失败） |
  | echo 两次都空 | 探测通道不可靠 | 新增 `probeInconclusive: true`；note 点明 marker 是 ASCII、不是编码问题；**不写 udfInstall**（两次空 ≠ 未注册，不把人引向重投 DLL） |
- **验证**（`tests/exploiter.udfChain.test.js` 新增 3 条，9/9 绿）：
  · 正向（保留原语义）：echo 命中 + 原命令 null → `suggestHexEcho: true`，无 `probeInconclusive`；
  · 抖动：断言 echo 探针**确实发了 2 次**，且 note 不含 `GBK|本地化`；
  · 通道不通：`probeInconclusive: true`，note 含 `ASCII`、不含 `GBK|本地化`、不含 `udfInstall`。
- **缺陷注入验证**：撤掉重试段 → **第 8、9 条变红，第 7 条（保留原语义）仍绿**（7 pass / 2 fail）
  → 证明新测试钉的是新增行为，且没有破坏原归因路径。
- **实测背景**：`e2e/udf-lab/results/udf-takeover.json` 最近一次 `osShell.ok=true`（值 `osshell_ok`）
  未触发该分支，但同次 `whoami` 实测返回 `Admin（无密码）` —— **非 ASCII 用户名**，
  说明这条归因分支在真机上确实可达。

### I. 严格档 CRS 下数值点的 union 怎么拿回来（**已实测结案，两处归因被推翻**）
F 条的探针表给出：**换分隔符这条路对 942361 完全无效**（`/**/`、`%0a`、`%09`、双空格、`UNION ALL`
八种形态全部 403，且这些形态不套 WAF 时 MySQL 全部正常执行）。原因是该规则的判据是
`^[\W\d]+\s*?(?:alter|union)\b` —— 打的是**参数值起始形状**，不是 UNION/SELECT 相邻性。
数值点 `id=1…` 必然以数字开头 → 命中；`alice'…` 以字母开头 → 不命中。

**✅ 第 2 条「换档测量」已完成（实测发现早于本条记录）**：
`CRS_PL` 环境变量机制已落在 `crs-engine.js:287-293`（`DEFAULT_PL` 读环境变量，默认 3），
`e2e/waf-real/waf-bits-baseline.json` 已按 PL 分档锁基线，并写明 `_why_per_pl`：
「不带档位的绕过率没有可比性 —— CRS 官方默认部署是 PL1」。README 已同时给出两档：

| 档位 | tamper off | tamper on | 自动选链 |
|---|---|---|---|
| **PL1（CRS 默认部署档）** | 8 | 8 | 8 |
| **PL3（全规则最严档）** | 0 | 0 | 0 |

门禁默认跑 **PL1**（`WAF_GATE_PL=3 npm run acceptance` 可切档）。
→ 原担忧「README 只有最严档会低估自己在真实默认部署下的表现」**已消除**。

**✅ 第 1 条已实测结案（2026-09-20）—— 结论：原假设方向错误，这两格在 PL1 下拿不回来。**

写了 4 版单点探针（`probe-union-shape.mjs` / `probe-union-shape2.mjs` / `probe-union-ws.mjs` /
`probe-nounion.mjs`，纯发请求 + 直连真库，各几秒出结果），共扫 100+ 形态，逐格记录
「CRS 拦不拦 / MySQL 认不认 / 标记值能不能取回」三个独立事实。**归零，且推翻了本条的两处归因：**

| # | 原假设 | 实测结论 |
|---|---|---|
| 1 | 是 **942361**（`^[\W\d]+\s*?(?:alter\|union)\b`，PL2）拦住数值点的 union | ❌ **错**。拦住的是 **942190（PL1）** —— 它含 `union\b[\s\x0b]*(?:all\|(?:distin\|sele)ct)\b`。942361 是 CRS 里**更松**的兄弟规则，压根不是那道闸。原「起始形状」归因是把两兄弟混成一谈 |
| 2 | 改起始形状（`space2plus`/`1/*x*/UNION`…）能绕过 | ❌ **不成立**。942190 不看起始，只看 union↔select 相邻性。且它带 **`t:removeCommentsChar`** —— 所有注释在匹配前就被删掉，`/**/` 类填充全线失效（30 种填充形态实测 0 通过，唯一没被 942190 拦的 `UNION/*!*/SELECT` 落到 942500） |

**另外三条已排空的路径**（都不是"没想到"，是真测过）：
- **非 ASCII 空白**（NBSP / U+2000–200A / 表意空格 / BOM 等 18 种）：MySQL **全部不认作空白**（语法错），
  物理上不通。→ 这条路是死的，不是我们没用对。
- **改关键字大小写 / 换 `ALL`/`DISTINCT`**：942190 带 `(?i:)`，且 `all` 恰在它第二支里，全拦。
- **绕开 union 字面量**（boolean / subquery / error / time / stacked 五类 17 种）：
  被 **942130 / 942440 / 942120 / 942131 / 942151 / 942160 / 942140 / 942350** 逐一精准拦住，同样 0 通过。

**修正后的定性**：不是"我们的 tamper 链不够好"，而是 **CRS 在 PL1 档对 SQLi 是全覆盖的** ——
每一格都有对口规则守着。这条按「**原假设错误 + 口径下修**」结案，不再作为待办挂账。
`num`/`blind` 两格在 PL1 下丢掉 union 是**正确行为**（真实反映 WAF 强度），不是缺陷。

**如果将来还想再试**（诚实留档，非承诺）：唯一没被穷尽的方向是**真 ModSecurity(PCRE) 与 JS 正则的
语义差异** —— 本次全部用 JS 模拟执行器，JS 的 `\s` 比 PCRE 宽（含 `\v`/NBSP 等），所以「JS 侧拦」
不能直接判死 PCRE 侧。要定论得上真引擎（见 P1 第 1 条，本机无 docker）。

四个探针脚本留在 `e2e/waf-real/`，可复跑复核：`node e2e/waf-real/probe-union-shape.mjs`（余三同）。

---

## P0′ · 门禁可信度（2026-09-20 新增）

### J. 「CI 引用的文件是否存在」应固化成门禁（✅ 已完成 2026-09-20）

**已修的真 bug**（`8144fc7`）：`ci.yml` 里两个 job 引用**不存在**的文件 ——
`e2e/tamper-matrix/run.js`（真入口 `tamper-test.mjs`）与 `e2e/waf-lab/run.js`
（真入口 `compare-real.e2e.mjs`）。两者都带 `continue-on-error: true`，
于是 `node <不存在的文件>` 每次 Cannot find module 却**从不拦人** ——
**这两个 job 从未验证过任何东西**，是彻底的「空转门禁」。

**防护已落地**：新增 `scripts/ref-integrity.mjs`，校验三处引用源：
`.github/workflows/*.yml` 的 `run:` 步骤（含多行块 + `cd X &&` 基准目录偏移）、
两个 `package.json` 的 `scripts`（含 `npm run <name>` 交叉引用）、
`e2e/run-all.mjs` 的 `entry` 字段。当前校验 **82 处，全部存在**。
接入 `npm run refs:check` / `check:all` / `ci-local` 的 lint 组 / `ci.yml` 的 lint job。

**缺陷注入复验（4 例）**：① ci.yml 路径改回不存在的 → 报第 313 行；
② run-all entry 改坏 → 报出条目；③ package.json 引用不存在的 script → 报「脚本引用」；
④ **自指注入**（把 ref-integrity 自己在 ci.yml 里的路径写错）→ 被抓到，证明覆盖了自己。

**修门禁自身时的两个教训**（值得记住）：
- 初版不认 `cd server && node index.js` → 把 3 个**相对子目录**的正确路径误报成缺失。
  **门禁报假红比没有门禁更糟**（会训练人忽略红灯），故校验器自身也要测。
- 缺陷注入② 首次"成功"实为**替换未命中而静默通过** —— 注入脚本必须断言替换真的生效。
  这与 J 条本身的病根同源：**静默失败最危险**。

### K. `tamper-waf-matrix` job 红了没人知道（**✅ 观察面已解，2026-10-09**）

该 job 是 `schedule`/`workflow_dispatch` 专属的实验矩阵。**2026-10-09 复核后订正本条的前提**：
2026-09-22 那轮已把**真断言门禁**（`compare-real.e2e.mjs`）的 `continue-on-error` **去掉**
（那个开关本来就不阻塞 PR —— 本 job 压根不在 PR/push 上跑 ⇒ 它只买到"失败报成绿"）；
只剩纯测量脚本（`tamper-test.mjs`，无断言、不设退出码）保留该开关，属合理。
⇒ 所以本条的真问题从"失败被吞"降级为"**失败没人主动看**"（schedule 跑的 job 没人盯）。

**已解（D22 2026-10-09）**：job 末尾新增「门禁结果汇总（失败可见化）」step（`if: always()`），
把两个门禁的 `outcome` 写进 `$GITHUB_STEP_SUMMARY` ⇒ 红了在 workflow 列表页一眼可见；
并用守卫钉住「summary 读的 `steps.<id>.outcome` 必须与真实 `id:` 配对」
（少一个 id ⇒ summary 恒显示"未跑"，比没有更误导）。

**仍待决（唯一剩下的取舍）**：失败时是否**自动开 issue**（真正的"推送式告警"）。
会产生通知噪音 ⇒ 需要先定「要推送还是只看板」。目前**不做**。

### L. 「白名单有、引擎收不到」的第三段断口：CLI↔REST 键集不等（✅ 已修 2026-09-20）

J/K 都在讲 CI 的静默失败，这条是同一病根换了个器官：**扫描配置**。

`sanitizeStart` 的返回 `config` 只由白名单键构成，未知键原来只留一行 `logger.debug`
（默认 info 级等于没有）。于是调用方传 `testPath:true` 会拿到 **200 + 正常 scanId +
一句「未检出」**——请求成功了、开关根本没进引擎。这不是崩溃型 bug，是**静默假阴性**，
而假阴性对扫描器是最贵的一类错。

为什么既有两支守卫都没抱住：`configWhitelist.guard.test` 的正向真值来源是
**defaults.js 顶层键**，而这批键**根本不在 defaults.js 里**（只由 CLI 写入）。
`configWhitelist.passthrough.test` 只遍历 KNOWN_CFG_KEYS，也就永远看不到它们。
注释里已经留着 6 处「此前不在白名单被静默丢弃」——每次都是人肉发现一个补一个。

**判据改成两端交叉**（`configReachability.guard.test.js`，可跑，不靠人眼看 grep）：
CLI 侧 `config.X =` ∧ 引擎侧 `config.X` / `ctx.config?.X` − KNOWN_CFG_KEYS。
第一轮抱出 **9 个**：`testPath` `testHeaders` `noCast` `flushSession` `hex`
`unionFrom` `dumpWhere` `unionCols` `paramDel`。

> 其中 `hex` 是我自己 triage 时丢的：`hex` 这个词在 `server/src` 有上百处无关命中，
> 我按噪声跳过了。**守卫测试第一次跑就把它指出来**。教训写进文件头：判据要能跑。
> 反向 also 有价值——我最初给 `unionFrom` 写了句"大概由别处覆盖"的豁免，
> 实测它被 blindExtractor/DBFingerprinter/Extractor/injection **四处**读取，豁免已撤。

透传时顺手补的两处真校验（不是顺手重构，是这两类值会坏事）：
- `unionCols` 引擎按 `Number()` 当固定列数用 → 收敛成 1..200 整数（否则 `abc`→NaN 进二分）；
- `paramDel` 直接参与请求 URL 的 split/join → 只收 `; , | ^ ~` 单字符。
  这里取**窄集合**：宽集合写错是静默改请求形状，窄集合写错只是误拒且带 warn。
- `hex`/`flushSession` 必须真布尔——引擎按 `config.hex === true` 判定，
  通用标量透传会放过 `1`/`"true"`，那又变回「收了不生效」，同一个 bug 形状换个触发条件。
- `dumpWhere` 拒分号：它是拼进提取 SQL 的原始片段，分号是把「一个条件」变成
  「第二条语句」的那一步，而这个键没有任何合法场景需要分号。

顺手查实的一个**新形状**（已被新守卫的"BACKFILL ⊆ KNOWN"那条钉住）：
`BACKFILL_SCALAR_KEYS` 的透传循环**不看 KNOWN_CFG_KEYS**，所以白名单对这批键其实只管
告警不管放行——把 `testPath` 从 KNOWN 里删掉，它照样能透传到引擎。缺陷注入实测确认了这点。

**剩余待办（✅ 两条均已清，2026-10-09 复核）**
1. ~~这 9 个键在 Web 面板 / Tauri 桌面版仍然无处可设~~ —— **✅ 已做**：9 键全部有 UI 入口
   （`AdvancedInjectionSection.tsx` 渲染 noCast/hex/flushSession/unionFrom/unionCols/paramDel/dumpWhere；
   `InjectionScopeSection.tsx` 渲染 testPath/testHeaders），且都登记在 `SCAN_CONFIG_KEYS`（契约测试守着）。
   ⚠️ **本条原描述已过期，2026-10-09 复核时它把我误导过一次**（据它准备重做 UI，勘探后才发现早已完成）。
2. ~~`--random-agent` 在 CLI 侧同时写 `wafEvasion.randomUA`（活）和顶层 `randomUA`（空转冗余）~~
   —— **✅ 已清（D21 2026-10-09）**：根因比"冗余"更深 —— `args.js` 里 `--random-agent` 在
   **同一条 else-if 链里被解析两次** ⇒ 第二个分支永不执行 ⇒ `args.randomUA` 恒 undefined
   ⇒ `config.js` 那次写入是**死代码**（顶层 `randomUA` 在 server/src 内 0 读取点）。
   两处已删，并加了「同一 flag 不得出现两条分支」守卫。
3. ~~CLI `--body` 的 JSON 会摊平成顶层 `bodyParams`，嵌套叶子（`user.id`、`items.0.name`）
   只有 REST 的 `jsonBody` 路径能发现 → **CLI 用户在嵌套 JSON 目标上恒漏注入点**。~~
   **已修 2026-09-20**，见 §N。REST 侧同坑（`bodyParams` 里塞对象）也已补提示。

### M. 随机化电池的 ORDER BY 形态：探针选错让一整类恒被剔出分母（✅ 已修 2026-09-20）

`results/battery.json` 里 `c00/c20/c34-orderby` 三条长期是 `status:"unobservable"`。
看起来是"自证机制正常工作，剔掉了按构造不可观测的案例"，实际是**我自己把分母做空的**：
orderby 形态 `need:''`，于是复用了一对布尔探针 ` AND 1=1-- -` / ` AND 1=2-- -`，
而 `ORDER BY id AND 1=1` 与 `ORDER BY id AND 1=2` 在这张表上分别退化成
`ORDER BY id` 和 `ORDER BY 0`（常量，且与 id 物理序同序）；取 name/price 时字符串转数值恒 0，
两探针更是完全同序。**没有哪个检测器能看见这种案例**，而"看不见就剔掉"让它变成了沉默的
覆盖率漏洞：电池宣称 6 种形态，实际恒测 5 种，n 只有 17 时少一整类会明显抬高召回。

换成列索引有效性对 `, 1` / `, 9999`（后者报 `Unknown column '9999' in 'order clause'`，
正是 sqlmap `--order-by` 的信号）。**同 seed=20260919、同 cases=40 严格对照**：

| | 修复前 | 修复后 |
|---|---|---|
| 召回 | 17/17（3 条剔除） | **20/20（0 条剔除）** |
| orderby | 3/3 不可观测 | 3/3 以 `[error,boolean]` 真检出 |
| Wilson 95%CI 下界 | 81.57% | 83.9% |

分母补全、下界反而更高——是**更强的数字而不是更大的数字**。
可复用的判断：**"不可观测"的剔除清单必须按形态看分布**。三条全落在同一个 shape
就不是随机退化，而是那一类的探针选错了；只看"剔除了 3 条（共 20）"是看不出信号的。

### N. CLI 的嵌套 JSON body 摊平成不可注入的畸形值（✅ 已修 2026-09-20）

§L 第 3 条，也是这批里唯一**直接少测注入点**的一条。

`--body` 在 `help.js:25` 写的是「POST body（JSON 对象字符串）」，但 `runSingleScan`
一律把它摊进 `bodyParams`，而 `TargetParser` 对每个 body 值做 `String(v)`。实测两端：

```
--body '{"user":{"id":1,"name":"alice"},"tags":["a","b"],"plain":"x"}'
  CLI（bodyParams）   →  user="[object Object]"   tags="a,b"   plain="x"
  REST（jsonBody）    →  user.id="1"  user.name="alice"  tags.0="a"  tags.1="b"  plain="x"
```

前两个值**结构上不可能注入**——没有任何 payload 能让 `[object Object]` 变成合法 SQL。
所以同一份抓包，CLI 用户看到的是"这个 body 只有 3 个参数、都没洞"，REST 用户看到的是
5 个真叶子点。断的不是引擎（`_discoverJsonLeaves` 早写了），是 CLI 的接线。

修法保守：**只有 body 真含嵌套时才切 jsonBody**，扁平 body 继续走 bodyParams(urlencoded)。
否则会把"目标是表单接口、但顺手用 JSON 语法写了个扁平 body"的既有扫描全改成
application/json —— 那是回归不是修复。判定抽成 `cli/config.js` 的 `resolveBodyChannel`
（一处定义，`-r` 导入抓包那条路也共用）。

REST 侧同一个坑（`clampParams:696` 的 `String(v)`）选择**只加 warn 不改行为**：
自动把 bodyParams 里的对象路由到 jsonBody 会让两个字段的语义纠缠不清，
而"我传的东西其实没被测"这件事必须可见——这和本批把未知键从 debug 提到 warn 同源。

**验证**：`server/tests/cli.jsonBody.test.js` 6 条。主用例不测纯函数，而是走
`parseArgs(argv)` → `runSingleScan` → 捕获真正递给 `ScanManager.start()` 的对象 → 再接
TargetParser 看点位（只测 `resolveBodyChannel` 挡不住"忘了把 jsonBody 放进 input"）。
缺陷注入复验：从 input 里摘掉 `jsonBody` → 第 1、2 条同时红。
另用一次性靶场（gitignore 的 `e2e/diag/` 下，跑完已删）拿**真 CLI 二进制**打嵌套 JSON
目标，端到端跑出 `dbms=MySQL` + `param=user.id` 的 union/error 两条检出、共 206 请求
无拦截——这条链路是真通了，不是只有测试绿。

### O. `-r` 导入 multipart 抓包：整份 body 塌成一个垃圾键（✅ 已止血 2026-09-20，剩两条）

`-r`（Burp/curl 导入）是实战里喂目标最主要的方式，而这条路上**解析器是对的、接线是坏的**：
`parseRequestFile` 正确抽出 `{username, caption, avatar}`（`requestFileParser.multipart.test.js`
一直是绿的），但 `applyRequestFile` 丢开这些字段、把**原始 body** 交给
`bodyToJsonString` 的 urlencoded 启发式。multipart 里没有 `&`、只有 `name="…"` 里的 `=`，
于是整份 body 塌成**一个**键，键名是

```
--<boundary>\r\nContent-Disposition: form-data; name
```

值为余下全部内容；同时 `Content-Type: multipart/form-data; boundary=…` 被原样保留。
发出去的是"声明 multipart 却带一坨 urlencoded 垃圾"，目标必然解析不到参数 →
**扫描正常跑完、0 检出、零告警**。

修法：给解析器加 `bodyFields`（只装来自 body 的字段，与混了 query 的 `params` 分开），
multipart 时用它构造 body，并**删掉那个已经对不上的 Content-Type**，让引擎按 urlencoded
重发同一批字段名与值。这是"降级但说实话"：很多框架两种编码都吃；不吃的那批由 warn 明确
告知"未检出 ≠ 没有洞"，而不是让人以为目标干净。

**为什么既有测试全绿却没拦住**（这条最值得留）：
`requestFileParser.multipart.test.js` 测的是被调函数，而断点在调用链的下一环。
**只测被调函数、不测调用链**，就会出现"测试全绿而入口是坏的"。新加的
`requestFile.importWiring.test.js` 一律从 `applyRequestFile` 进、从引擎收到的注入点出；
缺陷注入复验（把 multipart 判定短路）→ 第 1、2 条同时红。

**还剩两条（本批未做，按需排）**
1. ~~**引擎不支持发送 multipart**~~ —— **✅ 已修 2026-09-22（`dd45522`）**：body 分支已加
   multipart 序列化（按目标声明的 boundary 重建报文，未声明则自动生成）；动手前先补了
   `e2e/pentest-lab` 的 `/mp` 靶点 + `mp` 场景，CI 实测 `漏洞场景=11/11`（原 10/10）。
   原描述留档：真要覆盖"只吃 multipart 的目标"，得在 body 构造处加一条 multipart 序列化分支
   （含 boundary 生成与文件字段回发）。**风险点要认清**：`buildInjectionRequest` 是全项目
   最吃重的函数，五种技术位每条请求都过它，而当前 multipart 的 e2e 覆盖为 0 ——
   动手前应先补一个 multipart 靶场进 `e2e/`，否则改完没有任何东西能证明没改坏别的。
2. ~~**前端 `src/shared/requestParser.ts` 完全没有 multipart 分支**~~ —— **✅ 已修 2026-09-22**：新增 `extractBodyFields()`，与 `server/src/core/requestFileParser.js` 同口径地分派 urlencoded / multipart / JSON 三种 body 编码；multipart 文本字段进 `params`、文件字段取 `filename`，另出 `bodyFields`（只装 body 来源，供调用方区分通道）。
   之前 multipart 报文会被 `toJsonText` 的 `=` 启发式塌成一个以 boundary 行命名的垃圾键 —— `bodyText` 现改为按编码分派（multipart 用字段重建 JSON，其它维持原行为）。
   缺陷注入复验：短路 multipart 分支 → 仅 2 条 multipart 用例红（JSON 用例不受影响，证明分支隔离正确）→ 恢复全绿。
   原描述留档：

### P. 版本回显定库在严格类型库上恒失效（✅ HSQLDB **与 Derby 均已修**，2026-09-22 实测确认）

先修的是**测量手段**：`e2e/multi-engine-lab/verify.mjs` 原来只记技术位、**不记定库结果**，
而且靶场默认挂 CRS（UNION 哨兵整条 403）→ 版本回显通道在这里从来没被执行过。
所以"HSQLDB/Derby 定不了库"这句 TODO 里的话，长期**没有任何可跑的验证手段**
（那次 H2 结论是靠临时手写探针跑的，跑完就没了）。补了两件事：
- 报告加 `定库=` 列与"与真实引擎不符则报误判"的告警；
- `NO_WAF=1` 一档，把"探针跑不动（真缺陷）"和"探针没被送达（靶场挡的）"分开——
  这两件事在报告里长得一模一样，都是 `dbms=null`。报告标题强制带口径，两档数字不可互换。

打开 NO_WAF 后，两个**互相独立**的缺陷显形：

**① 探针是死探针（func 与 sig 互不满足）**
`func` 是裸常量串 `'HSQLDB'`，而 09-16 为堵 DB2 误判把 `sig` 收紧成 `/HSQLDB\s+\d/`——
常量里没有数字，于是**回显了自己也永远匹配不上自己的 sig**。不是"探针跑不动"，
是判据写死了不可满足。换成 exclusive 探针（区分力来自只在自家库存在的 FROM 子句，
不是来自字面量，所以正面回应了 DB2 那次教训）：
- HSQLDB：`'HSQLDB ' || COUNT(*)` + `FROM INFORMATION_SCHEMA.SYSTEM_TABLES` → 真机回显 `"HSQLDB 103"`
  （同一条放 H2 报 `Table "system_tables" not found`、放 Derby 报 Schema 不存在）
- 为此给 `DB_VERSION` 加了可选字段 `from`（该条目的 FROM 优先于方言伪表与用户 `--union-from`，
  因为覆盖掉就没区分力了），其余 16 个库的探针构造一字不变。

**② 标记必须落在字符型回显列上**
`idx = echoCols[0]` 无条件取第一个回显列。真机实测同一条 UNION 探针：
放第 1 列（`name` VARCHAR）→ 正常回显；放第 0 列（`id` INTEGER）→
`incompatible data types in combination`，**整条 UNION 直接报错**、echo=N。
也就是严格类型库上这条通道恒失效，而失败症状与"探针跑不动"完全相同。
H2 之所以一直能过，是因为它以 `MODE=MySQL` 运行会隐式转类型——不是判据对了。
修法按代价收敛：只对**声明了 `from` 的候选**换列重试（其余 16 库请求数与形状零变化；
全候选换列会把本靶场 206 请求推到 ~240）。

**⚠️ 口径更正（2026-09-22 实测）**：本条长期写「Derby 未修」，**已被证伪**。
跑 `NO_WAF=1 node e2e/multi-engine-lab/verify.mjs` 实测（本机有 Java 21 + JDBC）：

`
h2      定库=H2     期望=H2     ✅
hsqldb  定库=HSQLDB 期望=HSQLDB ✅
derby   定库=Derby  期望=Derby  ✅
`

三个引擎**全部正确**。Derby 是被 `8a606f2`（「版本回显通道在严格类型库上恒失效」）
的同一个「换列重试」修法**顺带修好的** —— 该提交标题只提了 HSQLDB，加上没人跑 NO_WAF 档复验，
于是「Derby 未修」这条口径一直挂着。
**教训：修复的影响面比提交标题宽时，要么标题写全，要么补一条复验 —— 否则口径会长期失真。**

**结果**：`定库=HSQLDB` ✅（H2 依旧 ✅）。安全对照仍零误报，检出场景仍 3/3。

**必须记下的两点不完美**
1. **一条技术位归因变窄了**：hsqldb 的 `str` 从 `[union,error,boolean]` 变成 `[union,boolean]`
   （3→2）。漏洞照样检出、场景计数不变，但报错通道不再被单独记账——原因是定库成功后
   引擎跳过了那条冗余的报错重探。这是"知道 dbms 之后是否还该报 error 通道"的**策略问题**，
   不是我这次改出来的崩溃，值得单独定口径。
2. ~~**Derby 仍未识别**~~ —— **✅ 已证伪 2026-09-22**：`NO_WAF=1` 档实测 `定库=Derby` 与期望一致
   （见本条开头「口径更正」）。原描述留档：探针本身经真机验证可执行（`'DERBY ' || CAST(COUNT(*) AS CHAR(10))`
   over `SYS.SYSTABLES` → `"DERBY 24"`，且 Derby 不做 INTEGER→VARCHAR 隐式转换、
   `CAST(.. AS VARCHAR)` 反而报错、只有 `CHAR(n)` 通——都实测踩过），但组合成引擎实发的
   查询后仍 echo=N。下一个待查方向：手测时发现 Derby 对 select 列表里的**裸 `NULL`**
   报 `Syntax error: Encountered "NULL"`，若成立则影响的不只定库、而是 Derby 上**所有**
   UNION 探针（列数二分/回显列定位/提取都拿 NULL 占位）。该现象与我手工构造的列数
   有关，尚未在引擎实发形状上复现，**不当结论用**。

**守卫升级**：`dbmsExtend6.test.js` 原来只查"func 里有没有标识串"+"sig 能否命中一个
手写的漂亮串"，所以①这类缺陷可以长期全绿。新增一条静态不变量：
**sig 要求 `\d` 时 func 必须有数字来源**（必要条件检查，不替代真机验证）。
缺陷注入复验：把 func 改回 `"'HSQLDB'"` → 该测试立刻红并点名到条目。

### Q. `facts:check` 在采集源过期时给假绿（✅ 已修 2026-09-20）

与 J/K 同源（**静默地没在做事**），但换了个器官：这次是**校验的基准自己脏了**。
`facts:check` 只比对 README ↔ `docs/_facts.json`，**从不校验 _facts.json 是不是当前代码采出来的**。

现场（本会话实测）：后继两批提交带来 +19 条用例（1985 → 2004），没人回填，
`_facts.json` 停在 1985、README 也写 1985 → 门禁报「一致」，而真实用例数早已是 **2004**
（`cd server && npm test` 实跑：2004 / pass 2003 / fail 0 / skip 1）。

**判据选型（三条都权衡过）**：

| 方案 | 结论 |
|---|---|
| 比 mtime 是否新于 `_facts.json` | ❌ CI 上 checkout 后所有文件同一时刻，必然全量误报；git 操作也改 mtime |
| 每次 check 真跑一遍测试对比 | ❌ 每次多花 4 分钟，门禁会被人绕开 |
| **测试文件内容指纹** | ✅ 采用。把「决定跑哪些测试、多少条」的文件集合做 sha256 |

实现：`docs/_facts.sources.json` 存 per-file 短哈希 + 总指纹（当前 276 个文件），
由 `--refresh` 与数字**同批**落盘 —— 分开写会制造「数字已新、指纹还旧」的中间态，
那比「两个都旧」更坏（判据会说 stale，而数字其实是对的）。`--check` 时重算比对。

**两个设计决策（都有缺陷注入复验）**：
1. **指纹缺失不静默通过** —— 文件不存在时报「没有依据」并 exit 1。（实测：删掉 sources.json
   → `[facts] 缺少 …：无法确认 _facts.json 是当前测试代码采出来的` + exit 1。）
   J 条那两个空转 job 正是被「静默跳过」养出来的，这里不重犯。
2. **基准过期时拒绝 `--fix`** —— `_facts.json` 自己过期时按它改 README，等于把旧数字再抄一遍。
   实测：注入「改测试文件 + 把 README 改回 1999」→ `--fix` 打印
   「已**拒绝**本次 --fix：基准自己过期时，按它改 README 等于把旧数字再抄一遍」，
   且 README **仍是 1999**（确认未写盘）+ exit 1。

**缺陷注入复验（原始形态）**：给 `server/tests/blindLenCapped.test.js` 加一行注释 →
`facts:check` 的 **stdout 说「README 与 _facts.json 一致」、stderr 说「采集源已改动 ——
_facts.json 可能过期」并精确指名该文件**、exit 1；撤销后 → 绿。
这一组输出正是本条要抓的假绿现场（"一致"与"过期"同时为真）。

**边界（已写进脚本注释，勿当万能）**：只覆盖测试文件 + 驱动采集的配置
（`vitest.config.ts` / `server/package.json` / `server/tests/_setup.mjs`）。
依赖版本、`.env.test`、被测源码改动**不在内** —— 改源码不改用例数，那是覆盖率门禁的职责。
判据宁可窄而准，不宽而吵。

**后续**：`e2e/acceptance.mjs` 的 12 个套件同样缺「采集于哪一版代码」的凭证 —— 已做，见 §R。


### R. 验收报告的两段可信度断口：无版本凭证 + 定向跑覆盖全量报告（✅ 已修 2026-09-20）

与 §Q 同源（**结论看着正常，语义完全不同**），这次断在**验收报告**上。

**断口 1 —— 实测撞到，不是推测**：`e2e/acceptance.mjs` 支持 `--only=<id>` 做定向门禁，
但它把结果写进**同一个** `e2e/results/acceptance-report.md`，也就是入库的全量报告位置。
本会话实测现场：那份文件的内容变成了

```
| ✅ PASS | fileWrite 真闭环（文件系统侧断言） | PASS=true SKIP=false 文件落盘=true 方式=隔离沙箱重试 |
**汇总：1 PASS / 0 FAIL(含 BLOCKED) / 0 SKIP**
```

一行 + 一句「1 PASS / 0 FAIL」—— 看着全绿，实际 12 个套件只跑了 1 个。
而被覆盖掉的是**已入库**的全量结论（前一份是 12 PASS），信息直接丢失。

**断口 2**：报告头部只有时间戳，回答不了「这份 N PASS 是哪一版代码跑出来的」。
工作区 dirty 时跑出的报告照样入库 → 读的人会以为它对应某个提交。

**修法（三件）**：
1. 报告头加**版本凭证**：HEAD 短 sha + 未提交清单（dirty 时显式写「本报告不对应任何提交」
   + 前 3 个文件名 + 总数）。**必须在开跑前采集** —— 跑验收本身会写 `e2e/*/results/*`，
   结束时采集会把运行产物误读成「跑前的未提交改动」。
2. 报告头加**套件范围判据**：`N/M 跑出断言`（N = PASS+FAIL，即真跑了断言的套件数）
   + 非全量时追加「⚠️ 判定：不完整 —— 不得当作该代码版本的整体验收结论」。
   判据是数字，**不依赖文件名**（文件名可以被改）。
3. 只有**真全量**运行（无 `--only`、无 `--skip-heavy`）才写 `acceptance-report.md`；
   其余写 `acceptance-report.partial.md`，并加进 `.gitignore`（本地产物不入库）。

**验证（哈希对照，可复现）**：跑前 `acceptance-report.md` md5 = `6a38c043042a3b07f7259eed64767f16`
（被污染版本）→ 跑 `--only=report-contract` → 跑后 md5 **逐字相同**（未被覆盖），
终端打印「套件范围：1/12 跑出断言（**非全量**，未覆盖全量报告）」。
新报告头部实测（dirty 与范围两行都在）：

```
> 代码版本：`0ef2bc9`　⚠️ **工作区 dirty**（跑验收前有 9 个未提交改动：…）—— 本报告不对应任何提交
> 套件范围：**1/12 跑出断言**（定向 --only=report-contract）　｜　⚠️ **判定：不完整**
```

**顺带确认（避免误伤 CI）**：`.github/workflows/*.yml` 与 `scripts/ci-local.mjs`
都不用 `--skip-heavy`，CI 走的始终是「真全量」路径 → 报告仍写 `acceptance-report.md`，分流对 CI 无影响。


### S. 沙箱起不来被记成产品 FAIL；失败现场会过期（✅ 两条都修 2026-09-20）

全量 `ci:local` 里 `fileWrite` 报 `FAIL 文件落盘=false`，看着像文件写入被改坏了。
真因来自那份**保留下来的失败现场**：隔离 mysqld 沙箱启动超时 45s 后 python 抛
`RuntimeError`，**一条断言都没执行**。单独 `--only=file-write` 连跑 3 次全绿。

- **定性修正**：`FAIL` = 断言没过（代码有问题）；沙箱没起来 = `BLOCKED`。
  两者**一样进 failed、一样让门禁非零退出**，改的只是语义标签——
  让人一眼知道该去查环境还是查代码。这正是 §G 那次"把环境问题归给被测代码"的重演，
  差别是这次有现场可查。
  匹配只用 ASCII 稳定标记（`mysql_sandbox.py", line N, in` + `Traceback`），因为
  `[mysql-sandbox]` 那些行在本机 cp936 控制台下是乱码，按中文匹配必失效。
  三向验证过：真实现场判 BLOCKED ✅；合成的"真实断言失败"不判（否则就是放水）✅；
  只有中文超时行、没有 traceback 也不判（保守留在 FAIL）✅。
- **现场卫生**：dump 现在带 `失败于 <ISO>`，且**套件这次过了就删掉它的旧现场**。
  此前没有任何清理逻辑（我一度以为有，实测 `grep last-failure` 只有写入处一处）——
  于是一份三天前的失败日志会一直躺在那儿，长得像"刚刚又红了一次"的证据。
  **留着比没有更坏**，因为它会把人往已经作废的方向上带。

### T. udf-lab / 沙箱启动超时是同一个环境抖动源（✅ 抖动源已定位并修掉一半，2026-10-12）

§S 那次 traceback 与记忆里"udf-lab 约一半概率跑挂"是同一家族：多个套件各自
`起 mysqld 沙箱 → 用 → 停`，在全量跑批里挤同一个 3308 端口与同一份 datadir。

✅ **真根因（比原先两个候选更靠前）**：`do_start()` 用 **`_port_open(3308)` 代替"本沙箱是否就绪"** ——
端口被**任何**进程占用（上一套件残留的 mysqld、正在关闭中的实例、甚至别的程序）都立刻返回
「已在运行」⇒ `SandboxInstance` 拿到一个**身份不明**的实例跑完全程。判「已经在跑」必须问
「你是谁」，只看门牌号亮没亮就会周期性跑挂 —— 这不是超时不够，是**假绿**。
（顺带防住一个隐患：`_mysql_exec` 的连接候选里 `--pipe` 排最前，命名管道可能绕开 `-P` 打到主库；
datadir 校验后这种"连错库"会被判身份不符拒绝，而不是把沙箱的 provision/DROP 打到主库。）

修法（`mysql_sandbox.py`）：新增 `_sandbox_alive()` —— 用 `SELECT @@datadir` 验身份，
路径须含 `.mysql-sandbox`；`do_start` 的**复用分支**与**就绪判定**两处都调它，
身份不符/连不上 ⇒ 返回 **3**（非零 ⇒ `SandboxInstance.__enter__` 直接抛错），不再放行。
`wait_sec` **保持 45s 未动** —— 没有实测分布就不该拍一个 P99 数字。

验证（**本机全程未起 mysqld**，遵守"不起常驻进程"的硬约束）：
- `--selftest`（新入口，不起任何进程，外部依赖全用桩）：4/4 —— A 正常就绪 / B 占用者是主库⇒拒绝 /
  C 半死实例⇒拒绝 / D 反向钉子（确是本沙箱时仍要能复用）。**缺陷注入 2 条杀**（把身份校验退化成恒真 ⇒ B/C 红）。
- `server/tests/sandboxIdentity.guard.test.js`（5 条源码级守卫，随 `test-server` job 每次都跑）：
  **缺陷注入 3 条杀**。存在理由：那份 .py 不在 node 能直接调用的范围里，只靠 selftest 极易变成
  "写了没人跑"的脚本（D24 治理过的老病）⇒ 用源码断言钉住。

⏳ **仍未做（需真机，交 CI / 下次有沙箱环境时）**：
① **共享沙箱**（acceptance 内一个实例跑完所有需要的套件）—— 消除"各起各的"这个抖动源本身；
② 量化启动耗时分布再决定 `wait_sec` 要不要调（**没量过就不调**）。
⇒ 本次修掉的是"复用错了还不知道"，不是"别各起各的"；后者要动 acceptance 的套件编排。


### U. ci-local 声称「对齐 ci.yml」，却少跑 3 个 job 且只声明了 1 个（✅ 已修 2026-09-20）

与 J 条同源，换了个层级：J 那道闸门查「引用的**文件**存不存在」，
这条查「ci.yml 里的 **job** 有没有人执行」—— 都是「配置里写了、实际没人跑」。

**现场**：`scripts/ci-local.mjs` 头部原写

```
· 不覆盖：需要 docker 的 job（`docker`、`acceptance` 的 MySQL+secure_file_priv 前置、…）
```

只提了 **1 个** job，而实测未覆盖的是 **3 个**：

| job | 真实排除理由 |
|---|---|
| `docker` | 本机无 docker（exit 127 已实证）—— 原声明里唯一被提到的 |
| `test-matrix` | 跨平台矩阵（windows/macos）。命令集已被 lint/test-frontend/test-server 覆盖，但「另一个操作系统」本机替代不了 |
| `tamper-waf-matrix` | schedule-only 实验矩阵 + `continue-on-error` 有意设计（见 K 条） |

文件末尾还有一句散文式声明「CI 还有两个本机跑不了的 job」——「两个」里只有 `docker`
一个是 job（另一个是 acceptance 的前置条件，不是 job），而实际是 3 个。**两处声明都错。**

**为什么值得修而不是改几个字**：真正贵的不是这次的数字错，是**将来**——
ci.yml 新增一个 job，本地门禁会静默少跑一段，而没有任何东西会因此变红。
这正是本仓反复出现的那类错（J/K/Q/R 同族）。

**判据（不留默认跳过的口子）**：每个 ci.yml job 必须二选一 ——
① 被 GATES 覆盖；② 在 `EXCLUDED_JOBS` 里登记，并写清「为什么本机替代不了」。
没登记 → 启动即报错 exit 2，逼人当场做选择。反向也查：清单里登记了 ci.yml 已不存在的
job（清单腐烂）同样报错。解析侧另加一道自保：jobs 段之后若冒出新的顶级键，
直接报「结构变了，自检需要跟着改」，而不是静默漏检。

启动时打印一行（**数字即判据**，散文声明全部删掉，避免两处漂移）：
```
job 覆盖自检：ci.yml 12 个 job → 本地覆盖 9 / 显式排除 3 / 未声明 0
```

**缺陷注入复验（两例，均按预期 exit 2）**：
- ci.yml 末尾追加一个未声明 job → 「❌ ci.yml 里有 1 个 job 没有登记的归宿：`zzz-injected-job`」，
  且自检行变成「⚠️ 未声明 1」；
- `EXCLUDED_JOBS` 登记一个不存在的 job → 「❌ EXCLUDED_JOBS 里登记了 ci.yml 已不存在的
  job：`ghost-injected-job` …… 排除清单腐烂了」。
两处注入撤销后 → 自检行回到「未声明 0」、exit 0。

**边界**：这条只管「job 有没有人跑」，**不管 CI job 里的步骤是否被逐条等价覆盖**
（例如 acceptance 在 CI 里是「新克隆 + 空 datadir + docker 起 MySQL」的干净环境，
本机跑的是同一份脚本但环境不同 —— 这种差异本判据看不见，仍需真远端）。


### V. 红队真值链没有一致性判据：靶点清单少一个，分母静默变小（✅ 已修 2026-09-20）

沿着「结论看着正常、语义完全不同」再往上游走一格，这次到了**靶场真值**本身。

**结构**：redteam-lab 的检出率/误报结论依赖一条真值链 ——

```
selftest.mjs ──生成──▶ ground-truth.json ──被读──▶ gate-check.mjs ◀── results-r2.json
                                                    （分母只含 truth=true 的 vuln）
```

而「扫哪些靶点」（`run-scan.mjs` 的 TARGETS）与「标定哪些」（`selftest.mjs` 的 TARGETS）
是**两份各自手写的清单**，加上 `ground-truth.json`、`sqlmap-bench.mjs`、`verify-fix.mjs`，
共 **5 份**，彼此之间**没有任何判据**。

**为什么不同步危险（后果不对称）**：

| 方向 | 后果 | 会被发现吗 |
|---|---|---|
| run-scan 多一个、selftest 少一个 | 该点不进真值表 → gate-check 取不到 → **完全不计入分母** | ❌ 静默，且结论更好看 |
| selftest 多一个、run-scan 少一个 | 不可观测的 id 恒判未命中 → 检出率被拉低 | ✅ 会红，有人会查 |

**实测现状：三份核心清单当前是一致的**（权威 26 = 真值表 26；子集 18/10 均 ⊆ 权威）
—— 原本担心的断裂**不存在**，只是维护得好，**不是机制保证的**。故把它变成机制。

**新增 `scripts/lab-targets-check.mjs`**（`npm run targets:check`，接入 ci-local 的 lint 组 +
ci.yml 的 lint job），判据四条：
1. 权威集合 = run-scan ∪ selftest，且两者**逐 id 相等**（"扫哪些"与"标定哪些"是同一件事的两面）；
2. `ground-truth.json` == 权威集合，且不留 `truth≠true` 的 vuln；
3. 子集 ⊆ 权威 + 显式登记「为什么是子集」+ 规模走**只减不增**基线（18 / 10）；
4. 任一文件解析不到 id 即报错退出（判据失效必须显形，不静默返回空集合）。

**缺陷注入复验（4/4 按预期 exit 1）**：selftest 少一个 → 「权威清单不一致」并点名；
子集引用假 id → 「权威集合之外的靶点 id」；子集缩到 17 → 「低于基线 18（只减不增）」；
真值表换成幽灵 id → 「幽灵靶点」。注入脚本自身断言替换真的生效（未命中即报用例无效）。

**顺带核对（不是 bug，README 已标注）**：`sqlmap-bench` 缺的 5 个 vuln
（D11/D14/D15/D16/E15）与 3 个 safe（F19/F23/F24），与 README「sqlmap 同题对照」里写的
"分母不同"**逐条吻合**；`verify-fix` 的 10 条也与其文件头「只复核布尔/时间通道 + 全部安全点」自洽。

**本轮踩到的环境插曲（改文件前务必要懂，已踩过一次）**：本机 `core.autocrlf=true`，
于是「改一个入库文件的字节 → 用 `git checkout --` 恢复」**会把工作区文件从 LF 变成 CRLF**，
md5 因此与改前不同；而 `git status` 说 clean、`git diff --numstat` 也空（git 比较时做了 EOL 归一化）。
→ **在这种仓库里 md5 不能当"文件没被改"的判据**；权威判据是
`git cat-file -p HEAD:<path>` 取原始 blob 再 `cmp`。做字节级注入验证的正确做法是
**先用 `cp` 备份原文件、验完 `cp` 回来**，绕开 git 的 EOL 转换。
已按此法收尾：`git status` 无靶场文件残留、门禁仍绿。


### W. blackbox-lab 有 2 个靶点从未被扫描（✅ 已补齐：两点均检出，顺带纠正一处二阶标定错误）

**发现方式**：把 §V 的判据**推广到第二个靶场**时露出 —— `blackbox-lab` 的真值标定是
**22 点**，而 `run-scan.mjs` 的 POINTS 只有 **20 点**。

**查证（三条独立证据，不是推断）**：
1. `run-scan.mjs:49` 的注释写「（D1-postform / E1b-secondorder）由 `run-scenario.mjs` 单独处理」；
2. `find . -name "run-scenario*"` **零命中** —— 全仓唯一提及处就是那行注释；
3. `e2e/blackbox-lab/out/` 里 20 个靶点各有 r1/r2/sqlmap 三类产物，
   **那两个点一个产物都没有**。

且 `run-scan.mjs` 的汇总以 `vulnRows.length` 为分母 → 它实际报的是「漏洞检出 N/13」，
而 README 写「22 靶点（15 漏洞 + 7 安全对照）」「真值标定 15/15」——
**「真值标定 15 个漏洞点」与「实际扫描 13 个漏洞点」长期被混为一谈**。

**已做（消灭静默）**：
- `scripts/lab-targets-check.mjs` 扩展为**多靶场**（redteam-lab + blackbox-lab），
  新增第三类判据：**扫描清单 ⊆ 权威，差集必须显式登记在 `scanGaps`**，
  反向也查「登记腐烂」（登记了实际已覆盖的点）。启动输出：
  「扫描目标 **20/22（差集 2 个，已登记）**」。
- `run-scan.mjs:49` 的错注释已改为事实陈述（原文指向一个不存在的文件）。
- README 补「扫描覆盖 20/22」并指向本条。

**补齐结果（2026-09-20 实测，r1 + r2 两轮）**：

| 靶点 | 接入参数 | 结果 |
|---|---|---|
| `D1-postform` | `--method POST --body '{"username":"alice","password":"x"}'` | ✅ **HIT**（两轮均检出 `[boolean,time]`，333 / 546 请求） |
| `E1b-secondorder` | `--method POST --body '{…}'` + `--cookie <admin 会话>` + `--second-order <触发页 URL>` + `--allow-second-order-writes` + `--no-production-mode` | ❌ **MISS**（244 / 455 请求，有实质扫描） |

**D1 踩到的坑（很值得记）**：`--body` 只吃 **JSON 串**。第一版我按 urlencoded 写
`--body 'username=alice&password=x'` → CLI 直接报
`Unexpected token 'u', "username=a"... is not valid JSON` → **报告根本不产出**
→ run-scan 把它静默算成 MISS（0.7s、`req=undefined`）。
正确写法是**扁平 JSON** `{"username":"alice","password":"x"}` —— 扁平形态会经
`resolveBodyChannel`（§N 那次的产物）判为"不含嵌套" → 以 urlencoded 发出，正是靶场要的编码。
**若只看到"MISS"就去查引擎，会完全查错方向**（0.7s 这个耗时本身就该是线索）。

**E1b 的 MISS 原因：标定错误，不是引擎能力边界 —— 上轮结论已作废**

第一版我把它归因为「引擎二阶只覆盖 error 型回显」（那个**事实**本身没错，见
`SecondOrderDetector.js:55-70`），但**拿它当本次 MISS 的原因**是错的。查证后：

| # | 证据 |
|---|---|
| ① | 靶场代码：`/api/admin/orders` 的 SQL 是 `WHERE status='${req.query.status}'` —— 注入源是 **HTTP query** |
| ② | 靶场代码：`/api/comment` 是 `INSERT INTO orders (username,item,address,status) VALUES (?,?,?, 'pending')` —— status 硬编码，且写入的字段只出现在 **SELECT 列表（输出）**，不进 WHERE |
| ③ | 实测：**不带任何前置写入**、直接扫触发页 URL → 命中 `union+error`，风险 High |

→ 写入**丝毫不影响**查询结构；那个「先 POST comment 再注入」的标定里，comment 是**无关动作**。
本点实为「**需 admin 会话的普通 query 注入**」。

**修正（本轮）**：
- `selftest.mjs`：`E1b-secondorder` → `E1b-admin-query`，technique 由 `second_order` 改为
  `union/boolean`，标定去掉无关写入（直接注入触发页 query）；
- `run-scan.mjs`：接入由「POST /api/comment + `--second-order`」改为**直接扫触发页** + admin 会话 cookie；
- `lab-app.mjs`：订正那句与实现不符的注释（"把存储内容拼进 SQL"）；
- 重跑 `selftest` 重建真值表 → **漏洞点 15/15 + 安全点 7/7 仍全部成立**
  （改的只是分类与标定方式，**靶点的 SQL 拼接形态一字未动**）。

**验证（r1 + r2 两轮，均 2/2 检出）**：

| 靶点 | r1 | r2 |
|---|---|---|
| `D1-postform` | ✅ HIT `[boolean,time]`　333 请求 | ✅ HIT　546 请求 |
| `E1b-admin-query` | ✅ HIT `[union,error]` dbms=MySQL　81 请求 | ✅ HIT　287 请求 |

**教训（这条比修复本身更值钱）**：靶场/标定里的**注释与实现不符**，会把**分类错误**
伪装成**工具能力缺口**。若不是多问了一句"这个写入到底影响了什么"，
就会去给引擎加一个根本没被需要的能力（二阶 boolean 通道），而且**永远修不好这个靶点**。


### X. pentest-lab 自检的两处门禁断口：`must` 从不参与判定 + 无条件 exit 0（✅ 已修 2026-09-20）

与 §J/§Q/§R/§U/§V/W 同族（**声明了却没人拦**），这次落在**靶场自检脚本**里。

**断口 1：`must` 技术期望是装饰性的**。`e2e/pentest-lab/verify.mjs` 的每个场景都声明了
`must: ['union','error','boolean']` 这类期望（如 `ua` / `ck`），但判定式是：

```js
const miss = sc.must.filter((t) => !union.includes(t));
const ok = sc.expectSafe ? union.length === 0 : union.length > 0;   // ← ok 完全不用 miss
```

→ **must 未命中只在输出里附一句 `miss=[...]`，不会让任何东西变红**：
"声明了技术期望，但达不到也没关系"。

**断口 2：`process.exit(0)` 是无条件的**，就写在同一段里：

```js
const tag = sc.expectSafe ? … : union.length ? 'PASS' : 'FAIL(漏检)';
console.log(`[pentest-lab] 漏洞场景检出 ${detected}/${vulnerable}；…`);
process.exit(0);          // ← 漏检 / 误报 / must 未命中，一律退 0
```

→ 直接跑 `node e2e/pentest-lab/verify.mjs` **永远是绿退出码**，脚本自己打的 FAIL 标签形同装饰。
（同 skill 陷阱 11「打印 + 无条件退出 = 假绿」。）

**为什么更早没被发现**：acceptance 那条路**是有效的** —— 它解析 stdout 的
`漏洞场景检出 N/M` 数字并断言 `vuln === total && fp === 0`。于是"聚合门禁绿"与
"脚本自己绿"两件事长期并存；**两个入口口径不一致本身就是缺陷**。

**修法**：
1. `ok` 纳入 must（`union.length > 0 && miss.length === 0`；安全场景仍是"必须 0 检出"）；
2. `tag` 增加 `FAIL(miss=…)` 形态；
3. 末尾改为 `process.exit(failedRows.length ? 1 : 0)` 并按场景点名；
4. 顺带只给**描述里明确写了技术**的场景补 must —— 本次只补 `noisy`（描述写"布尔盲注"）。
   其余 9 个场景描述未声明技术，**故意不补**：把"当前实测出什么"固化成"期望出什么"
   等于把实现当规范，会制造假红。

**验证（实测 11 场景）**：

| 步骤 | 结果 |
|---|---|
| 加严后基准 | `漏洞场景检出 10/10；安全场景误报 0`，11 场景全 PASS，**exit 0**；`noisy` 的新 must 命中 |
| 注入 ①：`noisy` 的 must 改成 `['nosql']` | `❌ 1 个场景未通过：noisy` + **exit 1**（注意 `10/10` 仍显示"有检出" —— 这正是"有没有检出"与"期望是否满足"的区别） |
| 注入 ②：`empty` 指向不存在的路由 | `FAIL(漏检)` + `9/10` + **exit 1** |
| 撤销两处注入 | 恢复 10/10 + exit 0 |


### Y. CI 首跑战报（2026-09-20）：9 绿 3 红，三个红全部定位

远端接入后的**第一次真跑**（run `35513609939`，`ee14dd5`）。

**结果**：✅ test-server（2004 用例 Linux 全过）· test-frontend（315）· audit · **docker**
（本机没 docker 测不了的，在 CI 直接过了）· recall-lab · sidecar-build · release-smoke ·
红队 19/19；⏭ tamper-waf-matrix（按设计）、test-matrix（被 needs 连带跳过）；
❌ **lint** · **acceptance**（9 PASS/1 BLOCKED/2 FAIL）· **e2e-self-contained**。

**含金量**：服务端 2004 用例 + 前端 315 用例 + 红队 19/19 在 **Linux 干净环境全部复现**
—— 核心引擎没有平台性问题。

**三个红的定位与状态**：

| job | 根因 | 状态 |
|---|---|---|
| `lint` | ① 指纹门禁没做 **EOL 规范化**：本机 CRLF / CI LF → 69 文件假报"改动"（同 `git archive` 假阳性那一课，踩了两次）；② 修完指纹后仍红 → **Tauri 在 Linux 编译缺 GTK 系统库**（glib-sys 找不到 glib-2.0.pc → clippy exit 101），本地 Windows 是另一套依赖链 | ✅ 已修（hashFile 规范化 `b64e772` + apt 装 Tauri 依赖），待下轮验证 |
| `acceptance` | **三个套件各自独立**（靠 `last-failure-*.log` 现场定位）：<br>① **CRS 保真度** = `ERR_MODULE_NOT_FOUND: Cannot find package 'yaml'` —— acceptance job 只跑 `cd server && npm ci`，而 `yaml` 在 **root 的 devDependencies**；本机 node_modules 里早就有它（隐式依赖）→ **已修** `0fbbfaf`<br>② **fileWrite** = 落盘路径写死 Windows（`remotePath=D:/tmp/...`、`wrote:true` 但 `verified:false`）—— **✅ 已修 2026-09-21（`5e5aa2b`）**：兜底改 `tmpdir()` 派生 + CI docker 挂载卷 + `FILE_WRITE_DIR`<br>③ **fileRead** = 隔离沙箱 `datadir 未初始化` → BLOCKED（判据语义正确）→ **✅ 已决策 2026-09-22**：判 **BLOCKED（进 failed）**，既非 SKIP 也非 FAIL。理由：① 不该 SKIP —— SKIP 不进 failed，等于让这项能力的覆盖**静默归零**（本仓最贵的一类错）；② 不该 FAIL —— 一条断言都没执行，记 FAIL 会把下一个人引去查产品代码（§G 重演）；③ BLOCKED 与 FAIL 一样非零退出，区别只在标签。同时把判据抽成可单测的 `e2e/lib/suiteVerdict.mjs`，并**扩了两种漏检形态**（详见 §Y-b） |
| `e2e-self-contained` | redteam-lab 跑 90.6s 失败、multi-engine-lab 0.4s 秒败（疑似 CI 容器缺依赖） | ✅ **已销账（2026-10-12：run #208 与 #210 均 success）**。**过程比结论值钱**：① 来源是 **CI 首跑**（run `35513609939` / `ee14dd5`，2026-09-20），不是本机记录；② 此后因 `needs:[test-server]` 被上游红**连带 skipped，一次都没再真跑过** ⇒ **被 skipped 的 job 既不能证明"修好了"也不能证明"没修好"** —— 它挂 22 天不是因为一直红，而是根本没有判据；③ test-server 转绿后首次复跑即 success |

**过程教训（两条）**：
1. 我的监视脚本把「jobs 列表为空」（run 还在 queued 的正常中间态）当成了「全部完成」
   —— **判据失效必须显形**，自己写进 skill 的原则自己也要遵守。已改为以 run 自身 status 为准。
2. GCM 凭据通道**间歇性**返回 Bad credentials（旧监视器 12 轮后连续 30 分钟取到坏 token）——
   该通道可用但**不可靠**，重要取证别依赖它。

**另**：`ref-integrity` 在 CI 上校验了 **104 处**引用（本地 91 处 —— 因为本机跑的是旧提交；
差值即本轮新增的引用），CI 侧全绿 ✅ 这道门禁在两端都工作了。

**为什么长期没被发现**：blackbox-lab **不在任何门禁里** —— 它是"独立第三方评测靶场"
（刻意不复用项目自带靶场，属阶段性工具）。它的一致性原本没有任何东西在守护；
本轮起由 `npm run targets:check` 覆盖（已接入 ci-local 的 lint 组与 ci.yml 的 lint job）。

**顺带（未做）**：`ref-integrity` 只查 yml / package.json / run-all entry 的引用，
**注释里引用的本地文件不在其内** —— 本条的 `run-scenario.mjs` 就是这么藏住的。
是否把注释引用也纳入判据要先解决误报（注释里提及已删除的旧脚本是常见且合理的写法），
故本轮只手工修正了这一处，未加判据。


---

### Y-b. 两项挂起的决策（✅ 均已决 2026-09-22）

#### 决策 ①：`tamper-waf-matrix` 的 `continue-on-error` —— 分两步、两种待遇

先订正一个**过期前提**：旧注释写「带 continue-on-error 是为了不阻塞正常流水线」。
但该 job 的 `if:` 只允许 `schedule` / `workflow_dispatch` 触发，**根本不在 PR/push 上跑**
→ 它无论如何都不会阻塞 PR，`continue-on-error` 在这里**买不到任何"不阻塞"的好处**，
唯一效果是让失败（含依赖缺失、真回归）也报成绿。

进一步读代码发现**两步性质不同，不能一刀切**：

| 步骤 | 性质 | 处置 |
|---|---|---|
| `e2e/tamper-matrix/tamper-test.mjs` | **纯测量脚本**：输出绕过矩阵，无任何断言、不设退出码 | 保留 `continue-on-error`（它恒为 0，去掉无意义），但**改掉"门禁"的暗示** + **上传产物** |
| `e2e/waf-lab/compare-real.run.py` → `compare-real.e2e.mjs` | **真断言门禁**：`process.exit(pass ? 0 : 1)`，含 200/表空/靶场异常等硬断言；run.py 忠实透传 rc | **去掉 `continue-on-error`** —— 它吞掉的正是真实的红 |

实测证据（为什么第二步必须去掉）：该 job 在 CI 上从来是绿的，而「Tamper effect matrix」
这一步跑的脚本**没有任何退出码逻辑**，配合 `continue-on-error` → 这一步**不可能失败**。
这与 §Y 首跑时发现「`node <不存在的文件>` + continue-on-error = 空转门禁」**同源**：
上次修了**路径**，没修**静音**。

顺带补了一个缺口：两步产出的 `results/` **都在 .gitignore 里**（`e2e/tamper-matrix/results/`、
`e2e/waf-lab/results/*.json`）→ 加了 `actions/upload-artifact`，否则数据从 CI 取不回，
这一步等于白跑。

#### 决策 ②：fileRead 在 CI 起不来沙箱时 —— 判 **BLOCKED（进 failed）**，不是 SKIP 也不是 FAIL

理由见 §Y 表格第 ③ 行。这里补**实施细节**与一个**实测纠正**：

判据从 `acceptance.mjs` 内联抽到 `e2e/lib/suiteVerdict.mjs`（可单测），并扩了漏检形态：

| 形态 | 输出特征 | 旧判据 | 现判据 |
|---|---|---|---|
| ① 沙箱内部抛错（超时） | traceback 栈顶在 `mysql_sandbox.py` | ✅ 认得 | ✅ |
| ② 启动器 import 失败（缺模块） | traceback 栈顶在 `run-with-sandbox.py` | ❌ **漏检** | ✅ |
| ③ 无 traceback（容器缺 python/mysqld） | 只剩 `[sandbox-run]` 前缀 | ❌ **漏检** | ✅（**且要求"从未就绪"**） |

⚠️ **形态③ 的第一版写错了，被真实数据打回**（值得记下）：第一版判据是
「有 `[sandbox-run]` 前缀 + 无 `[PASS]`/`[SKIP]`」，随后用仓库里真实的历史现场
（`e2e/results/last-failure-oob-real-lab.log`）与一个合成的**真回归样本**去验，发现它会
把「沙箱正常就绪、靶场正常、但断言真失败」也判成 BLOCKED → **真回归被掩盖**（放水方向，
比漏检更坏）。正解是**要求「就绪」这行不存在**：就绪过 = 沙箱没问题，失败在下游。

**测试**：`e2e/lib/suiteVerdict.test.mjs` 12 例，含 4 条**反例**（真回归不许被贴环境标签、
真实历史现场不许被认领、SKIP 优先于沙箱判据）。缺陷注入复验：把 `isSandboxDead` 短路成恒
`false` → 恰好 4 条变红（3 形态 + BLOCKED 归类），4 条反例**保持绿**（证明注入只打中了该打的方向）。

**接线**（避免"写了但永远不会跑第二次"）：`e2e/` 下的 `*.test.mjs` **不在**
`server/tests` / `src/tests` 的发现范围里 → 已在 ci.yml 的 lint job 与 `scripts/ci-local.mjs`
各加一步 `node --test "e2e/lib/*.test.mjs"`。
注意**必须用 glob**：Node 的 `--test <目录>/` 会把目录当成待 require 的模块
（实测报 `Cannot find module .../e2e/lib`、1 fail），不是"扫描该目录"。

### Z. 注入请求**发送侧**补齐 multipart（✅ 已修 2026-09-22）

**缺口性质**：引擎只能以 urlencoded / JSON 发出注入请求（`buildInjectionRequest` 的 body
分支就这两条路）。碰到**只吃 multipart** 的目标 → 目标解析不到字段 → 注入值从未进 SQL
→ **静默 0 检出**，症状与「没洞」无法区分。

⚠️ **易混淆点**：`-r` 的**导入侧**（`requestCollectionParser`）早就支持 multipart ——
Postman `formdata` 会构造真实报文、设 `Content-Type: multipart/form-data; boundary=...`，
再交给 `requestFileParser` 提取真实字段名。所以「引擎支持 multipart」的印象来自那里；
**真正缺的一直是发送侧**。

**修法**：body 分支新增一条 —— 目标请求头声明 `multipart/form-data` 时，按其 boundary
重建报文（文本字段 + 闭合段），未声明 boundary 时自动生成。
已知限制：只重建**文本字段**，file 类型字段以空值占位（字段名仍在；注入面在字段名/文本值上，
对 SQL 注入检测无影响）。

**验证**：

| 层 | 结果 |
|---|---|
| 单测 | **5/5**（`server/tests/injection.multipart.test.js`，含 2 条回归：普通表单仍是 urlencoded、JSON 目标仍走 JSON 且点路径叶子被替换） |
| 缺陷注入 | 让 multipart 分支不可达 → **恰好 3 个 multipart 用例变红**，回归用例不受影响；恢复后 5/5 |
| 端到端 | pentest-lab 新增 `/mp` 靶点（只接受 multipart，其它 Content-Type 一律 415）+ `verify.mjs` 新增 `mp` 场景 → 由 CI（有 MySQL）真验 |

**过程注**：本机 MySQL 当时没在跑（本地不随便起常驻进程），故端到端交给 CI；
靶场的 415 分流逻辑已用手工 curl 在本地验证（urlencoded / JSON 均 415，multipart 通）。


## P1 · 实战视角高价值

### 1. 真实 ModSecurity/Coraza WAF 验证（可执行步骤）
- **依赖**：需有 Docker 的机器（本机无 docker，exit 127 已实证；Dockerfile/docker-compose.yml 已在仓库根目录，可复用）
- **现状**：全部 WAF 绕过结论均为「自实现 CRS 执行器 ≈PL3」口径（`e2e/waf-real`，CRS v4.1.0 官方规则原文 942/930），README 已诚实标注但这是对外可信度最大短板
- **验收**：真实 ModSecurity + libinjection 引擎下复测 tamper 链绕过率，README「WAF 绕过能力实测口径」表新增一行真实引擎数据

> **✅ 2026-09-27 已自动化（步骤 0–4 全部落进 CI）**：新增 job `modsec-live`
> （`.github/workflows/ci.yml`），手动 dispatch 或周度触发即在 GitHub Linux runner 上
> 起真实 `owasp/modsecurity-crs:nginx`，PL1 / PL3 两档各跑一遍 228 插件 × 8 样本，
> 报告以 artifact 下载（`e2e/waf-real/results/modsec-docker-<档位>-<日期>.md`）。
> 探针 `e2e/waf-real/modsec-live.mjs` + 靶站 `modsec-target.mjs` + 样本单一来源
> `samples.mjs`（与静态扫描共用，守卫见 `server/tests/wafSamples.guard.test.js`）。
> 本机无 docker → 已在 `scripts/ci-local.mjs` 的 `EXCLUDED_JOBS` 登记并写明理由。
> **只剩步骤 5（报告口径写回 README）待真跑出数字后做。**
> 下面 0–4 保留原文，作为「换一台有 docker 的机器手跑」时的可复现手册。

#### 步骤 0 · 前置确认（Docker 机器上）
```bash
docker --version && docker compose version   # 均需可用
git clone <repo> && cd sqli-scanner          # 或同步工作区到 Docker 机器
```

#### 步骤 1 · 搭真实 ModSecurity 反代容器（`e2e/waf-real/modsec/`）
新建 `docker-compose.modsec.yml`（ owasp/modsecurity-crs:nginx 官方镜像，一次性起完整栈）：
```yaml
services:
  modsec:
    image: owasp/modsecurity-crs:nginx
    ports: ["8088:8080"]
    environment:
      - PARANOIA=3                          # 对齐现有 crs-engine 的 ≈PL3 口径
      - ANOMALY_INBOUND=5                   # 默认阻断阈值
      - BACKEND=http://host.docker.internal:8151
      - ENGINE_MODE=DETECTION_ONLY_NO_BLOCK # 先观察模式校准，再切阻断
    extra_hosts: ["host.docker.internal:host-gateway"]
    volumes:
      - ./modsec/crs-custom.conf:/etc/modsecurity.d/instance.conf:ro
```
- `crs-custom.conf`：`Include` 官方 CRS，显式开启 `SecRuleEngine On` + libinjection（`SecRule ARGS "@detectSQLi"`）
- 关键点：**用 CRS v4.1.0**（与 `e2e/waf-real/crs/REQUEST-942-SQLI.conf` 同版本），镜像 tag 固定为 `owasp/modsecurity-crs:nginx@sha256:<digest>` 保证可复现

#### 步骤 2 · 确定靶场后端拓扑
- 后端 = 现有 `real-mysql-lab`（3306 MySQL + lab-app，端口 8151），**引擎扫描目标指向 8088（ModSec）而非直连后端**
- Windows 主机跑 lab-app：容器内 BACKEND 用 `host.docker.internal:8151`；Linux 机器用宿主 IP
- 自检：`curl "http://<docker-host>:8088/num?id=1"` 正常回显 + `curl "http://<docker-host>:8088/num?id=1' AND 1=1-- -"` 被 403 → WAF 生效

#### 步骤 3 · 观察模式校准（防阻断阈值差异污染对拍）
- `DETECTION_ONLY_NO_BLOCK` 下跑一遍 `tamper-sweep.mjs`（改 BASE 指向 8088）
- 从容器日志（`docker logs`，`ModSecurity: Warning.` 行）提取真实命中规则号与 anomaly 分值
- 若 PL3 + libinjection 的命中集与自实现 crs-engine 的命中集有系统性差异（预期会有：libinjection 是额外探测器），逐条记录差异样本（payload / 命中规则 / 是否拦截）

#### 步骤 4 · 阻断模式正式复测
- 切 `SecRuleEngine On`（去 DETECTION_ONLY），复跑与现有口径**完全相同**的场景矩阵：
  - `tamper-sweep.mjs`（tamper off/on 对比）
  - `waf-verify.mjs`（num/str/like/blind/orderby 5 端点 + safe/echo 安全对照）
- 记录两组数：tamper off X/5 → tamper on Y/5 技术位；安全对照误拦数（应为 0，非 0 说明 CRS 误报，需样本分析）

#### 步骤 5 · 对拍报告与口径更新
- 结果落 `e2e/waf-real/results/modsec-docker-<date>.md`：与自实现引擎逐场景对照表（检出/绕过/差异规则号）
- README「WAF 绕过能力实测口径」表新增一行：`真实 ModSecurity（owasp/modsecurity-crs:nginx，PL3+libinjection）`，数字照实填；若与自实现差异大，在表下加一句差异归因（如「libinjection 额外拦截了 X 类 payload」）
- 若 Docker 不可得，可降级跑 **Coraza**（Go 实现，`docker pull corazawaf/coraza-spoa` 或本地 `go run`），口径注明「Coraza（ModSecurity 兼容引擎）」——同样是真实引擎，可信度高于自实现

#### 常见坑（提前备好）
- 镜像默认 `ENGINE_MODE` 与 `PARANOIA` 环境变量名随版本变——起容器后 `docker exec` 进去 `cat /etc/modsecurity.d/*.conf` 核对生效值，别信文档
- Windows Docker Desktop 的 `host.docker.internal` 在 Linux 机器不存在——用 `host-gateway` extra_hosts 或直接 `--network host`
- CRS 版本漂移——务必固定镜像 digest 并在报告中记录镜像版本 + CRS 版本 + PARANOIA + 阻断阈值四要素，否则结果不可比

#### 2026-09-27 真跑暴露的一个**既有的红**（与本轮改动无关，别赖到新 job 头上）

手动 dispatch run #84 时 `tamper-waf-matrix` 报 **failure**：
`python3 e2e/waf-lab/compare-real.run.py` → `RuntimeError: 沙箱 datadir 未初始化`。
- 为什么以前没看见：该 job 仅在 `schedule || workflow_dispatch` 时跑 → **push 时恒 skipped**，
  所以 CI 一直绿。它不是新引入的红，是**一直存在、只是没人触发**。
- 与 `modsec-live` 无关（后者两轮均 success）。
- ~~待办：修 `compare-real.run.py` 在 GitHub runner 上的 datadir 初始化（或明确标注该路径在 CI 上不支持）~~
  —— **✅ 已按第二选项处理（2026-09-27）**：CI 侧改用与 acceptance 同款的 docker MySQL
  （走 `compare-real.e2e.mjs`），`compare-real.run.py` 本体保留给本机 Windows 用、不再挂 ubuntu CI
  （见 `ci.yml` tamper-waf-matrix 段注释）。**2026-10-09 复核：该 job 每轮 dispatch 均 success。**

### 2. NTLM 接线 HttpClient（✅ 已完成）
- **✅ 已接线（commit f5c40ae）**：独立模块 `core/ntlmHandshake.js`（NtlmHandshake 状态机：cred/preAuthHeader/replay/clear），HttpClient 请求前预附加 Type3（已握手主机免重复挑战）+ 401+NTLM 挑战时三步握手重放（上限 2 跳）；NTLM 模式不发 Basic 头
- **✅ DES 部署前提已消除**：desEcb 换自实现 `core/desEcb.js`（与 OpenSSL 交叉验证一致），不再依赖 `--openssl-legacy-provider`
- **✅ 测试覆盖（14 项）**：模块级 12 项（RFC 1320 向量 + Type1/2/3 闭环）+ HTTP 层集成 2 项（`ntlmHandshake.http.test.js`：mock server 401+Type2 → 自动 Type3 → 200 闭环、同主机状态复用 challenge 只发一次）
- **诚实边界**：mock server 不校验 NT/LM response 密码学正确性（模块级已钉 RFC 向量）；真实 IIS/NTLMv2 环境未实测
- **验收**：新增 NTLM mock 服务端 e2e（401→Type2→Type3→200），README 口径表更新为 ✅

### 3. 二阶跨角色双身份靶场 e2e
- **现状**：`secondOrder.storeCookies`（低权写入）/`triggerCookies`（高权读出）已实现并通过 20/20 单测 + real-world-lab 9/9 回归，但缺端到端双角色场景
- **实现点**：real-world-lab 增加 `/panel-admin`（仅 admin 会话可见的触发页），验证跨角色配置能检出单身份场景漏掉的二阶注入
- **验收**：verify.mjs 新增场景 PASS，README 二阶口径补一句实测结论
- **✅ 已完成（2026-09-14）**：real-world-lab 新增 admin-only 触发页 `/admin/panel`（users.admin 角色门禁 403）+ admin 会话禁写评论（403）；verify.mjs 新增 `second_order_crossrole` 场景——alice（user 会话）写评论、/admin/panel（triggerCookies: admin 会话）触发，检出 `[second_order]`（25 请求 4.1s），自检三连（写入 200 / admin 触发 500 真实引爆 / user+匿名 403 跨角色门禁）全过；现有 second_order 场景切 user 身份后零回归（real-world-lab 10 场景全 PASS）。README 二阶口径已补实测结论

### 3b. redteam-lab env.mjs 间歇性死亡根因排查（✅ 已结案 2026-09-14：连接风暴）
- **现象**：spawn 版 env.mjs 在 run-scan 中段无栈死亡（1/26、4/26、6/26），死亡点随机
- **根因（已坐实）**：**lab-app 的 `q()` 每条查询新建 TCP 连接再销毁**——26 靶点全量扫描 ≈ 2600 次高频短连，连接风暴下 node（靶场）与 mysqld 双双 native fast-fail（CrashDumps 同时存在 node 崩溃观测 `0xC0000409` 与 `mysqld.exe.5948.dmp`）
- **排查过程**（redteam-death-diag.mjs，5 轮对照实验）：
  - 抓到退出证据：`code=3221226505(0xC0000409) signal=null killed=false` → **native fast-fail 自崩，排除外部杀/进程树关联假设**（外部杀必有 signal）
  - stderr 全空 → 排除 JS 异常路径；内存曲线 154→270MB 正常 → 排除 OOM；pipe/inherit 均死 → 排除 stdio 管道断裂；`--report-on-fatalerror` 无报告（fast-fail 绕过诊断钩子）；WER/Defender 无记录 → 排除 EDR
  - 池化改造后连续 2 轮全存活（18/26、19/26），gate-check 19/19 rate=100% [PASS] → 根因坐实
- **修复**：`q()` 与两处 safe 端点改用常驻连接池（poolVuln/poolSafe 分池，严格保留 multipleStatements 语义边界防堆叠能力泄漏到安全端点）
- **教训**：靶场自身的「每请求建连」反模式 + 高频扫描 = 双进程 native 崩溃；门禁此前形同虚设掩盖了它。`--report-on-fatalerror` 对 fast-fail 无效，Windows 下抓这类死亡要靠 exit code（0xC0000409）+ CrashDumps 目录

### 4. 大文件二期拆分（照 scanRunner 模式）（⚠️ 2026-09-23 实测：本项数字已全部过期）
- **实测行数（2026-09-23，`wc -l`）**：`core/httpClient.js` **1115**（原记 1913 —— 已拆出 `core/http/requestContext.js`）、
  `engine/Extractor.js` **884**（原记 1388）、`engine/ScanManager.js` **756**（原记 1003）。
  **三者均已低于 1200 行软上限，`arch-guard` 对它们零告警。**
- **真正还在体积债上的只有 `engine/payloadRegistry.js`：167.2 KB / 983 行**（行数不超、**字节超**，
  已在 `scripts/.arch-baseline.json` 显式登记；字节判据见 D1）→ 出路是 E5 的声明式加载源切换，不是"拆分"。
- **结论**：本项**不再由架构门禁驱动**，降级为「机会性重构」。若要做，按下面的模式与验收口径执行；
  若不做，把额度投给 A3（WAF 通道降级编排）这类产品能力缺口更划算。
- **模式**：参考 scanRunner 第一轮「阶段外移」——纯搬移封边、输入输出注释明确、行为零变化
- **验收**：全量单测 + e2e 关键 lab（real-mysql/waf-real）回归通过

## P2 · 工程化补强

### 5. coverage 门禁数据刷新（✅ 已完成 2026-09-17）
- **✅ 已完成（2026-09-17）**：
  - 前端实测 `stmts 90.01 / branch 79.01 / func 70.64 / lines 90.01`（补测后由 89.47 提升），
    门禁由 **FAIL 转 PASS**；阈值按「实测 −3pt」刷新为 **87 / 76 / 67 / 87**。
    旧阈值 90 压在实测 90.01 上（差 0.01pt）——门禁架在刀尖：既容不下正常波动，也防不住真回退。
  - 服务端实测 `lines 88.42 / branch 72.67 / func 75.75`，阈值刷新为 **85 / 69 / 72**
    （原 84/71/73；branch 余量仅 1.67pt，太脆）。
  - 本轮补测：`src/shared/htmlSanitize.ts` —— **此前 0% 覆盖的安全模块**（现 100%，
    另修复其 CSS 清洗产出畸形 HTML 的瑕疵：`url()` 残留右括号 + 双引号提前闭合 style 属性）；
    `src/shared/scanConfig.ts` 的授权范围解析（76.31% → 92.1%，scope 解析错 = 扫越界）。

### 6. 弱引用模块补直接单测（✅ 已完成 2026-09-18，含清单纠错）
- **⚠️ 本项原描述已证伪**：原文写「tamperRoutes / digestAuth / egressOpts / reportDelivery 仅 1 个测试文件弱引用」，
  但实测覆盖率完全相反 —— `egressOpts.js` 行覆盖 **100%**、`reportDelivery.js` **99.55%**、
  `digestAuth` 也有专属测试文件。**照原文补测等于白做工**。
- **真实缺口在清单未提之处**：`scanLedger.js` 行 **26.39%** / 函数 **0%**
  （只被 `bin/cli.js` 调用，CLI 走 e2e 不入单测；但 `cli.js ledger list|show` 是真实交付路径，
  且已有 163 个真实台账目录）。
- **✅ 已完成（2026-09-18，commit efabace）**：新增 `server/tests/scanLedger.test.js`（12 条，
  真实文件系统、不 mock 落盘）；覆盖率 **行 26.39→96.02% / 函数 0→91.67%**。
  补测过程实测并修复三个真实缺陷：
  1. **PoC 落盘恒为空（交付级）**：`_attachPoc` 惰性且不可变（返回新对象不回写入参），
     CLI 传原始 report → `if (!v.poc) continue` 全命中 → **163 个真实台账 0 个 poc 文件**。
     修：CLI 两处改传 `rg.attachPoc(report)`。真靶场验证：修复版 poc=5 / 回退版 poc=0。
  2. **`getScan` files 分隔符随平台**：`poc\a.txt` vs `recordScan` 存的 `poc/a.txt`，
     消费方 `startsWith('poc/')` 过滤恒为空。修：统一归一为 `/`。
  3. **scanId 路径穿越**：`../x` 可建目录到 ledger 根之外（`getScan` 的 scanId 直接来自 CLI 参数）。
     修：新增 `safeScanId` 拒绝分隔符/`..`/绝对路径/`\0`。
- **教训**：清单里的模块名与数字都可能过时。**补测前必须先跑覆盖率报告**
  （`cd server && npm run test:coverage:report`）再决定打哪。
- **副产品发现（✅ 已修 2026-09-20）**：`scanManager.scheduling.test.js` 与 `tamper.f20.test.js`
  存在**既有 flaky**（连跑 3 次 2/1/2 个失败，从不全绿）。根因是 `runScan` 轮询预算
  `200×5ms=1s` 太紧（测试注释自承"飘到 1.6s"），机器负载高时扫描未完成即断言。
  与本次改动零引用关系（已核实导入链）。
- **修法与实测（2026-09-20）**：两处都是「拿固定墙钟给异步流水线设上限」，等价于在测机器负载。
  - `scanManager.scheduling.test.js:49`：轮询预算 `200×5ms=1s` → `6000×5ms=30s`（语义不变，仍轮询到终态即返回）。
  - `tamper.f20.test.js:15` `runScanUntilDone`：固定 `8000ms` 超时 → `30000ms`（`TAMPER_SCAN_TIMEOUT_MS` 可覆盖）。
  - **验证**：两文件各自连跑 3 次全绿（scheduling 4/4 ×3；tamper.f20 10/10 ×3）；全量 `npm test` → 1896 用例 / 1895 pass / 0 fail / 1 skip。
  - **踩坑记录（勿重蹈）**：曾把 `runScanUntilDone` 改成「事件 + setInterval 轮询」双通道，
    结果三条全红且报 `cancelledByParent`（`Promise resolution is still pending but the event loop has already resolved`）。
    原因是原实现靠**未 unref 的 setTimeout** 在等待期维持事件循环活跃；一旦把 poll/timer 全 clear 干净，
    事件循环见底，父级判定本轮结束并取消剩余子测试。**此类等待定时器不得 unref，收尾时也不得把活跃锚清光。**

### 7. docs/ 数字口径单一来源（✅ 已完成 2026-09-18）
- 32 个 md 中的测试数/引擎等级表易失真（本次审计修正 2 处）。可复制 `dbmsEvidence.js` 模式：数字由代码统一导出，文档生成时引用
- **✅ 已完成（2026-09-18）**：建立 `docs/_facts.json`（实时口径唯一来源，由 `scripts/facts-sync.mjs --refresh` 实跑采集）
  + 三档命令 `facts:refresh` / `facts:check` / `facts:fix`，并把 `facts:check` 接入 `check:all` 与 CI 的 lint job。
- **本轮实测的漂移（5 处，修正前）**：

  | 位置 | README 原写 | 实测 |
  |---|---|---|
  | 徽章 | tests-2144 | **2172**（294 + 1878） |
  | 「测试」块·服务端 | 1850 个用例 | **1881** |
  | 项目状态·服务端 | 1850 用例（1847 pass） | **1881（1878 pass）** |
  | 项目状态·复测日期 | 2026-09-17 | **2026-09-18** |
  | 项目状态·服务端覆盖率 | 88.42 / 72.67 / 75.75 | **88.82 / 72.95 / 76.26**（偏差 0.51pt） |

- **关键设计决策**：
  1. **只严格校验 README**（对外门面）。`docs/` 下带日期的评估报告与 `release-notes-*` 是历史存档，
     改了就毁证据 —— 已实测它们确实含旧数字（263 / 1815 / 1850），**均按记录保留，不动**。
  2. **阈值不重复定义**：前端读 `vitest.config.ts` 的 `coverage.thresholds`，服务端读 `server/package.json`
     的 `--test-coverage-*` 参数。
  3. **覆盖率给 0.2pt 容差，其余精确比对**：实测同一台机器连跑 3 次，前端 branch 得 79.03 / 79.01 / 79.01
     （抖动 0.02pt，其余字段稳定）。逐位精确比对会把门禁变成 flake 源 —— 正是本项目最反感的「假红」。
  4. **规则未命中即报错**（不静默跳过）：README 结构一变、规则失效，必须显形，否则校验会变假绿。

- **踩到的两个真坑（已修，留档）**：
  - **vitest 即使 stdout 被管道捕获仍输出 ANSI 颜色码**：`Tests \u001b[22m \u001b[1m\u001b[32m294 passed` ——
    数字前带转义序列，任何 `Tests\s+(\d+)` 都匹配不上；覆盖率表格同理。必须先剥离再解析。
  - **README 是纯 CRLF（575/575）且仓库无 `.gitattributes`**：按 `'\n'` 切分会让每行残留 `\r`，
    而 JS 正则的 `$` **不匹配**尾部 `\r` 之前的位置 → 带 `$` 锚点的规则**全部静默失效**（实测踩到）。
    现按检测到的 EOL 切分并原样写回，`--fix` 后 `git diff` 恰好 3 行、CRLF 保持 575/575。

- **顺带清掉一个同类缺陷**：`.eslintignore` 被 ESLint 10 的 flat config **静默忽略**（文件已废弃），
  内容又已被 `eslint.config.js` 的 `ignores` 完全覆盖 —— 一个「看起来在管、实际不工作」的配置，
  与文档数字漂移同源。已删除，删除前后 `npx eslint .` 均为 0 error / 6 warning（无行为变化）。

### 7b. 建议新增 `.gitattributes`（✅ 已完成，本条已过时）
- **实测修正（2026-09-20）**：`.gitattributes` **已存在**，且已按实际需求落地（原文"仓库无 .gitattributes"过时）：
  ```
  e2e/waf-real/crs/** -text
  server/src/core/tamper/upstream-sqlmap-tamper.json -text
  ```
- 取向与原文建议**相反**：不是 `* text=auto` 全仓规整，而是给 **sha256 校验的上游快照**打 `-text`，
  保证字节级保真（CRS 官方回归集、sqlmap upstream tamper）。这比"eol=lf 全仓"更贴合本仓的核心风险
  —— 快照被 EOL 转换后 hash 对不上，保真度门禁会假红。
- 仍可补的（低优先）：`*.md text eol=lf` 治 Windows↔Linux checkout 的整文件 diff 噪声。

### 7c. 前端 func 覆盖率低 = 指标假象（✅ 已查清 2026-09-18）
- **原判断被实测证伪**：此前评估写「func 70.64% 说明存在整块未执行的函数，属函数级盲区」。
  实测把未覆盖函数逐条拉出来后，**这个说法不成立**。
- **实测结构**（`coverage/coverage-final.json`，293 个函数）：

  | 类别 | 数量 | 说明 |
  |---|---|---|
  | 未覆盖合计 | 86 | 占 29.35% |
  | 其中 JSX 内联事件处理器 | **69** | onChange/onClick/onClose 之类，靠用户交互驱动 |
  | 其中「真逻辑」函数 | 17 | 且多数是 1–2 行透传（如 `goScan = () => navigate('/scan')`） |
  | 其中**带分支逻辑值得测** | **4** | 见下 |

- **本轮实际补测的 4 个（21 条用例）**：
  | 函数 | 文件 | 为什么值得测 |
  |---|---|---|
  | `renderValidity` | `components/progress/` | 可信度守卫的 UI 出口（被封/目标挂/会话失效时用户唯一看到的提示），此前 0 覆盖 |
  | `setApiToken` | `shared/apiClient.ts` | **鉴权**：trim/空值归一/localStorage 持久化/隐私模式降级 |
  | `setApiBase` | `shared/apiClient.ts` | **桌面版命门**：sidecar 随机端口经此注入，错了就「连不上」 |
  | `handleImportRequestFile` | `components/TargetForm.tsx` | 唯一带 IO 的多分支处理（取消/解析失败/成功/抛异常），结果直接决定扫描目标 |

- **量化结论**：21 条用例 → 4 个函数 → func 70.64% → **72.01%（+1.37pt）**，
  与 4/293 = 1.37pt 精确吻合，说明每一处都打在真逻辑上。
  但要到 85% 需再覆盖约 46 个函数，而真逻辑只剩 13 个 —— **数学上做不到，除非去测 JSX 样板**。
- **处置**：func 阈值**刻意不跟涨**（保持 67），理由已写进 `vitest.config.ts` 的注释；
  stmts/branch/lines 按「实测 −3pt」上调为 88/77/88。
- **教训**：覆盖率是**聚合指标**，会掩盖结构。看到某一维偏低时，先把它拆成「逐条清单」再下结论 ——
  否则容易把「组件里内联箭头函数多」误读成「有逻辑没测」。

### 7d. 沙箱配置不可复现（✅ 已修 2026-09-18，属真实缺陷）
- **现象**：`mysql_sandbox.py` 用 `mysqld --defaults-file=<INI>` 启动沙箱，但**全仓库
  搜不到任何生成该 INI 的代码**（只有第 48 行的引用）；而 INI 位于 `.mysql-sandbox/`（已 gitignore）
  且内含写死的绝对路径。
- **后果**：新克隆 / CI / 换机器跑 `--init` 会在「找不到 defaults-file」直接失败 →
  **README 报告的 UDF/os-shell 真机验证不可复现**。本机之所以一直能跑，只因为磁盘上
  遗留了一份来路不明的 INI（2175 字节，含 `secure_file_priv` / `plugin_dir` /
  「不要开 skip-name-resolve」等关键项与实测教训，全都只存在于那份未入库的文件里）。
- **修法**：新增 `render_ini()` + `write_ini()`，从脚本常量派生全部路径；在 `do_init` 与
  `do_start` 里**先落配置再起 mysqld**；`write_ini()` 幂等（内容不变不写）。
  另加 `--print-ini` 只读预览，无需启动任何进程即可校验配置。
- **验证（20 项断言全过，均为纯文本/文件操作，不启动 mysqld）**：
  删除 INI 后 `write_ini()` 能自建且**配置项与在用基线逐条一致**（不会把在用沙箱搞挂）、
  幂等、6 个路径项全部锁在沙箱内、`render_ini()` 与磁盘内容一致。
- **教训**：`gitignore` 一份「运行必需的配置」= 本地能跑、别人跑不了。
  凡 `--defaults-file` / 外部配置文件，**必须由代码生成**或入库，不能两头不占。

### 7e. 沙箱磁盘瘦身（⑤ 部分完成 2026-09-18）
- 已清理崩溃残留 `ibtmp1.DDA9.d`（孤儿临时表空间，MySQL 文档明确的 `ibtmp1.<随机>.d` 形态）：
  **202M → 190M**。只删孤儿，未动活动 `ibtmp1`。
- redo 日志仍占 ~100MB（`ib_logfile0/1` 各 50MB）。**不建议贸然改**：本机 MySQL 为 **8.0.28**，
  8.0.30 之前**不支持运行期改 redo 日志大小** —— 对已初始化 datadir 写 `innodb_log_file_size`
  会让 mysqld 拒绝启动。要瘦身必须重建：`SANDBOX_SMALL_REDO=1 python mysql_sandbox.py --init --force`
  （开关已实现并验证：追加而非替换，`skip-log-bin` 不丢）。默认关闭，避免把在用的沙箱搞挂。

### 9. 本地裸仓备份远端（✅ 2026-09-18 建立，属缓解非根治）
- **背景**：仓库长期无 remote（`gh` 未安装、无全局 git 身份、无 SSH 密钥 → 真远端与 CI 均阻塞），
  而本机 `.git` 有反复损坏史（`refs` 被整个删除、被标 Hidden）。
- **已做**：建裸仓 `D:/projects/sqli-scanner-backup.git`，加为名为 **`backup`** 的 remote
  （**刻意不占用 `origin`**，将来接真远端无冲突），push 全部分支 + tag。
  **验证方式不是「push 说 OK」**：实际 clone 出来核对 —— 131 提交与源一致、master 分支、
  两个 tag 在位、文件可读。
- **仍需你提供**：真远端地址 + 凭据。届时 `git remote set-url origin <url> && git push -u origin master --tags`
  即可，backup 可保留或删除。
- 提醒：本地裸仓能防 `.git` 损坏，**防不了磁盘故障**，不等于异地备份。

### 8. 前端测试环境差异固化
- ~~已修 `vitest.config.ts` 强制 `NODE_ENV=test`（jsdom 下 React production build 导致 246 个假失败）+ 契约测试 `@vitest-environment node`~~（已完成）；**CI 已搭建**（`.github/workflows/ci.yml`，2026-09-13）：lint/typecheck + 前端 vitest + 服务端 1767 用例 + `run-all` 自足 6 套靶场，ubuntu/Node 24。~~**剩余动作：push 后观察首次 CI 实跑**~~（Linux 与 Windows 的路径/换行差异只有真跑才能暴露）
—— **✅ 已完成**：CI 已实跑数十轮（含 ubuntu 双平台 matrix 与 e2e 套件），Linux 侧无平台性失败。
**2026-10-09 复核：本条不再有待办。**

---

### 10. 「脚本写了但没人能发现」的固化（✅ 已完成 2026-10-09，批次 D24）
- **普查结论**：`e2e/**` + `scripts/**` 的 197 个可执行脚本里 **47 个零引用**（口径：token 边界匹配；
  `CHANGELOG.md`/`TODO.md`/`AUDIT-SEC-2026.md` 属追加式历史**不算接线**；代码注释行不算；
  **自引用不算** —— 实测抓到 `scripts/probe-blob-400.mjs` 靠自己的 `'User-Agent'` tag 把自己接上线）。
- **处置**：删 39（30 个一次性根因诊断 + 5 个 payload-registry 迁移前的改码补丁 + 4 个已被单测接管的验证脚本），
  登记 8 个真还在用的本地工具进 `e2e/README.md`「本地手动探针」表（含依赖列）。
  ⚠️ 删 `verify-tamper-breakage.mjs` 前真跑过一次：`通过 4 / 失败 2`（des-ecb 在 OpenSSL 3 下 unsupported）
  ⇒ 它的 `exit(1)` 早就必红，只因没接线，这个红从没被看见。
- **守卫**：`server/tests/orphanScripts.guard.test.js` 四向（覆盖 / 分母不空转 / 取词自证 / 正反对照），
  `git ls-files` 不可用时**显式 skip**。缺陷注入 4/4 杀，其中第 2 条正是本项目反复出现的那类：
  把候选分类改坏后**主判据仍绿**，只有分母守卫会红 —— 分母不是形式主义。
  第 4 条是**真红不是注入**：`git add` 之后在全量套件里红一条，根因是**守卫文件自己贡献的 token
  把自己要抓的样本名接上了线** ⇒ 口径加了一条「守卫自己不当接线源」。
  ⚠️ 症状长得像"加了 git add 就红＝环境问题"，先单独复现再定位才敢定论。
- **留口**：门禁只管 `e2e/**` 与 `scripts/**`，`docs/**` 下的脚本未纳入；
  生产代码侧（`src/` + `server/src/`）同一口径 **0 命中**，所以本批没动生产代码。
- **验证口径**：改完任何 e2e/scripts 脚本后 `cd server && npm test` 里那条守卫必须绿；
  新增本地工具只有两条路 —— 进执行入口（ci.yml + ci-local.mjs 两处，见 `ciWiring.guard.test.js`），
  或写进 `e2e/README.md` 的表。名字埋在战报里不算登记。

### 11. lint 的上限与作用域（✅ 已完成 2026-10-09，批次 D25）
- **上限**：从「手挑 12 条」改为 **eslint:recommended 全集**，7 条例外逐条带实测数字与理由
  （98 处 `no-useless-assignment` / 86 处 U+3000 / 11 处控制字节 / 4 处"就是要匹配两个空格" /
  1 处"case 里只有取证注释" / 13 处字符类冗余转义 / 9 处空 catch）。
  换来约 45 条规则，其中 `no-dupe-else-if` 正是 D21 `--random-agent` 那类缺陷的形状。
- **作用域**：实测 `eslint .` 处理 1128 个文件而仓库只有 1094 个 —— 多管 35 个本机排障现场、
  静默吞掉 1 个入库 `.d.ts`。现由 `server/tests/lintScope.guard.test.js` 三向钉住
  （入库文件不许被吞 / 豁免理由不许变僵尸 / 本机现场必须继续排除）。
- **抓到的真缺陷**：3 个 tamper 插件把 Python 的 `\Z`（串尾）当 JS 断言 ⇒ 句尾关键词永不变形，
  且既有 doctest 一条都抓不到（样本全都不以关键词收尾）。
- **How to apply（今后动 lint 配置时）**：加例外必须给「实测 N 处 + 为什么在这里只产噪音」，
  不许只写"太严"；开任何一条新规则前先跑 `npx eslint -c <临时配置> .` 量一遍再决定；
  改配置后手动跑一次 `npx eslint . --format json` 与 `git ls-files` 对账（守卫只做静态比对）。
- **仍未清**：98 处 `no-useless-assignment`、86 处全角空格 —— 目前没有「改了能修什么缺陷」的例子，
  不为清零而清零。

### 12. 前端测试纳入类型检查（✅ 已完成 2026-10-09，批次 D26）+ **下一项：摘掉测试里的主动关闭**
- **本批**：`tsconfig.json` 的 `exclude: ["src/tests"]` 让 64 个前端测试文件**从没被任何静态检查看过**
  （vitest 用 esbuild 转译，类型错了照样绿）。新增 `tsconfig.tests.json` + `npm run typecheck:tests`
  并收进 `typecheck` 组合脚本（CI / ci-local / check:all 一处改完全链生效），
  打开即暴 **45 处**漂移：12 处 `expect(x).toBe(v,'说明')` 的说明被 vitest 静默丢弃、
  ScanWizard 夹具缺 `onPause/onResume` 又多传两个已不存在的 prop、
  ProgressView 用引擎不会发的事件类型 `'detect'` 与 `points:[{},{},{}]` 喂组件 … 已全修（45→0）。
- **下一项（D27 头一项）**：测试里现存 **37 处 `as never` / 42 处 `as any` / 37 处 `as unknown as` /
  5 处 `@ts-expect-error`** —— 每一处都是主动把刚建起来的检查关掉。逐处问"这层 cast 掩盖了什么"再摘，
  **不要为清零而清零**。已拿到的线索：`buildStartConfig(config?: Partial<ScanConfig> | null)`
  能接受 `ScanConfig`，调用点却写 `DEFAULT_CONFIG as never` ⇒ 多余 cast。
- **How to apply**：改任何 tsconfig 的 include/exclude 后跑
  `node scripts/../server/tests/typecheckScope.guard.test.js` 那条守卫（`cd server && npm test` 会带上），
  它钉的是「每个入库前端文件至少被一份根级 tsconfig 覆盖」+「typecheck 组合脚本与 CI/ci-local 两侧都串上」。

### 13. 「进了检查范围」≠「真在被检查」：cast 棘轮（✅ 已完成 2026-10-09，批次 D27）
- **本批**：D26 打开 `src/tests` 类型检查后，测试里仍有 **117 行** `as never` / `as any` /
  `as unknown as` 在原地关掉检查。摘掉打在**被测函数入参**上的那一批（3 个文件、−26 行 → 91 行），
  故意喂非法值的那几处换成**自反的 `@ts-expect-error`**（那行若没错了，指令自己报错）。
- **棘轮**：`server/tests/castBudget.guard.test.js` 按行计，`src/tests` ≤ 91、`src` 生产码 ≤ 11，
  只减不增；含自证与分母（判据扫不到 cast 必须红）。注入复验 2/2。
- **基线必须由判据自己产出**：先用 grep 量到 102 当基线，注入一条 cast 却不红 ——
  grep 把"注释里讨论 as never"的行也算进去了，判据剥注释后是 91。
  ⇒ 把基线临时设 0、从失败消息里读数，别用旁路探针。
- **下一项（若继续）**：剩余 91 行里 **`as any` 占 64 行**；但按 `mock`/`vi.fn`/`spyOn`/`stub`
  的启发式筛，只有 **20 行**真是 mock 管线（`(apiClient.get as any).mockResolvedValue(…)` 那种），
  另外 44 行是什么必须先分类再决定摘不摘——不要笼统说成"mock 写法，动不得"。
  （⚠️ 本条数字为剥注释后现测：早前用 `grep -cF "as any"` 量到的 69 含注释行，已作废。）
  生产码那 11 行本批未动，只钉住不许增长。
- **How to apply**：新增测试里要写 `as never`/`as any` 之前，先问"这层关闭掩盖了什么"；
  入参本来就合法就直接摘；非法值用 `@ts-expect-error`（注意它只管**紧挨的下一行**，
  且多余属性检查只作用于字面量直接进形参那种写法）。

### 14. 桌面导出/导入的授权范围 —— ✅ **已决策并修完（D49，决策 = (a) `$DOWNLOAD/**`）**
- **已修（D28）**：`@tauri-apps/plugin-dialog` / `plugin-fs` 从没进过 `package.json`，
  而"变量形式动态导入 + `as any`"把 Vite、TS、依赖表三层防护同时废掉 ⇒ 桌面「导出报告」
  「导入请求文件」两条功能**发货即坏**（旧产物里能原样 grep 到裸 `import("@tauri-apps/plugin-dialog")`）。
  现已入依赖、改回字面量导入、摘掉 3 处 `as any`，重新构建后 IPC 名被真正打进 chunk。
- ✅ **已决策 + 已修（D49）**：选 **(a)** —— `src-tauri/capabilities/default.json` 给
  `fs:allow-write-text-file` / `fs:allow-read-text-file` 各登记 `allow: [{ "path": "$DOWNLOAD/**" }]`。
  四个不确定点都是读本机 `~/.cargo/registry` 里的**真源码**定的，不是靠文档记忆：
  - `tauri-2.11.5/src/scope/fs.rs:419` `is_allowed()` = `allowed_patterns.any(matches)` ⇒
    **空 allow 列表恒 false** ⇒ 只加裸标识 `"fs:allow-…"` 等于**什么都没放开**，必须写**对象形态**；
  - `tauri-utils-2.9.3/src/acl/resolved.rs:313` `commands.allow.extend(...)` 无条件执行 ⇒
    对象形态**既授命令又加 scope**，不必再重复一遍裸标识；
  - `fs.rs:471` 对**不存在**的路径不 canonicalize（原样返回）⇒ 导出**新文件**照样过匹配；
  - `tauri-plugin-fs-2.5.2/src/commands.rs:1122-1136` 无 options 时默认 `create: true` ⇒ **不用**额外授 `fs:allow-create`。
- ✅ **守卫升级（同批）**：`server/tests/tauriPluginWiring.guard.test.js` 第 ④ 条从"标识在不在"
  扩成"**标识 + 范围**"三查，并新增 `EXPECTED_FS_SCOPE = '$DOWNLOAD/**'` —— 范围本身就是决策，
  谁把它换成 `$HOME/**` 会红着要求回来改常量并同步 TODO/CHANGELOG。`KNOWN_UNGRANTED` 已**清空**（豁免销账）。
  缺陷注入四发全中：退回 D28 / **只加裸标识不给 allow**（旧判据 `caps.has(perm)` 恰好看不出这个，会绿）/ 豁免不删 / 偷改范围 ⇒ 逐个红；还原后 5/5 绿。
- ⚠️ **残留限制（范围决策的代价，未修）**：`readTextFile` 同样只放开 `$DOWNLOAD/**` ⇒ 导入请求文件
  **只能从下载目录选**，用户在桌面/项目目录里选 `.req` 仍会被 scope 拒。要覆盖任意位置 ⇒ 升级到 (b) `$HOME/**`
  （属范围变更，按守卫要求得连 `EXPECTED_FS_SCOPE` 一起改）。另外越界时是裸抛 `forbidden path: …`，UI 无专门提示语（未做友好化）。
- ⚠️ **真壳验证仍欠**：`npm run tauri dev` 点一次导出、一次导入 —— 本机无 Tauri 桌面构建/运行环境
  （且"本机不起常驻/后台进程"是硬约束）⇒ 目前只有**源码级 + 守卫级**证据，**没有真机往返证据**，不许冒充已验。

### 15. 真机靶场跑出来的三笔欠账（⚠️ 2026-10-09 D29 开，均需决策或定位）
背景：本轮把 run-all 能跑的 27 套真靶场跑满（25 绿 / 2 确定性红），下列三笔是跑出来的账。

1. **pentest-lab `waf403` 的 `must:['boolean']` 确定性拿不到** —— ✅ **已修（2026-10-11 D38）**。
   已用单变量实验排除 D24–D28：把 D25 改过的 3 个 tamper 插件回退到改前 ⇒ 仍然红。
   机理已定位到"链选对了放行、没验语义"：`/waf` 服务端不做二次解码，而引擎给该点选的
   `chardoubleencode` 过 WAF 后落到 MySQL 是碎片 ⇒ error 有信号、boolean 物理不可达。
   **禁止**为了变绿把 `must` 改掉。复现：`node e2e/run-all.mjs --only pentest-lab`（走隔离沙箱）。

   —— ✅ **机理已定位到具体工位（2026-10-10 D31，用生产一致输入实测）**，两条此前被怀疑的
   路径**已排除**：
   · ❌ 保底逻辑（D20「替换末条」顶掉了有用的链）：实测兜底链 `chardoubleencode` 因 D19 补的
     `TAMPER_COVERS` 关键词全覆盖 ⇒ hit 最高 ⇒ **稳居排序后池子第 0** ⇒ 保底分支的
     前置判断（"兜底不在名单内"）**从不成立** ⇒ 替换/追加两种实现在该场景下返回逐字相同的名单。
   · ✅ 真根因：正因为它排第 0，它就是**第一条被验证、也第一条放行**的链 ⇒ 被选中重跑 ⇒
     双编码落库是碎片 ⇒ 只有 error、没有 boolean。判据应是「**过了还能不能用**」，不是「能不能过」。
   · ✅ 真正能用的是 `symboliclogical`（AND→&& / OR→||，语义等价；显式指定实测 842ms 拿到
     boolean），但它是静态链**第 3** 位，而 `slots = maxChains - generatedSlots = 2`
     ⇒ **根本进不了验证名单**（与保底逻辑无关）。

   **要定的事（三选一，都要真机验证）**：
   | 方案 | 做法 | 代价 / 风险 |
   |---|---|---|
   | A. 动 COVERS 口径 | `chardoubleencode` 去掉"关键词全覆盖"（整串编码是传输层伪装，不是消除）⇒ 它不再排第 0，靠 D20 显式保底保名额 | ⚠️ 这正是 D19 修 acceptance `pentest-lab` 11/11 的支点，可能回归 |
   | B. 增大 slots | `MAX_CHAINS` 3→4，让第 3 条静态链进得来 | 违反预算纪律（每目标多 1 次探针请求） |
   | C. 语义等价复核 | 验链放行后再验一次"真/假两侧同形且结果不同" | 新机制 + 额外请求，但收益覆盖所有 WAF 场景 |

   ⚠️ 方向性结论：**任何"让兜底链排得更前"的改动都在加剧这个缺口**，别再往那个方向使劲。

   ✅ **解法（D38，已落地并真机验证）**：判据从「能不能过 WAF」改成「**过了还能不能用**」，
   三处配合且**零额外请求**（不动 `MAX_CHAINS` 预算，故 B 的代价没有发生）：
   | 改动 | 位置 |
   |---|---|
   | 关键词模式识别：被拦 token 里关键字占多数 ⇒ `keyword-blacklist`（拿不准返回 null 不加权） | `blockProfile.blockedPatternOf` |
   | 该模式下 hit **只数关键字**（否则"顺带覆盖 comment 的链"靠杂项高分 ⇒ 对症链同不了分） | `rankChainsByProfile` |
   | 整串编码链（`eliminatesAll`）的关键字覆盖**不计分**（语义取决于服务端是否二次解码） | 同上 |
   | 同分时**对症优先**：`symboliclogical` 在语义索引里标 `applicablePattern: 'keyword-blacklist'` | `bypass/semantics.js` |
   ⇒ 排序后 `symboliclogical` 第 1、`chardoubleencode` 退第 2（**保底没丢**，仍在前 2 的验证名额内）；
   `pentest-lab` **12/12 PASS**，waf403 `检出=[boolean]` 577ms，CRS 保真 99.6% 未动，WAF 单测 52/52。
   **缺陷注入 4/4 杀**（三处判据 + 语义标记各打一次）。
   ⚠️ 一条既有断言按证据改了形态：`waf.dbmsAwareChains.test.js` 的 D19 用例原要求"编码兜底链
   必须**排链首**"—— 链首 = 第一条被验证并放行 = 被选中重跑（正是本缺陷），真正要保证的是
   "在验证名额内、前面全拦时轮得到它"（由 D20 显式保底保证）⇒ 断言改为"必须在前 2 条内"。

   🧪 **A 的变体已实测（2026-10-11 凌晨，改完即回滚，未提交）**：不动 `TAMPER_COVERS` 声明
   （避免触发 D20 的 COVERS 口径守卫），只在 `rankChainsByProfile` 里对**含 `eliminatesAll`
   插件的链**把 `and/or/union/select/sleep/comment/hash` 这几类 token **不计入 hit**。
   - 排序层**确实生效**：离线同输入复现 ⇒ `chardoubleencode` 从第 0 掉到末位，
     `symboliclogical` 升到……**第 3 位**（前两位是 `unionvaluesrow+dash2hash[+hexliterals]`，
     它们 covers 含 union/select ⇒ 同样 hit=2，靠稳定排序的原序占先）。
   - 但 `slots = 2` ⇒ symboliclogical **依然进不了验证名单**；端到端 `pentest-lab` 仍是
     `FAIL(miss=boolean)`，验证名单实测为
     `[unionvaluesrow+dash2hash → chardoubleencode（D20 替换末条）→ bypass:modsecurityversionedkeywords]`。
   ⇒ **结论：A 单独修不好 waf403。** 它只能消除"编码链靠伪装覆盖压过语义等价链"这一层，
     第二层（slots=2 与"真机打穿链占前两位"）必须靠 B 或 C 一起解。别再单独试 A。
   ⚠️ 另一条已验证**无效**的路（勿重复）：把兜底改成"追加在末尾" —— `verifyTamperChains`
     第 194 行还有一道 `ranked.slice(0, MAX_CHAINS)`，第 4 条会被**静默切掉** ⇒ 兜底比替换式更糟。
2. **api-range-lab 两条 `[ai]` 用例确定性 404 / code 2001「扫描任务不存在」** —— ✅ **已修（2026-10-09 D30）**。
   根因**不是**用例写法，是 TTL：`ctx.state.numScan` 背后是 ScanManager 的**内存上下文**，
   扫描终态后进入 `retiredAt`、**默认 30s 回收**，而 AI 路由查的正是这张表
   （`sm.scans.get(id)` 拿不到就 404 / code 2001）。全序跑到 ai 组时早已过 30s
   ⇒ 无条件复用 = 赌机器快慢（只跑 `--groups=ai` 6/6 通过，全序必红）。
   修法：给缓存加**年龄闸**（`NUM_SCAN_MAX_AGE_MS = 15000`，默认 TTL 的一半），过期就重新扫。
   全序 **49/49 PASS**。
   **缺陷注入 3/3 杀**：把闸改成无条件复用 ⇒ 2 条 `[ai]` 404 + 1 条 `[exploit] POST /exploit/sql`
   （吃同一个缓存）—— 也就是说这口闸同时保住了 exploit 组，D29 只记了 2 条红是记少了。
   ⚠️ 留下的尾巴：`ScanManager` 的回收 TTL 是**产品行为**（不是测试缺陷）；用例侧加了年龄闸
   只是让判据不再赌运气。若以后 AI 报告需要对**已完成较久**的扫描也能出，那是产品侧要改的
   （例如落盘台账可回读），别在用例里加长 TTL 去绕。
3. **这两套都不在 CI 里** —— ✅ **已接（2026-10-11 D39）**：`ci.yml` 的 `acceptance` job 新增两步
   （`node e2e/pentest-lab/verify.mjs` 与 `node e2e/api-range-lab/run.mjs`，各配 `MYSQL_*` env 直连
   该 job 已起的 docker MySQL 3306）。不需要 Python 沙箱（沙箱只解决"本机没 mysqld"）；
   `init-db` 建的 `users`/`products` 正好覆盖两套，api-range-lab 缺表时还会自己再跑一次 init-db。
   本机验证：两套的"env 直连"路径已跑通（沙箱注入的就是同一组变量）⇒ pentest-lab 12/12、
   api-range-lab 49/49；`refs:check` 174 处全入库、读 ci.yml 的 5 个守卫 27/27、YAML 解析通过。
   **待确认**：CI 侧**首跑**（Linux + 容器 mysqld 与本机组合不同，本机无 docker 无法先验）；
   判据是退出码，环境出问题会显式 FAIL 而不是静默 SKIP。
   `scripts/ci-local.mjs` 未同步（它只整步跑 `npm run acceptance`，本机这两套走
   `node e2e/run-all.mjs --only=...`，覆盖面不缺）。
   ⚠️ 若并发会话随后推送（基于不含本提交的树）⇒ 这两步会被覆盖，按 CHANGELOG D39 段重放。
   （原条目：）`ci.yml` 对 `pentest-lab` / `api-range-lab` 零引用，
   `e2e-self-contained` 只收敛 `deps: []` 的 6 套，而它们依赖 MySQL 沙箱（CI 无 mysqld）。
   ⇒ 上面两笔红从第一次跑到现在没人看见。**顺序必须是：先定位/修，再接进 CI**
   （直接接进去只会得到一个天天红、然后被人加 `continue-on-error` 关掉的 job —— 那是 K 条的老路）。
4. **PG 那 3 套的解锁** —— ✅ **已修（2026-10-09 D30）**：`run-with-sandbox.py --with-pg`
   （同进程内两套引擎"起→用→停"）+ `run-all` 的 `pg` 探测改成"能自起就不算缺依赖"。
   三套**首次真跑通**：`pg-osshell` 17.6s、`oob-real-lab` 36.3s、`concurrent-isolation` 25.7s。
   配套修掉三个静默缺陷（详见 CHANGELOG D30 段）：探针连不存在的业务库 `sqli_lab`、
   `start_pg` 超时仍返回半死进程、`run-all` 的 `spawnSync` 在本机撞 EBUSY 把沙箱类全误标 SKIP。
   ⚠️ 顺带把 `e2e/run-with-pg.py` **从 `.gitignore` 里放出来并入库**（它 09-18 被故意排除）：
   不入库则上面两条路径在任何 clone 上都是坏的；`refs:check` 天然守着这条。
   **剩下的账**：
   ① 这三套不在 CI 里 —— ✅ **已接（2026-10-12 D50）**：`.github/workflows/ci.yml` 的 acceptance job
      起 runner 自带 PostgreSQL 16.15（`sudo systemctl start postgresql.service`，**不用 docker** ——
      OOB 链路是 PG 服务进程执行 `COPY (SELECT '') TO PROGRAM 'curl …'`，curl 必须在 PG 那一侧，
      宿主 PG 天然满足、容器镜像不保证装了 curl），三套以 `run: node <entry>` + `PG_*` env 直连。
      ⚠️ **接之前先修了两个假绿源**（否则接进去只会买到恒绿）：
        · `oob-real-lab/verify.mjs` 结尾是**无条件 `process.exit(0)`** —— OOB 没命中、对照组误报
          都只打一行"需排查"，退出码照样 0 ⇒ 任何接它的门禁都是恒绿。现改为 `exit(pass ? 0 : 1)`；
        · `pg-osshell.e2e.mjs` 把 PG 连接**写死** 127.0.0.1:5432/postgres/postgres（不读 `PG_*`），
          且 PG 连不上/非超管时 `exit(0)` 静默 SKIP。现统一从 `lab-app.mjs` 的 `PG_CONF` 取，
          并加 `PG_REQUIRE=1` 开关（口径同 `RECALL_REQUIRE_MYSQL`：默认 SKIP 不是代码缺陷，
          但"已经专门起了 PG 的门禁里跳过"= 降级 = 必须红）。
      **本机实测（不起任何数据库）**：默认 ⇒ `[SKIP]` + 退出码 0；`PG_REQUIRE=1` ⇒ `[FAIL]` + 退出码 1；
      `PGPORT=59999` ⇒ 报错端口随之变成 59999（证明真读了 env，不再写死）。
      **守卫（新增 ③④ 于 `server/tests/ciWiring.guard.test.js`）**：③ 三套必须在 ci.yml 接线；
      ④ 三套最后一个 `process.exit` 不得是字面量 0、不得写死 PG 端口/口令、SKIP 必须受 `PG_REQUIRE`
      控制。缺陷注入 **5 发全中**（退回无条件 exit(0) / 退回硬编码 / 删接线 / 删开关 / 开关不分支）。
      ⚠️ 其中「删开关」一发**第一版判据没红**：用 `includes('PG_REQUIRE')` 查，删掉代码后注释里
      还写着 `PG_REQUIRE=1` ⇒ 绿着放行（本仓第三次栽在"判据文本源没排注释"）。已改成查
      `process.env.PG_REQUIRE` + `if (PG_REQUIRE) {` 两个**代码形态**。
      ⚠️ **待确认**：CI 首跑（本机无 PG/docker 无法先验）。若 runner 的 PG 起不来，三套会**红**
      （不是悄悄 SKIP）—— 这正是本批的目的：让"没跑过"这件事看得见。
   ② `ensure_database` / `pg_ready` 这一层**没有单测**（纯 Python + 真 PG，目前只有端到端证据） —— **未做**，
   若下次再出现"静默半起"，仍要靠人读日志归因。
5. **⛔ 已证伪的方向：扩注入点形态到 `LIMIT` 位**（2026-10-10 复核，别再当待办推）。
   曾有提议把注入点形态扩到 `LIMIT ${raw}` / `HAVING` / `GROUP BY`，前置条件是先验证
   `PROCEDURE ANALYSE` 在 MySQL 8 上可用 —— **答案已存在，且是否定的**：
   `e2e/pentest-lab/probe-limit-expr.mjs` 实测 14 种表达式（`2-0`、`1=1`、`CASE WHEN…END`、
   `(2)`、`(SELECT 2)`、`(SELECT SLEEP(1))`、`0x2`、`1e1`、`2 PROCEDURE ANALYSE(1)`、`'2'` …）
   **全部语法错** ⇒ MySQL 的 `LIMIT` 参数**只接受十进制整数字面量**（连括号包裹都不行）
   ⇒ 无法塞进"求真假的表达式"，boolean/time 判据无从成立，UNION 也被语法禁掉。
   结论写在 `e2e/pentest-lab/verify.mjs:37-46`：这是 **SQL 语法决定的客观边界，不是引擎缺陷**。
   ⇒ 想提打穿链数，方向只剩 `HAVING` / `GROUP BY` 位（未验证）或造新的语义保持变换（研究型）。

## 环境清理备忘（一次性）

- [x] NRPT 规则 `.ooblab.test` / `.oob-lab.local` 已提权移除（2026-09-11 完成，`Get-DnsClientNrptRule` 确认清零）
- [x] MySQL 3307 实验实例（secure-file-priv 放行模式）已回收
- [ ] MySQL 3306 常规实例现为后台进程（bash_id 3eb9c610，runtime 存活）；按 mysql-start.bat 语义属本机常驻，无需处理，但注意下次开机需手动拉起
- [x] `D:/mysql/data-backup-20260912`（187MB）**已删除**（2026-09-14，数据未损坏已实证，雪绒确认无回滚需求）
- [ ] 实验用 pg 驱动 --no-save 安装已核验未污染 package.json，无需处理

## 诚实边界（README 已标注，勿夸大）

- 真实 ModSecurity/Coraza/商业云 WAF 未实测
- SQL Server `xp_dirtree` / Oracle `UTL_HTTP` OOB 模板未真机验证
- ⛔ 等级数据库（TiDB/DM8/ClickHouse/DB2/Sybase/Firebird/Informix/Access/MonetDB 共 **9 种**）仅有模板适配，结论视为待复核线索
  —— **SQL Server 与 Oracle 已于 2026-09-14/15 升级 verified，2026-09-22 补齐产物与版本凭证**，
  不再属于本行（见 `e2e/mssql-lab/results/VERIFICATION-2026-09-22.md`：4/4 PASS）。
- fileWrite / UDF / os-shell **均已跑通真机闭环**（fileWrite 见 `npm run acceptance` 的
  「fileWrite 真闭环」套件；MSSQL os-shell 见 `e2e/mssql-lab/results/last-run-osshell.log`
  —— xp_cmdshell auto-enable 真实覆盖、回显 marker 命中；UDF 见 `e2e/udf-lab`）。
  仅**注册表**侧仍为 mock 单测。

---

## 已完成（2026-09-13 审计批次，留档防回归）

| 项 | 内容 | 验证 |
|---|---|---|
| NTLM 死文件修复 | 语法断裂 + 缺 import + DES key 截断三重缺陷；MD4 注释向量错误记忆值修正（权威对拍 6/6） | 12 项单测，legacy provider 下 12/12 |
| 前端测试假失败 | `vitest.config.ts` 强制 `NODE_ENV=test`（246 假失败恢复） | 40 文件 263/263 |
| qa_theme 错误断言 | `0f172a`（light 前景色）→ `getComputedStyle(body)` 断言 `rgb(10,14,22)` | 前端全量绿 |
| 契约测试挂起 | `@vitest-environment node`（jsdom 覆盖 node:url 导出） | 9/9 |
| eslint 清零 | scanRunner 20+ 死 import、detect.js `schedulerRef` 未定义真 bug | eslint exit 0 |
| 文档数字对齐 | README 徽章/正文 → 263/1767；docs 评估 1719 → 1753 复测口径 | 双端全量：前端 263/263、服务端 1764 pass/0 fail/3 skip |

> 更早批次成果（DNS OOB 真机验证、强动态页/定库加固、二阶跨角色、sqli-labs 23/23、L46 词边界修复等）见 README 各「实测口径」段与 `e2e/*/results/`。
