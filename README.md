# sqli-scanner

[![Tests](https://img.shields.io/badge/tests-4995%20passing-brightgreen)](#测试)[![CI](https://github.com/fengxingxuerong/sqli-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/fengxingxuerong/sqli-scanner/actions/workflows/ci.yml)
[![Dependencies](https://img.shields.io/badge/prod%20deps-0%20known%20vulns-brightgreen)](SECURITY.md)

> CI 徽章为真实状态（红绿以 GitHub Actions 实跑为准）。发布判定仍以 `CHANGELOG.md`
> 与本地/远端门禁结果为准。

**简体中文** | [English](README.en.md)

一键式 SQL 注入检测工具 —— Web 面板 / 桌面壳 / CLI 三端，**扫完即出可进 CI 的全套交付件**（SARIF 2.1.0 + CVSS/CWE + 授权声明清单 + 退出码 `0/1/2`）。无需记忆命令行参数，打开浏览器即可使用。

## 下载即用

| 形态 | 获取 | 说明 |
|---|---|---|
| **Windows 安装包** | [Releases](https://github.com/fengxingxuerong/sqli-scanner/releases/latest) → `*_x64-setup.exe` | NSIS 安装，内置检测引擎，双击即用，无需 Node / Docker |
| **Windows 免安装** | [Releases](https://github.com/fengxingxuerong/sqli-scanner/releases/latest) → `sqli-v*-portable-win32-x64.zip` | 解压即跑；附 `manifest.json`（逐文件 sha256） |
| **Docker** | `SCAN_API_TOKEN=$(openssl rand -hex 32) docker compose up -d` → <http://localhost:4567> | 前后端同端口；必须提供 API Token（compose 用 `${SCAN_API_TOKEN:?...}` 强制） |
| **CLI（源码）** | `npm install && (cd server && npm install) && npm run scan -- -u <url>` | 引擎依赖在独立 `server` 包中，两次安装缺一不可；见下方「快速开始」 |

> 每个 Release 同时挂 `SHA256SUMS.txt` 与 CycloneDX SBOM（前端 / 引擎各一份），下载后可 `sha256sum -c` 核对。
> 桌面版当前只提供 Windows 构建；macOS / Linux 请用 Docker 或源码方式。

## 界面预览

<p>
  <img src="docs/images/home.png" width="800" alt="首页：三步上手与风险概览"><br>
  <em>首页 —— 三步上手引导与总扫描 / 漏洞 / 高危 / 目标四项概览</em>
</p>
<p>
  <img src="docs/images/scan.png" width="800" alt="扫描页：目标输入、授权边界与 CI 退出码口径"><br>
  <em>扫描页 —— 目标 URL 与三档强度；右侧固定展示授权边界（同源限定 / 重定向逐跳校验 / SSRF 严格模式）与 CI 退出码口径</em>
</p>
<p>
  <img src="docs/images/scan-progress.png" width="800" alt="扫描进行中：实时进度与阶段耗时"><br>
  <em>扫描进行中 —— 实时进度、阶段耗时与事件流，可随时暂停 / 停止</em>
</p>
<details>
<summary>更多截图</summary>

<p>
  <img src="docs/images/history.png" width="800" alt="扫描历史：每次扫描的风险结论与漏洞数"><br>
  <em>扫描历史 —— 每次扫描的风险结论与漏洞数，点击进入报告详情</em>
</p>
<p>
  <img src="docs/images/consent.png" width="560" alt="首次使用的授权确认弹窗"><br>
  <em>首次使用 —— 授权确认：仅限已授权环境使用，勾选确认后才能进入</em>
</p>

</details>

## 快速开始

```bash
# 安装依赖
npm install
cd server && npm install && cd ..

# 启动后端（终端 1）
npm run server

# 启动前端（终端 2，新开终端）
npm run dev

# 浏览器打开
http://localhost:5173
```

### Docker 一键部署

```bash
# 先生成并导出 API Token（未设置时 compose 会直接拒绝启动，避免无鉴权扫描代理）
export SCAN_API_TOKEN="$(openssl rand -hex 32)"   # PowerShell: $env:SCAN_API_TOKEN = (openssl rand -hex 32)
docker compose up -d
# 浏览器打开 http://localhost:4567（前后端同端口，Express 直接托管前端静态文件）
# 后端 API http://localhost:4567
```

### 一键扫描（CLI，扫完自动出全套报告）

无需先启动服务，一条命令完成「目标校验 → 扫描 → 全套报告落盘 → 机器可读清单」：

```bash
node scripts/one-click-scan.mjs -u "http://target/page?id=1"
# 等价：npm run scan -- -u "http://target/page?id=1"
```

产出到 `reports/<主机名>-<时间戳>/`：

| 文件 | 用途 |
|---|---|
| `report.html` | 人读交付物（执行摘要 / 漏洞清单 / PoC / 修复建议 / WAF 交战记录） |
| `report.json` | 机器可读完整报告（含逐条 PoC 证据链） |
| `report.md` | Markdown 交付物（可直接贴进工单 / 知识库） |
| `report.sarif` | SARIF 2.1.0，对接 GitHub Security / DefectDojo（`--formats` 显式指定时产出） |
| `report.csv` | 漏洞表 + 拖库数据，Excel 可开（`--formats` 显式指定时产出） |
| `manifest.json` | 本次扫描结构化清单（元信息 + 漏洞索引 + 文件清单 + 授权声明） |

常用选项（其余与 `server/bin/cli.js` 完全一致）：

```bash
-F, --formats html,json,markdown,sarif,csv   # 输出格式（默认 html,json,markdown）
-o, --out <dir>                              # 输出目录
    --fix-prompt [dir]                       # 生成「给编码代理的修复提示词」（改哪/怎么改/改完怎么验；不自动改代码）
    --repro-check [dir]                      # 复现检查：PoC 重放 2 次判「已复现/单次命中」，产出 repro-*.sh + expect.json
    --scope <域名/CIDR,...>                  # 授权范围（缺省按目标同源执行）
    --level 1-5 --risk 1-3 --technique union,error,... --tamper <链>
    --timeout <ms> --quiet --no-ledger
```

退出码可直接用于 CI 门禁：`0` 完成且结论可信、无高危 / `2` 发现 Critical 或 High / `1` 执行失败**或结论不可信、报告未完成**（目标不可达、被 WAF/SSRF 守卫全拦、会话失效、被 `--timeout` 截断 —— 「未检出」≠「无漏洞」；确要按风险等级判码可加 `--allow-inconclusive`，仅放行「结论不可信」，**不放行执行失败或超时未完成**，Critical/High 仍为 2）。DNS/SSRF 预检失败会立即退出 1；总超时会停止扫描且不落结果报告。完整 CI 接法（官方 composite action `action.yml`、GitHub Actions 示例 + SARIF 上传 + DefectDojo）见 [`docs/CI-集成.md`](docs/CI-集成.md)。

> CLI 默认可扫本机/内网靶场：`node scripts/one-click-scan.mjs -u http://127.0.0.1:8130/...`；设 `SSRF_STRICT=1` 改为默认拒绝。MCP 默认严格，授权内网目标需显式 `SSRF_ALLOW_PRIVATE=1` 或 CIDR 放行。

**本地实测（2026-09-17，`e2e/real-world-lab`，PGlite 真实 PostgreSQL）**：

```bash
$ node scripts/one-click-scan.mjs -u "http://127.0.0.1:8130/items?cat=1"
  风险等级  : High    数据库: PostgreSQL        注入点: 1 个    漏洞: 3 条
    [高危] SQL 注入（联合查询注入） · CWE-89   受影响参数: cat · URL 查询参数（GET query）
    [高危] SQL 注入（报错注入） · CWE-89       受影响参数: cat · URL 查询参数（GET query）
    [中危] SQL 注入（布尔盲注） · CWE-89       受影响参数: cat · URL 查询参数（GET query）
  产出文件: report.html report.json report.md report.sarif report.csv manifest.json
$ echo $?   # 2（发现 High，CI 门禁生效）
2
```

### 扫描目标范围

| 维度 | 口径 |
|---|---|
| **默认范围** | 目标 URL **同源**（scheme + host + port）；`config.scope` 未配置时按此执行并在报告中如实标注 |
| **显式范围** | `--scope <域名/CIDR/URL 前缀,...>`；越界目标在**发起任何请求前**被拒（`core/scopeGuard.js`） |
| **重定向** | 每一跳都重新校验授权范围，目标 302 到未授权主机时后续请求立即停止（防「统一登录/CDN 回源」逃逸） |
| **SSRF 防护** | 云元数据/链路本地等基础层无条件拒绝；CLI 默认允许回环/私网（`SSRF_STRICT=1` 收紧），MCP 默认拒绝回环/私网；显式放行用 `SSRF_ALLOW_PRIVATE=1` 或 `SSRF_ALLOW_CIDRS=<CIDR>` |
| **二阶触发页** | 与主目标同受 scope 约束（存储点在圈内不代表回显页在圈内） |
| **注入点范围** | 默认 query + body（含 JSON 嵌套）；`--test-headers` / `--test-path` 显式开启后追加请求头与 path 段（[D154] path 面：末段必测、含数字的中间段也测、`.json` 等数据后缀段保留后缀只换前缀、纯路由段与静态资源跳过，每目标最多 6 点——旧口径「只测末段 + 含点即静态」在 `e2e/detect-surface-lab` 上实测漏检多段路径中间 id 与 `.json` 后缀段，修复后 10/10 用例通过、安全对照 0 误报）；`--test-param-names` 追加「参数名本身」注入点（后端把键名/元素名当列名/排序名拼 SQL 时，值被参数化 ⇒ 只有改名能打；覆盖 query、[D103] JSON body 键名、[D105] XML body 元素名、[D106] ORDER BY 固定后缀位置、**[D166] multipart 表单字段名**——XML 受 NameChar 约束走算术位移探针（仅数值语境列可判），ORDER BY 位置与 multipart 字段名走序数差分探针（`{名}, 1` vs `{名}, 9999`），字段改名时内容原样保留） |

### 支持的注入与漏洞类型

引擎内置 9 条技术通道，每条在报告中映射为规范化的**漏洞类型 + CWE + OWASP 分类**
（单一取数源 `server/src/services/vulnTaxonomy.js`）：

| technique | 漏洞类型 | CWE | 说明 |
|---|---|---|---|
| `union` | SQL 注入（联合查询注入） | CWE-89 | UNION SELECT 拼进回显位，可直接读表 |
| `error` | SQL 注入（报错注入） | CWE-89 | 借报错回显带出数据 + 数据库指纹 |
| `boolean` | SQL 注入（布尔盲注） | CWE-89 | 靠真假条件的内容差异逐位推断 |
| `time` | SQL 注入（时间盲注） | CWE-89 | 条件化延迟逐位推断，无内容差异亦可 |
| `stacked` | SQL 注入（堆叠查询） | CWE-89 | 多语句执行，可写库/调过程 |
| `oob` | SQL 注入（带外通道） | CWE-89 | 数据库进程主动 DNS/HTTP 回连带数据 |
| `second_order` | SQL 注入（二阶注入） | CWE-89 | 写入点与触发点分离（支持跨角色双身份） |
| `inline` | SQL 注入（内联查询注入） | CWE-89 | 派生表/子查询等内联上下文注入 |
| `nosql` | NoSQL 注入 | CWE-943 | 用户输入并入查询对象（`$where` / 操作符） |

OWASP 分类统一为 `A03:2021-Injection`。**未收录的通道不会被静默归类**——走词表兜底类型并在报告中标注「待人工复核」。

### 报告输出格式

所有格式由 `services/ReportGenerator.js` 渲染，**同源取数**（`reportDelivery.js` + `vulnTaxonomy.js`），
不存在「HTML 有、Markdown 没有」的字段漂移。每条漏洞条目必含交付五要素：

| 要素 | 字段 | 出现位置 |
|---|---|---|
| 漏洞类型 | `vulnType.nameZh/nameEn/cwe/owasp` | 全部格式 |
| 风险等级 | `riskLevel` + CVSS v3.1（`score`/`vector`/`severity`） | 全部格式 |
| 受影响参数 | `param` / `location` / `affectedParam` / `url` / `method` | 全部格式 |
| 利用证明 | `poc.curl` / `poc.raw` / `poc.payload`（引擎实发请求形态还原） | HTML / Markdown / JSON / manifest |
| 修复建议 | 按技术通道的针对性措施 + 通用加固基线 | HTML / Markdown / CSV |

> 「受影响参数」是漏洞条目的**自包含字段**（`server/src/engine/vulnEnrich.js` 回填），
> 报告脱离原始 JSON 后仍可读——不再只有内部 pointId hash。

## 功能

| 功能 | 说明 |
|------|------|
| **一键扫描** | 三种形态：Web UI（输入 URL → 点击开始 → 查看报告）/ **CLI 一条命令出全套报告**（`npm run scan -- -u <url>`）/ REST API。CLI 形态见「一键扫描」小节 |
| **结构化漏洞报告** | HTML / JSON / Markdown / SARIF / CSV / manifest，每条漏洞含**漏洞类型(CWE·OWASP) / 风险等级(CVSS) / 受影响参数 / 利用证明(curl·原始报文) / 修复建议**，且明确标注扫描范围与结论可信度 |
| **人工裁决（triage）** | 交付前给每条 finding 标注 `open / confirmed / false_positive / accepted_risk` + 备注；按「方法+目标+位置+参数+技术」稳定指纹**跨复扫生效**，全部导出格式透传（SARIF 误报映射为 external suppression）。裁决**不改变** verdict、风险等级、漏洞条数或退出码 |
| **凭据风险标注** | `--passwords` 取回的账号哈希按**格式**识别算法（MySQL native / caching_sha2、PostgreSQL md5 / SCRAM-SHA-256、SQL Server 0x0100 / 0x0200、bcrypt / argon2 等）并标注强度与风险，报告新增「凭据风险」一节。判定**完全离线、不做爆破**，且报告**不回显原始哈希** |
| **官方 GitHub Action** | 仓库根 `action.yml`（composite）：一条 `uses:` 跑完扫描 → 产出报告套件 → 上传 code scanning → 按退出码判红。引用方式与所需权限见 [docs/CI-集成.md](docs/CI-集成.md) |
| **9 种检测技术** | union / error / boolean / time / stacked / oob / second_order / inline / nosql |
| **18 种数据库** | MySQL / PostgreSQL / SQL Server / Oracle / SQLite / MariaDB / TiDB / DM8 / ClickHouse / DB2 / Sybase / Firebird / Informix / H2 / Access / HSQLDB / Derby / MonetDB | **6 种真实引擎全链路验证 + 3 种部分通道验证 + 9 种模板适配**（分层见下，口径自洽由 `npm run readme:check` 守护） |

### 数据库支持验证等级（2026-09-10 复核，按证据分层）

> 口径修正：此前 README 写「3 种真实验证，15 种最小适配」——**低估了自身**：仓库中实际存在
> **7 种引擎**的真实验证记录（含 MariaDB 11.4.13、H2、HSQLDB、Derby 真引擎）。现按证据强度重列，
> 等级与 evidence 由 `server/src/engine/dbmsEvidence.js` 统一维护，并**写入每次扫描报告的
> `summary.dbmsEvidence`**（交付时客户可自行判断结论可信度，不必翻 README）。

| 等级 | 方言 | 证据 |
|---|---|---|
| ✅ **真实引擎验证**（检测/绕过主链路跑通） | MySQL、MariaDB、PostgreSQL、SQLite、Oracle（2026-09-15，e2e/oracle-lab）、SQL Server（2026-09-14，e2e/mssql-lab） | 真 MySQL 8.0.x（`e2e/real-mysql-lab` + `e2e/waf-real`）、真 MariaDB 11.4.13（`e2e/multi-engine-lab/mariadb-verify.mjs`；⚠️ 其产物测于 09-09，CRS 执行器 09-19 修准之后**未复跑**，能引什么/不能引什么写在 `results/mariadb-report.md` 顶部）、PGlite 18.3、sql.js WASM、真 PostgreSQL 16.2（`e2e/oob-real-lab` OOB 带外全链路）、**真 SQL Server 2022 Express 16.0.1000.6**（`e2e/mssql-lab`：双上下文三通道 + 拖库 5/5 + os-shell，2026-09-22 补证，见 `e2e/mssql-lab/results/VERIFICATION-2026-09-22.md`）、**真 Oracle AI Database 26ai Free 23.26.3.0.0**（`e2e/oracle-lab`：双上下文三通道 + 拖库 5/5） |
| ⚠️ **部分通道验证** | H2、HSQLDB、Derby | `e2e/multi-engine-lab`（真实 JDBC 内存库）。**三档分开引，别混**：① 无 WAF 档 = 三引擎布尔通道 9/9，回显定库 H2/HSQLDB 成功；**Derby 自 [D157] 起也能定出**（报错句式签名 `Syntax error: Encountered ... at line N, column M` / SQLState `42Xxx`）；**[D167] 起 blind 档（无回显、无报错可判）也能定库**——新增「函数存在性」通道：把各库独占函数（H2 `H2VERSION()` / HSQLDB `DATABASE_VERSION()` / Derby `SYSCS_UTIL.SYSCS_GET_DATABASE_PROPERTY(...) IS NULL`）放进恒真条件，用布尔差分 + 负向对照判断它是否真的存在，实测三引擎 blind 场景 `定库=H2/HSQLDB/Derby`；② CRS **PL1（官方默认部署档）** = 布尔 9/9（`results/multi-engine-report.pl1.md`）⇒ "这三库在默认部署的 CRS 下可被检出"成立，但**定库不达**（UNION 哨兵被吃）；③ CRS **PL2/PL3/PL4** = 0/9，PL1→PL2 之间是断崖 ⇒ 不能拿②说"过任何 WAF"，也不能拿③说"过不了 WAF"。旧 P3 报告（09-09）"tamper 打穿 CRS 后 H2/Derby error 通道检出"今已不可复现，见该文件顶部的失效声明 |
| ⛔ **模板适配（未在真实 DBMS 验证）** | TiDB、DM8、ClickHouse、DB2、Sybase、Firebird、Informix、Access、MonetDB | 仅有检测/提取模板；方言语法、列类型、报错文本均可能有偏差 |

**OOB / 强动态页 / 定库加固 / 二阶跨角色的实测记录**（真机靶场，含修复过程与验证数据）已迁至
[docs/检测与定库-实测口径.md](docs/检测与定库-实测口径.md)；下文「诚实边界」仍然有效。

诚实边界：SQL Server xp_dirtree / Oracle UTL_HTTP 等其它库的 OOB 模板未真机验证；真实
ModSecurity/商业云 WAF 环境未实测。
**OOB 通道边界（2026-10-02 修正）**：UNC/SMB 类向量（MySQL/MariaDB/TiDB LOAD_FILE、
SQL Server xp_dirtree）的回调路径已改为裸主机 + share 名（`<host>\oob\<token>`，token 在
share 名里）——Windows UNC 主机位不含 `:port`，旧模板内嵌 `host:port` 在真实目标上永远
解析不了。内置接收端只监听 HTTP+DNS、捕获不到 SMB 握手：收回 UNC 向量的 token 需
自备外部 SMB 监听（Responder/Inveigh）或配置 `oob.dnsOob` 走 DNS 通道；HTTP 类向量
（PG COPY PROGRAM / Oracle UTL_HTTP / MSSQL ping）不受影响。
CRS 保真度口径（门禁现管**两族**：942 的 805 条 + 930 的 38 条
官方回归用例）也只覆盖 **query / 表单 body**：静态普查显示 942 家族装载的 66 条规则里有 54 条声明读 `XML:/*`，而本仓库的执行器不解析 XML ⇒
那 99.6%（942）/ 100.0%（930）的一致率不能外推到 XML 接口（`npm run waf-fidelity` 与
`npm run waf-fidelity:930` 各自会打印这条普查，别只看结论行）。

**强动态页实测口径（2026-09-11 起）**：真 MySQL × `/noisy` 强动态靶点（动态内容占比 ~65%，
时间戳/随机 hex/base36 矩阵 + 随机块序，`e2e/real-mysql-lab` lab-app.js）下布尔盲注稳定检出
（3/3），`autoDynamicBlock` 动态块排除 + 基线噪声率自适应（adaptiveMinStable）有效。同靶点
实测揪出并修复定库缺陷：剥 HTML 标签防不住正文随机文本拼出的裸库名子串（"h2"/"dm8"），
报错定库在 H2/DM8 间摇摆；`dbmsFromError` 已加裸库名命中护栏（±160 字符窗口须有报错上下文
关键词，强特征短语直接放行，真实报错页定库零回归——fingerprint/error/payloads 测试集 80/80）。

**定库加固 + 二阶跨角色（2026-09-11 起）**：sqli-labs 全量复测揪出 L46 漏检——Python 靶场
响应头 `Server: BaseHTTP/0.6` 含子串 "ase"，Sybase 头签名 `/ASE/i` 无词边界误命中 → 25ms 内
抢先定库 Sybase → payload 族错配 → 0 检出。`FINGERPRINT` 响应头签名已全部加 `\b` 词边界
（Sybase/ASE、H2、Derby/java、Access/asp 等裸短签名），修复后 L46 恢复检出，23/23（100%）。
二阶注入新增跨角色触发（读写分离身份）：`secondOrder.storeCookies`（低权写入方）/ 
`secondOrder.triggerCookies`（高权读出方）分别覆盖存储与触发页会话，显式 Cookie 优先、
会话 cookieParams 合并补充，键值消毒（原型污染键过滤、上限 32 键）；未配置时行为零变化，
二阶单测 20/20 回归通过。**双身份端到端已实测（2026-09-14）**：real-world-lab 新增
admin-only 触发页 `/admin/panel`（users.admin 角色门禁 403）+ admin 会话禁写评论，场景
`second_order_crossrole`（alice 会话写评论 → triggerCookies: admin 会话触发）检出
`[second_order]`（25 请求 4.1s），自检三连（写入 200 / admin 触发 500 真实引爆 / user+匿名
403 跨角色门禁）全过；单身份场景（second_order）同步切换 user 身份后零回归，靶场
11 场景全 PASS。

**给客户的话**：上表 ⛔ 等级（TiDB / DM8 / ClickHouse / DB2 / Sybase / Firebird / Informix / Access / MonetDB 共 9 种）仅有模板适配，
请把结论视为**待复核线索**而非可用证据——报告会在 `summary.dbmsEvidence.caveat` 中自动声明这一点。
（SQL Server 与 Oracle 已于 2026-09-14/15 升级 verified，2026-09-22 补齐产物与版本凭证，**不在本段范围**。）
| **1968 条 payload 模板** | 含注释/编码/子句/嵌套闭合变体：主库 1817 + 子句 137 + OOB 14（口径：各库×各技术下的模板条目数，**同一模板跨库/技术重复计入**）+ 686 条声明式注册表（`payloads/registry.json` 681 + `payloads/registry.versioned.json` 5 条版本门条目） |
| **234 个 tamper 插件** | 覆盖 sqlmap 官方 tamper 全集（84/84，分母取自 tag 1.10.10 上游清单；`npm run tamper:parity` 核对名字、`npm run tamper:examples` 用**上游 docstring 里的官方示例**反测语义——同名不等于同行为，当前 100/115 条字面一致（另有 11 条因输出含随机性不适用字面比对、判据逐条点名跳过），其余 15 条**逐条定性**记于 `tamper-upstream-examples-baseline.json` 的 drift 字段——⚠️ 其中 T6 已修 2 条**真缺陷**（versionedkeywords 漏包 `ALL`、morekeywords 族漏包 CONCAT/CHAR/IFNULL/CAST/CURRENT_USER 等函数名，已收敛为单一真源 `versionedKeywords.js`），**另有 3 条形态差异仍未关闭**（本仓 `/*! X */` 含空格 vs 上游 `/*!X*/` 无空格；halfversioned 用版本号 50540 vs 上游 0）——形态取舍须真机 A/B 证据，本地口径不足以判，**不得据此宣称该族与上游等价**；含批次 D13 新增 5 件「上游形态变体」——真机 A/B 用，不动默认链）。⚠️ 绕过率口径见 [docs/waf-绕过能力实测口径.md](docs/waf-绕过能力实测口径.md) |
| **62 WAF 指纹** | 自动识别 WAF 类型并推荐 tamper 组合。[D44] 指纹未命中时的**多向量主动探测**（wafw00f 式）：sqli-union/sqli-quote/xss/lfi 四向量差分 + Server 头漂移 + **连接级阻断识别**（断连型 WAF 此前被吞掉），「unknown 拦截器」也带可复核证据（哪些向量被拦/头怎么漂移）。⚖️ **外部权威对拍**（口径见台账 `waf-fingerprint-coverage`，`docs/_claims-ledger.json`）：wafw00f 18 家 × 36 样本 100%（`wafExternalParity.guard`）+ WhatWaf 27 家 + nuclei(Safe3) 1 家 30 条样本 100%（`wafSecondSourceParity.guard`），16 家无第二源如实登记边界；⚠️ 构造样本口径 ≠ 真机命中，真实流量证据待商业云 WAF 授权样本（见 [docs/WAF-真机样本采集-runbook.md](docs/WAF-真机样本采集-runbook.md)）。入口：`--identify-waf`（只识别不扫描）或 `--active-waf-probe`（扫描期开启，默认关；REST 键 `activeWafProbe` 既有） |
| **可视化报告** | 风险环形图 + 技术分布条形图 + 漏洞列表 + 数据提取树 + 检测摘要 |
| **深度提取** | 分页聚合数据提取，绕过 UNION 限制 |
| **全库拖库** | `--dump-all`：枚举所有库后逐库逐表拖（对标 sqlmap --dump-all） |
| **二阶 / 盲注拖库（扩展通道）** | [D300] `scan/extractExtended.js`：① **二阶命中自动拖库**——用「写 payload 到存储点 → 读触发页」适配器复用 Extractor 全套枚举/分页/取行（此前二阶命中只进漏洞清单，`report.data` 恒空）；② **盲注 opt-in**——boolean/time 命中后逐字节提 `current_user()/database()/version()` 标量，`--blind-dump`（CLI）/ `extractScope.blindDump`（REST/MCP）/ `run_scan blindDump:true`（MCP）显式开启（单值上百请求，默认关，**须用户同意**）；通道与产物走既有 `dump.*` / `db-json` 出口。⚠️ 无指纹可用的目标需 `--dbms` 强制方言、引号闭合推不出的目标需 `--known-point` 人工闭合（不闭合时 MariaDB 数值强转让布尔判据恒真，2026-11-19 DVWA high 实证）；触发页列数不可检测期确认，默认 2 列可用 `--union-cols` 覆盖；二阶通道**写放大**（每 UNION 请求=一次真实写入）；tamper 编码到 SELECT 字面量本身的链路（charunicodeencode 类）诚实跳过 |
| **--hex 提取链（逃逸目标拖库）** | [D301] `--hex` / `config.hex` 的消费面从搜索 LIKE 扩到**枚举+拖库全链**：提取标记与模板字面量全 0x 化 ⇒ payload 零引号，`real_escape_string` 全站逃逸目标（DVWA sqli medium 形态）拖库从静默全空变为**种子对账 5/5**（真机实证）。方言覆盖 **6 种、证据分层**：MySQL/MariaDB/TiDB `0x…`（真机 HTTP）、PostgreSQL `convert_from(decode(…),'UTF8')`（PGlite 真引擎语义验证）、SQLite `CAST(x'…' AS TEXT)`（node:sqlite 真引擎验证；[D304] 修裸 `x'…'` 在等值上下文恒假）、SQL Server `0x…`（**未验证**，依赖 varbinary→varchar 隐式转换）；未实现方言（Oracle/DB2 等）warn + 普通形态诚实空结果；空字面量 `''` 仅在 MySQL 家族需特判 `REPEAT(0x30,0)`（裸 `0x` 是语法错误，真机实证根因），PG/SQLite 的形态天然合法 |
| **二阶布尔差异判定（报错抑制触发页）** | [D301] `secondOrder.diffJudge`（REST/CLI 档案，默认关）：报错抑制型触发页（如 DVWA sqli high 把报错写成 "Something went wrong."，ERROR_SIG 签名不可见）上，签名判定未命中时启用——探针页/阴性页各复验、归一（剔注释/长数字/时间戳）后两两一致且存在差异才命中（三重防误报，宁漏不误）。真机实证：DVWA sqli high session 型二阶 354 请求命中。开启后每存储点×触发页多 2 写 3 读 |
| **字典爆破**（information_schema 不可用时的出路） | `--common-tables` / `--common-columns`：WAF 拦 information_schema、账号权限不足、或目标库无该视图时，用内置常见表/列名字典逐个做存在性探针（130+ 表名 / 140+ 列名，含「通道自检 + 不存在对照名」防假阴性）。实测在 WAF 拦 information_schema 的目标上仍能定位表与列 |
| **WAF 识别接口** | `--identify-waf`：仅识别 WAF 厂商并输出推荐 tamper 链，不发起注入检测（对标 sqlmap --identify-waf） |
| **AI 漏洞报告** | 3 角色流水线（分析师→撰写→审阅），支持多 key 容灾，自动生成专业中文安全分析报告 |
| **利用工具** | SQL Shell / 文件读写 / OS 命令执行（需授权）。⚠️ 验证状态见下文「利用能力实测口径」与 [docs/udf-沙箱验证环境与边界.md](docs/udf-沙箱验证环境与边界.md)：**fileRead / fileWrite / UDF-os-shell 均已跑通真实闭环**（后者在隔离沙箱内），仅注册表仍为 mock 单测 |
| **CLI 100+ 参数（原生引擎）** | 对标 sqlmap：--dbs/--tables/--dump/**--dump-all**/**--common-tables**/**--common-columns**/-D/-T/-C/--search/--users/--passwords/--prefix/--suffix/--time-sec/-r/--mobile/--parse-errors/--safe-url/--safe-freq/--delay/--current-user/--current-db/--hostname/--is-dba/**--identify-waf**/--skip-static/--predict-output/--test-headers/--test-path/**--test-param-names**/**--hex**/--where/--param-del/**--advise**（扫描前风险评估）/**--confirm-extreme**（极高危第二道确认）/**-b --banner**/**--statements**/**--procs**/**-U**（用户过滤）/**--exclude**（库排除）/**--audit**（[D181] 只读安全配置审计：直连模式下查版本/超管/建角色/口令加密/public 可写/文件读权限，覆盖 PG / SQLite / MySQL·MariaDB / SQL Server / **Oracle（D187）** / **DB2（D189，ibm_db 用户自备）**，结果进 `report.audit` 与 `summary.audit`；只发 SELECT/SHOW/PRAGMA，查不到的项标 `unknown` 并写原因——**不等于通过**）等（`node server/bin/cli.js --help` 为准，从仓库根直接跑；`--dbs` 等参数说明在该 help 里） |
| **diff-aware CI 门禁** | `node scripts/one-click-scan.mjs -u <url> --diff-base auto`（[D45] semgrep 语义：**只对新增发现判红**）。与台账中最近一次同目标扫描自动比对（或显式 `--diff-base <scanId>`；diff 计算与 REST `/api/scan/:id/diff` 同一模块）：新增发现 → exit 2；存量仍在 → exit 0（不阻塞无关 PR——安全 CI 被弃用的第一原因就是存量噪声）；本次结论不可信（validity）或无基线可认 → exit 1（不判红也不假绿）。产出 `diff.json`（fixed/new/remaining 明细）+ `manifest.diff`（机器消费）。**`--fail-severities <子集>`**（[D152] 对标 nuclei `-severity` 分级门禁）：显式给出的判红口径（critical/high/medium/low 逗号分隔），普通模式与 diff 模式统一按口径判红——不传则维持各模式默认（普通模式 Critical/High 才 exit 2；diff 模式新增即红）；低于口径的新增在裁决 reason 与 manifest 如实披露（不判红 ≠ 不存在），`manifest.gate.failSeverities` 供机器消费。接法与语义细则见 [docs/CI-集成.md](docs/CI-集成.md) 第五节 |
| **原生 MCP server** | `node server/bin/cli.js mcp`（stdio NDJSON，零依赖，[D43] 对标 dalfox `mcp` / semgrep `mcp` 的「MCP 是 CLI 的一个模式」形态）：AI 代理宿主（Cursor / Claude Code / VS Code 等）直连驱动扫描。9 个工具：`run_scan`（异步返回 scanId）/ `get_scan_status` / `get_findings`（CWE·CVSS·受影响参数·PoC curl；**[D153] 附 `nextSteps` 代理下一步建议**——按结论可信度/未验证面/未覆盖面/未裁决态/DBMS 告警给出可执行动作与入口，只引用既有披露不造新结论）/ `get_report`（json/md/html/csv/sarif/db-json；**[D235] 工具输出统一 minify JSON**——消费方是代理，缩进换行是纯 token 开销，人类可读走 markdown/html format）/ `list_scans` / `stop`·`pause`·`resume_scan` / **`preflight`**（零 payload 侦察：可达性 + 注入点发现）。走与 REST 同一条 sanitizeStart 配置白名单 + SSRF/scope 护栏——MCP 不是旁路；`confirmDestructive` 必须显式传（代理不得代答）。宿主配置：`{"command":"node","args":["<repo>/server/bin/cli.js","mcp"]}`。**[D175] 装载面已入库**：项目级 `.mcp.json` + `.claude-plugin/plugin.json` + `skills/sqli-scan/SKILL.md`（技能里带「`inconclusive` ≠ 未检出」「必须声明 `unverifiedSurfaces`」「不得代开 `risk: 3`」三条硬口径与红线），一致性由 `npm run agent:check` 守着；宿主侧装法与已知缺口见 [docs/agent-装载.md](docs/agent-装载.md)；**[D252] 连接兼容性**：`npm run mcp:compat` 真 spawn stdio 跑 14 个智能体宿主画像（修前实测 11/14，三处不兼容已修到 14/14），`mcp:compat:selftest` 自证判据，结果落 `logs/mcp-compat/`——这是协议字节仿真，真机装载仍未测 |
| **NoSQL / OOB 通道开关（CLI）** | `--no-sql`（NoSQL / GraphQL / SSTI 补充趟）、`--oob`（带外接收端）与 `--oob-interactsh`（[D87] 外部协作端隧道）。[2026-10-12] 这两个通道**默认关**，引擎与 UI/REST 早可达，**唯独 CLI 没有入口**（连 `--config` 档案都被未知键硬拒）⇒ CLI/脚本用户此前完全开不了：旗标只开总开关，子键走 `--config`（如 `{"oob":{"enabled":true,"callbackBase":"cb.example:8899"}}`，整组带底合并，未写子键回落默认）。⚠️ 与 `--technique` 正交：technique 决定「测不测」，`oob.enabled` 决定「接收端起不起」——只写 `--technique oob` 拿不到回调 | `--oob-interactsh` 解决**回连拓扑**：内置接收端要求「目标能回连扫描器」，目标是云上/NAT 后/跨网段时通常不通 ⇒ 无回显盲注恒判「未检出」（与「这个站没注入」同形的静默假阴性）；该旗标改用 interactsh 协议的外部协作端，**只要求扫描器能出网**（引擎零依赖手写协议：注册/轮询/AES-256-CTR+RSA-OAEP 解密）。默认用公共协作端（`oast.pro` 等，回连记录交给其运营方，**真实项目建议自建**）；⚠️ 公共协作端下 OOB 只回带 token、不回带数据本身；仅在已授权范围内使用 | [D108] 背景 OOB 哨兵：`--oob-background` 把 OOB token 播撒到「选定技术没覆盖的面」（被预筛选/静态判定跳过的点、未生成注入点的请求头），任一回连即确认无回显注入；`enabled` 隐含启动接收端，子键（`maxRequests`/`timeoutMs`/`headers`）走 `--config` 的 `oob.background`。默认关 |
| **LDAP / XPath 注入通道（CLI）** | [D203] `--ldap` / `--xpath` 开启非 SQL 补充趟的两类检测（对标 sqlmap 1.10 同名开关，**默认关**）。复用 `noSql` 组的门控 / 并发 / 结果聚合，旗标只把 `noSql.kinds` 收窄到显式选中的类别（两个同给则两类都跑；与 `--no-sql` 同给时以显式选中为准）。档案形态 `{"noSql":{"enabled":true,"kinds":["ldap","xpath"]}}`，REST 侧 `config.noSql.kinds` 白名单已含两类。判定是**真/假条件对 + 二次确认**（与 NoSQL 通道同源的失败重发 / 内容差异 / 基线区分 / 确认一致四道误报防线），不做「解析报错即漏洞」的弱判据；命中技术记为 `nosql`、报告按 `noSqlKind` 细分 | **诚实边界**：仅单元级模拟靶场验证，无 LDAP 目录服务 / XPath 真机 A/B，不得外推检出率或覆盖度；启用后每个注入点每类多一组真/假探针，请求预算按此估算 |
| **CLI 报告格式补齐 db-json** | `-f/--format` 现支持 `json|csv|markdown|md|html|sarif|**db-json**`（db-json = 仅拖库数据，扩展名 `db.json`，与 REST `/report/export` 同源；此前 REST/UI 有、CLI 与 MCP 枚举缺）。**未知格式改为拒绝启动**（旧行为静默回退 JSON ⇒「以为导了 db-json 实际是普通 JSON」） |
| **注入点筛选三件套** | `-p/--test-param <p1,p2>`（只测指定参数）/ `--param-exclude <regex>`（正则排除噪声参数）/ `--param-filter <place,...>`（按位置筛选：url/get/query、body/post/form、header、cookie、path；对标 sqlmap 同名三参）。[D41] 复测与 CI 定向回归用：大 body 只测可疑参数不再全量投 payload。**筛光点位即报错退出并列出可用点位**——0 点扫描=「没测」，绝不伪装成「未检出」 |
| **会话键默认不作 cookie 注入点** | [D302] 自动生成的 cookie 注入点跳过纯会话键（`phpsessid` / `jsessionid` / `asp.net_sessionid` / `session_id` / `sessionid`，小写比对）：对它们投 payload 只会顶掉登录态、污染后续点基线，且每点 100~300 请求是纯浪费。`-p/--test-param` 点名即恢复（显式意图优先）；名单是静态小名单，自定义会话键名（如 `SESSID`）仍会生成点 |
| **二阶触发整请求** | `--second-req <file>`（对标 sqlmap --second-req）：触发页从 Burp/curl 抓包导入（URL/method/headers/body，与 `-r` 同一解析器）。认证触发页（POST + Cookie/CSRF）用 `--second-order <url>` 表达不了——不带会话必 401、二阶必漏。方法仍过幂等门（productionMode 下非幂等触发读取需 `--allow-second-order-writes`），SSRF/授权范围校验与 `secondUrl` 同级（不过即整体丢弃） |
| **忽略错误码 / 参数随机化** | `--ignore-code <c1,c2>`（对标 sqlmap 同名）：指定状态码不再计入「拦截/会话失效/服务器错误」可信度判定（内容照常比对）——注入点确实坐在 401/500 后面的目标不再被拖成 blocked/session_expired。`--randomize <p1,p2>`（对标 sqlmap 同名）：每条注入请求随机化指定参数值（URL query/Cookie/请求头/表单伴随字段），长枚举防反爆破锁定；注入点自身永不随机化 |
| **原始流量落盘** | `-t <file>` / `--traffic-file <file>`（[D240] 对标 sqlmap `-t`）：每行一次**最终往返**（NDJSON：请求方法/URL/头/body + 响应状态/头/body），用于**离线复现与审计**——拿到文件就能重放，不必依赖「当时的目标还在不在」。只记最终一次往返（重定向中间跳与重试失败轮不在内）；body 默认截断 8KB（`--traffic-max-body 0` 不截断，但「大页面 × 数千请求」会把盘写满）。⚠ 文件含完整请求头（Cookie/Authorization），按凭据文件保管 |
| **拖库独立产物格式** | `--dump-format <csv\|sql\|html\|json>`（对标 sqlmap 同名）：有拖库数据时一键扫描产出 `dump.<ext>`。只影响独立产物，报告内嵌拖库区不变。[D42] 四个格式化函数与 27 条既有单测同源复用 |
| **导出不截断** | `--no-truncate`（[D243] 对标 sqlmap 同名）：导出时长字段（evidence / description）不再截到 4000 字符 —— 取证时要看完整 payload 与完整响应。**只影响导出渲染**，内存报告与台账口径不变；REST 侧对应 `?noTruncate=1` |
| **产物路径与分隔符** | `--dump-file <path>`（[D245] 对标 sqlmap 同名）：拖库独立产物落盘路径，绝对路径直接用、相对名落在 `--out` 内，缺省 `dump.<ext>`。`--csv-del <ch>`（[D245] 对标 sqlmap 同名）：CSV 分隔符，单字符或 `\t`（Excel 本地化常用分号）；只改拼接字符，单元格内的逗号清洗不变 |
| **台账目录** | `--data-dir <path>`（[DATADIR]）：扫描索引 / 报告留痕 / 拖库产物的落盘目录，**仅对 Node CLI（`server/bin/cli.js`）生效**，相对路径按当前工作目录解析。⚠️ **打包版不认这个参数**：绿色包里的 SEA 单文件引擎 `sqli-engine.exe` 收到它不报错、不提示，直接**静默忽略**，台账仍走形态默认值 `<exe 目录>/data/ledger`（2026-11-05 实测：`--data-dir=<dir>` 传给引擎后指定目录始终未创建，扫描记录全部落进包内 `data/ledger`）。引擎侧改位置的正规手段是环境变量 **`SQLI_LEDGER_DIR`**（优先级：`SQLI_LEDGER_DIR` > 形态默认值）；桌面壳会自动注入 `SQLI_LEDGER_DIR=%LOCALAPPDATA%\sqli-scanner`，父进程已设置则沿用原值 |
| **提取比较算子** | `--fetch-using <gt\|between>`（[D50]，默认 gt=历史行为零回归）：`>`/`<` 被 WAF 过滤而 BETWEEN 仍放行的目标上，between 把长度/字节二分换成 `x BETWEEN lo AND mid` 窄化（cls 字符类探测本就只用 BETWEEN，该通道此前的静默失准正是本开关要堵的洞）。布尔与时间双通道同构；探测次数与 gt 同阶，提取值经等值复验。`in` 不支持（IN 为假时无法定位区间，TODO 留证）；非法值拒绝启动。⚠️ 上游归属更正：原登记为"对标 ghauri --fetch-using"，对 ghauri v1.0.5/dev 整包取证 0 命中——按技术本身价值落地 |
| **响应解密脚本** | `--postprocess <file.js>`（[D52]，与 `--request-script` 对偶）：目标把响应体加密/编码后返回时（AES 信封、自定义 Base64 变体、自研 RPC 序列化），检测层拿到的全是密文 ⇒ 真/假条件的差异被加密抹平 ⇒ 报告写「未检出」——**而那不等于没有洞**。脚本导出 `transform(res)->res`，在 per-scan 客户端视图最内层对每条响应体解密/解码（含保活/CSRF 取页/登录；爬虫请求不经此层），只允许替换 `data`（status/headers 是可信度判账的输入，不可改）。硬约束与 request-script 对偶：脚本须位于 `RESPONSE_SCRIPT_DIR` 白名单目录内；加载失败**扫描不启动**；执行失败时该响应按失败处理（fail-closed，宁漏不误，绝不用密文继续比对） |
| **配置档案** | `--config <file.json>` 预载参数（argv > 档案 > 内置默认；键=长参数名，如 `{"level":5,"tamper":"space2comment"}`；含未知键拒绝启动）+ `--save-config <file.json>` 把本次非默认参数增量落盘复扫（对标 sqlmap -c/--save + ffuf -config）。[D41] 配合上面的筛选三件套可把「复测配方」入库进 CI |
| **sqlmap 桥接参数（非原生）** | `--csrf-url` / `--csrf-token` / `--eval` / `--keep-alive`：**仅当转交外部 sqlmap 进程（sqlmapBridge）时才会被传递**，本项目自有引擎不消费这些键。⚠️ 本节旧口径曾把 `--skip-urlencode` / `--null-connection` 也列为「仅桥接」（**2026-11-04 作废**）：两者自 D201 / D199 起已由自有引擎原生消费，见下方参数表。请勿把上表与本节混用 |
| **-r 请求文件** | 从 Burp/curl 请求文本导入 URL/method/headers/body（也认 Burp XML / HAR / Postman / OpenAPI 集合）。**[D159] multipart 上传表单保真**：此前 `-r` 会把 multipart 降级成 urlencoded（目标 415 ⇒ 静默 0 检出），且文件字段被当文本字段发（`filename` 属性丢失）。现在按 boundary 重建 multipart，**文件字段的 `filename` 本身成为注入面**（上传接口把文件名落库后再拼 SQL 的形态），文本字段照常；证据：`e2e/detect-surface-lab` 的 `/api/upload` 真值 0/1 → 修复后 1/1、参数化对照 0 误报。⚠️ 仍只支持**单个文件字段/整份表单重建**，不重放文件二进制内容（文件内容对 SQL 注入无意义） |
| **结构化 body 通道（JSON 嵌套 / XML·SOAP）** | 两类现代 API body 都按**叶子路径**发现注入点，而不是把整份 body 当成一个参数：`jsonBody`（对象，如 `user.id` / `tags.0`）与 `xmlBody`（XML 字符串，如 `soap:Envelope.soap:Body.GetUser.id`；对标 ghauri 的 XML·SOAP 支持）。入口：REST `xmlBody` 字段、CLI `--xml-body` / `--xml-body-file`。**[D155] body 通道按声明的 `Content-Type` 判定**：`--body '{"id":1}' --header 'Content-Type: application/json'` 这类扁平 JSON API 也走 JSON 语义（此前按 urlencoded 发 ⇒ 只吃 JSON 的目标 415/400 ⇒ 静默 0 检出，`e2e/detect-surface-lab` 的 `/api/json` 实测 0/1 → 修复后 1/1）；未声明 CT 的扁平 body 行为不变。⚠️ XML 通道只认「元素 + 文本」形态：注释 / CDATA / DOCTYPE / 正文处理指令一律**整体放弃**（宁可不发现，也不发畸形报文） |
| **mTLS 客户端证书** | `clientCert`（PEM 路径，证书+私钥同文件，对标 sqlmap `--cert`）：目标要求 TLS 双向认证时没有证书连第一跳都被拒。与 `insecureTls` 正交（一个管「我信不信目标」，一个管「目标信不信我」） |
| **Bearer/Token 自动续期** | `--refresh-url`（`config.bearerRefresh`，面板「网络与认证」同址）：API 的 access token 通常 15 分钟～1 小时过期，而一次扫描动辄几千条请求几十分钟 —— 后半程全 401 时检测层看到的是"响应没有差异"，报告写「未检出」，**而那半程一个注入都没进业务逻辑**。配上它：请求吃 401/403 ⇒ POST 刷新端点换新令牌 ⇒ 重试原请求一次。四条口径：① 拿到新 token 之前**不动**你从抓包带来的 `Authorization`；② 一次挑战只续一次（不循环打客户认证服务）；③ 并发去重（几十条同时 401 只发一次续期）；④ 续期失败必须显形 —— 结论降级为 **inconclusive**，reason 里给出「尝试 N 次失败 M 次 + 最后一次原因」（取不到 token 时会写明试过哪些字段、响应顶层有哪些键）。同批补了 `session_expired` 的两种此前无人接手的形态：**整轮零业务响应**（从来没进去过）与**进去过之后连续出不去**（中途失效）—— 既有判据要求"基线请求不 401"，而令牌过期时基线同样吃 401，那条判据在这类目标上永不可达。不实现 OAuth2 授权码 / SSO / 验证码。见 [docs/Bearer令牌续期.md](docs/Bearer%E4%BB%A4%E7%89%8C%E7%BB%AD%E6%9C%9F.md) |
| **自定义请求变换（扩展点）** | `--request-script <file.js>`（`config.requestScript`）：目标接口带 `sign=` 签名、整参加密或 timestamp+nonce 防重放时，注入值会破坏签名 ⇒ 目标恒回 400 ⇒ 报告写「未检出」，**而那不等于没有洞**。脚本在**扫描/检测阶段**每条出站请求的最后一环重算签名/重新加密（含保活页、CSRF 取页、登录提交这些非注入请求；⚠️ 注入点发现阶段的爬虫请求不经此层，见文档 §7）。四条硬约束：① 变换在 SSRF/scope 校验之前完成（校验作用于变换后的 URL）；② 脚本失败即**不发**该请求（绝不退化成"发没签名的原始请求"）；③ 只能改 `url/method/headers/data/params`，`signal/scanId/限速` 等引擎控制权不可被脚本摘掉；④ 脚本必须位于环境变量 `REQUEST_SCRIPT_DIR` 内（出口层的代码注入面）。配套判据 `transform_rejected`：连基线请求都被拒 ⇒ 判「脚本配错」并中止；基线正常而注入全被拒 ⇒ 判「签名没覆盖该参数」，两种都强制把结论降级为 **inconclusive**。用法见 [docs/请求变换脚本.md](docs/请求变换脚本.md) |
| **自定义检测条目（扩展点）** | `--payload-file <file.json>`：追加用户自己的 payload 条目（与 `registry.json` 同 schema），**只追加、不允许覆盖内置**，且同样受高危池硬门管辖（[D179] 起对**自定义**条目按语句判据兜底：`'; DROP TABLE` 这类模板不再能绕过 `--confirm-destructive`）；不传即与内置基线逐位一致。见 [docs/自定义检测条目.md](docs/自定义检测条目.md)。**[D179] 配方包**：把「条目 + 目标特征 + A/B 口径 + 修复建议」打成目录（`recipes/`），`node scripts/recipe-pack.mjs --check` 校验、`--export` 导出成 `--payload-file`；`demo` 与 `cve` 互斥（没真机验证不许写 CVE 号），破坏性条目必须自行声明 `risk: 3` —— 规范见 [docs/配方包规范.md](docs/配方包规范.md) |
| **中英双语** | 全界面 i18n 支持中英切换 |
| **历史记录** | 扫描历史卡片式展示，支持续跑/删除 |
| **真实 DBMS 验证** | **6 种真实引擎全链路验证**（MySQL / MariaDB / PostgreSQL / SQLite / Oracle / SQL Server）+ 3 种部分通道验证 + 9 种模板适配；分层与逐条证据见上文「数据库支持验证等级」表（[2026-10-12 修正] 本行原写「SQLite + PostgreSQL + MySQL 三库」，与「18 种数据库」行自相矛盾且已落后于现状） |

## 命令

```bash
npm run dev          # 启动前端开发服务器
npm run server       # 启动后端服务器
npm run build        # 构建前端
npm test             # 运行前端测试
npm run package:portable  # 桌面：壳 release 构建 → 组装免安装便携包 → 干净解压冒烟（离线可跑）
npm run package:win       # 桌面：官方 NSIS 安装包（需联网下载 NSIS 工具链）
npm run tamper-matrix   # 生成 tamper 绕过矩阵
npm run waf-validate    # HTTP 实测验证 WAF 绕过
npm run waf-e2e         # 运行 WAF e2e 对比测试
npm run waf-real        # [对外口径] 真实 OWASP CRS v4.1.0 规则下 tamper 开/关 A/B
npm run waf-auto        # CRS 下「引擎自动选链绕过」验收（不显式配 tamper）
npm run waf-real:collect # [P0-1] 商业云 WAF 真机样本采集（仅授权目标；礼仪性 GET / --from-json）
# [P0-2] 第二权威对拍源样本提取（WhatWaf 源码目录 → second-source-samples.json）
node scripts/extract-second-source-samples.mjs --whatwaf <WhatWaf-src> [--out <json>]
npm run acceptance      # 【门禁】全方位验收（27 套件，事实断言模式，可进 CI）
npm run quality:all     # 【门禁】一键全量质量校验（测试/覆盖率/变异/验收/类型/架构/嵌套/引用/文档/版本，等价于 ci:local）
```

## CLI 能力速查（按用途分组）

> 完整口径以 `node server/bin/cli.js --help` 为准（那是**唯一真源**，本节与它由
> `npm run readme:check` 的 ⑯ 判据钉死双向一致：README 少写一个旗标即红）。
> 下表按**用途**归组，不是按 help 的机械顺序；`--authorized` 是所有高危通道的前置。

| 用途 | 旗标 |
|---|---|
| 目标输入 | `--url` `--request-file` `--batch` `--direct` `--headers` `--header` `--log-file` |
| 运行与元信息 | `--version`（只打印版本号并退出，与 package.json / 桌面壳同一事实源） `--list-tampers`（只列当前可用 tamper 插件并退出，不发包；[D197] 对标 sqlmap --list-tampers） |
| 注入请求构造 | `--method` `--body` `--cookie` `--header` `--session-file` `--known-point` |
| 认证与会话 | `--auth` `--auth-type` `--login-url` `--login-user-field` `--login-pass-field` `--refresh-token` `--refresh-field` `--csrf-method` `--csrf-refresh` `--load-cookies`（cookie 文件载入会话：Netscape/JSON/Cookie 头文本） `--live-cookies`（每请求重读该文件，覆盖同名会话 cookie） |
| 检测控制 | `--test-filter` `--test-skip` `--no-verify` `--use-registry` `--smart` `--time-baseline-every` `--param-mine` `--crawl-browser` `--forms` `--crawl` |
| 并发与调度 | `--concurrency` `--concurrency-det` |
| sqlmap 兼容长名（短名的长形式，脚本可移植用） | `--user` `--db` `--table` `--skip` `--headers` `--concurrency-det` |
| 枚举与拖库 | `--columns` `--columns-list` `--schema` `--privileges` `--roles` `--count` `--exclude-sysdbs` `--no-exclude-sysdbs` `--start` `--stop` `--dbms` `--union-cols` `--union-from` `--no-cast` `--sql-template` `--blind-dump` |
| 提取与重放 | `--verify` `--flush-session` `--fresh-queries` `--days` |
| 响应匹配（高级检测） | `--string` `--not-string` `--code` `--text-only` `--titles` `--regexp` `--invalid-bignum` `--invalid-logical` `--invalid-string` |
| 利用通道（**需 `--authorized` + `EXPLOIT_ENABLED=1`**） | `--os-cmd` `--os-shell` `--sql-shell` `--sql-file`（[D241] 从文件读 SQL，长脚本不必挤命令行；执行路径与 `--sql-shell` 完全一致，读失败即退出不降级为空串） `--udf-hex` `--udf-install` `--file-read` `--file-write` `--file-dest` `--driver` `--reg-read` `--reg-add` `--reg-del` `--reg-key` `--reg-value` `--reg-data` `--reg-type` `--cleanup`（按写副作用台账撤销本次利用的残留；SQL 类走 sql-shell、文件/注册表走 os-shell） |
| 本地状态清理（**不要求 `-u`、不发包**） | `--purge`（删除本地台账根目录：扫描快照 + 写副作用 + `auth.jsonl` 审计，以及引擎日志；`reports/` 导出目录与 `--session-file` 不动。非交互必须 `--yes`） |
| Windows 注册表面（[D200] 对标 sqlmap `--reg-*`，仅 MSSQL `xp_reg*`） | `--reg-read [key]`（读值，`xp_regread`）/ `--reg-add`（写值，需 `--reg-key`/`--reg-value`/`--reg-data`，`--reg-type` 默认 REG_SZ）/ `--reg-del`（删值，`xp_regdelete` 按值名、不可逆）。三操作旗标带值 = 键路径速记；REST 同名端点 `/api/exploit/reg-read|reg-add|reg-del`，写删与 os-shell 同档 destructive（显式 scope + `confirmDestructive:true`） |
| 网络与协议 | `--proxy` `--proxy-bypass-local` `--no-proxy-bypass-local` `--insecure` `--rate` `--threads` `--retries` `--http-timeout` `--delay-sec` `--req-rate` `--max-requests` `--tor` `--check-tor` `--check-internet`（[D242] 开扫前 TCP 探 1.1.1.1:53 / 223.5.5.5:53，把「本机断网」与「目标不可达」分开；只警告不阻断） `--random-agent` `--force-ssl` `--ignore-redirects` `--hpp` `--no-keep-alive` `--drop-set-cookie` `--http2` `--http1` `--null-connection` |
| 传输形态（[D201] 对标 sqlmap `--http2`/`--http1`/`--null-connection`） | `--http2`：首选 HTTP/2（undici ALPN，目标不支持自动降级 1.1），经受治出口清单生效——检测/提取/指纹/爬虫同一协议形态；`--http1`：显式只用 1.1（与 `--http2` 互斥，双给拒启）；`--null-connection`：布尔通道 HEAD 元数据快判（状态码/Content-Length 与基线可区分即出结论、省全正文传输；不可决自动落回 body 判定，不为提速牺牲检出） |
| 强制面与编码（[D202] 对标 sqlmap） | `--os <windows\|linux>`：覆盖 UDF 平台与报告指纹标注；命令模板仍按 DBMS 推断（未做跨平台切换）。`--encoding <字符集>`：显式页面编码，覆盖 Content-Type/HTML meta 自动探测，经 egress 出口同源生效。`--charset <字符集>`：盲注字节提取的候选字符类区间，未命中回退全区间二分（默认行为不变）。`--fingerprint`：把已采集信号汇总成 `summary.fingerprint`，**不主动探测、未显式指定时不猜 OS**。REST 侧同名四键（`os`/`encoding`/`charset`/`fingerprint`）均严格校验 |
| 协议形态与宿主钩子（[D199] 对标 sqlmap） | `--chunked`：请求体 `Transfer-Encoding: chunked` 分块发送（仅 HTTP/1.1 带体请求，h2 原生分帧无此语义）；`--skip-urlencode`：注入值不做百分号编码（自解码/二次解码网关；值里的 `&`/`#` 会改 query 结构，调用方自担）；`--skip-xmlencode`：XML/SOAP 注入值不做实体转义（默认转义保证 XML 结构完整）；`--skip-waf`：跳过 WAF 指纹识别/主动探测阶段（只省请求，检测中拦截判定与自适应重跑不变）；`--retry-on <正则>`：状态码命中即重试，复用 `--retries` 余量；`--crawl-exclude <正则>`：爬虫排除 URL（登出/危险动作页不入队不取页）；`--alert <命令>`：命中时执行宿主命令（**仅单目标模式**），只认命令行字面量，不进 `--config`/REST、不插值目标数据，命中条数与风险等级走 `SQLI_ALERT_FINDINGS` / `SQLI_ALERT_RISK` 环境变量 |
| 安全护栏与授权 | `--authorized` `--confirm-destructive` `--confirm-form-writes` `--poc-redact-auth` `--no-poc-redact-auth` `--no-production-mode` `--no-xp-auto-enable` `--no-validation-skip` `--yes` `--allow-inconclusive` |
| 已移除的占位参数（**收参数但不生效**，仅为兼容旧命令行） | `--no-escape` `--union-char` `--max` `--days` |
> ⚠️ 上表 `--max` / `--days` 指**扫描侧**的占位（收下即丢弃，无效果）。`node server/bin/cli.js ledger prune --max=N` 是 **ledger 子命令自己的参数**，仍然有效，两者同名不同义。

**三处必须知道的口径**（README 别的章节也有展开）：

- **`--authorized` 是红线**：`--os-cmd` / `--sql-shell` / `--file-read` / `--file-write` 四个利用通道**双闸门**——必须显式声明已获授权，且进程环境设 `EXPLOIT_ENABLED=1`；缺一即拒启动。
- **`--risk 3` 默认不放高危 payload**：`--confirm-destructive` 是显式放行口；靶场/自建演练用 `--no-production-mode` 等价声明。
- **`--insecure` 会关闭 TLS 校验**（失去中间人防护），报告与会话会告警。
- **PoC 凭据默认脱敏**：Cookie/Authorization 在报告 curl/raw 中打码；确需复制即跑时用 `--no-poc-redact-auth` 显式关闭（关闭后报告与台账会明文保存会话凭据）。
- **自动发现的表单 POST 默认不投放**：需 `--confirm-form-writes`（或 UI 同名开关）显式确认；logout/delete/remove/update 等高风险 action 即使确认也会跳过并在报告 `summary.constraints` 中说明。

## 后端 API

下表由 `npm run readme:check` 与代码注册**双向核对**（`server/index.js` 的挂载点 + 各 router 的注册行）：
表里写了不存在的端点会红，代码新增端点而表里漏写也会红。同一批路由双挂载在 `/`（Tauri 版），
下表只列 `/api` 口径（Web 版）。

| 端点 | 方法 | 说明 |
|------|------|------|
| `/api/health` | GET | 健康检查（版本与 package.json 同源，另回显鉴权/利用开关与 Node 版本；含 `egressPolicy`：`{ level, allowCidrs, cloudMetadataBlocked }` 出站策略态） |
| `/api/scans` | GET | 服务端历史清单：台账 + 在途扫描合并（需 token，含目标 URL） |
| `/api/scan/start` | POST | 启动扫描（占一个并发槽；目标先过 SSRF 与 scope 校验；body 可含 `redactPasswords: true` 开启报告凭据脱敏） |
| `/api/scan/:id` | GET | 实时报告快照（含 `status`/`state` 运行态；上下文回收后回退台账并标 `source`） |
| `/api/scan/:id/events` | GET | SSE 进度流（EventSource 无法设自定义头，token 可走 query；按 Last-Event-ID 回放） |
| `/api/scan/:id/stop` | POST | 停止扫描（未知 id → SCAN_NOT_FOUND；已终态不改写状态） |
| `/api/scan/:id/pause` | POST | 暂停扫描（暂停在**请求边界**生效：期间不再向目标发包） |
| `/api/scan/:id/resume` | POST | 恢复扫描 |
| `/api/scan/:id/report` | GET | 获取报告（与导出同源，含可复制的 PoC 与人工裁决；内存回收后读台账） |
| `/api/scan/:id/findings/:findingId/triage` | PATCH | 人工裁决（body：`status=open/confirmed/false_positive/accepted_risk` + `note`；findingId 可用 vuln.id 或稳定 findingKey；不改变 verdict/退出码） |
| `/api/scan/:id/report/export` | GET | 导出报告（json / html / csv / markdown / md / db-json / sarif；无拖库数据的 db-json → 400；`?redactPasswords=1` 运行时覆盖脱敏） |
| `/api/scan/:id/report/ai` | POST | AI 报告生成（数据外发为 opt-in，未设端点即拒绝；超时矩阵见 `/report/ai/limits`） |
| `/api/scan/:id/report/ai/configs` | GET | AI 可用配置清单（不回显 Key） |
| `/api/scan/:id/report/ai/limits` | GET | [D275] 生效超时矩阵（request/total/stepwise，默认 600s/600s/120s） |
| `/api/scan/:id/point/:pointId/retest` | POST | 单点复测（交付场景：修完要能证明确实修好了） |
| `/api/scan/:id/diff` | GET | 两次扫描差异对比 |
| `/api/payloads` | GET | payload 模板清单 |
| `/api/tampers` | GET | tamper 插件清单 |
| `/api/exploit/capabilities` | GET | 利用能力清单，**由 Exploiter 的接管能力表推导**（附 `matrix`：各能力的 risk / requiredPriv） |
| `/api/exploit/sql` | POST | SQL 执行（需 `EXPLOIT_ENABLED=1` + 显式 authorized）。两种入参：手工 `target+point+dbms`，或 `scanId`+`pointId` 直接沿用扫描点位、定库结果与会话。严格模式下需 `authDeclaration`（operator/scope/timestamp/validWindowMs） |
| `/api/exploit/file-read` | POST | 目标文件读取（同上） |
| `/api/exploit/file-write` | POST | 目标文件写入（同上） |
| `/api/exploit/os-shell` | POST | OS 命令执行（同上；MySQL 需 sys_eval UDF，缺失时如实返回失败原因） |
| `/api/exploit/reg-read` | POST | [D200] Windows 注册表读（对标 sqlmap `--reg-read`；仅 MSSQL `xp_regread`。读类 scope 声明即可；`key` 必填、`value` 可选） |
| `/api/exploit/reg-add` | POST | [D200] Windows 注册表写（对标 sqlmap `--reg-add`；仅 MSSQL `xp_regwrite`。写类：显式 scope + `confirmDestructive:true`；`key/value/data` 必填，`type` 默认 REG_SZ） |
| `/api/exploit/reg-del` | POST | [D200] Windows 注册表删值（对标 sqlmap `--reg-del`；仅 MSSQL `xp_regdelete` 按值名删除、不可逆。写类双闸同上；`key/value` 必填） |
| `/api/exploit/side-effects` | GET | [D90] 查看某次扫描的**写副作用登记**与清理计划（`?scanId=`）。**只读、不需 EXPLOIT 门** —— 关掉利用能力后仍能查残留，否则运维看不见痕迹反而更危险 |
| `/api/exploit/side-effects/cleanup` | POST | [D90/D250] 执行写副作用清理（P2-5：把人工条款 R5/R6 变成代码能力）。**与写类端点同门控**（`EXPLOIT_ENABLED=1` + 授权声明 + scope 声明）——清理会对目标再发一次命令/写请求，绝不绕过门控；按登记类型路由：SQL 类撤销（`DROP FUNCTION` / 反向 DML）走 sql-shell，文件/注册表走 os-shell；默认不自动执行（扫描器自作主张再动目标比不清理更危险） |

> **授权声明**（`authDeclaration`）：利用操作在 `AUTH_DECLARATION_STRICT=strict`（默认）下需结构化授权声明 `{ operator, scope, timestamp, validWindowMs }`——`scope` 覆盖目标、`timestamp` 在有效窗内。`lenient` 模式兼容旧 `authorized: true` 布尔自证。配额超限返回 `QUOTA_TARGET_EXCEEDED` / `QUOTA_FANOUT_EXCEEDED`；声明问题返回 `AUTH_DECLARATION_MISSING` / `AUTH_DECLARATION_INVALID` / `AUTH_SCOPE_MISMATCH` / `AUTH_DECLARATION_EXPIRED`。审计落盘 `ledger/auth.jsonl`。
| `/api/sqlmap/status` | GET | sqlmap 是否可用（不返回脚本路径） |
| `/api/sqlmap/start` | POST | 启动一次 sqlmap 桥接扫描 |
| `/api/sqlmap/:id/events` | GET | sqlmap 扫描 SSE 事件流 |
| `/api/sqlmap/:id/report` | GET | 取 sqlmap 扫描报告 |
| `/api/sqlmap/:id/report/export` | GET | 导出 sqlmap 报告（`?format=json\|markdown\|md`；html/csv/sarif 属内置引擎渲染器，桥侧显式 400 而非静默降级） |
| `/api/sqlmap/:id/diff` | GET | 与基线扫描比差异（`?base=<scanId>` → `added`/`removed`/`unchanged`；缺 base 或任一侧不存在 ⇒ 显式错误码，不返回空 diff） |
| `/api/sqlmap/:id/stop` | POST | 停止 sqlmap 扫描 |

## 环境变量

| 变量 | 默认值 | 说明 |
|------|--------|------|
| `HOST` | `127.0.0.1` | 监听地址 |
| `PORT` | `4567` | 监听端口 |
| `SCAN_API_TOKEN` | 无 | API 认证 Token（**非回环监听时必填**，见下） |
| `SCAN_API_TOKEN_FILE` | 无 | 从文件读取 Token（Docker/K8s secret 挂载优先于此项） |
| `SCAN_API_ALLOW_NO_TOKEN` | `0` | 置 `1` 显式接受无鉴权（仅隔离网络；非回环时会打显著告警） |
| `SSRF_ALLOW_PRIVATE` | `0` | 置 `1` 豁免严格层（回环/私网），不豁免基础层（云元数据仍拒） |
| `SSRF_ALLOW_CIDRS` | 无 | 逐段放行 CIDR（逗号分隔，支持 IPv4 与 IPv6，如 `10.0.0.0/8,2001:db8::/32`）；非法项忽略并告警 |
| `EXPLOIT_ENABLED` | `0` | 开启利用能力（=1 启用）；开启后仍需结构化授权声明（`authDeclaration`）或 `AUTH_DECLARATION_STRICT=lenient` 兼容旧布尔 `authorized:true` |
| `AUTH_DECLARATION_STRICT` | `strict` | 授权声明严格模式：`strict` 要求结构化 `authDeclaration`（operator/scope/timestamp）；`lenient` 兼容旧 `authorized:true` 布尔自证 |
| `QUOTA_TARGET_MAX` | `20` | 单凭据时间窗内最多不同目标数（超限 → `QUOTA_TARGET_EXCEEDED`） |
| `QUOTA_FANOUT_MAX` | `5` | 单凭据同时最多活跃扫描数（超限 → `QUOTA_FANOUT_EXCEEDED`） |
| `QUOTA_WINDOW_MS` | `3600000` | 配额时间窗（毫秒，下限 60000） |
| `AUDIT_SINK_FAIL_MODE` | `strict` | 审计 sink 不可写时：`strict` 拒绝执行（不静默放行）；`lenient` 告警但放行（仅本地开发） |
| `TIMING_BASELINE_MIN_SAMPLES` | `5` | 目标级时间基线返回所需最少样本数（不足时降级为扫描内基线） |
| `TIMING_BASELINE_MAX_HOSTS` | `1000` | 目标级时间基线 LRU 上限（超限淘汰最旧 host） |
| `TIMING_BASELINE_EWMA_ALPHA` | `0.3` | 时间基线 EWMA 平滑因子（0-1，越大越偏向新样本） |
| `ALLOWED_ORIGINS` | `http://localhost:5173` | 跨域白名单 |
| `SCAN_LEDGER_MAX` | 无 | 台账条目上限：保留最近 N 条，更老的连目录一起删除。**未设 = 不淘汰**（默认不清任何历史） |
| `SCAN_LEDGER_MAX_DAYS` | 无 | 台账保留天数：按 `finishedAt` 淘汰过期条目。**未设 = 不淘汰** |
| `REQUEST_SCRIPT_DIR` | 无 | 自定义请求变换脚本（`--request-script` / `config.requestScript`）的**白名单根目录**。未设时一律拒绝加载任何脚本 —— 脚本会改写 URL 与报文、且运行在持有客户凭据与出口策略的那一层，属代码注入面，故不给自由路径 |

> 台账保留策略默认关闭 —— 扫描产物是有损删除，不能因为升级静默清掉历史。
> 需要时才配置上面两项（或手动 `node server/bin/cli.js ledger prune --max=50`）。
> 淘汰是「目录 + 索引」成对移除：被淘汰的 `scanId` 不会再出现在 `GET /api/scans` 里，
> `GET /scan/:id/report` 也如实返回 404，而不是留半份数据。

### 部署安全基线（2026-09-17 起，fail-closed）

引擎能对任意可达目标发起扫描与拖库，因此**暴露面的默认值必须是"起不来"而不是"裸奔"**：

| 监听 | 未设 Token | 结果 |
|---|---|---|
| `HOST=127.0.0.1`（默认 / docker-compose / 桌面版） | ✅ 允许 | 无鉴权但仅本机可达，启动打 WARN |
| `HOST=0.0.0.0` 等网卡地址（Docker 容器必需） | ❌ | **拒绝启动**并打印修复指引（设置 `SCAN_API_TOKEN` 或 `SCAN_API_TOKEN_FILE`，或改回 `HOST=127.0.0.1`） |
| 任意 + `SCAN_API_ALLOW_NO_TOKEN=1` | ✅ 允许 | 显式接受风险，启动打显著 WARN |

```bash
# 生成 token（compose 已要求必填，缺省会拒绝启动）
openssl rand -hex 32   # 或：node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
docker compose up -d   # SCAN_API_TOKEN 未设置时 compose 直接报错
```

Web 端在鉴权启用后需填写一次 token：首次请求遇 401 会弹出输入框（写入 `localStorage.scanApiToken`），
或构建期注入 `VITE_SCAN_API_TOKEN`。

### 桌面版（Tauri）引擎连接（2026-09-17 起）

旧实现把 sidecar 写死在 `127.0.0.1:4567` 且无鉴权：本机任何进程都能连上这个"能扫能拖库"的引擎，
甚至可以先占 4567 冒充引擎（WebView CSP 允许该 origin）截获目标 Cookie 与拖库结果。现在：

- **端口**：优先 4567，被占用则自动改用空闲端口（不再与应用一起"起不来"）；
- **一次性 token**：引擎用 `crypto.randomBytes(32)` 生成，经 stdout `ENGINE_TOKEN=…` 回传给壳，
  壳通过 `get_engine_info` 命令交给前端自动注入，用户无感；
- **失败不崩**：sidecar 缺失/启动失败只广播 `engine-exit`，前端给"重启引擎"入口（旧实现 `expect` 直接 panic）。

**目标认证能力实测口径（2026-09-14 起）**：Basic / Digest / NTLM 均已实现并接线 ——
NTLMv1 三步握手 + 自实现 DES（`core/desEcb.js`，不需要 `--openssl-legacy-provider`）；
逐项状态与验证命令见 [docs/检测与定库-实测口径.md](docs/检测与定库-实测口径.md)。

## 架构

```
src/          ← React + TypeScript + MUI + Vite（前端，`src/App.tsx` 入口）
    ↓ REST API
server/       ← Express + Node.js（后端，`server/index.js` 入口）
    └── src/
        ├── engine/   # 检测引擎（9 种检测器 + Extractor + Exploiter）
        ├── core/     # 核心模块（tamper / WAF / DB 驱动 / OOB 接收）
        └── api/      # API 路由（scan / exploit / tamper / health）
```

> **检测器统一契约（D257）**：13 个检测器共用同一执行入口 `Detector.run()` 与
> 判定/提取算子声明（`engine/detectorSupport/detectorContract.js`）——命中必须带证据与载荷、
> 未结论必须带原因并与命中互斥；一阶调度层（fast/slow）由 `scan/strategyOrder.js` 派生，
> 不再另写数组。详见 [docs/检测器统一契约-D257.md](docs/检测器统一契约-D257.md)。

## 测试

```bash
# 前端测试（583 个用例）
npm test

# 服务端测试（4418 个用例）
cd server && npm test

# 全部测试
npm run test:all
```

> 下方「项目状态」里的测试数与覆盖率**不是手写的**，唯一来源是 `docs/_facts.json`
> （由 `npm run facts:refresh` 实跑采集）。`npm run facts:check` 会校验二者是否一致，
> 已接入 `check:all` 与 CI —— 数字对不上就红，避免文档口径静默漂移。
> 补测后若数字变化，跑 `npm run facts:fix` 一键回写 README。

```bash
npm run artifact:drift   # 入库的 e2e 基线产物必须等于当前代码跑出来的那份（只忽略时间戳）
```

> 与上面那条不同源的另一半：`facts` 管"README 抄的数字新不新"，`artifact:drift` 管
> "**入库的 e2e 报告本身**还是不是当前代码生成的"。仓库里躺过一份连印五天
> 「tamper 后检出」而两列实测全为 `-` 的基线（09-20 生成、09-25 才发现），
> 当时**没有任何门禁会因它变红**。现在 CI 的 `e2e-self-contained` job 在 run-all 之后跑这道，
> 三处接线（package.json / ci.yml / ci-local）由 `server/tests/artifactDrift.wiring.test.js` 钉住。

## 项目状态

- TypeScript: 零错误
- 前端测试: 583/583 通过（覆盖率门禁 stmts 93.31 / branch 84.53 / func 81.02，阈值 88/77/67）
- 服务端测试: 4418 用例（4412 pass / 0 fail / 6 skip，并发口径 2026-11-26 复测；6 skip 为环境依赖显式跳过。覆盖率 lines 95.32 / branch 81.53 / func 89.44，阈值 85/74/77）
- 一键扫描: `npm run scan -- -u <url>`（CLI 一条命令产出 HTML/JSON/Markdown 全套报告 + manifest，退出码可直接进 CI 门禁）
- Tamper 插件: 234 个（含批次 D3 新增 scalarselectinline；含 v24 增量 20 个，对齐 sqlmap 官方 tamper 全集，含官方 CRS/libinjection 实测组合 uniontable+odbcbrace；含批次 D13 新增 5 件上游形态变体 *nospace/*open/*block，真机 A/B 判决前不进默认链）
- WAF 绕过能力: 200+ 插件链式组合，覆盖 62 个 WAF 厂商指纹识别 + 推荐

## 性能

**手法**：请求数不是估的 —— 用记录型 stub 顶替 `core/httpClient.js` 逐条记账，
因此**不需要网络、不需要靶场、不需要数据库**也能精确计数（`e2e/perf/request-budget.probe.mjs`）。
这突破了「性能结论必须上靶场」的死结，也让性能成为可回归的量。

```bash
npm run perf:budget    # 打印分检测器明细（含 CPU 时间）+ 提取阶段直连路径 + 跨检测器重复请求 + 未采样通道清单
```

> ⚠️ 本节**刻意不写死数字**：探针结果随 `level/risk/technique` 与目标响应形态变化，
> 写进文档就会漂移（本仓已多次踩「文档现状段过期」）。要数字就跑上面那条命令。
> 参考量级：2026-10-03 最小配置 + 安全点实测约 **96 请求**，
> 其中「跨检测器字节级完全相同」的重复请求仅 1 种 × 5 份（约 5%，且是**上界** ——
> 能否复用要先证各检测器要的 baseline 语义等价）。

**未采样通道（别当成「无浪费」）**：`time` / `stacked` / `oob`（会真 sleep 或需真靶场）、
提取阶段的完整拖库链 `extractScope.extractAll`（需伪造 ScanManager，[D237] 明示不硬凑）、
WAF 自适应重跑路径（需真被拦截，实测 +40~60 请求/点）。
**[D237] 已收口一段盲区**：提取阶段**直连 HTTP 的四个代表路径**（guessColumns /
extractProof / extractInlineProof / enumerateDatabases，全经 `Extractor._send` 收敛到
同一 httpClient）已用同款 stub 离线计数（安全页 = 无回显最坏场景）。

**优化纪律**：`compactErrorTemplates`（按机制族裁剪报错模板）默认**关闭** ——
干净场景零损失，但 CRS PL1 技术位会掉 2 个。本仓口径是**不用检出能力换请求数**，
任何性能优化的验收都必须包含 WAF 场景。

**速度对照（sqli-labs 复刻靶场 23 关，产物 2026-10-13，双方各 3 轮 · 检出多数决 · 耗时取中位）**：
本工具平均 **101ms/关**，sqlmap 1.10.7（`--level=1 --risk=1 --technique=BEUSQ`）平均 **2.2s/关**
—— 约 **22× 快**，检出 **23/23 vs 14/23**（仅我方命中 9、仅 sqlmap 命中 0、双方均未检出 0）。
⚠️ 与 2026-10-03 那份同口径产物**逐位复现**（同为 23/23 vs 14/23，我方 116ms→101ms）⇒ 这条数字可复跑、不是一次性快照。
⚠️ 此前本行写的是「产物 2026-09-16：335ms/关、23/23 vs 15/23」——那是两轮口径的旧产物，
仓库里更新的 10-03 定版已是一致地 **14/23**；旧行把「sqlmap 少一轮测量」写成了「sqlmap 多检出一关」。
⚠️ 靶站是 `e2e/sqli-labs/sqli-labs.py`（本项目自写的 Python 复刻，非上游 PHP 仓库），
双方同靶站同条件 ⇒ 这是**同题对照**而不是外部真值；复跑：`node e2e/sqlmap-benchmark/run.mjs --runs=3`。

### ⚠️ 已知问题与修复记录（黑盒评测）

独立第三方评测靶场 `e2e/blackbox-lab/`（刻意不复用项目自带靶场，避免作者自证）：真 MySQL 8.0.28，
22 靶点 = 15 漏洞点（真值 15/15 成立）+ 7 安全对照（真值 7/7 防护确认）。当期结论：
**扫描覆盖 22/22；默认档 r1 检出 10/13、实战档 r2 检出 13/13、安全点误报 0/7**；
同题对照 sqlmap（level 1）：检出 7/13、误报 0/7。

历次缺陷（P0 / P1-A..G）的根因、修法、修复验证，以及「修复同时推翻一组此前对外数据」的
完整记录见 [docs/blackbox-lab-已知问题与修复记录.md](docs/blackbox-lab-已知问题与修复记录.md)。

### WAF 绕过能力实测口径（2026-09-19 重写：旧数字已作废）

> ⚠️ 本节曾于 2026-09-19 被整体推翻过一次：旧数字出自保真度只有 60.7% 的自实现 SecRule 执行器，
> 用 CRS 官方回归集修准后（99.3%）同一批探针的结论完全变了。完整历史见
> [docs/waf-绕过能力实测口径.md](docs/waf-绕过能力实测口径.md)。

| 档位 | tamper off | tamper on | 自动选链 | 结论 |
|---|---|---|---|---|
| **PL1（CRS 默认部署档 —— 客户线上真正面对的）** | 8 | 8 | 8 | 现有探针本就能通过默认部署的 CRS，**挂链无可证增益** |
| **PL2** | 0 | **1** | 0 | **全仓目前唯一观测到「挂链有净收益」的档**：off 0 → on 1（orderby 的 error 通道） |
| **PL3（全规则最严档）** | 0 | 0 | 0 | 现有 tamper 链对 942 家族**无可证绕过** |
| **PL4** | 0 | 0 | 0 | 与 PL3 同形 —— **断崖在 PL1→PL2，之后是平的** |

- 上表是「技术位合计」，**不是绕过率** —— 不要写成 `N/M` 分数或百分比对外引用；PL2 那格是
  1 个技术位且出自自实现执行器口径。安全对照：四档均零误拦。复现：`npm run acceptance`
  （`waf-real` / `waf-auto` 两套件，事实数字进报告）。
- 执行器保真度门禁（`crs-fidelity`，CRS 官方回归集钉执行器自身）：**族 942 99.6% / 族 930 100.0%，
  两族各 0 未点名分歧 → PASS**。修复过程与缺陷注入复验见迁移文档。
- ⚠️ **2026-09-27**：真实 ModSecurity 引擎已首次实测（真 `owasp/modsecurity-crs:nginx` 容器）——
  当时记录为真机判「有绕过效果」的插件 PL1 74 / PL3 72。**⚠️ 这两个数字现已禁止引用**：
  09-28 复查时它的 CI 报告产物已不在（只保留了后两轮），而三轮之间样本集、镜像 digest、
  PARANOIA/阈值、放行判据全部一致 ⇒ 无法复现、也无法解释它与后一轮的差 9 倍。此处保留仅作
  过程留痕。**仍禁止对外声明真实 WAF 下的绕过率**，逐条数字与三条理由见
  [docs/archive/WAF-真机对拍-2026-09-27.md](docs/archive/WAF-真机对拍-2026-09-27.md) 与
  [2026-09-28 第七节](docs/WAF-真机对拍-2026-09-28.md) 的 7.3。
- ✅ **2026-09-28**：靶站换真 MySQL，口径从「放行」升级为**「打穿」**——同一条样本要同时满足
  过了 WAF **且** SQL 真的执行并吐出证据。PL1/PL3 真机**打穿**插件各 **1** 个（`unionvaluesrow`），
  而同口径下**放行**的是 **8** 个：**「放行 ≠ 打穿」由此第一次被量化（差 8 倍）**；安全对照 0 误拦。
  ⚠️ 本批样本的直连打穿上界只有 **1/8** ⇒ **仍禁止对外声明真实 WAF 下的绕过率**（分母是 1，
  不具统计意义）；且 CI 里设 `MODSEC_REQUIRE_DB=1`，真库不在位时对拍直接失败、不降级出数。
  数字、边界与一处待查差异见 [docs/WAF-真机对拍-2026-09-28.md](docs/WAF-真机对拍-2026-09-28.md)。
  （上两条为**旧样本集**（8 条、单注入点）下的数字，与下一条不可横向比。）
- ✅ **2026-09-28（第三轮）**：样本集扩到 **15 条并自带上下文**，靶站注入点从 1 种扩到 3 种
  （`WHERE id = ${raw}` / `WHERE name = '${raw}'` / `WHERE id IN (${raw})`，对应真实业务里
  最常见的三种裸拼写法）。起因是上一轮直连上界只有 1/8 —— 根因不是 WAF 强，而是
  **样本与靶站形态不匹配**（字符串上下文的样本拼进数值注入点 = 语法错误）。同批把打穿判据
  收紧为「报错里也必须出现注入标记」。
  **CI `modsec-live` 已出数**（镜像 digest 与 CRS 4.29.0 随报告固化）：**直连打穿上界 7/15**
  （闸门 `MODSEC_MIN_UPPER=4`，不够就红、不静默出数），真机**打穿**插件 **1** 个
  （`unionvaluesrow`，2/15；它自己的直连上界同为 7/15，故按可打穿样本计 2/7），
  同口径**放行** PL1 **24** / PL3 **23** 个 ⇒ **「放行 ≠ 打穿」差一个数量级**；安全对照 0 误拦。
  ⚠️ 分母仍只有 7、打穿插件只有 1 个 ⇒ **依然禁止对外声明真实 WAF 下的绕过率**。
  逐样本判定、逐链矩阵与三条口径见
  [docs/WAF-真机对拍-2026-09-28.md](docs/WAF-真机对拍-2026-09-28.md) 第六、七节。
- ✅ **2026-09-29（第四轮）**：注入点形态从 3 种扩到 **5 种** —— 补上真实业务里同样高频、
  但**逃逸前提完全不同**的两处：搜索页 `LIKE '%q%'`（要先闭合 `%'`）与列表页排序
  `ORDER BY ${sort}`（不在 WHERE 里，等值/union 那套前提整个不成立）。PHP 与 Python 的差别
  只在字符串怎么拼，落到 SQL 是同一句 ⇒ 形态按 **SQL 拼接位置**划分。样本 15 → 19 条。
  **CI 实测：直连上界 7/15 → 10/19**；新形态 4 条里 3 条打穿（like 的两条 + `ORDER BY` 的
  报错取数 —— **排序位置不是安全位置**）；真机**打穿**插件**仍只有 1 个** `unionvaluesrow`
  （2/19，其直连上界 10/19 ⇒ 2/10），**放行** PL1/PL3 各 **25** 个；0 误拦。
  ⚠️ **形态变多 ≠ 绕过链变多**：本轮改善的是「尺子」（分母 7→10、靶点 3→5 类），
  **没有发现任何新的打穿链**；分母仍只有 10 ⇒ **依旧禁止对外声明绕过率**。
  详见 [docs/WAF-真机对拍-2026-09-28.md](docs/WAF-真机对拍-2026-09-28.md) 第八节。
- ✅ **2026-10-04（第五轮）**：上界 10/19 固化；新增语义保持型变换 `scalarselectinline`
  （FROM-less 标量子查询内联，真 MySQL 实证报错逐字节一致）——真机 19 条全拦：
  **错误注入形态的指纹不止 SELECT**，单变换路线性价比证伪并留证。
- ✅ **2026-10-05（链对拍首发）**：modsec-live 从「单插件」升级为**「链」**对拍——引擎实际
  部署的是链，联合指纹效应首次被真机检验。7 条链的结果：**旧首选链
  `dash2hash×hexliterals` 真机 0 打穿 0 放行**（本地口径 tamper on 5/5 与真机天花板首次
  实测背离）；**`unionvaluesrow+dash2hash` 2/19 打穿**，是唯一真机有效的形态 ⇒ 推荐表
  已按真机证据重排（真机打穿链提为第一顺位）。定版表：
  [docs/WAF-真机链对拍-2026-10-05.md](docs/WAF-真机链对拍-2026-10-05.md)。
  ⚠️ 分母仍只有 10 ⇒ **维持禁止对外声明绕过率**；但「推荐链按真机证据排序、而非按本地
  自实现口径排序」自本轮起成立。
- `npm run waf-validate`（e2e/waf-lab，自写正则模拟器）的数字仅作插件自检，**禁止对外**。

### 红队实战评测（ground-truth 真值对照）

`e2e/redteam-lab/` 是一套**带地面真值的实战评测**：26 个靶点（19 个真实漏洞点 + 7 个安全对照），
覆盖数值/字符串/LIKE/ORDER BY/报错/布尔/时间/POST/JSON/Cookie/Header/Path/Base64/二阶/堆叠/WAF 守卫。

```bash
npm run lab:redteam     # 拉起环境（MySQL + PG + 靶场，同进程常驻）
npm run redteam:truth   # 用已知 payload 重建地面真值（selftest）
npm run redteam:r2      # 调参口径扫描（level 3 / risk 2 / 全技术）
npm run redteam:report  # 汇总（含 sqlmap 同题对照）
```

**实测（2026-09-12，真 MySQL 8.0.28）**：

| 口径 | 检出 | 说明 |
|---|---|---|
| R1 开箱即用（level 1） | 18/19（95%） | 唯一漏项是 Cookie 点——level 1 不测 Cookie，**与 sqlmap 的默认行为一致** |
| R2 调参（level 3） | **19/19（100%）** | 全中 |
| 安全对照（7 个安全点） | **误报 0** | 参数化/随机/500/403/重定向/静态资源 |

> ⚠️ **口径沿革（2026-10-17 D91 推翻记录）**：上表 19/19 的原始证据为 2026-10-05 三轮复测
> （axios 1.18.1）。2026-10-17 全量 acceptance 实测 **18/19** —— D11-cookie 因 axios 1.20.0
> 同名大小写头合并行为变化出现**静默假阴性**（`--header "cookie:"` 双处存储被夹击，服务端
> 永远收到原值）。D91 已修复并复跑恢复 19/19；**现行结论以修复后复跑为准**
> （`e2e/redteam-lab/results-r2.json`，台账 `detect-benchmark-redteam-26-d91`），
> 旧三轮证据已按 §3.5 标 refuted。复跑命令：`node e2e/redteam-lab/run-scan.mjs r2`。

> docs/ 下文档的分组导航见 [docs/INDEX.md](docs/INDEX.md)（`npm run docs:index` 重新生成）。
> **对外可信度一页看 [docs/质量台账.md](docs/质量台账.md)**（[D178] 自动生成：门禁项数 / 用例 /
> 覆盖率 vs 阈值 / 结论台账状态分布；手改即红 `node scripts/quality-ledger.mjs --check`）。
> **2026-10-13 起分两层**：`docs/` 根只放**现行**文档（42 篇：设计/PRD/实测口径/手册/门禁纪律），
> 「某一天的评估、审计、批次战报」一律进 [docs/archive/](docs/archive/INDEX.md)（40 篇，含同系列
> 更晚一份的取代指向）。归档规则与"为什么不删"见该索引页首——归档 ≠ 删除，被证伪的旧结论原样留着。

### sqlmap 同题对照（定版：26 靶点 × 3 轮，2026-10-04）

> **能力面对标另有底账**：[docs/sqlmap-对标底账.md](docs/sqlmap-对标底账.md)（[D197] 自动生成）。
> 它回答的是「sqlmap 1.10.7 的 **222** 个能力面**逐项**在本仓处于哪一态」（同名同义 / 等价异构 /
> 默认即覆盖 / 部分覆盖 / 缺口 / 明确不做），与下面的**检出效果**对照是两件事：
> 底账里写「等价异构」只表示有落点，够不够用必须回到本节的同题复跑与真机靶场。
> 复验：`npm run sqlmap:parity`（校验）/ `--write`（重生成）/ `--selftest`（判据自证）/
> `--refresh`（重跑本机 sqlmap 报上游选项面漂移）。
> ⚠ 引用覆盖率时不得只报一个百分数：`明确不做`（武器化、目标发现、自更新等 29 项）
> 既不该算进「未覆盖」，也不能从分母里踢掉 —— 整张分布一起引用。

```bash
# 先起靶场环境（常驻），再跑两侧多轮对照
node e2e/redteam-lab/env.mjs &
node e2e/redteam-lab/sqlmap-bench.mjs --runs=3      # sqlmap 侧（默认档 level1/risk1）
node e2e/redteam-lab/run-scan.mjs m1                 # 引擎侧默认档 × 3 轮（m2/m3 同）
node e2e/redteam-lab/strict-compare.mjs --runs=3     # 合并出定版表

# 强档对照（[D194] 双方同升 level3/risk2，检验默认档领先是否只在浅档成立）
node e2e/redteam-lab/sqlmap-bench.mjs --profile=hard --runs=1   # sqlmap 强档 → results-sqlmap-hard.json
node e2e/redteam-lab/run-scan.mjs r2-1                           # 引擎强档（r2-2/r2-3 多轮同）
node e2e/redteam-lab/strict-compare.mjs --hard                   # 合并出强档表 → redteam-strict-hard.md
```

| 指标（同分母：19 漏洞点 + 7 安全点） | sqli-scanner（默认档） | sqlmap 1.10.7（--level 1 --risk 1） |
|---|---|---|
| 漏洞检出 | **19/19** | 14/19（D102 重判；原表 16/19 已作废） |
| 安全点误报 | **0/7** | **0/7**（D102 重判；原表 6/7 系判定脚本自伤，已作废） |
| 命中场景中位耗时 | **0.7s** | 21.7s |

- 双方各跑 3 轮，检出取多数决、耗时取中位；**两侧结果全部逐轮稳定（零抖动）**。
- 引擎 19/19 为 2026-10-05 修复 cookie 点位生成门（testHeaders 显式开启时任档位生效）
  后的三轮复测；修复前 18/19（D11-cookie 与 sqlmap 同漏，见 CHANGELOG 批次 D6）。
- **该表数字已于 2026-10-17 经 D91 推翻重做**：10-17 acceptance 实测 18/19（axios 1.20.0
  同名大小写头合并致 D11-cookie 静默假阴性），D91 修复后复跑恢复 19/19。
  **引用本表时以 D91 修复后复跑（`results-r2.json`）为准**；10-05 三轮证据台账标 refuted。
  耗时中位 747ms/0.7s 未随 D91 重测，**不再对外引用**。
- **sqlmap 侧数字已于 2026-10-18 经 D102 重判**：`sqlmap-bench.mjs` 的命中正则裸词 `/injectable/`
  把「do not appear to be injectable」判成命中、且 `pos && !neg` 会反向误杀 ⇒ 原记的
  16/19、6/7 实际为 **14/19、0/7**（D14-base64 / D15-param-del 是 sqlmap 真漏；
  6 个安全点旧「误报」全为脚本自伤）。重判不重跑：`rescore-sqlmap-logs.mjs` 对原日志重算
  → `results-sqlmap-runs3.rescored.json`。**旧数字保留于 CHANGELOG D102 作废留痕，不得再引用。**
- 引擎的差异化能力点：`E15-second-order`（二阶跨角色）引擎 3/3 检出、sqlmap 0/3。
- 完整逐靶点表与轮次明细：`docs/sqlmap-benchmark/redteam-strict-runs3.md`（由
  `strict-compare.mjs` 从双侧多轮原始结果合成，可复现）。

口径边界：SQLite 靶场 + 浅档对照（引擎侧刻意不用 R2 高档结果参与对比，档位须与
sqlmap --level 1 对等）。**强档对等对照自 [D194] 起可用**（`--profile=hard` /
`strict-compare.mjs --hard`，双方同升 level3/risk2，结果见
`docs/sqlmap-benchmark/redteam-strict-hard.md`）。已作为 `redteam` 套件纳入 `npm run acceptance`
（需先起靶场；CI 里起不来则按 SKIP 处理，不假绿）。

### 接口靶场（`npm run e2e:api-range`）

其余 e2e 大多 `import ScanManager` 直接驱动引擎 —— 那验证的是**引擎**；这一套只走 HTTP，
逐条核「接口有没有把能力交付到用户手上」。它自带一套真实靶场：
真 MySQL 8.0.28（隔离沙箱）+ mysql2 直连靶站（url/body/cookie/header 四类注入位 + 会话依赖端点 +
可"打补丁"开关）+ 本地 OpenAI 兼容假端点（AI 报告那条外发链路）。
对接**真实**本地网关（Ollama / 自建代理）的运维手册见 [docs/AI-网关-runbook.md](docs/AI-网关-runbook.md)，
链路级验收套件 `ai-gateway`（opt-in，网关未就绪诚实 SKIP）随 [D228] 入仓；
[D276] 起另有确定性 mock 网关套件 `node e2e/ai-gateway-lab/run-mock.mjs`（真 HTTP + 真 ReportAI
代码，断言三角色/分步 5+5、脱敏零泄漏、D275 边界章节与 usage 累加；进 `gate:close` 与 CI，
不依赖外部模型，但只证链路事实、不证文风质量）。分步章节的有界并发（[D277]）默认串行，
可显式 `AI_REPORT_STEPWISE_CONCURRENCY=2..4` 缩短慢网关整场耗时；单章审阅硬上限（[D278]）
默认 16000，正常章节必须完整送审，超限章节如实标 `partial`、绝不用节选审阅冒充全文。

44 条用例覆盖 26 个端点：扫描生命周期（含 SSE 断线重连回放、暂停/续跑、停止三态、单点复测、
diff、7 种导出格式）、三条入参路径、枚举/拖库、直连模式、四条利用动作（真库回显 / 真文件读写 /
OS 能力缺失时如实失败）、sqlmap 入口、AI 三角色流水线与降级、鉴权与 CSRF/415/413 闸门、
以及台账历史（`GET /api/scans`、上下文回收后回读）。

判据纪律与验收门禁一致：**接口自报的布尔值不算证据**。暂停是否生效看靶站侧请求计数是否冻住、
重测是否只打一个点看靶站收到的参数、凭据是否继承看受保护端点的 `authOk/authDenied` 计数、
导出是否成产物看 Content-Disposition 与正文字节。台账写到 `logs/api-range-ledger/`（不污染仓库台账）。

```bash
npm run e2e:api-range                       # 全套（需要隔离 MySQL 沙箱，见 e2e/udf-lab/.mysql-sandbox）
node e2e/api-range-lab/run.mjs --groups=meta,gates   # 只要无库依赖的两组（秒级）
node e2e/api-range-lab/run.mjs --list        # 列出全部用例
```

最近一次真机结果（2026-09-28，本机沙箱 MySQL 8.0.28）：**44/44 PASS，21.6s**，退出码 0。
它同时是 `npm run e2e:run-all` 里的 `api-range-lab` 一项（依赖 `sandbox`，缺沙箱则如实 SKIP）。

### 验收门禁（`npm run acceptance`）

27 套件一次跑完（顺序即 `e2e/acceptance.mjs` 里 SUITES 的登记顺序）：服务端单测 → 独立刁钻靶场 →
检测回归 → 真 MySQL → 参数名注入真靶场（query/JSON 键名+XML 元素名+ORDER BY 后缀位拼 SQL：检出 + 白名单对照 + 开关语义）→
参数挖掘真靶场（隐藏参数只能字典挖掘：开挖掘 3/3 检出 + 关 0 + 安全点 0）→ 真 PG（含二阶）→ **批量编排故障隔离（`-m`，真 SQLite 靶站 + 死目标）** → OOB 带外通道真机 →
OOB 外部隧道真机（interactsh 协作端，需出网，离线 SKIP） →
**第三方真框架外部裁判（Juice Shop：真漏洞须检出 + 安全端点零误报，未就绪 SKIP）** →
**外部裁判 2 号（VAmPI：URL 路径段注入须检出 + 官方 vulnerable=0 同形态实例零误报，未就绪 SKIP）** →
**外部裁判 3 号（DVWA：PHP+MySQL 栈，cookie 注入点 + POST 表单 + 官方 impossible 档同路径零误报，未就绪 SKIP）** →
**外部裁判 4 号（OWASP Benchmark：官方逐条标注真值须全检出 + 同族安全用例零误报；含 header 注入面与参数名注入形态，未就绪 SKIP）** →
**外部裁判 5 号（VulnLab：同一应用三档真值——low 直拼/medium 可绕黑名单须检出 + high 参数化修复档零误报；自拉自收，[D156]）** →
**登录编排自动重登（真表单登录 + 会话反复过期，含对照组）** → 报告契约 → CRS 人工挂链 A/B →
CRS 自动选链绕过 → CRS 执行器保真度（官方回归集）→ WAF 定向变异搜索（A2）端到端 →
WAF 通道降级编排（A3）端到端 → 红队实战（真值对照 + sqlmap 同题）→ fileRead 真闭环 → fileWrite 真闭环。

**判定纪律（关键）**：门禁**不采信任何套件自报的 PASS 字样**，只解析可独立核对的事实数字
（漏洞场景数 / 安全误报数 / 技术位 / 文件是否真的存在），据此断言并决定退出码。

制定这条纪律的原因：项目曾出现五类缺陷，全部位于**组件接缝**处，共同病征是
「中间层自报成功、无人校验外部事实」——`wrote:true` 但文件不存在、探针发出但无闭合、
靶场存在却因硬编码端口跑不起来。**覆盖率不等于有效性**。

```bash
npm run acceptance                  # 全量（约 8 分钟）
npm run acceptance -- --skip-heavy  # 跳过最慢的 CRS 组
npm run acceptance -- --only=waf-auto,waf-real   # 改完某模块做定向门禁
npm run acceptance:sandbox          # 同全量，但套隔离 MySQL 沙箱（3308）——宿主无 3306 MySQL 时的推荐跑法

# 靶场体检 / 拉起（27 套件里的外部裁判与库；"没起的靶场"在验收里只表现为 SKIP/BLOCKED）
npm run labs:check                  # 只探测：哪些起了、哪些没起、缺什么（--require=dvwa,juice 可把指定项变硬要求）
npm run labs:list                   # 打印每个靶场的命令/前置/可覆盖的环境变量
npm run labs:up                     # 把前置齐备且没起的拉起来（pid 记在 .box-agent-scratch/labs-pids.json）
npm run labs:stop                   # 只停本脚本起过的进程

# 验收自带同一份靶场判据的入口（与 labs.mjs 同源，不另写一套）
node e2e/acceptance.mjs --labs-only                 # 只做靶场体检并退出（跑全量前先确认）
node e2e/acceptance.mjs --require-labs=dvwa,juice   # 指定靶场变硬要求：没起则**开跑前** exit 2
```

- 依赖缺失时输出 **SKIP + 原因**（不静默跳过、不假装通过）；任一必需套件失败 → 非零退出码。
- 报告落盘 `e2e/results/acceptance-report.md`。
- [2026-10-02 实测] `acceptance.mjs` 本就读 `MYSQL_HOST/PORT/USER/PASSWORD` 环境变量，
  经 `run-with-sandbox.py` 注入沙箱连接信息后 16/16 全绿（含 fileRead/fileWrite 真闭环，
  secure_file_priv 由沙箱放行）；直连宿主的旧口径在 3306 无 MySQL 时会把 6 个套件 BLOCKED。

**[D271 2026-11-08 现行口径] 套件数 27**（[D228] 接入 `ai-gateway`；[D270] 把 DVWA 接进 CI）。
截至本日实测，**没有任何一次运行达到 27/27 全断言**，真实口径如下：

| 运行 | 结果 | 缺口 |
|---|---|---|
| CI `acceptance` job（[run 42389845492](https://github.com/fengxingxuerong/sqli-scanner/actions/runs/42389845492)，2026-11-08，head `50859eb7b`） | **24 PASS / 0 BLOCKED / 0 FAIL / 3 SKIP**（套件范围 **24/27**，exit 0） | OWASP Benchmark（缺 JDK + mvn 构建产物）、VulnLab（PHP 靶场未 provision）、AI 报告网关端到端（外部 LLM 网关）—— 均如实 SKIP |
| 本机（2026-11-07，起 MariaDB+DVWA+Juice+VAmPI×2）分两轮 | 首轮 **9 PASS**、定向补跑 **15 PASS / 0 FAIL**；合计 **24/27 有断言、0 FAIL** | `oob-real`（缺 PG 5432）、`benchmark`（缺 JDK/构建产物）、`ai-gateway`（本机网关未注入验收 env；该套件已由 [D266] 用同一个 `e2e/ai-gateway-lab/run.mjs` 单独验 exit 0） |

> ⇒ **不得宣称「27 套件全绿」**：CI 的 24/27 与本机两轮合计的 24/27 **缺口组成不同，
> 不可相加或互证**。[D270] 起 CI 把 DVWA 与数据泄露实证纳入硬要求，解锁 2 个长期 SKIP。
> 证据：CI acceptance job `128457549166` 日志 `24 PASS / 0 BLOCKED / 0 FAIL / 3 SKIP`
> 与 `套件范围：24/27 跑出断言`；`--expect=file-read,file-write` 全部兑现。
> 下面的 [D269] 表与 `26/26`、`25/25` 都是历史快照，保留原文是为了留证，不代表当前覆盖；
> 引用前先看上面的 [D271] 现行口径表。
>
> **[D273 2026-11-08 补记]** [D272] 首跑 [run 42397466577](https://github.com/fengxingxuerong/sqli-scanner/actions/runs/42397466577)
> 为 **failure**（唯一红 job = `acceptance`；Recall-lab 前置步骤未达标 ⇒ 验收门禁**未执行**），
> **本轮未产生任何套件结论**；上表 24/27 仍是唯一现行口径。

**历史口径快照（[D269] 2026-11-07；自 [D271] 起作废，原文保留作推翻链）**：
套件数从 26 → 27（[D228] 接入 `ai-gateway`），当日没有任何一次运行达到 27/27 全断言：

| 运行 | 结果 | 缺口 |
|---|---|---|
| CI `acceptance` job（[run 42384071091](https://github.com/fengxingxuerong/sqli-scanner/actions/runs/42384071091)，2026-11-07） | **22 PASS / 0 BLOCKED / 0 FAIL / 5 SKIP** | DVWA、OWASP Benchmark、VulnLab、数据泄露实证、AI 报告网关 —— 均因 CI 未 provision 对应环境（PHP/Java/LLM 网关），套件如实 SKIP |
| 本机（2026-11-07，起 MariaDB+DVWA+Juice+VAmPI×2）分两轮 | 首轮 **9 PASS**、定向补跑 **15 PASS / 0 FAIL**；合计 **24/27 有断言、0 FAIL** | `oob-real`（缺 PG 5432）、`benchmark`（缺 JDK/构建产物）、`ai-gateway`（本机网关未注入验收 env；该套件已由 [D266] 用同一个 `e2e/ai-gateway-lab/run.mjs` 单独验 exit 0） |

> ⇒ [D269] 当时写死「**不得宣称 27 套件全绿**」，本批沿用；下面的 `26/26` 与 `25/25`
> 是历史套件数时代的快照，保留原文是为了留证，不代表当前覆盖；引用前先看上面的 [D271] 现行口径表。

**历史全量结果（2026-10-25，26 套件时代；原始报告 [e2e/results/acceptance-report.md](e2e/results/acceptance-report.md)；
10-23 的 25 套件时代全绿与四项旧未决复验见 [e2e/results/external-sweep-2026-10-23-v1.2.0.md](e2e/results/external-sweep-2026-10-23-v1.2.0.md)）**：
**26 PASS / 0 BLOCKED / 0 FAIL / 0 SKIP（26 套件全绿；六个外部裁判全部在本机起真靶场，
无 SKIP、无 BLOCKED；服务端单测 3773 用例 0 挂）**。
（D156 接入当日的第一次全量复跑曾因环境性干扰出现 4 红/跳——外部 PG 与 Juice Shop 短暂
下线、验收器随机端口基址与本机另一应用在 8326 巧合碰撞（`PORT_BASE=8200+pid%200`，约
1/200 概率、非硬编码缺陷）、并发会话同时跑验收致 2 例单测相互干扰（隔离复跑绿）；同日
环境恢复后复跑即 26/26 全绿。**该段是 26 套件时代的历史基线，不是 27 套件的现行口径**。）

| 套件 | 本轮事实 | 状态 |
|---|---|---|
| 服务端单测 | 3773 用例 3769 pass / 0 fail / 4 skip（2026-10-25 复测；本次环境含真 MySQL；无 MySQL 时 6 skip，见「项目状态」的采集口径） | PASS |
| 独立刁钻 / 检测回归 / 真 MySQL | 11/11、19/19、11/11 | PASS |
| 报告契约 | 8/8；`union 技术应被检出` 通过（显式 UNION 点不再只出 error） | PASS（2026-10-22 旧 FAIL 已被复跑推翻） |
| CRS 人工挂链 / 自动选链（PL1） | off=8 / on=8；自动技术位=8；安全误拦/误报=0 | PASS（旧 4/8 结论作废） |
| fileRead / fileWrite | **宿主实例（`secure_file_priv=D:\tools\mariadb\files\` 限定目录）真跑 PASS**：fileWrite `via=union`、`{wrote:true,verified:true}`、文件系统侧含标记；fileRead LOAD_FILE 回读一致。**[D134]** 此前 FAIL/BLOCKED 是套件把目标目录写成 tmpdir（与实例限定目录不符）——环境路径不匹配被记成能力退化，已改为读 `@@secure_file_priv` | PASS（宿主） |
| 外部裁判 2 号（VAmPI） | **2/2 真值、安全端点 0/5 误报、证据不足 0**；Bearer 端点 5 个（未测 0）；同端点 `vulnerable=0` 参数化实例 A/B 零误报 | PASS（本机起真靶场） |
| 外部裁判 3 号（DVWA） | **5/5 真值、安全端点 0 误报、证据不足 0**（cookie / POST / 盲注 POST / impossible 四形态） | PASS（本机起真靶场） |
| 数据泄露实证 | **成立**：`--dbs` 取回真库名（9 个）而非 payload 残片；139 请求、3 条漏洞 | PASS（本机起真靶场） |
| 外部裁判 1 号（Juice Shop） | **2/2 真值（搜索 LIKE 双层括号 + 官方登录 JSON body）、安全端点 0/4 误报**；**[D137]** 此前记「本机不可复现」——三个真实根因已定位（源码树缺 `data/`、前端依赖需 `--shamefully-hoist`、必须跑 Node 22 而非 24），见台账 `juice-shop-runnable-local-d137` | PASS（本机起真靶场） |
| 外部裁判 4 号（OWASP Benchmark） | **三清单本机全跑**：基线 74 → **43/43 + 0/24**；query 210 → **111/111 + 0/99**；header 67 → **33/33 + 0/34**；合计 **187/187 真值、0/157 安全零误报**；含 header 与参数名形态 50 条；**`{call}` 过程名位真值 4/4 检出 + 安全 0/3（[D284] 起为引擎能力并纳入 pass 判据**——随机标记求值回显 + 1/0 求值错误差分，D116 曾 0/4 已知边界）。**[D138]** 本机已可运行（HSQLDB 9001 手动常驻 + `mvn cargo:run -Pdeploy`，JDK17/Maven 本机已有），此前记「需 GitHub 拉源码故不可用」——源码与构建产物在本机 scratch 缓存中 | PASS（本机起真靶场，三清单全跑） |
| 外部裁判 5 号（VulnLab，[D156] 新增） | **三档真值**：low 直拼检出 3 条（union/error/boolean）· medium 可绕黑名单检出 1 条（error 通道）· **high 参数化修复档零误报**（127 请求，verdict=no_vulnerability_detected）；真值档 2/2 漏检 0、证据充分（92–127 请求/档）。真值来自对方 benchmark/manifest.yaml；自拉自收（自动 clone + php -S，CI 可真实执行） | PASS（2026-10-25 首测） |
| 红队实战 | 19/19、安全点 7、误报 0 | PASS |
| OOB 带外真机 / 外部隧道 | 真 PG `COPY TO PROGRAM` 真实回连 ✅；interactsh 回连 14 DNS + 14 HTTP | PASS |
| 其余套件（PG / 登录编排 / 保真度 / 变异搜索 / 降级编排 / 参数名 / 参数挖掘 / 批量编排 …） | 见验收报告 | PASS |

> 上一版（2026-10-22）的 16 PASS / 6 FAIL / 3 SKIP 快照已被取代；其中「报告契约 / CRS 手工 /
> CRS 自动 / fileWrite」四项旧未决已在真 MySQL 8.0.28/10.11 上复跑转绿，旧数字保留在
> CHANGELOG 1.2.0 的「D133–D139」段并标注作废。**本表 25/25 全绿，无 SKIP、无 BLOCKED**：
> 五个外部裁判（Juice Shop / VAmPI / DVWA / Benchmark / DVGA 另计）都在本机起了真靶场，
> 其中 Benchmark 三清单全跑（187/187）；桌面壳也已做 release 构建 + 真机冒烟（壳拉起 sidecar、
> 版本与鉴权注入均实测）。仍未验证的是**本机之外**的几件事：真实商业云 WAF 样本、Docker 镜像、
> NSIS 安装包（需联网下载工具链）、远端推送。
> 上一版 README 此处写「2026-09-20 12 PASS / 12 套件全绿」，那是 12 套件时代的历史快照，
> 与当前 25 套件门禁不同分母，**已删除，避免误引**。

> ⚠️ **误报率的证据边界（2026-10-09 补，2026-10-13 更正，2026-10-19 更新）**：上表的「误报 0 / 19/19」
> 全部产自**自建靶场**（`e2e/` 下 37 个靶场）。`e2e/sqli-labs/` 不是上游那个 PHP+MySQL 仓库，
> 而是本项目自己写的 223 行 Python 复刻（`sqli-labs.py`，http.server + SQLite，runner 直接
> spawn 它）；同目录的 sqlmap 对照（`e2e/sqlmap-benchmark/run.mjs`）双方跑的就是这个复刻靶站，
> 所以它是**「同一自建靶场上的双方同题对照」，不是外部真值**。
> **第三方外部裁判现在是 4 号 + 1 个 GraphQL 面裁判**（D88/D109/D111/D112/D114/D121）：
> Juice Shop（2 个官方 SQLi + 4 安全端点 + 同源复检）、VAmPI（路径段注入 + 双实例 A/B）、
> DVWA（PHP+MySQL + cookie/POST + impossible A/B）；OWASP Benchmark 按 **D115/D117 全量口径**
> 计（query 210 + header 67 + 参数名形态 50，有效 327：真值 **178/178**、安全 **0/149**；
> 原「20/504 子集 4/12」被 D115 推翻，**旧数字作废**），Benchmark 已是 acceptance 套件之一；
> DVGA 为**单端点参考证据**（GraphQL 真值 1/1、安全 0 误报，D121 连续 3 轮，不接门禁）。
> 以上仍是**子集/小样本**，不能外推为通用检出率或误报率；WAF 侧仍只有 ModSecurity+CRS 的
> 有限样本（CRS 门禁是仓库内执行器；真实商业云 WAF 样本仍缺）。

**本轮 0 FAIL。** 此前两轮 FAIL 的定位与修复（CRS 执行器 `(?i:…)` 兼容性、`engine.e2e` 环境耦合假红）、
「11 PASS / 0 SKIP 假绿」事故、门禁自身的两处缺陷修复与缺陷注入验证记录，已迁至
[docs/验收门禁-判定纪律与事故记录.md](docs/验收门禁-判定纪律与事故记录.md)。

### 利用能力实测口径（2026-09-10 起）

| 能力 | 状态 | 依据 |
|---|---|---|
| **fileRead（MySQL）** | ✅ **已跑通真实闭环** | HTTP 注入点 → UNION 注入 → `LOAD_FILE` → 内容回传，与自备标记文件**逐字节一致**。复现：`npm run e2e:file-read` |
| **fileWrite（MySQL）** | ✅ **已跑通真实闭环** | HTTP 注入点 → `INTO OUTFILE` → **文件系统侧确认落盘**（含注入标记）。复现：`npm run e2e:file-write` |
| **UDF / os-shell** | ✅ **已跑通真实闭环**（隔离沙箱内） | HTTP 注入点 → `CREATE FUNCTION ... SONAME` 注册 → `sys_eval` 执行命令 → 输出回传，与标记**逐字符一致**；`mysql.func` 表独立复核。复现：`python e2e/udf-lab/sandbox.py --script udf-takeover.e2e.mjs --allow-command-exec` |
| 注册表 | ⚠️ 实验特性，未真实验证 | 仍只有 mock 单测 |

**UDF 接管：验证环境与边界（2026-09-18 起，如实说明，勿夸大）**：验证在 `e2e/udf-lab/` 内的
隔离 MySQL 实例（独立 datadir + 端口 3308 + secure_file_priv/plugin_dir 双锁，用完即毁）中运行，
沙箱隔离边界 5/5、负向拦截 7/7、直连基线 6/6、经注入通道注册与 `sys_eval` 执行命令均 PASS；
沙箱能力边界与「仍未复现：经 SQL 通道投递 DLL 本体」的说明见
[docs/udf-沙箱验证环境与边界.md](docs/udf-沙箱验证环境与边界.md)。

**fileWrite 两条投递通道（`via` 字段如实标注）**：

| 通道 | 触发条件 | 特点 |
|---|---|---|
| `stacked` | 目标支持多语句（堆叠注入） | 写入内容即投递内容，最干净 |
| `union` | 目标仅 UNION 注入（无堆叠） | `UNION SELECT '<content>',NULL... INTO OUTFILE`；**写入的是查询结果集**——文件首行可能含原查询数据（实测落盘内容含原表行 + 注入行） |

> 旧实现只走堆叠通道：在仅 UNION 的目标上第二条语句不会执行，但 HTTP 响应仍为 200 →
> 旧实现据此返回 `{wrote:true, verified:false}`，**文件从未落盘**（实测文件系统确认不存在）。
> 现增加 UNION 回落 + `via` 标注。**[D131 2026-10-23] 字段语义收紧**：`wrote` 只由
> **外部事实**（回读内容含写入标记）置位，不再用「有没有 HTTP 响应」冒充写入成功——
> 请求发出去但没验证落地时返回 `{ok:false, wrote:false, attempted:true, unverified:true}`，
> 调用方仍能区分「没发」「发了没成」「真写进去了」。这就是本仓反复治理的缺陷形态
> 「中间层自报成功、无人校验外部事实」，此处按同一判据修正。

**硬前提（必须如实告知客户）**：MySQL 的 `fileRead` 同时需要
① 账号具备 `FILE` 权限；② **`secure_file_priv` 放行**。
MySQL 8 **默认 `secure_file_priv=NULL`（彻底禁用）**——实测默认实例下 `fileRead` 返回
`{ ok:false, value:null }`，即**该能力在生产默认配置下不可用**，属合规的安全默认值。
仅当目标管理员显式放行（`secure_file_priv=''` 或指定目录）时才可能成功。

**真实 ModSecurity 已实测**：CI `modsec-live` job 每轮 dispatch 起官方 `owasp/modsecurity-crs:nginx`
镜像（真 ModSecurity + libinjection）跑 PL1/PL3 双档，真机报告见
[docs/WAF-真机对拍-2026-09-28.md](docs/WAF-真机对拍-2026-09-28.md)（最新一轮：19 样本、直连上界
10/19、真机打穿链 **1 个**）。镜像 tag **未钉死 ⇒ CRS 版本逐轮记录在报告里**（09-28 起 4.29.0，
D14 轮起 4.30.0）；跨轮数字比较前先确认同镜像 digest。**未实测的是 Coraza 与商业云 WAF** ——
本节自实现执行器口径的数字不能外推到它们。
复现：`MYSQL_PORT=3306 node e2e/waf-real/waf-verify.mjs`（人工挂链 A/B）与
`node e2e/waf-real/waf-auto-check.mjs`（自动路径验收）。
- 直连模式（对标 sqlmap -d）：内置 **sql.js（SQLite）/ PGlite（PostgreSQL WASM）/ mysql2 / mssql / oracledb(thin)** 驱动，
  `-d <dsn>` 未传 `--driver` 时按连接串 scheme 推断（[D187]：此前静默回退 `memory` 自检桩会伪造命中）；
  Oracle 的 SYS 连接用 `?privilege=SYSDBA` 表达；其余驱动（如原生 pg）仍可经 `registerDriver` 接入

## 贡献

详见 [CONTRIBUTING.md](CONTRIBUTING.md) — 包含项目结构、开发环境、代码规范、引擎架构要点和提交规范。