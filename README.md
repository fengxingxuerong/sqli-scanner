# sqli-scanner

[![Tests](https://img.shields.io/badge/tests-5723%20passing-brightgreen)](#测试)
[![CI](https://github.com/fengxingxuerong/sqli-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/fengxingxuerong/sqli-scanner/actions/workflows/ci.yml)
[![Dependencies](https://img.shields.io/badge/prod%20deps-0%20known%20vulns-brightgreen)](SECURITY.md)

> CI 的定时任务运行 WAF 真机链与验收门禁（含六个外部裁判）；其余前后端检查运行于 Push/PR 和手动触发。
> 定时任务成功不代表完整检查通过，发布判定仍以 `CHANGELOG.md` 与本地/远端门禁结果为准。

**简体中文** | [English](README.en.md)

一键式 SQL 注入检测工具 —— Web 面板 / 桌面壳 / CLI 三端，**扫完即出可进 CI 的全套交付件**（SARIF 2.1.0 + CVSS/CWE + 授权声明清单 + 退出码 `0/1/2`）。无需记忆命令行参数，打开浏览器即可使用。

## 目录

- [下载即用](#下载即用) · [界面预览](#界面预览) · [快速开始](#快速开始)
- 用法：[扫描目标范围](#扫描目标范围) · [支持的注入与漏洞类型](#支持的注入与漏洞类型) · [报告输出格式](#报告输出格式) · [功能](#功能)
- 接口：[命令](#命令) · [CLI 能力速查（按用途分组）](#cli-能力速查按用途分组) · [后端 API](#后端-api) · [环境变量](#环境变量)
- 运维：[部署安全基线](#部署安全基线2026-09-17-起fail-closed) · [桌面版（Tauri）引擎连接](#桌面版tauri引擎连接2026-09-17-起)
- 质量：[测试](#测试) · [项目状态](#项目状态) · [验证与边界](#验证与边界)
- [文档导航](docs/INDEX.md) · [贡献](#贡献) · [许可](#许可)

> 想先看「这些数字怎么来的」：直接读 [验证与边界](#验证与边界) 与 [MAINTAINERS.md](MAINTAINERS.md)；
> 想接手开发：读 [新人接手最小路径](docs/新人接手最小路径.md)。

## 下载即用

| 形态 | 获取 | 说明 |
|---|---|---|
| **Windows 安装包** | [Releases](https://github.com/fengxingxuerong/sqli-scanner/releases/latest) → `*_x64-setup.exe` | NSIS 安装，内置检测引擎，双击即用，无需 Node / Docker |
| **Windows 免安装** | [Releases](https://github.com/fengxingxuerong/sqli-scanner/releases/latest) → `sqli-v*-portable-win32-x64.zip` | 解压即跑；**内置 sqlmap 1.10.12 + Python 3.9.13 运行时**（`tools/`，无需另装）；附 `manifest.json`（逐文件 sha256） |
| **Docker** | `SCAN_API_TOKEN=$(openssl rand -hex 32) docker compose up -d` → <http://localhost:4567> | 前后端同端口；必须提供 API Token（compose 用 `${SCAN_API_TOKEN:?...}` 强制） |
| **CLI（源码）** | `npm install && (cd server && npm install) && npm run scan -- -u <url>` | 引擎依赖在独立 `server` 包中，两次安装缺一不可；见下方「快速开始」 |
| **CLI（npm 包）** | `npm run npm:pack` → `dist-npm/sqli-scanner-<version>.tgz` → `npm install -g <tgz 路径>` | 本地构建的独立 CLI 交付包（Node >=22；仅自研引擎，不含桌面壳和内置 Python/sqlmap 运行时；尚未发布到 npm registry） |

> 每个 Release 同时挂 `SHA256SUMS.txt` 与 CycloneDX SBOM（前端 / 引擎各一份），下载后可 `sha256sum -c` 核对。
> 桌面版当前只提供 Windows 构建；macOS / Linux 请用 Docker、源码或上面的 npm CLI 包。

## 界面预览

手机和平板可通过顶栏菜单打开导航、帮助、语言和主题设置；宽屏保留完整顶栏。
浏览器历史的报告正文保存在 IndexedDB，列表按 20 条分页；旧本机历史会在成功迁移后清理旧副本。存储失败会显示重试入口。

<p>
  <img src="docs/images/home.png" width="800" alt="首页：三步上手与风险概览"><br>
  <em>首页 —— 三步上手引导与总扫描 / 漏洞 / 高危 / 目标四项概览</em>
</p>
<p>
  <img src="docs/images/scan.png" width="800" alt="扫描页：目标输入、授权边界与 CI 退出码口径"><br>
  <em>扫描页 —— 目标 URL 与三档强度；右侧固定展示授权边界（scope 显式声明 / 启用后重定向逐跳校验 / SSRF 分层防护）与 CI 退出码口径</em>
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

> 服务端测试需要 `server/.env.test`（已被 gitignore，不入库）：全新 clone 首次跑
> `cd server && npm test`（含 `test:fast` / `test:coverage*`）时，pre 钩子会自动从模板
> `server/.env.test.example` 生成它，已存在则不覆盖本地改动；也可手动执行
> `cp server/.env.test.example server/.env.test`（PowerShell：`Copy-Item server/.env.test.example server/.env.test`）。
> 绕过 npm 直接用 `node --env-file=.env.test ...` 时文件必须先存在，否则 Node 会在加载测试前以 exit 9 退出；模板只放行本机测试所需的回环/私网与利用面开关，无密钥。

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

# 一键 sqlmap 深度检测：同一套报告目录（html/json/markdown + manifest.json）
node scripts/one-click-scan.mjs -u "http://target/page?id=1" --engine sqlmap

# sqlmap 批量：OpenAPI 规范 / URL 清单（-m）⇒ 逐目标 sqlmap 出同构报告目录 + 根目录 summary.json
node scripts/one-click-scan.mjs --openapi api.yaml --engine sqlmap
node scripts/one-click-scan.mjs -m urls.txt --engine sqlmap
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

GUI 报告页顶部的 **「整套报告 (ZIP)」** 等价于把同次扫描的全部格式一次打包（内置引擎含
HTML/JSON/Markdown/CSV/SARIF，sqlmap 模式含 JSON/HTML/Markdown；本轮有拖库产物时还带
`artifacts/*.sqlite3`），包内同样带 `manifest.json`，下载后解压即可归档或发工单。

常用选项（其余与 `server/bin/cli.js` 完全一致）：

```bash
-F, --formats html,json,markdown,sarif,csv   # 输出格式（默认 html,json,markdown）
-o, --out <dir>                              # 输出目录
    --fix-prompt [dir]                       # 生成「给编码代理的修复提示词」（改哪/怎么改/改完怎么验；不自动改代码）
    --repro-check [dir]                      # 复现检查：PoC 重放 2 次判「已复现/单次命中」，产出 repro-*.sh + expect.json
    --scope <域名/CIDR,...>                  # 授权范围（留空不启用额外 scope 白名单；SSRF 防护仍生效）
    --level 1-5 --risk 1-3 --technique union,error,... --tamper <链>
    --engine local|sqlmap                  # 一键扫描引擎（默认 local）；sqlmap 单目标产出 html/json/markdown + manifest.json（sarif/csv 仅内置引擎），支持 --diff-base 与 --fix-prompt，不支持 --repro-check；批量 --openapi/-m 逐目标同构报告 + summary.json（批量不支持 --diff-base/--fix-prompt）
    --sqlmap-args "<args>"                 # [--engine sqlmap] 附加原始 sqlmap 参数（全量 274 组/283 旗标目录校验 + 分级门控；如 --dbs --tables / --proxy-file proxies.txt）
    --out <file>                           # 报告输出路径；sqlmap 拖库产物同步导出到 <file>.artifacts/（.sqlite3）
    --timeout <ms> --quiet --no-ledger
```

退出码可直接用于 CI 门禁：`0` 完成且结论可信、无高危 / `2` 发现 Critical 或 High / `1` 执行失败**或结论不可信、报告未完成**（目标不可达、被 WAF/SSRF 守卫全拦、会话失效、被 `--timeout` 截断 —— 「未检出」≠「无漏洞」；确要按风险等级判码可加 `--allow-inconclusive`，仅放行「结论不可信」，**不放行执行失败或超时未完成**，Critical/High 仍为 2）。DNS/SSRF 预检失败会立即退出 1；总超时会停止扫描且不落结果报告。完整 CI 接法（官方 composite action `action.yml`、GitHub Actions 示例 + SARIF 上传 + DefectDojo）见 [`docs/CI-集成.md`](docs/CI-集成.md)。

> CLI 默认可扫本机/内网靶场：`node scripts/one-click-scan.mjs -u http://127.0.0.1:8130/...`；设 `SSRF_STRICT=1` 改为默认拒绝。MCP 默认严格，授权内网目标需显式 `SSRF_ALLOW_PRIVATE=1` 或 CIDR 放行。
>
> 专属靶场（零外部依赖，8 注入面 + 3 参数化对照）：`npm run lab:dedicated` 起一个正常的「优选商城」站点 `http://127.0.0.1:8140`（靶场控制台低调放在 `/__lab`），`npm run lab:dedicated:verify` 自动验收；源码运行先 `npm run tools:prepare`（便携包已内置 sqlmap 运行时，无需此步），再 `npm run lab:dedicated:compare` 做同靶场同题对比；详见 [`e2e/dedicated-lab/README.md`](e2e/dedicated-lab/README.md)。

> 桌面 / 网页扫描页只填一个根 URL（无 query / Body / Cookie / Header 参数）时，自带引擎默认自动发现首页链接与表单（深度 1），避免 0 注入点直接结束；显式参数、快速扫描预设或手动配置爬虫时不覆盖。CLI / API 默认不变，仍用 `--crawl` / `--forms` 显式开启。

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
| **默认范围** | `config.scope` 留空时**不启用额外授权白名单**；主目标与重定向仍受 SSRF 防护。授权测试建议显式声明 scope，报告按实际配置标注 |
| **显式范围** | `--scope <域名/CIDR/URL 前缀,...>`；越界目标在**发起请求前**被拒（`core/scopeGuard.js`） |
| **重定向** | 启用 scope 后，每一跳都重新校验授权范围，目标 302 到范围外地址时后续请求立即停止（防「统一登录/CDN 回源」逃逸）；跨 origin（含端口变化）会剥离 Authorization，跨主机/协议会剥离 Cookie |
| **SSRF 防护** | 云元数据/链路本地等基础层无条件拒绝；CLI 默认允许回环/私网（`SSRF_STRICT=1` 收紧），MCP 默认拒绝回环/私网；显式放行用 `SSRF_ALLOW_PRIVATE=1` 或 `SSRF_ALLOW_CIDRS=<CIDR>` |
| **二阶触发页** | 启用 scope 后与主目标同受约束（存储点在圈内不代表回显页在圈内） |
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
|---|---|
| **三种使用形态** | Web 面板、桌面壳、CLI；REST API 与 MCP 供自动化集成 |
| **结构化交付** | HTML / JSON / Markdown / SARIF / CSV / manifest，含漏洞类型、CVSS/CWE、受影响参数、PoC 与修复建议 |
| **结论可信度** | `inconclusive`、未验证面、未覆盖面与 DBMS 证据等级自动写入报告；失败/未完成扫描 exit 1 |
| **人工裁决** | `open / confirmed / false_positive / accepted_risk`，跨复扫稳定指纹，不改变检测结论 |
| **9 种检测技术** | union / error / boolean / time / stacked / oob / second_order / inline / nosql |
| **18 种数据库** | MySQL / PostgreSQL / SQL Server / Oracle / SQLite / MariaDB / TiDB / DM8 / ClickHouse / DB2 / Sybase / Firebird / Informix / H2 / Access / HSQLDB / Derby / MonetDB | **6 种真实引擎全链路验证 + 3 种部分通道验证 + 9 种模板适配**（分层见下） |
| **1968 条 payload 模板** | 主库 1817 + 子句 137 + OOB 14（含跨库/技术重复）+ 686 条声明式注册表 |
| **234 个 tamper 插件** | 名字覆盖 sqlmap 官方 tamper 全集（84/84，分母取自 tag 1.10.10 上游清单）；**不等于行为等价**：115 条上游示例字面比对 100 条一致、15 条差异逐条登记，真机边界见 [MAINTAINERS.md](MAINTAINERS.md) |
| **62 家 WAF 厂商指纹** | 156 条 matcher，自动识别并推荐 tamper；构造样本对拍不等于商业云 WAF 真机命中率（真机样本仅 ModSecurity 1/62） |
| **原生 MCP** | `node server/bin/cli.js mcp`，12 个工具（含 `sqlmap_scan` 与 `save_report` 报告落盘）；默认严格 SSRF，授权内网目标需显式放行；**接入智能体 / API 后扫描终态直接产出漏洞报告**（Markdown / HTML / JSON / SARIF） |
| **sqlmap 全量选项透传** | 桥接层收录 sqlmap 1.10.12 全部 274 组/283 个旗标：GUI「附加 sqlmap 参数」/ CLI `--sqlmap-args` / REST `config.sqlmap.extraArgs` / MCP `sqlmapArgs` 按目录校验后透传（枚举/拖库/绕 WAF/代理文件等）；目标替换、辅助 URL、爬虫、元模式、宿主写文件、`--alert` 与 `-z` 助记符恒拒绝，`--tamper` 仅允许内置脚本名；利用类需 `EXPLOIT_ENABLED=1`、代码执行类需 `SQLMAP_ALLOW_EVAL=1` + API 鉴权（MCP 另需 `confirmDestructive=true`） |
| **sqlmap 枚举/拖库结构化** | [D426] `--dbs`/`--tables`/`--columns`/`--dump` 除原始日志外解析为 `report.result`（库/表/列/拖库行）；GUI 报告「提取数据」Tab 展示结构化表格；拖库默认自动补 `--dump-format=SQLITE`，`.sqlite3` 产物随报告保存并可从 `GET /api/sqlmap/:id/artifacts/<name>` 下载（CLI `--out` 同步导出 `<out>.artifacts/`）；JSON/Markdown/HTML 导出与 MCP `sqlmap_scan` 均带 `result`/`artifacts` |
| **OpenAPI 目标生成** | [D428/D429] CLI `--openapi <file\|url>`（对标 sqlmap 同名三旗标）从 OpenAPI 3.x / Swagger 2.0 规范展开批量目标：JSON/YAML、文档内 `$ref`（含 `allOf` 合并、`oneOf`/`anyOf` 取首分支、循环引用封顶告警）、root/path/operation `servers`（含变量）、`--openapi-base` 相对/缺省基址、`--openapi-tags` operation 过滤、path/query/header/cookie/formData/body 参数；URL 规范经统一 SSRF/代理/TLS 出口拉取；仍会显式标注“接口定义非抓包、缺省值为占位 1” |
| **AI 报告与利用面** | AI 三角色报告；SQL Shell / 文件读写 / OS 命令需服务端开关与显式授权 |

> **接入即出漏洞报告（硬性口径）**：无论经 MCP 还是 REST API 接入，扫描进入终态后调用方
> **必须直接产出并交付一份漏洞报告**（MCP 调 `get_report` / `save_report` 落盘，REST 调 `/api/scan/:id/report/export`），
> 不能只回「扫完了 / 发现 N 条」或 findings 列表。报告最低内容、格式选择与口径纪律见
> [AGENTS.md](AGENTS.md) §4.3 与 [skills/sqli-scan/SKILL.md](skills/sqli-scan/SKILL.md)。

### 数据库支持验证等级

| 等级 | 方言 | 证据 |
|---|---|---|
| ✅ **真实引擎验证** | MySQL、MariaDB、PostgreSQL、SQLite、Oracle、SQL Server | 真引擎检测/提取主链路跑通；逐项版本与产物见 [MAINTAINERS.md](MAINTAINERS.md) |
| ⚠️ **部分通道验证** | H2、HSQLDB、Derby | 真实 JDBC 引擎的布尔/定库通道有验证；不得外推为“过任何 WAF” |
| ⛔ **模板适配（未在真实 DBMS 验证）** | TiDB、DM8、ClickHouse、DB2、Sybase、Firebird、Informix、Access、MonetDB | 仅模板适配，语法与报错可能有偏差 |

**给客户的话**：上表 ⛔ 等级（TiDB / DM8 / ClickHouse / DB2 / Sybase / Firebird / Informix / Access / MonetDB 共 9 种）仅有模板适配，
请把结论视为**待复核线索**而非可用证据；报告会在 `summary.dbmsEvidence.caveat` 中自动声明。

> OOB、WAF、红队评测、sqlmap 同题对照、验收历史与利用面实测的完整证据和推翻链见
> [MAINTAINERS.md](MAINTAINERS.md)；对外可信度汇总见 [docs/质量台账.md](docs/质量台账.md)。

## 命令

```bash
npm run dev                 # 前端开发服务器
npm run server              # 后端服务器
npm run build               # 构建前端
npm run scan -- -u <url>    # 一键扫描并产出报告
npm test                    # 前端测试
npm run acceptance          # 全方位验收（28 套件，事实断言模式）
npm run quality:all         # 全量质量校验
```

完整开发、性能、WAF 与验收命令见 [MAINTAINERS.md](MAINTAINERS.md)。

## CLI 能力速查（按用途分组）

> 完整口径以 `node server/bin/cli.js --help` 为准（那是**唯一真源**，本节与它由
> `npm run readme:check` 的 ⑯ 判据钉死双向一致：README 少写一个旗标即红）。
> 下表按**用途**归组，不是按 help 的机械顺序；`--authorized` 是所有高危通道的前置。

| 用途 | 旗标 |
|---|---|
| 目标输入 | `--url` `--request-file` `--batch` `--openapi` `--openapi-base` `--openapi-tags` `--direct` `--headers` `--header` `--log-file` |
| 运行与元信息 | `--version`（只打印版本号并退出，与 package.json / 桌面壳同一事实源） `--list-tampers`（只列当前可用 tamper 插件并退出，不发包；[D197] 对标 sqlmap --list-tampers） |
| 注入请求构造 | `--method` `--body` `--cookie` `--header` `--session-file` `--known-point` |
| 认证与会话 | `--auth` `--auth-type` `--login-url` `--login-user-field` `--login-pass-field` `--refresh-token` `--refresh-field` `--csrf-method` `--csrf-refresh` `--csrf-data` `--csrf-retries`（[D423] 取 token 失败/缺失时重试次数 0-10，默认 0） `--load-cookies`（cookie 文件载入会话：Netscape/JSON/Cookie 头文本） `--live-cookies`（每请求重读该文件，覆盖同名会话 cookie） |
| 检测控制 | `--test-filter` `--test-skip` `--no-verify` `--use-registry` `--smart` `--time-baseline-every` `--param-mine` `--crawl-browser` `--forms` `--crawl` |
| 并发与调度 | `--concurrency` `--concurrency-det` |
| sqlmap 兼容长名（短名的长形式，脚本可移植用） | `--user` `--db` `--table` `--skip` `--headers` `--concurrency-det` |
| 枚举与拖库 | `--columns` `--columns-list` `--schema` `--privileges` `--roles` `--count` `--exclude-sysdbs` `--no-exclude-sysdbs` `--start` `--stop` `--dbms` `--union-cols` `--union-from` `--no-cast` `--sql-template` `--blind-dump` |
| 提取与重放 | `--verify` `--flush-session` `--fresh-queries` `--days` |
| 响应匹配（高级检测） | `--string` `--not-string` `--code` `--text-only` `--titles` `--regexp` `--invalid-bignum` `--invalid-logical` `--invalid-string` |
| 利用通道（**需 `--authorized` + `EXPLOIT_ENABLED=1`**） | `--os-cmd` `--os-shell` `--sql-shell` `--sql-file`（[D241] 从文件读 SQL，长脚本不必挤命令行；执行路径与 `--sql-shell` 完全一致，读失败即退出不降级为空串） `--udf-hex` `--udf-install` `--file-read` `--file-write` `--file-dest` `--driver` `--reg-read` `--reg-add` `--reg-del` `--reg-key` `--reg-value` `--reg-data` `--reg-type` `--cleanup`（按写副作用台账撤销本次利用的残留；SQL 类走 sql-shell、文件/注册表走 os-shell） |
| 本地状态清理（**不要求 `-u`、不发包**） | `--purge`（删除本地台账根目录：扫描快照 + 写副作用 + `auth.jsonl` 审计，以及引擎日志；`reports/` 导出目录与 `--session-file` 不动。非交互必须 `--yes`） |
| Windows 注册表面（[D200] 对标 sqlmap `--reg-*`，仅 MSSQL `xp_reg*`） | `--reg-read [key]`（读值，`xp_regread`）/ `--reg-add`（写值，需 `--reg-key`/`--reg-value`/`--reg-data`，`--reg-type` 默认 REG_SZ）/ `--reg-del`（删值，`xp_regdelete` 按值名、不可逆）。三操作旗标带值 = 键路径速记；REST 同名端点 `/api/exploit/reg-read|reg-add|reg-del`，写删与 os-shell 同档 destructive（显式 scope + `confirmDestructive:true`） |
| 网络与协议 | `--proxy` `--proxy-bypass-local` `--no-proxy-bypass-local` `--insecure` `--rate` `--threads` `--retries` `--http-timeout` `--delay-sec` `--req-rate` `--max-requests` `--tor` `--tor-type`（[D423] socks5 默认 / socks4 / http，须与 `--tor` 同用） `--check-tor` `--check-internet`（[D242] 开扫前 TCP 探 1.1.1.1:53 / 223.5.5.5:53，把「本机断网」与「目标不可达」分开；只警告不阻断） `--random-agent` `--force-ssl` `--ignore-redirects` `--hpp` `--no-keep-alive` `--drop-set-cookie` `--http2` `--http1` `--null-connection` |
| 传输形态（[D201] 对标 sqlmap `--http2`/`--http1`/`--null-connection`） | `--http2`：首选 HTTP/2（undici ALPN，目标不支持自动降级 1.1），经受治出口清单生效——检测/提取/指纹/爬虫同一协议形态；`--http1`：显式只用 1.1（与 `--http2` 互斥，双给拒启）；`--null-connection`：布尔通道 HEAD 元数据快判（状态码/Content-Length 与基线可区分即出结论、省全正文传输；不可决自动落回 body 判定，不为提速牺牲检出） |
| 强制面与编码（[D202] 对标 sqlmap） | `--os <windows\|linux>`：覆盖 UDF 平台与报告指纹标注；命令模板仍按 DBMS 推断（未做跨平台切换）。`--encoding <字符集>`：显式页面编码，覆盖 Content-Type/HTML meta 自动探测，经 egress 出口同源生效。`--charset <字符集>`：盲注字节提取的候选字符类区间，未命中回退全区间二分（默认行为不变）。`--fingerprint`：把已采集信号汇总成 `summary.fingerprint`，**不主动探测、未显式指定时不猜 OS**。REST 侧同名四键（`os`/`encoding`/`charset`/`fingerprint`）均严格校验 |
| 协议形态与宿主钩子（[D199] 对标 sqlmap） | `--chunked`：请求体 `Transfer-Encoding: chunked` 分块发送（仅 HTTP/1.1 带体请求，h2 原生分帧无此语义）；`--skip-urlencode`：注入值不做百分号编码（自解码/二次解码网关；值里的 `&`/`#` 会改 query 结构，调用方自担）；`--skip-xmlencode`：XML/SOAP 注入值不做实体转义（默认转义保证 XML 结构完整）；`--skip-waf`：跳过 WAF 指纹识别/主动探测阶段（只省请求，检测中拦截判定与自适应重跑不变）；`--retry-on <正则>`：状态码命中即重试，复用 `--retries` 余量；`--crawl-exclude <正则>`：爬虫排除 URL（登出/危险动作页不入队不取页）；`--alert <命令>`：命中时执行宿主命令（**仅单目标模式**），只认命令行字面量，不进 `--config`/REST、不插值目标数据，命中条数与风险等级走 `SQLI_ALERT_FINDINGS` / `SQLI_ALERT_RISK` 环境变量 |
| 补充检测与 WAF | `--no-sql` `--oob` `--oob-interactsh` `--oob-background` `--audit` `--ldap` `--xpath` `--identify-waf` `--active-waf-probe` `--advise` `--confirm-extreme` `--payload-file` |
| 枚举与提取 | `--dump` `--dump-all` `--dbs` `--tables` `--banner` `--statements` `--procs` `--exclude` `--current-db` `--current-user` `--users` `--passwords` `--hostname` `--is-dba` `--search` `--common-tables` `--common-columns` `--where` `--param-del` `--dump-format` `--fetch-using` `--hex` |
| 请求与会话扩展 | `--second-order` `--second-req` `--xml-body` `--xml-body-file` `--graphql-body` `--cert` `--postprocess` `--refresh-url` `--csrf-url` `--csrf-token` `--prefix` `--suffix` `--time-sec` `--mobile` |
| 输出、流量与性能 | `--format` `--verbose`（[D423] 对标 sqlmap `-v`：0=仅报错 1=info 默认 2+=debug） `--save-config` `--no-truncate` `--dump-file` `--csv-del` `--data-dir` `--traffic-file` `--traffic-max-body` `--parse-errors` `--delay` `--predict-output` `--skip-static` `--safe-url` `--safe-freq` `--safe-post` `--test-param` `--param-exclude` `--param-filter` `--ignore-code` `--abort-code` `--unstable` `--fast`（[2026-12-24] 提速档：booleanSamples 3→2、baselineSamples 5→3、boolStableDiffSamples 3→2，实测请求 -9%~-12%、耗时 -5%~-28% 且未掉检出；与 `--unstable` 互斥） `--randomize` |
| 安全护栏与授权 | `--authorized` `--confirm-destructive` `--confirm-form-writes` `--poc-redact-auth` `--no-poc-redact-auth` `--no-production-mode` `--no-xp-auto-enable` `--no-validation-skip` `--yes` `--allow-inconclusive` |
| 已移除的占位参数（**收参数但不生效**，仅为兼容旧命令行） | `--no-escape` `--union-char` `--max` `--days` |
> ⚠️ 上表 `--max` / `--days` 指**扫描侧**的占位（收下即丢弃，无效果）。`node server/bin/cli.js ledger prune --max=N` 是 **ledger 子命令自己的参数**，仍然有效，两者同名不同义。

**五处必须知道的口径**（README 别的章节也有展开）：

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
| `/api/health` | GET | 健康检查（版本与 package.json 同源，另回显鉴权/利用开关与 Node 版本；含 `egressPolicy`：`{ level, allowCidrs, cloudMetadataBlocked }` 出站策略态；[D354] 含 `requests`：请求级在飞水位 `{ globalLimit, inFlight, peakInFlight, queued, scans }`，只放计数） |
| `/api/mcp/tools` | GET | [D357] MCP 工具清单 + `inputSchema`（公开只读，与 stdio `tools/list` 同源；不启动扫描、不含目标/凭据） |
| `/api/openapi.json` | GET | [D357] REST API 的 OpenAPI 3.1 清单（公开只读，从真实 Express 路由表生成；`servers` 含 `/api` 与 `/` 双前缀） |
| `/api/scans` | GET | 服务端历史清单：台账 + 在途扫描合并（需 token，含目标 URL）。[D413] 支持 `limit`/`offset` 分页（默认 limit=50、上限 500）；`total` 为全量去重条数（台账唯一 scanId + 仅内存在途），不再等于本页行数 |
| `/api/jobs` | GET | [D356] 任务账本（重启后可查；状态含 `interrupted`，即进程崩溃/租约过期后被收尾的任务）。[D356-4] 账本同时是跨进程全局额度：同一 `scanId` 只能被一个进程 claim |
| `/api/jobs/:id` | GET | [D356] 单个任务状态（未知 id → 404） |
| `/api/scan/start` | POST | 启动扫描（先 `claimJob` 占全局额度，再占进程内并发槽；目标先过 SSRF 与 scope 校验；body 可含 `redactPasswords: true` 开启报告凭据脱敏）。[D356-4] 全局 running 达 `MAX_SCAN_API_CONCURRENT` 时返回 `ENGINE_BUSY`，不会启动引擎 |
| `/api/collection/parse` | POST | [D403] 集合解析（**只解析、不发包**，桌面端「批量扫描」导入用）：Burp XML / HAR / Postman / OpenAPI(Swagger) / 单个原始报文 → `{ format, total, truncated, items:[{ method, url, label, raw }], warnings }`。非 http(s) 目标与方法越界条目跳过并点名进 `warnings`；单次最多 500 条；本端点 body 上限 32mb（其余端点 2mb）；缺 `text` → 400 + `1003` |
| `/api/scan/:id` | GET | 实时报告快照（含 `status`/`state` 运行态；上下文回收后回退台账并标 `source`） |
| `/api/scan/:id/status` | GET | [D354] 轻量运行态（KB 级，不读报告正文；轮询/Agent 等待用；归档回退台账行） |
| `/api/scan/:id/events` | GET | SSE 进度流（EventSource 无法设自定义头，token 可走 query；按 Last-Event-ID 回放） |
| `/api/scan/:id/stop` | POST | 停止扫描（未知 id → SCAN_NOT_FOUND；已终态不改写状态） |
| `/api/scan/:id/pause` | POST | 暂停扫描（暂停在**请求边界**生效：期间不再向目标发包） |
| `/api/scan/:id/resume` | POST | 恢复扫描 |
| `/api/scan/:id/report` | GET | 获取报告（与导出同源，含可复制的 PoC 与人工裁决；内存回收后读台账） |
| `/api/scan/:id/findings/:findingId/triage` | PATCH | 人工裁决（body：`status=open/confirmed/false_positive/accepted_risk` + `note`；findingId 可用 vuln.id 或稳定 findingKey；不改变 verdict/退出码） |
| `/api/scan/:id/report/export` | GET | 导出报告（json / html / csv / markdown / md / db-json / sarif；无拖库数据的 db-json → 400；`?redactPasswords=1` 运行时覆盖脱敏） |
| `/api/scan/:id/report/bundle` | GET | [D433] 整套报告 ZIP：HTML/JSON/Markdown/CSV/SARIF + `manifest.json`，解压即可归档（`application/zip`，带 `Content-Length`） |
| `/api/scan/:id/report/ai` | POST | AI 报告生成（数据外发为 opt-in，未设端点即拒绝；超时矩阵见 `/report/ai/limits`） |
| `/api/scan/:id/report/ai/configs` | GET | AI 可用配置清单（不回显 Key） |
| `/api/scan/:id/report/ai/limits` | GET | [D275] 生效超时矩阵（request/total/stepwise，默认 600s/600s/120s） |
| `/api/settings/llm` | GET | [D395] 读取 LLM API 设置（Key 只回掩码 `****末4位`，不回显明文） |
| `/api/settings/llm` | PUT | [D395] 保存 LLM API 设置（API 地址 / Key / 三角色模型），落盘 `<ledger>/llm-settings.json` 并立即热重载 AI 报告配置 |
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
| `/api/sqlmap/:id/status` | GET | [D404] sqlmap 轻量运行态（status / vulnCount / logCount；批量队列轮询用，不带 logs / vulns 正文） |
| `/api/sqlmap/start` | POST | 启动一次 sqlmap 桥接扫描 |
| `/api/sqlmap/:id/events` | GET | sqlmap 扫描 SSE 事件流 |
| `/api/sqlmap/:id/report` | GET | 取 sqlmap 扫描报告 |
| `/api/sqlmap/:id/report/export` | GET | 导出 sqlmap 报告（`?format=json\|markdown\|md\|html`；[D426] JSON/Markdown/HTML 均带结构化 `result` 与 SQLite `artifacts` 清单；csv/sarif 属内置引擎渲染器，桥侧显式 400 而非静默降级） |
| `/api/sqlmap/:id/report/bundle` | GET | [D433] sqlmap 整套报告 ZIP：JSON/HTML/Markdown + `manifest.json`（不假造 csv/sarif）；[D435] 本轮有拖库产物时 `artifacts/*.sqlite3` 一并进包并记入 manifest（文件已过期则跳过该文件仍出包） |
| `/api/sqlmap/:id/artifacts/:name` | GET | [D426] 下载该次扫描落盘的 SQLite 拖库产物（`Content-Disposition: attachment`；重名文件自动去重；不存在/非法路径 404） |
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
| `SSRF_ALLOW_CIDRS` | 无 | 只放行严格层 CIDR（逗号分隔，支持 IPv4 与 IPv6，如 `10.0.0.0/8,fd00:1234::/48`）；云元数据/链路本地等基础层不可覆盖，非法项忽略并告警 |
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
| `SQLI_SCAN_WORKER` | `0` | [D356] 扫描执行进程隔离：`1` = 每个扫描起一个独立 Node 子进程（引擎崩溃/kill -9 不带走 API，任务收 `scan_error` 并释放并发槽）；默认 `0` 仍在 API 进程内跑。代价：每扫描一次进程启动（实测 ~0.8s，含引擎模块加载） |
| `SQLI_JOB_STALE_MS` | `300000` | [D356] 任务心跳过期阈值（毫秒）：`running` 任务的 `heartbeatAt` 超过它没更新，回收器把任务标 `error`（`error=heartbeat-timeout`）并释放并发槽（默认 5 分钟；若单请求超时调到分钟级，要同步调大） |
| `SQLI_JOB_REAP_INTERVAL_MS` | `15000` | [D356] 心跳回收轮询间隔（毫秒）；`/api/health.jobs` 暴露 `checks/lastSwept/totalSwept` 与跨进程 `lastForeignSwept/totalForeignSwept` |
| `SQLI_JOB_LEASE_MS` | `等于 SQLI_JOB_STALE_MS` | [D356-4] 任务租约长度（毫秒）：`start/beat` 写 `leaseUntil`；租约过期的 running 可被跨进程 reaper 收尾为 `interrupted/lease-expired`，全局额度随之释放。paused 且 owner 活着时不按租约回收 |
| `SQLI_MULTI_WORKER` | `0` | [D356-4] 多 API 进程共享启动限速：`1` 时 `POST /scan/start` 使用 `<ledger>/rate-limit.json` 的共享固定窗口（文件锁 + token 摘要键），默认 `0` 仍是进程内 Map。全局扫描并发由任务账本 `claimJob` 保证，不依赖此开关 |

> 台账保留策略默认关闭 —— 扫描产物是有损删除，不能因为升级静默清掉历史。
> 需要时才配置上面两项，或手动清理：`node server/bin/cli.js ledger prune --max=50`（按条数）
> / `--days=90`（按天数）；先加 `--dry-run` 只预览将删除的条目、零写入，确认后去掉重跑同一条命令
> （[D344]）。淘汰是「目录 + 索引」成对移除：被淘汰的 `scanId` 不会再出现在 `GET /api/scans` 里，
> `GET /scan/:id/report` 也如实返回 404，而不是留半份数据。
> 台账当前规模在 `GET /api/health` 的 `ledger` 字段可观测（去重条数 + 生效保留策略，仅计数不含路径）。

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

## 测试

```bash
# 前端测试（831 个用例）
npm test

# 服务端测试（4898 个用例）
cd server && npm test

# 全部测试
npm run test:all
```

> 测试数与覆盖率由 `docs/_facts.json` 采集，`npm run facts:check` 校验；补测后跑 `npm run facts:refresh`。

## 项目状态

- TypeScript: 零错误
- 前端测试: 831/831 通过（覆盖率门禁 stmts 89.59 / branch 80.87 / func 87.41，阈值 88/77/67）
- 服务端测试: 4898 用例（4892 pass / 0 fail / 6 skip，并发口径 2026-12-28 复测；6 skip 为环境依赖显式跳过。覆盖率 lines 95.60 / branch 81.92 / func 90.96，阈值 85/74/77）
- 一键扫描: `npm run scan -- -u <url>`（报告 + manifest，退出码可直接进 CI 门禁）
- Tamper 插件: 234 个（名字覆盖官方 84/84；上游示例 100/115 字面一致，15 条差异已登记，非行为等价声明）
- WAF 识别: 62 家厂商 / 156 条 matcher；真实商业云 WAF 命中率仍未验证

## 验证与边界

- 质量门禁、测试覆盖率与结论台账：[docs/质量台账.md](docs/质量台账.md)
- 性能门禁：`npm run perf:gate`（串跑四条判据——请求预算 [docs/_perf-budget.json](docs/_perf-budget.json) **只许持平或下降**、10MB 正文正则语义一致 + 病态上限、报告导出结构不变量、8 参数×并发 4 规模扫描 [docs/_perf-scale.json](docs/_perf-scale.json)；[D343] 起进收口清单，[D378] 扩为统一入口，[D430] 补规模扫描基线）；口径打印用 `npm run perf:budget`，绝对值只作跨版本对照
- 真实环境矩阵：`npm run verify:reality`（按本机可用性跑 SQLite / MariaDB / PostgreSQL / SQL Server / Oracle 真库套件，缺项明确 SKIP；2026-12-22 本机实测 4 PASS / 1 SKIP / 0 FAIL，记录见 [docs/benchmarks/2026-12-22-reality-matrix.md](docs/benchmarks/2026-12-22-reality-matrix.md)）
- 公开基准：`npm run bench:sqlmap -- --runs=3 --strict`（DVWA 第三方靶场同题对比，未设置 `SQLMAP_BIN` 时自动使用内置 sqlmap 1.10.12 运行时；2026-12-22 记录见 [docs/benchmarks/2026-12-22-dvwa.md](docs/benchmarks/2026-12-22-dvwa.md)）
- 架构、评测证据、历史推翻链与维护命令：[MAINTAINERS.md](MAINTAINERS.md)
- 文档导航：[docs/INDEX.md](docs/INDEX.md)

## 贡献

详见 [CONTRIBUTING.md](CONTRIBUTING.md) — 包含项目结构、开发环境、代码规范、引擎架构要点和提交规范。
更完整的文档入口在 [docs/INDEX.md](docs/INDEX.md)（按「设计 / 实测口径 / 对标 / 归档」分类）。

## 许可

[MIT](LICENSE)。仅限在**已获得授权**的环境中用于安全测试；未授权扫描、测试或数据提取可能违反法律法规，
使用者自行承担全部责任（详见应用内首次启动的授权声明与 [SECURITY.md](SECURITY.md)）。
