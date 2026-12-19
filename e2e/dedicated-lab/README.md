# dedicated-lab —— sqli-scanner 专属靶场

> 一条命令起靶场：`npm run lab:dedicated` → 打开 <http://127.0.0.1:8140>
> 一条命令验收：`npm run lab:dedicated:verify`（真 CLI 进程 × 真 SQLite 靶站，11 靶点）

## 这是什么

给 sqli-scanner 自己用的**本地专属演练靶场**：零外部依赖（SQLite WASM / sql.js）、只监听
`127.0.0.1`。对外就是一个正常的「优选商城」——首页商品列表、搜索、登录、会员中心、商品详情与评价，
看不出靶场痕迹；只有知道路径的人才能从 `/__lab` 打开靶场控制台（真值清单 + 扫描命令）。

它不是外部裁判（真值由本项目编写，不能当第三方背书），定位是**日常演练 + 全注入面回归 + 演示**：
既能当普通站点手动点，也能一条命令跑完「有洞必中、无洞零误报」的自动验收。

## 快速开始

```bash
# 1) 启动靶场（默认 http://127.0.0.1:8140，可用 DEDICATED_LAB_PORT 改端口）
npm run lab:dedicated

# 2) 浏览器打开首页：正常商品网站（商品列表 / 搜索 / 登录 / 商品详情 / 评价）
#    http://127.0.0.1:8140/
#    靶场控制台（低调）：http://127.0.0.1:8140/__lab （页脚「站点说明」可进入）

# 3) 自动验收（自起临时端口靶站 + spawn 真 CLI 逐靶点扫描 + 断言）
npm run lab:dedicated:verify

# 3b) 同题对比 sqlmap（需 PATH 上有 sqlmap；只做观测，不设门禁红线）
npm run lab:dedicated:compare

# 4) 手动扫一个点（靶场保持运行时另开终端）
node scripts/one-click-scan.mjs -u "http://127.0.0.1:8140/product?id=1"
```

`verify` 默认 4 路并发跑 11 个靶点（约 50s）；`--only id1,id2` 可只跑指定靶点，`--list` 列清单，
`VERIFY_CONCURRENCY=1` 可改回串行。

## 靶点清单（真值单一来源：`targets.mjs`）

### 注入点（故意拼接 SQL，应被检出）

| id | 方法 / 路径 | 注入面 | 期望参数 | 关键开关 | 说明 |
|---|---|---|---|---|---|
| `query-num` | `GET /product?id=1` | query | `id` | `--level 1` | `WHERE id = ${id}`，3 列回显；union/error/boolean 三通道 |
| `query-str` | `GET /search?q=机械键盘` | query | `q` | `--level 1` | 单引号闭合字符型 `WHERE name = '${q}'` |
| `form-login` | `POST /login` | form | `username` / `password` | `--method POST --body ...` | urlencoded 表单双字段拼进 `WHERE username='...' AND password='...'` |
| `json-body` | `POST /api/item` | json | `id` | `--header Content-Type: application/json` | JSON 叶子注入；响应为 JSON 数组，UNION 行可见 |
| `cookie-uid` | `GET /profile` | cookie | `uid` | `--cookie uid=1 --level 2` | Cookie 值拼进 `WHERE id = ${uid}` |
| `header-xff` | `GET /api/log` | header | `X-Forwarded-For` | `--header "X-Forwarded-For: 127.0.0.1" --test-headers` | 请求头拼进 `WHERE ip = '${xff}'`（XFF 属敏感头，需显式 `--test-headers`） |
| `path-seg` | `GET /user/1/profile` | path | `1` | `--test-path` | 中间数字路径段拼进 `WHERE id = ${id}`（D154 口径） |
| `second-order` | `POST /comment` → `GET /panel?item=1` | second-order | `content` | `--second-order <url> --no-production-mode` | 评论参数化入库；审核面板读取最新评论时拼进 SQL |

### 安全对照（参数化绑定，应 0 检出）

| id | 方法 / 路径 | 注入面 | 说明 |
|---|---|---|---|
| `safe-product` | `GET /safe/product?id=1` | query | 与 `query-num` 同表同形态，唯一区别是 `WHERE id = ?` 绑定参数 |
| `safe-search` | `GET /safe/search?q=机械键盘` | query | 与 `query-str` 同形态，`WHERE name = ?` 绑定参数 |
| `safe-login` | `POST /safe/login` | form | 与 `form-login` 同形态，用户名/密码均绑定参数 |

## 设计要点

- **真 SQL 引擎**：每个请求真的拼 SQL 并交给 sql.js（SQLite WASM）执行，不是 mock；报错文本
  来自真实 SQLite（`no such function` / `unrecognized token` / `near ... syntax error`）。
- **报错页 HTTP 200 页内回显**：`Query failed: ...` 直接印在页面正文（sqli-labs / 老 PHP 站形态），
  避免 500 + JSON 被引擎预筛选误判成「输入校验噪声」。
- **外链样式表**：商城页面 CSS 在 `/assets/shop.css`、控制台 CSS 在 `/assets/lab.css`，页面正文保持短小 ——
  否则基线页与报错页共享大段内联 CSS 前缀，`prefilterSimilar` 会误判「两页同构」把注入点剪掉（开发时实测踩过）。
- **外观即业务**：首页是商品列表，搜索/登录/会员中心/商品详情/评价都是正常页面；靶点不在 UI 标红，
  只有 `/__lab` 控制台列真值与扫描命令（页脚「站点说明」低调入口）。
- **真值清单驱动三处**：`targets.mjs` 同时供靶站 `/__lab/targets`、控制台卡片/扫描命令、`verify.mjs`
  断言使用，避免「文档写一套、靶站跑一套、验收断一套」。
- **靶站侧裁判**：`/__lab/stats` 按路径计数请求；`verify` 断言每个靶点扫描期间对应路径请求数必须增长，
  防止「报告是本地的、请求根本没到靶站」的假绿。
- **只监听 127.0.0.1**：靶场故意包含 SQL 注入漏洞，不提供对外监听开关。

## 元信息接口

| 接口 | 用途 |
|---|---|
| `GET /` | 商城首页（商品列表 + 搜索框，外观与正常电商一致） |
| `GET /__lab` | 靶场控制台（真值卡片 + 扫描命令；页脚「站点说明」入口） |
| `GET /__lab/health` | 存活与靶点数/请求数/SQL 报错计数 |
| `GET /__lab/targets` | 真值清单 JSON（含每个靶点的 `expect` / `surface` / `param` / `cli`） |
| `GET /__lab/stats` | 按路径请求数（verify 的靶站侧裁判） |
| `POST /__lab/reset` | 重置 SQLite 数据与计数（手动演练污染数据后用） |

## 验收判据（`verify.mjs`）

逐靶点 spawn 真 CLI（`server/bin/cli.js`，`--format json --out results/<id>.json`）：

- 注入点：退出码 `0` 或 `2`、`points.length ≥ 1`、`summary.verdict ≠ inconclusive`、
  命中参数与真值一致（`second-order` 必须出现 `technique=second_order`）；
- 安全对照：退出码 `0`、`points.length ≥ 1`（证明真测了）、`vulns.length === 0`、结论非 `inconclusive`；
- 靶站侧：该路径请求计数增长 > 0。

产物落在 `results/`（已被 `.gitignore` 忽略）：每个靶点一份 `report.json` + `summary.json`。

## 手动演练示例

```bash
# 布尔盲注：真条件返回 1 行，假条件返回 0 行
curl -s "http://127.0.0.1:8140/product?id=1"            # 机械键盘
curl -s "http://127.0.0.1:8140/product?id=1%20AND%201=2" # 未找到商品

# 报错注入：页内回显 SQLite 错误
curl -s "http://127.0.0.1:8140/product?id=1%27"

# 万能密码（登录成功回显「欢迎，admin」）
curl -s -X POST http://127.0.0.1:8140/login \
  -d "username=admin'-- -&password=x"

# 安全对照：同样的 payload 只会「用户名或密码错误」
curl -s -X POST http://127.0.0.1:8140/safe/login \
  -d "username=admin'-- -&password=x"
```

## 边界（别把这里的结果读过头）

- **真值自证**：靶点由本项目编写，属「作者出题作者答」，不能替代外部裁判
  （DVWA / VAmPI / Juice Shop / OWASP Benchmark / VulnLab / DVGA）。
- **方言边界**：本靶场只有 SQLite；MySQL / PostgreSQL / SQL Server / Oracle 的方言与定库能力
  仍由 `real-mysql-lab` / `redteam-lab` / `mssql-lab` / `oracle-lab` 等真库靶场背书。
- **不验时序/堆叠**：SQLite 无原生 `SLEEP`，靶场不声明 time / stacked 检出（`verify` 的
  `--technique` 只含 `union,error,boolean` 与 `second_order`）。
- **只在本机**：仅绑定 `127.0.0.1`；不要改造成对外服务。

## 文件

| 文件 | 职责 |
|---|---|
| `targets.mjs` | 真值清单 + 公共 CLI 参数（单一事实源） |
| `lab.mjs` | 靶站核心：SQLite、路由、注入点/安全对照、元信息接口 |
| `ui.mjs` | 商城页面与隐藏控制台渲染 |
| `server.mjs` | 启动入口（`npm run lab:dedicated`） |
| `verify.mjs` | 自动验收（`npm run lab:dedicated:verify`） |
