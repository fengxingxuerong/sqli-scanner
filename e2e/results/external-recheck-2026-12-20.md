# 外部裁判 2026-12-20 复跑（D419 改动后）

> 背景：D419 改了预筛选（认证/拦截状态码不再走「输入校验甄别」）、有效性守卫（凭据字段 401 不再判会话失效）、JSON 顶层多字段请求构造、GET 空体归一与 CLI 文案。为确认核心引擎改动没有引入回归或新的可信度误判，在**改动后的代码**上复跑三个第三方外部裁判。

## 环境

- HEAD：`055183cd`（D419 提交后）
- 靶场：`node scripts/labs.mjs --up=mariadb,dvwa,vampi-vuln,vampi-safe,juice`（juice 需 `NODE22_EXE=…\22.23.4-6\node.exe`），五个靶场全部就绪
- 复跑方式：直接执行三个裁判脚本（`node e2e/<lab>/run.mjs`），非 `run-all --only`（本轮只复核这三个裁判，Benchmark / DVGA / VulnLab / extract-proof / oob 沿用 D414 证据，未重跑）

## 复跑结果

| 裁判 | 真值漏洞 | 同源复检 | 安全端点误报 | 其它 |
|---|---|---|---|---|
| VAmPI（Flask + SQLite） | 2/2 | 2/2 | 0/5 | Bearer 5 端点未测 0；证据不足 0 |
| DVWA（PHP + MariaDB） | 5/5 | 1/1 | 0 | impossible 档 0 误报；证据不足 0 |
| Juice Shop（Node + Sequelize） | 2/2 | 2/2 | 0/4 | — |

### 关键端点明细

- VAmPI：`GET /users/v1/zzz` 3 漏洞（union/error/boolean，path 点，SQLite）、`GET /users/v1/name1` 同源 3 漏洞；安全实例 `5001` 五个端点均 0 检出。
- DVWA：`GET/POST /vulnerabilities/sqli{_blind}/` 共 5 个真值点全检出（含 cookie 点 `{"id":"1"}`）、同源 1/1；impossible 档两端点 0 检出（193/201 请求，证据充足）。
- Juice Shop：`GET /rest/products/search?q=apple` 检出 boolean、`POST /rest/user/login` 检出 error+boolean；其余四个安全端点 0 检出。

### 可信度告警检查

对三份日志全文检索 `session_expired` / `target_error` / `neverAuthenticated` / `inconclusive` / `结论不可信`：**零命中**。即 D419 的预筛保留策略与有效性守卫改动没有把正常Auth否定误判成会话失效，也没有把自伤 5xx 误判成目标故障。

## 退出码留痕（D316 要求逐字誊写）

```
[exit] code=0 pass=true（[D316] 退出码随 stdout 留痕，誊写报告必须带上本行）
[exit] code=0 pass=true（[D316] 退出码随 stdout 留痕，誊写报告必须带上本行）
[exit] code=0 pass=true（[D316] 退出码随 stdout 留痕，誊写报告必须带上本行）
```

三行分别来自 VAmPI / DVWA / Juice Shop 的 `run.mjs` stdout（顺序同上），对应各自 `✅ … 外部裁判通过` 汇总行。

## 边界

- 本轮**只复跑这三个裁判**，不是全量 e2e；Benchmark / DVGA / VulnLab / extract-proof / oob-interactsh 沿用 D414 证据，未因 D419 改动重跑。
- 三个裁判都跑在 Linux/Windows 本机靶场（SQLite / MariaDB / Sequelize），不外推到其它 DBMS 或真实生产系统。
- 原始 stdout 日志为 `%TEMP%` 临时文件，不入库；本报告是逐字誊写的汇总与退出码留痕。
- VAmPI 派生出的 python 进程在 `labs.mjs --stop` 后仍残留，已额外清理（3306/8099/5000/5001/3199 端口均释放）。
