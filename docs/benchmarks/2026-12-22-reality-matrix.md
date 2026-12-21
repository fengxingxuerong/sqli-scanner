# 真实环境验证矩阵记录（2026-12-22）

- 命令：`npm run verify:reality -- --json .box-agent-scratch/reality-matrix.json`
- 环境：Windows 本机；MariaDB 由 `node scripts/labs.mjs --up=mariadb` 拉起；PostgreSQL 16 由 `e2e/run-with-pg.py` 沙箱按需起停
- 结果：**PASS 4 / SKIP 1 / FAIL 0**（脚本退出码 0）

| 套件 | 状态 | 实测摘要 |
|---|---|---|
| SQLite（sql.js 真引擎 · 专有靶场） | PASS | 11/11 通过（含 3 个安全对照 0 误报） |
| MySQL / MariaDB（真库全链路） | PASS | 11/11 PASS（检测 + 拖库，`time/stacked/safe/echo` 等） |
| PostgreSQL（真库 OOB 回连 A/B） | PASS | 无回显 + WAF 下 OOB 全链路回连命中；对照组 0 检出 |
| SQL Server（真库全链路） | SKIP | `127.0.0.1:65039` 未监听（本机 `MSSQL$SQLI` 服务处于 Stopped，当前会话无权限拉起）；不是产品失败 |
| Oracle（真库全链路） | PASS | `union/error/boolean` 检测 + 拖库 5 行全对 |

## 口径与边界

- `SKIP` 只代表当前机器/会话不具备依赖（端口未开、服务未启、凭证未配），不计为通过；要补跑 SQL Server，可先以管理员启动 `MSSQL$SQLI` 服务并确认端口 65039（或设置 `MSSQL_TCP_PORT` 指向已有实例）。
- 矩阵入口会把各套件原始输出原样打到终端；JSON 证据写到 `--json` 指定路径（本地 `.box-agent-scratch/reality-matrix.json`，不入库）。
- 这是环境回归矩阵，不代表商业 WAF 覆盖率；WAF 样本能力仍按 `MAINTAINERS.md` 的诚实边界引用。