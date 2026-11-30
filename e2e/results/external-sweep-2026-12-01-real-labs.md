# 真实靶场对账 · 2026-12-01（本轮实跑）

> **口径**：本轮是**真实外部靶场的复跑实证**，用来复核台账里既有 verified 声明在
> 当前代码上是否仍成立。不是全量验收，不替代 `acceptance-report.md` 的 27 套件结论。

- 执行时间：2026-12-01 05:42（第一轮 Juice+VAmPI）、05:56（第二轮 DVWA，补跑）
- 执行器：`node e2e/acceptance.mjs --only=vampi,juice-shop` / `--only=dvwa`
- Node：v22.22.2
- 代码版本：`8c790009`
- ⚠️ **工作区 dirty**：执行时有 8 个未提交改动（AGENTS.md / CHANGELOG.md /
  CONTRIBUTING.md / TODO.md / docs/INDEX.md / scripts/gate-close.mjs /
  scripts/lib/gate-list.mjs / docs/新人接手最小路径.md，均为 D347/D348 文档与门禁治理批次）。
  **本报告不对应任何提交**；改动面不含检测引擎与靶场逻辑，但限定词照实保留。
- 靶场启动：第一轮 `labs --up=vampi-vuln,vampi-safe,juice`；第二轮
  `labs --up=mariadb,dvwa`（此前首轮 mariadb 45s 未就绪是 3306 bind 冲突竞态，
  单独重试即成功）；两轮各自 `--stop` 收工。

## 本轮实跑结果（事实数字，非套件自报 PASS）

执行器按「事实断言模式」解析可独立核对的数字，不采信套件自报字样。

| 靶场 | 真值端点 | 检出 | 安全端点误报 | 证据不足 | 结果 |
|---|---|---|---|---|---|
| OWASP Juice Shop 20.3.0 | 搜索 GET LIKE + 登录 POST JSON | **2/2**（漏检 0） | **0** | — | PASS |
| VAmPI（匿名 + Bearer） | URL 路径段 `/users/v1/{username}` | **2/2**（漏检 0） | **0/5** | 0 | PASS |
| DVWA（PHP 8.3 + MariaDB 10.11.19） | low GET / medium POST / medium 盲注 POST / high cookie | **5/5**（漏检 0） | **0**（impossible 档） | 0 | PASS |

DVWA 判据额外核对了**形态覆盖**（分母防缩水）：`cookie + POST + 盲注POST + impossible`
四种形态全部实际跑到，不是删掉某个端点后仍能报 5/5 的假绿。

**汇总：两轮合计 3 PASS / 0 BLOCKED / 0 FAIL / 0 SKIP**（每轮定向 `--only`，
分别是 2/27 与 1/27；两轮叠加覆盖 3/27，**非全量**）。

原始输出落点：`e2e/results/acceptance-report.partial.md`（每轮覆盖写，按设计 gitignore，
本报告的表格即可复核依据）。

## 与台账既有声明的对账

| 台账 ID | 既有声明 | 本轮复核 |
|---|---|---|
| `external-judge-juice-shop-d109` | 真值 2/2、安全 0/4、同源复检 1/1 | 真值 2/2、安全 0 ✅ 一致 |
| `external-judge-vampi-d111` | 真值 1/1、安全误报 0 | 真值 1/1（匿名）+ Bearer 1/1 = 2/2、安全 0/5 ✅ 一致 |
| `external-judge-dvwa-d112` | 真值 5/5、安全 0/2、四档难度 | 真值 5/5、安全 0、形态全覆盖 ✅ 一致 |
| `external-judge-sweep-2026-10-21-5judges` | 5 裁判同轮：Juice 2/2、VAmPI 2/2、DVWA 5/5 | 本轮覆盖其中 Juice + VAmPI + DVWA 三家 ✅ 一致 |

**结论**：四家真实靶场声明（Juice Shop / VAmPI / VAmPI Bearer / DVWA）在当前代码上
**仍成立**，未发现需要走推翻协议的新反证。五裁判同轮里本轮覆盖了 3 家（剩 DVGA 与
OWASP Benchmark 未在本轮范围）。

## 未覆盖（如实声明，不编数字）

本轮**没有**跑以下靶场/套件，因此不对它们给出新的结论：

| 靶场 | 原因 |
|---|---|
| DVGA | 本轮未纳入 `--only` 范围（需 `DVGA_BASE` + `e2e/dvga-lab/run.mjs`） |
| OWASP Benchmark | 需 JDK17 + HSQLDB@9001 + Tomcat@8443，本轮未起 |
| 其余 24 套件 | 两轮定向 `--only` 合计覆盖 3/27，其余未跑 |

DVWA 首轮未起是**竞态误判**（首轮多靶场连起时 mariadb 撞 3306 bind error 10048），
第二轮单独重试即成功并完成对账，故已从"未覆盖"移到"已覆盖"。

这不影响已跑三家的结论，但**不能**把本轮结果说成"全量 27 套件通过"。

## 复现命令

```bash
# 第一轮：Juice Shop + VAmPI（单命令内起→跑→收工，保证靶场进程存活）
node scripts/labs.mjs --up=vampi-vuln,vampi-safe,juice && \
  node e2e/acceptance.mjs --only=vampi,juice-shop && \
  node scripts/labs.mjs --stop

# 第二轮：DVWA（mariadb 需先单独就绪，避免与多靶场连起的 bind 竞态）
node scripts/labs.mjs --up=mariadb,dvwa && \
  node e2e/acceptance.mjs --only=dvwa && \
  node scripts/labs.mjs --stop
```

期望：第一轮 2 PASS（Juice 2/2 + 安全 0；VAmPI 2/2 + 安全 0/5），
第二轮 1 PASS（DVWA 5/5 + impossible 0 误报 + 四形态全覆盖）；均为 0 FAIL / 0 SKIP。

## 关于"合成靶场 vs 真实靶场"的口径澄清

项目对外证据**并非主要依赖合成靶场**。台账中 `verified` 的检出类声明里，
真实外部靶场占相当比重：DVWA（5/5）、Juice Shop（2/2）、VAmPI（1/1 + Bearer 1/1）、
DVGA（1/1）、5 裁判同轮，以及 D300/D301 的 DVWA 真机拖库闭环。
OWASP Benchmark 是合成靶场，其 187/187 类数字在台账中已明确标注
「不能外推为通用检出率」（`benchmark-local-full-run-d138` 的 caveat）。
本轮工作是把其中三家真实靶场（Juice Shop / VAmPI / DVWA）做了一次当前代码上的复核，
并落盘可复现证据；四家里仅 DVGA 未纳入本轮范围。
