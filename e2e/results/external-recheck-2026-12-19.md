# 外部裁判 2026-12-19 复跑（D414）

> 背景：D412 后全量 e2e 里 5 个外部相关套件（juice-shop-lab / vampi-lab / dvwa-lab / benchmark-lab / extract-proof）因靶场供应物缺失被跳过，oob-interactsh-lab 因出网不通跳过。本轮在本机从零重建四个外部靶场 + 拉起，补齐复跑，并重生成 `e2e/results/external-judges-manifest.json`。

## 靶场重建（本机，2026-12-19 晚）

| 靶场 | 前置重建 | 启动 |
|---|---|---|
| DVWA | 重新拉 `DVWA-master` → `.verify-labs/DVWA-master`；`config.inc.php` 由 `.dist` 复制（getenv 驱动） | `node scripts/ci-dvwa.mjs up`（建库 + setup 装表 + `http://127.0.0.1:8099`，pid 记 ci-dvwa.pid） |
| VAmPI ×2 | 重新拉 `VAmPI-master` + Python 3.9 venv（`pip install --only-binary=:all: -r requirements.txt`） | `node scripts/labs.mjs --up=vampi-vuln,vampi-safe`（5000/5001，自动播种 `/createdb`） |
| Juice Shop 20.3.0 | 重新拉 v20.3.0 源码；`pnpm@9 install --shamefully-hoist --ignore-scripts`（root + frontend）；sqlite3@5.1.7 / libxmljs2@0.37.0 `prebuild-install`；frontend production `optimization.fonts=false` + `npm run build`；`tsc` 产出 `build/app.js` | `NODE22_EXE=…\22.23.4-6\node.exe node scripts/labs.mjs --up=juice`（3199） |
| OWASP Benchmark | 重新拉 `BenchmarkJava-master`；Maven 3.9.11 `initialize clean package -Pdeploy -DskipTests -Dspotless.check.skip=true -Dspotless.apply.skip=true`（4:42）；Tomcat 9.0.122 从华为云镜像下载并校验 SHA-512 后放入 cargo 安装缓存 | `node scripts/labs.mjs --up=benchmark-db,benchmark-app`（9001/8443） |
| MariaDB | 复用已监听 3306 | — |

## 复跑结果（`node e2e/run-all.mjs --only <套件>`）

| 套件 | 用时 | 结果 | 关键数字 |
|---|---|---|---|
| juice-shop-lab | 24.7s | ✅ 通过 | 真值 2/2、同源复检 2/2、安全端点 0/4 误报（124–217 请求/点） |
| vampi-lab | 8.2s | ✅ 通过 | 真值 2/2、同源复检 2/2、安全端点 0/5 误报、Bearer 5 端点未测 0 |
| dvwa-lab | 39.9s | ✅ 通过 | 真值 5/5、同源复检 1/1、impossible 安全端点 0 误报（193/201 请求） |
| benchmark-lab | 26.6s | ✅ 通过 | 真值 43/43、安全 0/24 误报、证据不足 0、参数名 50 + header 2、`{call}` 真值 4/4 + 安全 0/3、`exit code=0` |
| extract-proof | 34.4s | ✅ 通过 | `--dbs` 提取到真库名（非 payload 残片） |
| oob-interactsh-lab | 8.5s | ✅ 通过 | OAST 外部隧道整链（场景 A + B） |

> benchmark-lab 首次启动后立刻探活时，Tomcat 冷启首个 JSP 编译超过 8s 探活阈值被判「不可达」并 SKIP（8.9s）；预热后重跑 26.6s 通过。

## 清单与口径

- `node scripts/external-judge-manifest.mjs` 重生成 `e2e/results/external-judges-manifest.json`：6/6 verified；VulnLab artifacts 收录 2026-12-18 / 2026-12-19 最新证据；Benchmark claimId 切换到 `external-judge-benchmark-recheck-2026-12-19`（`{call}` 真值 4/4 检出，旧「4 条未检出」口径作废）；新增 `e2e/benchmark-lab/results/external-judge-2026-12-19-benchmark.md` 并计入 artifacts 哈希。
- 仍未跑：MSSQL ×3（mssql-lab / mssql-oshell / mssql-dump）——`MSSQL$SQLI` 服务启动需管理员权限，当前账户 `OpenService FAILED 5`（D407 已确认）。DVGA 本轮未复跑（沿用 D351 真机复核证据，仅随清单重生成重新哈希）。