# 外部裁判 4 号 · OWASP Benchmark 复核（2026-12-19，D414）

- 靶场：`OWASP-Benchmark/BenchmarkJava`（GitHub master 重新拉取到 `.box-agent-scratch/BenchmarkJava-master`）
- 环境：Windows 本机；JDK 17.0.2（`D:/tools/jdk/jdk-17.0.2`）+ Maven 3.9.11 `initialize clean package -Pdeploy -DskipTests`；Tomcat 9.0.122（cargo，https/8443 自签）+ HSQLDB 2.7.4（9001）
- 命令：`node e2e/benchmark-lab/run.mjs`（`BENCHMARK_BASE` 默认 `https://127.0.0.1:8443/benchmark`）
- 清单：`cases.json` 74 条（真值 43 + 安全 24 + `{call}` 形态 7）

| 维度 | 判据 | 实测 |
|---|---|---|
| 真值漏洞用例 | 全检出 | 43/43（漏检 0） |
| 安全对照误报 | 0 | 0/24 |
| 安全对照证据不足（请求<30） | 0 | 0 |
| header 注入面 | — | 2 |
| 参数名注入面 | — | 50 |
| `{call <过程名>}` 形态（D284 起支持） | 真值全检出 + 安全 0 误报 | 真值 4/4 检出、安全 0/3 误报 |

结论：通过（`exit code=0`，`pass=true`）。`{call}` 4 条真值未检出是 D284 之前的旧口径，已作废；本批复跑再证 4/4 检出（D414 同步 claims 台账与 `e2e/results/external-judges-manifest.json`）。