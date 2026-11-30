# DVGA 外部裁判实证 · 2026-12-01（D350 接线后首跑 + D351 CI 接线依据）

> **口径**：本轮是 GraphQL 外部裁判 DVGA 在**当前代码**上的真机复跑，用官方 Docker 镜像
> 而非手工 Python 环境。目的是把 D121 的一次性手工证据升级为接线后可复现的回归判据，
> 并为 D351 的 CI provisioning 提供实测依据。不是全量验收（单套件定向 `--only=dvga`）。

- 执行时间：2026-12-01 07:38–07:40
- 代码版本：HEAD `aa4fe168`
- ⚠️ **工作区 dirty**：执行时有 21 个未提交改动（D350 的 DVGA 接线 + D351 进行中的 CI/配方改动）。
  **本报告不对应任何提交**；改动面含 acceptance 判据真源与 CI，但不含检测引擎本体，限定词照实保留。
- Node：v22.22.2；Docker：29.9.2

## 靶场供应

| 项 | 值 |
|---|---|
| 镜像 | `dolevf/dvga@sha256:040aa33c199d99f3380c9ff9a1ee5d725e9abca7b189c63a35a2a73bda79c957`（pin digest，非 `:latest`） |
| 启动 | `docker run -d --name dvga-ci-probe -p 5013:5013 -e WEB_HOST=0.0.0.0 <镜像>` |
| 就绪 | 2–3 秒；真值探针 = GraphQL `data.pastes` 数组信封（非仅端口 ping） |
| 清理 | `docker rm -f dvga-ci-probe` |

用 pin digest 另起一实例复验同样 2 秒就绪 ⇒ CI 用 digest 固定可行，不依赖滚动 `:latest`。

## 本轮实跑结果（事实数字，非套件自报 PASS）

执行器按事实断言模式解析 stdout，不采信套件自报字样。

| 端点 | 形态 | 检出 | 误报 | 请求 | 结果 |
|---|---|---|---|---|---|
| `pastes(public: true, filter: "x")` | GraphQL 查询串内联值位（官方 views.py 字符串拼接） | **1/1**（union/error/boolean 三通道；命中明细 `body·query.filter·dbms=SQLite`） | — | 112 | ✅ 真值检出 |
| `pastes(public: true)` | 同 resolver 无 filter（无字符串字面量 ⇒ ORM） | 0 条（结构对照，minRequests=0） | 0 | 0 | ✅ 结构对照 |
| `search(keyword: "x")` | ORM like 参数化 | 0 条 | 0 | 129（≥30 下限） | ✅ 零误报且证据充分 |

**汇总**：真值漏洞端点检出 1/1（漏检 0）；安全端点误报 0；证据不足 0；
`acceptance --only=dvga --expect=dvga` → **1 PASS / 0 FAIL / 0 SKIP**，`--expect` 兑现，exit 0。

判据四道防自欺全部实际生效：端点行打印了 `query="…"` 骨架（D350 的 bug 修复得到现场验证），
判定真源 `e2e/lib/dvgaVerdict.mjs` 的端点防缩水、请求下限、SKIP 三态、文本判据均命中。

## 与台账既有声明的对账

| 台账 ID | 既有声明 | 本轮复核 |
|---|---|---|
| `graphql-inline-injection-gap`（refuted） | D121 后缺口已关闭；真值 `pastes(filter)` 1/1、安全 `search` 0 误报 | 当前代码 + 官方容器上复核 1/1、安全 0 ✅ 一致，未发现需重开缺口的新反证 |

## 未覆盖 / 边界

- 单一 GraphQL 真值端点（`pastes(filter)`），**不外推为通用 GraphQL 覆盖率**；
  block string / 变量传参 / `application/graphql` 独立媒体类型仍不在能力范围（见 `graphqlInline.js` 头部边界）。
- 本轮只跑 DVGA 一个套件（1/28，非全量）；其余 27 套件未涉及。
- CI 接线（`ci.yml` 的 DVGA 启动步骤 + `--require-labs=dvga` + `--expect=dvga`）本轮只在
  本机 Docker 等价验证，**CI 实跑结果待下一次 push 后确认**——本机等价不能冒充 CI 证据。

## 复现命令

```bash
docker run -d --name dvga -p 5013:5013 -e WEB_HOST=0.0.0.0 \
  dolevf/dvga@sha256:040aa33c199d99f3380c9ff9a1ee5d725e9abca7b189c63a35a2a73bda79c957
for i in $(seq 1 60); do
  R=$(curl -sf -m 3 -X POST http://127.0.0.1:5013/graphql -H 'Content-Type: application/json' \
    -d '{"query":"{ pastes(public: true) { id title } }"}' 2>/dev/null || true)
  printf '%s' "$R" | grep -q '"data".*"pastes"' && break
  sleep 2
done
DVGA_BASE=http://127.0.0.1:5013 node e2e/dvga-lab/run.mjs
node e2e/acceptance.mjs --only=dvga --expect=dvga
docker rm -f dvga
```
