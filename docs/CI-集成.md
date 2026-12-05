# 在 CI 里用 sqli-scanner 当 SQLi 门禁

> 定位：本工具不做"更快的 sqlmap"，做**能进 CI 的 SQLi 交付件** —— 原生退出码 + SARIF + 授权声明清单，
> 这三样合起来让"SQL 注入扫描"从人工动作变成一个可判红/绿的流水线步骤。对照分析见
> [`竞品对标分析-2026-10-03.md`](./竞品对标分析-2026-10-03.md)。

<!-- 本文件所有"已实现"的断言都给了源码位置；文末有独立的可信度边界段，未在本仓 CI 真跑过的部分明确标注。 -->

## 一、退出码契约（可直接当门禁判据）

| 退出码 | 含义 | 实现 |
|:-:|---|---|
| `0` | 完成且结论可信、未发现 Critical / High | `server/src/services/scanExit.js`（唯一真源 `scanExitCode`） |
| `2` | 发现 Critical 或 High（**阳性命中优先**：其余注入面未验证也不降级） | 同上 |
| `1` | 执行失败，**或结论不可信/报告未完成**（目标不可达、被 WAF/SSRF 守卫全拦、会话失效、被 `--timeout` 截断）；批量模式下"全批失败"或**任一目标结论不可信** | 同上 + `server/bin/cli/scanOutcome.js`（`exitBatchScan`） |

口径与 README 首屏一致：`0` 完成且结论可信、无高危 / `2` 发现 Critical 或 High /
`1` 执行失败或结论不可信、报告未完成（[D329]）。

> ⚠️ 注意 `1` 是"没扫成"或"结论不可信"，不是"没漏洞"。CI 里**不要**把 `1` 当"安全"吞掉 —— 它意味着**门禁本身失效**，
> 应当让 job 红。这正是本项目"声明与真值分处两地"纪律的延伸：失败必须显形，不能静默变绿。
>
> 逃生阀 `--allow-inconclusive` 只放行「结论不可信」（退回按 `0/2` 判码），**不放行执行失败或超时未完成**，也不改 `2`；
> 它给"故意扫不稳定目标"的场景用，CI 门禁不要默认开。DNS/SSRF 预检失败立即 exit 1；
> 总超时会主动停止扫描且不落结果报告，批量模式也不会把失败/未完成报告写入成功产物。

## 二、GitHub Actions 示例

```yaml
name: sqli-gate
on: [push, pull_request]

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      # 1) 准备被扫目标（示例：本机起一个测试服务；生产用法是扫已部署的授权环境）
      #    这里省略，换成你自己的 target。

      # 2) 取扫描器（当前未发布 npm 包 / 无官方 Action，需 checkout 本仓）
      - uses: actions/checkout@v4
        with:
          repository: fengxingxuerong/sqli-scanner
          path: .sqli-scanner

      - uses: actions/setup-node@v4
        with: { node-version: '22' }
      - run: npm ci --prefix .sqli-scanner && npm ci --prefix .sqli-scanner/server

      # 3) 扫描：显式指定 sarif，退出码即门禁
      - name: Run SQLi scan
        id: scan
        run: |
          node .sqli-scanner/scripts/one-click-scan.mjs \
            -u "${{ vars.TARGET_URL }}" \
            -F html,json,sarif \
            -o scan-out \
            --scope "${{ vars.SCOPE }}" \
            --quiet
        # 默认：非零退出码让本 step 红 → job 红 → PR 被挡

      # 4) 无论成败都留证据（失败时最需要看报告）
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: sqli-report
          path: scan-out/

      # 5) SARIF 进 GitHub Security 面板
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: scan-out/report.sarif
```

要点：

- **`-F ...,sarif`** 才会产出 `report.sarif`（默认格式是 `html,json,markdown`）。SARIF 生成于
  `server/src/services/ReportGenerator.js:430`（SARIF 2.1.0 schema），REST 侧也可导出
  （`server/src/api/scanRoutes.js:615`）。
- **`--scope`** 是授权范围声明，启用后越界目标在**发起请求前**被拒（`core/scopeGuard.js`）。
  scope 留空时没有额外授权白名单；CI 里务必显式给出授权域名/CIDR，不要把 SSRF 防护当成授权范围约束。
- **`if: always()`** 上传：门禁红的时候，报告才是最有用的东西。
- CLI 默认允许回环/内网靶场；生产 CI 建议设 `SSRF_STRICT=1`，授权目标再用 `SSRF_ALLOW_PRIVATE=1` 或 `SSRF_ALLOW_CIDRS=<CIDR>` 点名放行。MCP 默认严格。

## 三、对接 DefectDojo / 其他平台

`report.sarif`（SARIF 2.1.0）是通用格式，除 GitHub Security 外可直接喂给 DefectDojo 的
SARIF 解析器、或任何支持 SARIF 的聚合平台。机器可读的完整证据链在 `report.json`，
人读交付物在 `report.html`，扫描元信息 + 文件清单 + **授权声明**在 `manifest.json`。

## 四、批量 / 多目标

`-m` 支持 URL 列表或**请求集合**（Burp XML · HAR · Postman · OpenAPI JSON），语义是
**故障隔离 + 摘要点名 + 退出码三分**（有高危 `2` / 全批失败或任一目标结论不可信 `1` / 其余 `0`；
[D329] 起「结论不可信」与单目标同口径，`--allow-inconclusive` 只放行这一档；执行失败/未完成仍为 1）：

```bash
node .sqli-scanner/scripts/one-click-scan.mjs -m targets.txt -F json,sarif -o scan-out
```

## 五、diff-aware 门禁（只对新增发现判红，[D45]）

安全 CI 被弃用的第一原因是**存量噪声**：基线里那几个已知漏洞每天把 job 打红，第三天所有人
无脑点重试，第六天有人把 job 禁了。`--diff-base` 给出门禁的 semgrep 语义——**只对新增发现判红**：

```bash
# 首次：建立基线（同目标 URL，正常退出码语义）
node scripts/one-click-scan.mjs -u "http://target/page?id=1" -F json

# 之后每次（PR/定时）：与台账中最近一次同目标扫描自动比对
node scripts/one-click-scan.mjs -u "http://target/page?id=1" --diff-base auto
#   exit 2 = 有新增发现（本次 PR/环境引入的新注入点，diff.json 里有明细）
#   exit 0 = 无新增（存量仍在 —— 已暴露在基线中，不阻塞；diff.json 里可看 remaining）
#   exit 1 = 无法认证：本次结论不可信（validity，如会话失效/签名被拒）或找不到基线
```

语义细则（与 [`services/diffGate.js`](../server/src/services/diffGate.js) 一致，单测钉死）：

| 情形 | 退出码 | 理由 |
|---|---|---|
| 新增发现（基线没有的 `location:param:technique`） | `2` | 本次变更引入的新风险，必须人工处理 |
| 仅存量仍在（`remaining`） | `0` | 已暴露在基线中，PR 没有引入新风险（`report.json` 全量照常交付） |
| 本次结论不可信（`summary.validity.reliable=false`） | `1` | 门禁拒绝认证「无新增」——verdict=inconclusive ≠ 未检出，**不判红也不假绿** |
| 找不到基线（`auto` 无同目标历史 / 显式 scanId 不存在） | `1` | 拒绝在无基线时认证，宁可拒绝也不假绿 |

产出：报告目录内 `diff.json`（完整 diff：fixed/new/remaining 明细）+ `manifest.json` 的
`diff` 字段（新增计数 + 裁决原因，机器消费）。显式指定基线：`--diff-base <scanId>`；
基线必须来自台账（`cli.js ledger list` 可查）。diff 计算与 REST `GET /api/scan/:id/diff`
**同一模块**（`engine/scanDiff.js`，比对键 `location:param:technique`——pointId 每次扫描
重新生成，不能做键）。

### 判红口径：`--fail-severities`（[D152]，对标 nuclei `-severity`）

默认口径是**策略而非引擎事实**，所以显式给出才生效、不传不动既有语义：

| 模式 | 不传（默认） | 传 `--fail-severities` |
|---|---|---|
| 普通模式（无 `--diff-base`） | 聚合风险 Critical/High → exit 2 | 聚合等级**或任一漏洞**命中口径 → exit 2 |
| diff 模式（`--diff-base`） | 新增即红（不分级，[D45] 原语义） | 新增**且达口径**才红；低于口径的新增不判红但必须披露 |

```bash
# 例：团队安全基线要求连 Medium 都不许进主干
node scripts/one-click-scan.mjs -u "http://target/page?id=1" \
  --diff-base auto --fail-severities critical,high,medium
```

裁决纪律（`services/diffGate.js` 纯函数钉死，单测覆盖）：

- **不判红 ≠ 不存在**：低于口径的新增在裁决 reason 里计数披露（「另有 N 条低于口径的新增
  未判红，明细见 diff.json」），manifest 的 `gate.failSeverities` 记录本次口径——机器消费方
  永远知道这次门禁是按什么口径放的行。
- **口径不影响可信度出口**：`validity.reliable=false` 依旧 exit 1（不判红也不假绿）。
- 取值非法（未知等级/空值）拒绝启动；合法值大小写不敏感、去重、按严重度降序归一。

## 六、可信度边界（诚实标注，勿外推）

| 断言 | 状态 |
|---|---|
| 退出码 `0/1/2` 语义 | ✅ 已实现并本机验证（README 首屏有真机实测样例） |
| `report.sarif`（SARIF 2.1.0） | ✅ 已实现（`ReportGenerator.js`），`--formats` 含 `sarif` 时产出 |
| `manifest.json` 含授权声明 | ✅ 已实现（README「结构化漏洞报告」段） |
| diff 门禁（`--diff-base`） | ✅ 已实现（`diffGate.js` + one-click 接线，`tests/diffGate.test.js` 9 条钉语义：新增判红/存量放行/不可信 exit 1/无基线 exit 1） |
| 上面的 **workflow YAML 本身** | ⚠️ **示例，未在本仓 CI 里端到端跑过**。它引用的每个开关都在 CLI 开关表内，但"Actions 真跑通"没有证据 |
| 官方 GitHub Action（`action.yml`） | ✅ 仓库根 `action.yml`（composite action，见本文档第二节的引用方式与所需权限） |

> 纪律说明：本仓反复栽在"把声明当真值"上（见 `竞品对标分析-2026-10-03.md` 的两条自我更正）。
> 所以这里把"已实现"和"未验证"分开列 —— 前者给源码位置，后者直说没跑过，不拿示例冒充能力。
> （[D45] 修正：原表中「官方 GitHub Action ❌ 尚无」为陈旧信息——`action.yml` 已在仓库根，
> 与 README「官方 GitHub Action」行矛盾，已按现状改正。）

## 七、复现命令

```bash
# 本地验退出码（需一个授权目标）
node scripts/one-click-scan.mjs -u "http://127.0.0.1:8130/items?cat=1" -F html,json,sarif
echo $?   # 2 = 发现 High

# 确认 sarif 产出
ls reports/*/report.sarif

# diff 门禁复现（第二次同目标扫描应 exit 0 —— 无新增）
node scripts/one-click-scan.mjs -u "http://127.0.0.1:8130/items?cat=1" --diff-base auto
echo $?   # 0 = 无新增；2 = 有新增（对照 reports/*/diff.json）
ls reports/*/diff.json

# 确认 CLI 开关存在（workflow 示例引用的都应在内）
node server/bin/cli.js --help | grep -E -- '-F|--formats|--scope'
node scripts/one-click-scan.mjs --help | grep -E -- '--diff-base'

# [D377] 零弹窗验收（Windows）：只判调用方进程树派生的可见控制台窗口，
# 同机其他会话窗口记 EXTERNAL 不判红。日志落 logs/nopopup/。
node e2e/verify-nopopup.mjs -- node e2e/detection-runner/run.js
```

> D377 口径：`verify-nopopup.mjs` 的 `--` 之后是被包装命令；退出码透传被包装命令，
> 树内新增可见窗口 >0 则判红。非 Windows 宿主跳过窗口判据、只跑命令，不伪造结论。
