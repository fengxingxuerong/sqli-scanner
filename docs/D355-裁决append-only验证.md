# D355 服务端子项 2：裁决 append-only + 快照合并

> 交接文档 BE-02 的验收是「1000 次裁决更新不产生线性增长的全量重写卡顿」。本条目把它改成
> **写路径只追加一行**、读路径「快照 + 重放日志尾巴」，并顺带修掉跨进程丢更新。

## 1. 问题

旧 `setFindingTriage` 是标准的 read-modify-write：

```
readStore()（读整份 triage.json + JSON.parse）
  → 改 findings[key]
  → writeStore()（JSON.stringify 全量 + tmp + rename）
```

两个后果：

- **跨进程丢更新**。同进程内这条路径全是同步的，事件循环不会在中间插队；但桌面端 + CLI、
  或两个服务实例共用一个 data 目录时，A 读到的快照里没有 B 刚写的条目，A 落盘时会把 B 的整段覆盖掉。
- **成本随库线性增长**。每次点一下"误报"，都要把库里所有历史裁决序列化 + 落盘一遍。
  实测库内 5000 条时 **4.86ms/次**，1000 条时 1.38ms/次。

## 2. 设计

| 文件 | 角色 |
|---|---|
| `<ledger>/triage.json` | 快照：`{version:2, findings, logBytes}`；`logBytes` = 已并入快照的日志字节数 |
| `<ledger>/triage.json.log.jsonl` | 追加日志：每条裁决一行 `{key, rec}` 或 `{key, cleared:true}` |

- **写**：`appendFileSync`（`O_APPEND`）追加一行，跨进程各写各的，不覆盖彼此。写一条的成本与库大小无关。
- **读**：`readStore()` = 快照 findings + 从 `logBytes` 起重放日志尾巴（last-write-wins）。旧版快照没有
  `logBytes` ⇒ 按 0 处理，日志从头重放，向后兼容。
- **压实**：日志增量超过 256KB 时，把快照 + 日志合成新快照并推进 `logBytes`。**不截断日志** ——
  截断需要跨进程锁，收益（磁盘体积）不抵风险（可能丢掉别人刚追加的行）；offset 已经把重放开销
  压回常数级，日志本身按裁决条数线性增长（≈200B/条）。
- **压实重放口径**：从 0 全量重放而不是从 offset 续。事件语义是 last-write-wins，全量重放与增量重放
  结果一致；这样即使别的进程推进过快照、本进程 offset 过期，也不会算错。
- **offset 进程内缓存**（按文件路径失效）。不缓存的话，压实判断每次写入都要解析一遍快照 ——
  实测 1000 条库时 **1.30ms/次，比旧的全量重写还慢**；缓存后每写一次只剩一次 append + 一次 stat。

## 3. 实测（本机 Windows / Node 22 / NTFS）

1000 次真实 `setFindingTriage`（报告 1 条漏洞，库内预置 N 条历史裁决）：

| 库内历史 | append-only | 旧口径（全量序列化+落盘） | 倍数 |
|---|---|---|---|
| 1000 条 | 260.2ms（**0.26ms/次**） | 1383.5ms（1.38ms/次） | 5.3x |
| 5000 条 | 298.1ms（**0.30ms/次**） | 4862.2ms（4.86ms/次） | 16.3x |

关键不是倍数，而是**斜率**：append-only 基本持平（0.26 → 0.30ms，差值来自 stat 与日志变长），
全量重写随库线性增长（1.38 → 4.86ms）。这正是交接文档要求的"不产生线性增长的卡顿"。

## 4. 测试（`server/tests/findingTriage.appendonly.test.js`，7 例）

1. 写一条 = 追加一行；第二次写入**不改动快照文件**（压实后取基线，抬阈值后写）。
2. 跨进程不丢更新：外部进程直接往日志追加 B 站裁决，本进程再写 A 站裁决后，B 仍在（旧实现此处会覆盖）。
3. `open` + 空备注 ⇒ 落一条 `cleared` 事件（不是重写快照）。
4. 容错：半行 / 非 JSON / 结构不对的行跳过，不影响其余裁决。
5. 快照 offset 生效：offset 之前的旧事件不再重放，尾部事件生效。
6. 旧版快照（`version:1` 无 `logBytes`）仍能读。
7. 压实：日志过阈值后写 `version:2` + `logBytes = 日志大小`，压实后继续写仍生效。

连同既有 `findingTriage.test.js` / `api.findingTriage.test.js`，三文件 16 例全绿。

## 5. 未覆盖边界（如实声明）

- **日志不截断**：文件按裁决条数增长（≈200B/条，10 万条约 20MB），读取只重放 offset 之后的尾巴，所以不影响读放大；清理需要跨进程锁，留给后续（或随 `prune` 一起做）。
- **并发压实**：两个进程同时压实会互相覆盖快照，但两份内容都是"截至各自读取点的全量合并"，语义一致；不会产生半份文件（tmp+rename）。
- **同一 finding 的并发裁决**是 last-write-wins（按日志行序），不做冲突检测/合并 —— 人工作业里这已是可接受语义，但两个顾问同时改同一条时，先写的那次结果会被后写的覆盖（不会像旧实现那样连带丢掉**其他**条目）。
- **不是异步**：`appendFileSync` 仍是同步写，但只写一行（~200B），不构成 D355-1 那种长条；裁决是低频人工动作，没有必要走队列。
- 裁决摘要仍按报告读取时实时计算（`attachTriage`），没有改缓存口径。

## 6. 复现

```bash
cd D:/projects/sqli-scanner/server

node --env-file=.env.test --import=./tests/_setup.mjs --test \
  tests/findingTriage.appendonly.test.js tests/findingTriage.test.js tests/api.findingTriage.test.js

# 基准（临时脚本，不入库；参数=库内历史条数）
node ../.security/triage-bench.mjs 1000
node ../.security/triage-bench.mjs 5000

npm run typecheck:server
node ../scripts/complexity-guard.mjs
```

## 7. 门禁

| 门禁 | 结果 |
|---|---|
| `complexity-guard` / `duplication-guard` / `deadcode-guard` | 全部通过（新函数均远低于软上限 100 行 / 15 复杂度） |
| `typecheck:server` | 通过（事件类型补了 `updatedAt?: string`） |
| `eslint`（仅本批两文件） | 0 error / 0 warning |
| `gate:fast` | **26/26 通过（249.5s，超 150s 预算只打标）**；`facts:refresh` 已重采（服务端 4487/4481/0 fail，覆盖率 lines 95.48 / branch 81.81 / func 89.81） |
