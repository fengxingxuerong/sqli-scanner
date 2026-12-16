#!/usr/bin/env node
// ============================================================================
// scripts/ci-local.mjs —— 把 .github/workflows/ci.yml 的门禁清单在本机按同一顺序跑一遍
//
// 为什么要它：本仓的门禁清单**只能靠本机跑**。历史上它连远端都没有（只有一个本地裸仓
// backup），GitHub Actions 从未执行过，于是 ci.yml 里那 12 个 job 全是"写了但没跑过"的
// 声明。上一轮复查就撞过这个后果：ci.yml 的服务端类型检查步骤（checkJs，覆盖 36.7k 行 JS）
// 在任何开发机上都不跑 —— 本地 `npm run typecheck` 只查前端，一处 TS2339 因此进了提交。
// 「CI 绿」这件事不能靠口口相传，也不能靠人肉记 15 条命令（记不全就一定漏）。
//
// [2026-09-24 更正本段口径] origin 现在已经存在（GitHub 上同名仓库），但**这不代表 CI 跑过**：
// 那些提交是经 Contents API 推上去的（scripts/push-via-api.mjs），推送是否触发 Actions、
// Actions 是否成功，本机无从核实（无 gh CLI，也没有留存在仓库里的运行回执）。
// 所以本脚本的地位不变：它是**唯一能当场逐条取真实退出码**的门禁；要看 CI 结论请去
// 仓库的 Actions 页确认，别把"有远端"当成"门禁跑过"。
//
// 与 CI 的关系（重要，别把它当 CI 的替身）：
//   · 覆盖：与平台无关的那 9 个 job 的命令序列，逐条取真实退出码；
//   · 不覆盖的 3 个 job，**逐个在 EXCLUDED_JOBS 里登记并写理由**（见下方常量）：
//       docker              —— 本机无 docker
//       test-matrix         —— 跨平台矩阵，命令集已覆盖，但「另一个操作系统」本机不可替代
//       tamper-waf-matrix   —— schedule-only 实验矩阵，本机要起 mysqld 沙箱（会弹窗）故交 CI
//     这份清单不是注释而是**可跑判据**：ci.yml 新增 job 而这里没跟上时会直接报错退出，
//     不会静默漏跑（详见 auditJobCoverage）。
//   · 另注：`docker` job 与 `acceptance` 的 MySQL+secure_file_priv 前置、以及 acceptance
//     在 CI 里"新克隆 + 空 datadir"的干净环境，本机都不等价；缺依赖会如实标 SKIP/BLOCKED，
//     **SKIP 不计入通过**（与 e2e/run-all.mjs 同一口径）。
//
// 用法：
//   node scripts/ci-local.mjs              # 全跑
//   node scripts/ci-local.mjs --quick      # 跳过耗时的三段（覆盖率门禁 / run-all / acceptance）
//   node scripts/ci-local.mjs --only=lint,typecheck,audit
//   SKIP_ACCEPTANCE=1 node scripts/ci-local.mjs   # 只跳 acceptance
//
// 前置（可选，缺了只会让对应套件变 SKIP，不会假绿）：
//   · MySQL 127.0.0.1:3306（root/root，库 sqli_lab 等由 e2e/*/init-db.mjs 建）
//   · `node e2e/redteam-lab/env.mjs`（拉起 PG + 8231 红队靶场，acceptance 的 redteam 套件要用）
//
// 已知环境性坑（不是代码问题，别去改源码）：
//   · Windows 上 cargo clippy 偶发 **ICE**（exit 101 +「the compiler unexpectedly panicked」，
//     伴随 `拒绝访问 (os error 5)` 的 incremental 复制警告）—— 是 target/debug/incremental
//     缓存损坏（多被中途 kill 的构建进程/杀软占用触发）。实测处理：
//     `cd src-tauri && cargo clean -p sqli-scanner && rm -rf target/debug/incremental`
//     后重跑即 0 错误。CI 是冷 target，不会碰到；只有本机跑会撞上。
// ============================================================================
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import net from 'node:net';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const argv = process.argv.slice(2);
const quick = argv.includes('--quick');
const onlyArg = argv.find((a) => a.startsWith('--only='));
const only = onlyArg ? onlyArg.slice(7).split(',').map((s) => s.trim()).filter(Boolean) : null;

const probePort = (port, timeout = 700) =>
  new Promise((res) => {
    const s = net.connect(port, '127.0.0.1');
    const done = (v) => { try { s.destroy(); } catch { /* noop */ } res(v); };
    s.on('connect', () => done(true));
    s.on('error', () => done(false));
    setTimeout(() => done(false), timeout);
  });

/**
 * 一条门禁命令。
 * @param {string} id 归属的 CI job 名（用于 --only 过滤与报告）
 * @param {string} cmd 完整命令行（用 shell 执行：npm 在 Windows 上是 npm.cmd，
 *   非 shell 直调会 ENOENT。传**单串**而不是 cmd+args 是为了不踩 Node 的 DEP0190——
 *   「带 args 的 shell:true」才是那条警告说的东西。）
 * @param {{slow?:boolean, needsPorts?:number[], needs?:string[]}} [opt]
 */
const GATES = [
  { id: 'typecheck', name: 'TypeScript 前端/前端测试/服务端（= CI 三条类型步骤）', cmd: 'npm run typecheck' },
  { id: 'lint', name: 'ESLint', cmd: 'npm run lint' },
  { id: 'lint', name: '架构门禁（体积/循环依赖/console）', cmd: 'node scripts/arch-guard.mjs' },
  // 嵌套深度：arch-guard 管体积，但没有门禁管深度。200 行的文件也能套 8 层，
  // 而「改一个分支忘了另一分支」在深嵌套里发生率显著更高。
  // 存量登记在 docs/_nesting-baseline.json（只许持平或变浅），新文件超软上限 7 即失败。
  { id: 'lint', name: '嵌套深度门禁自证（判据不空转）', cmd: 'node scripts/nesting-guard.mjs --selftest' },
  { id: 'lint', name: '嵌套深度（存量只许持平或变浅）', cmd: 'node scripts/nesting-guard.mjs' },
  // [D53 2026-10-13] 函数级复杂度门禁：arch-guard 管文件体积、nesting-guard 管嵌套深度，
  // 但没有门禁管**函数**——单函数几百行、圈复杂度几十的"巨兽"对两者都透明。
  // 存量登记在 docs/_complexity-baseline.json（只许持平或下降），新函数超软上限即失败。
  { id: 'lint', name: '函数级复杂度门禁自证（判据不空转）', cmd: 'node scripts/complexity-guard.mjs --selftest' },
  { id: 'lint', name: '函数级复杂度（存量只许持平或下降）', cmd: 'node scripts/complexity-guard.mjs' },
  // [D55 2026-10-13] JSDoc 类型覆盖门禁：独立于编译器开关，以 @param/@returns 标注率
  // 度量类型安全推进度。基线只升不降，首批选 server/src/services 归零。
  { id: 'lint', name: 'JSDoc 类型覆盖门禁自证（判据不空转）', cmd: 'node scripts/typecoverage-guard.mjs --selftest' },
  { id: 'lint', name: 'JSDoc 类型覆盖（基线只升不降）', cmd: 'node scripts/typecoverage-guard.mjs' },
  // [D56 2026-10-13] 令牌级重复代码门禁：跨文件克隆检测（FNV-1a 滚动哈希 + 精确比对）。
  // 存量登记在 docs/_dup-baseline.json（只许持平或下降），新增重复段即失败。
  { id: 'lint', name: '重复代码门禁自证（判据不空转）', cmd: 'node scripts/duplication-guard.mjs --selftest' },
  { id: 'lint', name: '重复代码（存量只许持平或下降）', cmd: 'node scripts/duplication-guard.mjs', slow: true },
  // [D58 2026-10-13] 未使用导出门禁：符号收集 → 引用收集 → 差集 → 扣减用途标记与基线豁免。
  // 存量登记在 docs/_deadcode-baseline.json（只减不增），新增未使用导出即失败。
  { id: 'lint', name: '死代码门禁自证（判据不空转）', cmd: 'node scripts/deadcode-guard.mjs --selftest' },
  { id: 'lint', name: '死代码（未使用导出只减不增）', cmd: 'node scripts/deadcode-guard.mjs', slow: true },
  // [D59 2026-10-13] 错误形态一致性门禁：受限目录（api/services）裸 Error 必须为 0；
  // 非受限目录按文件计数与基线比对、只减不增。
  { id: 'lint', name: '错误形态门禁自证（判据不空转）', cmd: 'node scripts/error-contract-guard.mjs --selftest' },
  { id: 'lint', name: '错误形态（受限裸 Error=0，非受限只减不增）', cmd: 'node scripts/error-contract-guard.mjs' },
  // [D61 2026-10-13] 技术债标记格式门禁：新增标记必须用统一格式 // [TODO YYYY-MM-DD D##] 简述。
  // 存量登记在 docs/_debt-baseline.json（只减不增），新增裸标记即失败。
  { id: 'lint', name: '技术债门禁自证（判据不空转）', cmd: 'node scripts/debt-guard.mjs --selftest' },
  { id: 'lint', name: '技术债标记（新增必须统一格式）', cmd: 'node scripts/debt-guard.mjs' },
  // 引用完整性：ci.yml / package.json / run-all.mjs 里写的本地路径必须真实存在。
  // 起因：ci.yml 两个 job 写着不存在的 run.js，又带 continue-on-error → 静默失败、从不拦人，
  // 那两个 job 从未验证过任何东西，靠人工 grep 才发现。这道闸门防的就是同类复发。
  { id: 'lint', name: '引用完整性（CI/scripts/e2e 入口路径存在性）', cmd: 'node scripts/ref-integrity.mjs' },
  // 模块引用完整性（静态，不执行被检代码）：server/*.js 的具名导入/导出必须可解析。
  // 起因（2026-09-29）：merge 684e4a3 把 scanLedger 的实现回退掉，而调用点与 export 清单还在
  // ⇒ import 即抛 ReferenceError → 引擎起不来、CLI 全崩。2600+ 条测试没拦住（崩在 import 阶段，
  // 而 scanRoutes/index.js 从未被测试直接 import）。故必须是"不依赖 import 的全量静态扫描"。
  { id: 'lint', name: '模块引用完整性自证（判据不空转）', cmd: 'node scripts/module-loadable.mjs --selftest' },
  { id: 'lint', name: '模块引用完整性（server/*.js 全量）', cmd: 'node scripts/module-loadable.mjs' },
  { id: 'lint', name: '合并态完整性自证（真实事故复现）', cmd: 'node scripts/merge-integrity.mjs --selftest' },
  { id: 'lint', name: '合并态完整性（merge 不得吃掉新增导出/实现）', cmd: 'node scripts/merge-integrity.mjs' },
  // [D-GREENGUARD 2026-10-12] 恒绿门禁检测：静态扫描门禁脚本的退出码路径，
  // 标记"无论结果都 exit; exit(0)"的嫌疑（spec 5.1.1 规则 8）。
  { id: 'lint', name: '恒绿门禁检测自证（判据不空转）', cmd: 'node scripts/greenguard-check.mjs --selftest' },
  { id: 'lint', name: '恒绿门禁检测（扫描 scripts/ 下所有门禁）', cmd: 'node scripts/greenguard-check.mjs' },
  // [D-GATE-RECORDER 2026-10F12] 门禁运行记录器自证：三态可区分（spec 5.1.1 规则 9）。
  { id: 'lint', name: '门禁运行记录器自证（三态可区分）', cmd: 'node scripts/gate-recorder.mjs --selftest' },
  // [D-COVERAGE-CALIB 2026-10-12] 覆盖率回归校准：验证 thresholds 配置合理 + 门禁会拦（spec 5.1.1 规则 6）
  { id: 'lint', name: '覆盖率阈值校准（配置合理 + 门禁有效）', cmd: 'node scripts/coverage-calibration.mjs' },
  // 靶点清单一致性：redteam-lab 的检出率/误报结论依赖一条**真值链**
  // （run-scan 决定扫哪些 ↔ selftest 决定标定哪些 ↔ ground-truth.json 真值表），
  // 而三份清单各自手写、彼此之间没有判据。不同步的后果**不对称**：
  // run-scan 多一个点而 selftest 少一个 → 该点不进真值表 → 完全不计入分母 → 静默
  // （结论看着更漂亮）；反向则会被拉低而变红。故与引用完整性并列成一条可跑判据。
  { id: 'lint', name: '红队靶点清单一致性（真值链）', cmd: 'npm run targets:check' },
  // [2026-10-12 优化空间勘查 D2] e2e 靶场接线状态：曾实锤 6 个靶场「有入口、从不执行」
  // （不在 run-all/acceptance/ci.yml 任一处），而 README 与报告会把它们当覆盖证据引用。
  // 每个靶场必须二选一：接线执行，或登记为参考靶场并写清理由 —— 不许维持「看似资产」。
  { id: 'lint', name: 'e2e 靶场接线状态（已接线 ⇄ 已正名）', cmd: 'npm run e2e:wiring' },
  { id: 'lint', name: 'e2e 接线判据自证（不恒真）', cmd: 'npm run e2e:wiring:selftest' },
  { id: 'lint', name: '文档数字口径（README ↔ _facts.json）', cmd: 'npm run facts:check' },
  // README **内部**口径自洽：同一事实被写多处时必须互相一致（与上一条互补 ——
  // facts:check 管的是「README ↔ 实测采集」，本条管的是「README 内部各处之间」）。
  // 实测第一例：方言分层的三处表述在 Oracle/MSSQL 升级后只改了两处，概览行残留
  // 「4 种真实 + 11 种模板」→ 对外低估自己，且两个三元组和都等于 18，肉眼看不出破绽。
  { id: 'lint', name: 'README 内部口径自洽（方言分层三处表述）', cmd: 'node scripts/readme-consistency.mjs' },
  // 发布前一致性：版本三处一致 / 工作区干净 / tag↔版本对应 / compose 的 HOST 不是 127.0.0.1。
  // 归在 lint 组（纯静态、秒级、无需 docker）——它与"代码自洽"无关，但必须在本地清单里可见，
  // 否则只剩 CI 才知道；本仓栽过好几次"只在某一份清单里、另一份漏了"。
  // 注：check 模式会因**本地工作区必然有未提交改动**而红（那是设计如此），故本地清单只跑 selftest；
  // 真实 check 由 package:mac / package:win 在发布前触发。
  { id: 'lint', name: '发布门禁判据自证', cmd: 'node scripts/release-check.mjs --selftest' },
  // CRS 执行器保真度：本仓 WAF 数字全部出自自实现 SecRule 执行器（本机无 Docker/Go，跑不了真
  // ModSecurity/Coraza），所以"执行器像不像 CRS"必须有外部真值兜住 —— 这里用 CRS 官方回归集。
  // 不需要 MySQL，故与 lint 同组（真 CI 里也应放在 lint job）。
  { id: 'lint', name: 'CRS 执行器保真度（官方回归集 805 例｜族 942）', cmd: 'npm run waf-fidelity' },
  // 族 930 与 942 同受门禁管（基线各自一份文件）。这里**必须与 ci.yml 各写一行**：
  // 门禁族名单写在 crs-equivalence.mjs 里，跑不跑它是 CI/本地清单的事 —— 只改代码不改清单，
  // "930 受管"就只对读代码的人成立。守卫见 server/tests/crsGatedFamilies.wiring.test.js。
  { id: 'lint', name: 'CRS 执行器保真度（官方回归集 38 例｜族 930）', cmd: 'npm run waf-fidelity:930' },
  { id: 'lint', name: 'CRS 规则原文与上游逐字节一致', cmd: 'node scripts/fetch-crs-assets.mjs --verify-rules' },
  // tamper 覆盖率同样是对外口径：README 写"覆盖 sqlmap 官方 tamper 全集"，那就对上游清单核一次
  // （清单快照已入库，离线可跑；缺失集合走"只减不增"基线）。
  { id: 'lint', name: 'tamper 对齐 sqlmap 官方清单', cmd: 'npm run tamper:parity' },
  { id: 'lint', name: 'tamper 语义对齐上游官方示例', cmd: 'npm run tamper:examples' },
  // [DECISION-2026-09-22] e2e 辅助模块单测：决定「红」记到环境还是代码头上，判错代价不对称。
  // e2e/ 下的 *.test.mjs 不在 server/tests / src/tests 的发现范围里 —— 不接线就等于没写。
  // 必须用 glob：Node 的 `--test <目录>/` 会把目录当模块 require（实测 1 fail），不是扫描目录。
  { id: 'lint', name: 'e2e 辅助模块单测（状态判定等）', cmd: 'node --test "e2e/lib/*.test.mjs"' },
  // ── [D223 2026-10-31] 收口清单里 8 个「有入口、从不执行」的门禁接线 ────────────
  // 与 ci.yml 的同名步骤一一对应（判据 server/tests/gateListWiring.guard.test.js
  // 三向核对「gate-list ⊆ ci.yml ∩ ci-local」）。此前它们只在 `npm run gate:close` 里跑，
  // 而 gate:close 是**手工**动作 —— 没人跑它时这些判据等于不存在。代价已发生过一次：
  // quality-ledger 在 HEAD 上红了整天才被人工发现（台账快照停在 10-30，facts 已到 10-31）。
  //
  // 表驱动而不是 15 条同构对象字面量：逐条展开会让 duplication 门禁从 3271 涨到 3286
  // （窗格 ≥80 tokens 的 `{ id: 'lint', name: ..., cmd: ... }` 相互匹配），而本仓的
  // 重复代码基线是「只减不增」—— 为接线而抬高基线是把可维护性换成记账，不值。
  // 每条仍是 [名称, 命令行]，语义与逐条写完全一致，顺序也保持不变。
  ...[
    ['agent 装载面一致性（.mcp.json / 插件清单 / 技能说明）', 'node scripts/agent-manifest-check.mjs'],
    ['agent 装载面判据自证', 'node scripts/agent-manifest-check.mjs --selftest'],
    // [D252 2026-11-05] 装载面静态一致 ≠ 宿主运行时连得上：真 stdio 子进程矩阵（14 画像）。
    ['MCP 客户端连接兼容性矩阵（14 个宿主画像，真 stdio）', 'node scripts/mcp-client-compat.mjs'],
    ['MCP 兼容性判据自证（混流/缺 id/提前退出/缺陷注入）', 'node scripts/mcp-client-compat.mjs --selftest'],
    ['质量台账与数据源逐字一致（手改或过期即红）', 'node scripts/quality-ledger.mjs --check'],
    ['质量台账判据自证', 'node scripts/quality-ledger.mjs --selftest'],
    ['配方包（无真机验证不许写 CVE 号 / 破坏性条目须 risk 3）', 'node scripts/recipe-pack.mjs --check'],
    ['配方包判据自证', 'node scripts/recipe-pack.mjs --selftest'],
    ['CHANGELOG 顶部索引等于正文批次', 'node scripts/changelog-index.mjs --check'],
    ['CHANGELOG 索引判据自证', 'node scripts/changelog-index.mjs --selftest'],
    ['npm 包体（体积/必备资产/不含 tests·ledger/解包后真能跑）', 'node scripts/pack-check.mjs'],
    ['包体判据自证', 'node scripts/pack-check.mjs --selftest'],
    ['便携包构建判据自证（交付件链路）', 'node scripts/build-portable.mjs --selftest'],
    ['便携包冒烟判据自证', 'node scripts/portable-smoke.mjs --selftest'],
    ['本机靶场体检判据自证（纯函数，不探测不起进程）', 'node scripts/labs.mjs --selftest'],
    // [D280 2026-11-09] gate:fast 的受影响面推导判据自证（与 ci.yml 同步接线；
    // gate-list 新增条目必须三向可达 —— gateListWiring.guard ① 的判据要求）。
    ['批内快门禁（gate:fast）推导判据自证', 'node scripts/gate-fast.mjs --selftest'],
    // [D232 2026-11-02] 正则 ReDoS 面：检测器正则跑在目标可控的响应体上
    ['ReDoS 审计判据自证（危险样本必须判出/安全样本不得误报）', 'node scripts/redos-audit.mjs --selftest'],
    ['ReDoS 审计（静态候选 + worker 限时动态探测）', 'node scripts/redos-audit.mjs'],
    // [D343 2026-11-30] perf 门禁（与 ci.yml 同步接线；gateListWiring 三向核对要求）：
    // [D378] 由 scripts/perf-gate.mjs 串跑三条判据——请求预算只许持平/下降、
    // 10MB 正文正则语义一致 + 病态上限、报告导出结构不变量。收口项数仍 57。
    ['perf 门禁（请求预算 / 大 body 正则 / 导出）', 'node scripts/perf-gate.mjs --check'],
    ['perf 门禁判据自证（超基线/带病样本必须红）', 'node scripts/perf-gate.mjs --selftest'],
    // [D234 2026-11-02] 已作废口径不得复述回当前文档（D130 漏扫 e2e/ 的历史教训）
    ['作废口径复述检测自证（构造样本必须红）', 'node scripts/stale-claim-check.mjs --selftest'],
    ['作废口径复述检测（README 类当前文档）', 'node scripts/stale-claim-check.mjs'],
    // readme:selftest 此前只在 CI 有、ci-local 缺 —— 同族缺口，一并补齐（D223 顺手）。
    ['CLI 旗标覆盖判据自证（README/help 双向核对）', 'node scripts/readme-flag-coverage.mjs --selftest'],
    ['README 口径判据自证（方言分层三处）', 'node scripts/readme-consistency.mjs --selftest'],
    // [D251 2026-11-04] version-sync 此前只在 ci.yml 与 pre-commit 跑，ci-local 缺：
    // 接进收口清单后会被 gateListWiring 的三向核对判红，补成两侧对称。
    ['版本号三处一致自证（构造样本必须反应）', 'node scripts/version-sync.mjs --selftest'],
    ['版本号三处一致', 'node scripts/version-sync.mjs'],
    // [D276 2026-11-08] AI 报告链路确定性套件：真网关套件（acceptance ai-gateway）在 CI
    // 里长期 SKIP；本套件用 mock 网关跑真实 HTTP + 真实 ReportAI 代码，不依赖外部模型。
    ['AI 报告链路（确定性 mock 网关 × 真 HTTP，legacy + stepwise）', 'node e2e/ai-gateway-lab/run-mock.mjs'],
    ['AI mock 网关判据自证（泄漏/边界/分类/审阅失败必须判红）', 'node e2e/ai-gateway-lab/run-mock.mjs --selftest'],
  ].map(([name, cmd]) => ({ id: 'lint', name, cmd })),
  { id: 'lint', name: 'cargo fmt --check', cmd: 'cd src-tauri && cargo fmt --check' },
  { id: 'lint', name: 'cargo clippy -D warnings', cmd: 'cd src-tauri && cargo clippy -- -D warnings' },
  { id: 'test-frontend', name: '前端测试 + 覆盖率门禁', cmd: 'npx vitest run --coverage --reporter=dot', slow: true },
  { id: 'test-frontend', name: '前端构建', cmd: 'npm run build' },
  { id: 'test-server', name: '服务端单测', cmd: 'cd server && npm test' },
  // [D260 2026-11-06] 与 ci.yml 同源：test:coverage 委托 scripts/server-coverage-gate.mjs，
  // 排除 9 个含 ?query 隔离实例的测试文件（D275 新增 2 个 AI 链路 guard、D378 补 D368 的 aiHumanInLoop 1 个）以校准 Node 覆盖率多进程合并口径（阈值不变）。
  // [D378] 另将 3 个计时敏感文件（timeDrift / timeCharset / fetchUsing）移出插桩测量，门禁模式先无插桩串行预跑；仍由 npm test 全量执行。
  { id: 'test-server', name: '服务端覆盖率门禁', cmd: 'cd server && npm run test:coverage', slow: true },
  // 变异门禁（断言敏感度）：与 ci.yml 同名步骤对应（守卫见 server/tests/mutationGate.wiring.test.js）。
  // 本地默认快档（--limit=8），全量 `npm run mutation` 留给 CI 慢车道/手动。
  { id: 'test-server', name: '变异门禁（断言敏感度，快档）', cmd: 'node scripts/mutation-check.mjs --limit=8', slow: true },
  { id: 'audit', name: 'npm audit（前端 prod）', cmd: 'npm audit --omit=dev --audit-level=high' },
  { id: 'audit', name: 'npm audit（服务端）', cmd: 'cd server && npm audit --audit-level=high' },
  { id: 'e2e-self-contained', name: 'run-all（自足靶场 + 依赖探测）', cmd: 'node e2e/run-all.mjs', slow: true },
  // 入库基线漂移检查：与 ci.yml 的 e2e-self-contained 同名步骤一一对应（守卫见
  // server/tests/artifactDrift.wiring.test.js —— 只改一边就会红）。
  { id: 'e2e-self-contained', name: '入库基线漂移检查（产物必须等于当前代码跑出来的那份）',
    cmd: 'node scripts/artifact-drift.mjs' },
  { id: 'recall-lab', name: 'recall-lab e2e', cmd: 'node e2e/recall-lab/recall.e2e.js' },
  { id: 'release-smoke', name: '发布冒烟（生产配置组合）', cmd: 'node e2e/release/release-smoke.mjs' },
  { id: 'sidecar-build', name: 'sidecar SEA 构建 + 空目录真扫冒烟', cmd: 'npm run build:sidecar', slow: true },
  { id: 'acceptance', name: 'acceptance（14 套件，需 3306；redteam/文件读写会自己起环境）',
    cmd: 'npm run acceptance', needsPorts: [3306], slow: true },
  // 随机化真值电池：召回率报 Wilson 95%CI 下界（40 例 ≈6-8 分钟）。见 ci.yml 同名步骤的理由。
  { id: 'acceptance', name: '随机化真值电池（召回 CI 下界 + 良性零误报）',
    cmd: 'node e2e/random-lab/battery.mjs --cases=40 --seed=20260919', needsPorts: [3306], slow: true },
];

const SKIP_IN_QUICK = new Set(['test-frontend', 'test-server', 'e2e-self-contained', 'acceptance', 'sidecar-build']);

// ── 覆盖完整性自检：ci.yml 的每个 job 必须有人管（本地覆盖 or 显式排除 + 理由）───────
// 与 scripts/ref-integrity.mjs（TODO §J）同源：那道闸门查「引用的**文件**存不存在」，
// 这道查「ci.yml 里的 **job** 有没有人执行」—— 都是「配置里写了、实际没人跑」的静默缺口。
//
// 起因：本文件头部原写「不覆盖：需要 docker 的 job（docker、…）」，只提了 1 个，
// 而实际未覆盖的是 **3 个**（test-matrix / tamper-waf-matrix / docker）。声明与实际不符，
// 且没有任何东西会因此变红 —— 读者只会以为除 docker 外都覆盖了。
// 更实际的后果在将来：ci.yml 新加一个 job，本地门禁**静默少跑一段**，谁也不会发现。
//
// 口径：不留「默认跳过」的口子 —— 没登记就报错退出，逼人当场二选一：
// ① 在 GATES 里补命令；② 在 EXCLUDED_JOBS 里写清「为什么本机替代不了」。
const EXCLUDED_JOBS = {
  'test-matrix':
    '跨平台矩阵（windows-latest / macos-latest）：命令集（typecheck + vitest + 服务端单测）已由 ' +
    'lint / test-frontend / test-server 在本机覆盖；「另一个操作系统」这个维度本机替代不了（只有 Windows）',
  'tamper-waf-matrix':
    'schedule-only 的实验矩阵（TODO §K）：本机跑它要起隔离 mysqld 沙箱（会弹控制台窗口，' +
    '本机默认不起服务）→ 交 CI。注意 job 内两步性质不同（2026-09-22 订正）：' +
    'tamper-test.mjs 是纯测量（非门禁，保留 continue-on-error）；' +
    'compare-real.run.py 是真断言门禁（已去掉 continue-on-error，红会如实报告）。',
  docker: '本机无 docker（实测 `docker --version` exit 127）',
  // [2026-09-27] 真机 ModSecurity 对拍：整条链路的前提就是「真实 owasp/modsecurity-crs:nginx
  // 容器」，本机无 docker 就没有任何等价替代（自实现 crs-engine 恰恰是它要**对照**的对象，
  // 拿它跑一遍等于自己验自己）。触发方式与 tamper-waf-matrix 同款（schedule / 手动 dispatch）。
  'modsec-live':
    '真机 WAF 对拍：需要 docker 起 owasp/modsecurity-crs:nginx 容器（本机无 docker，exit 127）。' +
    '本机可跑的只有**静态**那一半（`node e2e/waf-real/tamper-sweep.mjs`，走自实现 crs-engine），' +
    '而本 job 的存在意义正是拿真引擎去对照静态口径 —— 没有容器就没有对照对象。' +
    '想看结果：GitHub 上手动 dispatch 一次，报告以 artifact 形式下载。',
  // [D-GATE 2026-11-03] 以下 3 个 job 由 ci.yml 新增，此前未登记 ⇒ ci-local 首步覆盖自检直接红。
  // 它们全部是 **tag / workflow_dispatch 才触发**的发布链，不是每次提交都要跑的门禁：
  // 本机/预提交阶段没有 tag，也没有 GitHub Release 权限与产物上传面，替代不了。
  'desktop-package':
    'tag 推送或手动 dispatch 才触发（ci.yml `if` 条件），在 windows-latest 上装 Rust/Tauri 工具链' +
    '（dtolnay/rust-toolchain + nsis）构建桌面安装包。本机无 Rust/cargo（`cargo` 不在 PATH），' +
    '且这不是提交门禁而是发布产物构建 —— 本机替代不了；发布前由 package:win / package:mac 触发。',
  'docker-publish':
    '仅 tag 推送触发，需要 docker buildx 推送 `ghcr.io`（packages: write + GITHUB_TOKEN）。' +
    '本机无 docker（与 docker job 同因，exit 127），也没有 ghcr 写权限 ⇒ 替代不了。',
  release:
    '仅 tag 推送触发，下载 desktop-package 产物并创建 GitHub Release（contents: write）。' +
    '本机没有 tag 上下文、没有 Release 写权限，也没有上游构建产物可下载 ⇒ 替代不了；' +
    '本地发布前用 release:check（判据自证）与 package:win / package:mac 校验，真发布交 CI。',
};

// GATES 覆盖到的 job 名（`typecheck` 不是 ci.yml 的 job 而是 lint job 内的步骤，一并计入无害）
const COVERED_JOBS = new Set(GATES.map((g) => g.id));

function auditJobCoverage() {
  const yml = readFileSync(resolve(ROOT, '.github/workflows/ci.yml'), 'utf8');
  const start = yml.search(/^jobs:\r?$/m);
  if (start < 0) throw new Error('ci.yml 里定位不到 `jobs:` 行（结构变了？本自检需要跟着改）');
  const tail = yml.slice(start + 'jobs:'.length);
  // 判据失效必须**显形**：jobs 段后若冒出新的顶级键，缩进匹配就可能收错/漏收。
  // 宁可报错要求同步本自检，也不静默漏检 —— 静默漏检正是这道闸门要防的东西。
  const topLevel = tail.match(/^[A-Za-z][\w-]*:/m);
  if (topLevel) throw new Error(`ci.yml 的 jobs: 段之后出现新的顶级键 \`${topLevel[0]}\` —— 本自检需要跟着改`);
  const jobs = [...tail.matchAll(/^ {2}([a-z][a-z0-9-]*):\r?$/gm)].map((m) => m[1]);
  if (!jobs.length) throw new Error('ci.yml 的 jobs: 段里一个 job 都没解析到（缩进变了？）');
  return {
    jobs,
    covered: jobs.filter((j) => COVERED_JOBS.has(j)),
    excluded: jobs.filter((j) => !COVERED_JOBS.has(j) && j in EXCLUDED_JOBS),
    unaccounted: jobs.filter((j) => !COVERED_JOBS.has(j) && !(j in EXCLUDED_JOBS)),
    // 反向：清单里登记了、ci.yml 已经没有的 job —— 清单会腐烂，同样要报
    stale: Object.keys(EXCLUDED_JOBS).filter((j) => !jobs.includes(j)),
  };
}

{
  const cov = auditJobCoverage();
  console.log(
    `job 覆盖自检：ci.yml ${cov.jobs.length} 个 job → 本地覆盖 ${cov.covered.length} / ` +
      `显式排除 ${cov.excluded.length} / ${cov.unaccounted.length ? `⚠️ 未声明 ${cov.unaccounted.length}` : '未声明 0'}`
  );
  if (cov.stale.length) {
    console.error(`\n❌ EXCLUDED_JOBS 里登记了 ci.yml 已不存在的 job：${cov.stale.join('、')}`);
    console.error('   排除清单腐烂了（那个 job 可能已删除或改名）—— 请同步更新本脚本的 EXCLUDED_JOBS。');
    process.exit(2);
  }
  if (cov.unaccounted.length) {
    console.error(`\n❌ ci.yml 里有 ${cov.unaccounted.length} 个 job 没有登记的归宿：${cov.unaccounted.join('、')}`);
    console.error('   每个 job 必须二选一：① 在 GATES 里补上它的命令（本地能跑）；');
    console.error('   ② 在 EXCLUDED_JOBS 里登记，并写清「为什么本机替代不了」。');
    console.error('   不给默认跳过 —— 否则 ci.yml 新增 job 时本地门禁会静默少跑一段，而没人会发现。');
    process.exit(2);
  }
}

console.log('=== ci-local：按 ci.yml 的 job 顺序在本机跑一遍 ===');
const ports = { 3306: await probePort(3306), 5432: await probePort(5432), 8231: await probePort(8231) };
console.log(`环境探测：MySQL 3306=${ports[3306] ? '在' : '不在'}  PG 5432=${ports[5432] ? '在' : '不在'}  红队靶场 8231=${ports[8231] ? '在' : '不在'}`);
if (!ports[3306]) console.log('  ⚠ 缺 MySQL → acceptance 会大面积 BLOCKED（不会假绿，但这一轮不算 CI 等价）');
if (!ports[8231]) console.log('  ⚠ 未起 e2e/redteam-lab/env.mjs → acceptance 的「红队实战评测」套件会 SKIP（SKIP 不计通过）');
console.log(quick ? '模式：--quick（跳过慢段）' : '模式：全跑');
console.log('');

const results = [];
for (const g of GATES) {
  if (only && !only.includes(g.id)) continue;
  if (quick && g.slow && SKIP_IN_QUICK.has(g.id)) {
    results.push({ ...g, state: 'SKIP', code: null, why: '--quick' });
    continue;
  }
  if (process.env.SKIP_ACCEPTANCE === '1' && g.id === 'acceptance') {
    results.push({ ...g, state: 'SKIP', code: null, why: 'SKIP_ACCEPTANCE=1' });
    continue;
  }
  const missing = (g.needsPorts || []).filter((p) => !ports[p]);
  if (missing.length) {
    results.push({ ...g, state: 'BLOCKED', code: null, why: `缺依赖：端口 ${missing.join('/')}` });
    console.log(`⛔ BLOCKED  ${g.name}　（${missing.join('/')} 未监听）`);
    continue;
  }
  const t0 = Date.now();
  process.stdout.write(`▶ ${g.name} ... `);
  // shell 执行单串命令（见 GATES 上方注释），输出落文件以免刷屏，失败时再回贴尾部
  // [P0-FIX 2026-11-03] windowsHide:true：无控制台的宿主里 shell:true 会给每个门禁新建 cmd 控制台窗口
  // （实测 40+ 条门禁 = 40+ 次弹窗）。该选项只改进程创建标志，不改命令语义与结果。
  const r = spawnSync(g.cmd, { cwd: ROOT, shell: true, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, windowsHide: true });
  const code = r.status === null ? -1 : r.status;
  const out = `${r.stdout || ''}${r.stderr || ''}`;
  const secs = ((Date.now() - t0) / 1000).toFixed(1);
  if (code === 0) {
    console.log(`✅ ${secs}s`);
    results.push({ ...g, state: 'PASS', code });
  } else {
    console.log(`❌ exit=${code} ${secs}s`);
    const tail = out.split('\n').filter(Boolean).slice(-14).join('\n');
    console.log('  ┌ 失败输出尾部 ─────────────────────────────');
    for (const l of tail.split('\n')) console.log('  │ ' + l.slice(0, 200));
    console.log('  └──────────────────────────────────────────');
    results.push({ ...g, state: 'FAIL', code });
  }
}

const pass = results.filter((r) => r.state === 'PASS').length;
const fail = results.filter((r) => r.state === 'FAIL');
const blocked = results.filter((r) => r.state === 'BLOCKED');
const skipped = results.filter((r) => r.state === 'SKIP');
console.log('\n═══ 汇总 ═══');
for (const r of results) {
  const badge = { PASS: '✅', FAIL: '❌', BLOCKED: '⛔', SKIP: '⏭' }[r.state];
  console.log(`${badge} ${r.state.padEnd(8)} ${r.name}${r.why ? `　(${r.why})` : ''}`);
}
console.log(`\n${pass} PASS / ${fail.length} FAIL / ${blocked.length} BLOCKED / ${skipped.length} SKIP`);
// [2026-09-20] 原先这里写「CI 还有两个本机跑不了的 job —— `docker` 与 acceptance 的…前置」，
// 但「两个」里只有一个（docker）真是 job，且实际本机替代不了的 job 是 3 个（见 EXCLUDED_JOBS）。
// 散文式声明最容易与实际漂移，故此处不再复述数量，只指向启动时那行**可跑判据**的输出。
console.log('注：本机覆盖不到的部分以启动时「job 覆盖自检」那行为准（不在此复述，避免两处漂移）。');
console.log('    仍需真远端才能验证：docker job、test-matrix 的 macOS 腿、'
  + '以及 acceptance 在 CI 里「docker 起 MySQL + 放行 secure_file_priv」的干净环境前置。');
if (fail.length || blocked.length) console.log('SKIP 与 BLOCKED 都不算通过。');
// [D-CI-SKIP 2026-10-12] 前置门禁失败时显式标注后续结果可能不可信（与 ci.yml 的 if: always() + 前置检查同步）
if (fail.length) {
  const failedIds = [...new Set(fail.map((f) => f.id))];
  const affected = results.filter((r) => r.state === 'PASS' && failedIds.some((fid) => r.id !== fid));
  if (affected.length) {
    console.log(`⚠ 前置门禁失败（${failedIds.join(', ')}），后续 ${affected.length} 条门禁的结果可能不可信（依赖前置环境/产物）。`);
  }
}
process.exit(fail.length || blocked.length ? 1 : 0);
