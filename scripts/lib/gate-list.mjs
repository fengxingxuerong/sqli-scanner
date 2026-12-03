// ============================================================================
// gate-list.mjs —— 收口清单的**单一真源**（D178 从 gate-close.mjs 抽出）
//
// 为什么要抽出来：清单原本只活在 `scripts/gate-close.mjs` 里，谁想「读一下现在有
// 多少项门禁」都得复制一份 → 复制品必然漂移。质量台账（scripts/quality-ledger.mjs）
// 要展示项数，于是把它抽成模块：**一份清单，两个消费者**（执行 + 展示）。
// ============================================================================
import { readdirSync } from 'node:fs';
import { join } from 'node:path';

/**
 * wiring 测试文件（门禁与接线测试；防虚高等判据只在测试里，不在门禁输出里）。
 * [2026-10-18 修正] 原匹配 `f.includes('Guard')` 大小写敏感，把 26 个 `*.guard.test.js`
 * （含 D89 wafExternalParity.guard / wafSamples.guard 等）漏在收口清单之外——它们只在
 * `cd server && npm test` 的全量里被兜底跑，gate:close 看不见。改成大小写不敏感，
 * 使“守卫类测试”与“wiring 类测试”全部被收口。
 * @param {string} root 仓库根
 * @returns {string[]} 相对仓库根的测试文件路径（按名字排序）
 */
export function wiringTestFiles(root) {
  const dir = join(root, 'server', 'tests');
  return readdirSync(dir)
    .filter((f) => {
      const lower = f.toLowerCase();
      return lower.endsWith('.test.js') && (lower.includes('guard') || lower.includes('wiring'));
    })
    .sort()
    .map((f) => join('server', 'tests', f));
}

const SLOW = new Set(['lint', 'typecheck']);

/**
 * [D347] 收口清单项数上限（零增长契约）。
 *
 * 为什么钉在真源而不是新增一条「门禁数量」门禁：那会使清单从 57 → 58，
 * 自己违反自己要守的规矩（自指）。改为在任何调用 `closeGateList()` 的地方
 * 就地断言——`gate:close` 执行、`quality-ledger` 展示、`--list` 打印、
 * `gate-close --selftest` 自证，全都经这一个入口，超限即抛、无处可绕。
 *
 * 新增门禁的唯一合法路径：**先退役一条**（清单净项数不增），并在批次里
 * 写明「删谁、加谁、为什么」。上限只在有意识减负时下调，绝不自动上调。
 * @type {number}
 */
export const GATE_CAP = 57;

/**
 * 断言清单未超零增长上限。
 * @param {Array<{name:string, cmd:string[]}>} list 收口清单
 * @returns {void}
 * @throws {Error} 超限（附删改指引）
 */
export function assertGateCap(list) {
  if (list.length > GATE_CAP) {
    throw new Error(
      `[gate-list] 收口清单 ${list.length} 项 > 上限 ${GATE_CAP}：` +
      '新增门禁必须先退役一条（AGENTS.md §3「门禁零增长」），' +
      '并在批次里写明删谁/加谁/为什么。不要上调上限来绕过。'
    );
  }
}

// [D251 2026-11-04] pre-commit 里三道「只活在别处」的门禁：此前只在
// `.husky/pre-commit` 与 CI 跑，收口清单里没有。D202 提交时 error-contract 抓出
// 5 处裸 Error，而 gate:close 43/43 全绿 —— 与 D95/D145/D249 同一形态的第 4 次重演。
// 一次补齐三道 + 各自证，别等下一位接手者逐个踩。脚本名不统一，用映射表而非拼串。
const PRECOMMIT_ONLY = [
  ['error-contract', 'scripts/error-contract-guard.mjs'],
  ['module-loadable', 'scripts/module-loadable.mjs'],
  ['version-sync', 'scripts/version-sync.mjs'],
];

/**
 * 收口清单。顺序按「快 → 慢」，失败即停（与 CI 的 bash -e 语义一致）。
 * @param {{root: string, quick?: boolean}} opts 仓库根与 quick 开关
 * @returns {Array<{name:string, cmd:string[]}>} 门禁项（name 唯一、cmd 可直接 spawn）
 */
export function closeGateList({ root, quick = false }) {
  const guards = ['complexity', 'nesting', 'duplication', 'deadcode', 'debt', 'typecoverage'];
  const list = [
    { name: 'complexity', cmd: ['node', 'scripts/complexity-guard.mjs'] },
    ...guards.filter((g) => g !== 'complexity').map((g) => ({ name: g, cmd: ['node', `scripts/${g}-guard.mjs`] })),
    ...guards.map((g) => ({ name: `${g}:selftest`, cmd: ['node', `scripts/${g}-guard.mjs`, '--selftest'] })),
    // [D249 2026-11-04] arch:guard 此前只跑 pre-commit 与 check:all，收口清单没有它 ——
    // D247 实测 gate:close 41/41 全绿而 arch:guard 红（TargetParser 1241 行超 1200）。
    // 与 D145 的 greenguard 同一形态：门禁只活在别处 ⇒ 收口看不见。接进收口 + 判据自证。
    { name: 'arch', cmd: ['node', 'scripts/arch-guard.mjs'] },
    { name: 'arch:selftest', cmd: ['node', 'scripts/arch-guard.mjs', '--selftest'] },
    // [D251] 表驱动而非 6 条同构对象字面量：逐条展开会让 duplication-guard 的
    // 令牌窗口重复计数上涨（D223 已实测过同一形态），本仓基线是「只减不增」。
    ...PRECOMMIT_ONLY.flatMap(([name, script]) => [
      { name, cmd: ['node', script] },
      { name: `${name}:selftest`, cmd: ['node', script, '--selftest'] },
    ]),
    { name: 'readme', cmd: ['node', 'scripts/readme-consistency.mjs'] },
    { name: 'readme:selftest', cmd: ['node', 'scripts/readme-consistency.mjs', '--selftest'] },
    { name: 'flag:selftest', cmd: ['node', 'scripts/readme-flag-coverage.mjs', '--selftest'] },
    // [D145 2026-10-24] greenguard 此前只在 CI lint 跑、收口清单没有它：D143 的
    // scripts/build-portable.mjs（失败退出委托给 failWith）被判 only-exit-0 恒绿，
    // 本地 gate:close 全绿、CI lint 红。判据本身已修（识别委托 helper）+ 自证。
    { name: 'greenguard', cmd: ['node', 'scripts/greenguard-check.mjs'] },
    { name: 'greenguard:selftest', cmd: ['node', 'scripts/greenguard-check.mjs', '--selftest'] },
    // [D175 2026-10-26] agent 装载面（插件清单 / 技能说明 / .mcp.json）的一致性。
    { name: 'agent-manifest', cmd: ['node', 'scripts/agent-manifest-check.mjs'] },
    { name: 'agent-manifest:selftest', cmd: ['node', 'scripts/agent-manifest-check.mjs', '--selftest'] },
    // [D252 2026-11-05] MCP 客户端连接兼容性：清单/技能是静态面，宿主连不连得上是运行时面。
    // 真 spawn stdio 子进程跑 14 个宿主画像；只活在 CI 就是「门禁只活在别处」第 5 次重演。
    { name: 'mcp-compat', cmd: ['node', 'scripts/mcp-client-compat.mjs'] },
    { name: 'mcp-compat:selftest', cmd: ['node', 'scripts/mcp-client-compat.mjs', '--selftest'] },
    // [D178 2026-10-26] 质量台账：docs/质量台账.md 必须与脚本产出逐字一致（手改即红）。
    { name: 'quality-ledger', cmd: ['node', 'scripts/quality-ledger.mjs', '--check'] },
    { name: 'quality-ledger:selftest', cmd: ['node', 'scripts/quality-ledger.mjs', '--selftest'] },
    // [D179 2026-10-26] 配方包：没有真机验证不许写 CVE 号；破坏性条目必须 risk 3。
    { name: 'recipes', cmd: ['node', 'scripts/recipe-pack.mjs', '--check'] },
    { name: 'recipes:selftest', cmd: ['node', 'scripts/recipe-pack.mjs', '--selftest'] },
    // [D218 2026-10-31] CHANGELOG 索引：顶部索引表必须等于正文批次（手改/漏更新即红）。
    // 索引本身只是导航，正文一个字不动 —— 防的是「手工维护的索引静默过期」。
    { name: 'changelog-index', cmd: ['node', 'scripts/changelog-index.mjs', '--check'] },
    { name: 'changelog-index:selftest', cmd: ['node', 'scripts/changelog-index.mjs', '--selftest'] },
    // [D182 2026-10-26] npm 包体：体积上限 / 必备资产 / 不含 tests·ledger / 解包后真能跑。
    { name: 'pack-check', cmd: ['node', 'scripts/pack-check.mjs'] },
    { name: 'pack-check:selftest', cmd: ['node', 'scripts/pack-check.mjs', '--selftest'] },
    // [D215 2026-10-31] wiring 加并发上限：默认并发 = CPU 核数，本机 57 个文件同时跑会
    // 因端口/句柄竞争让个别文件 cancelled（实测 12 分钟不返回；`--test-timeout` 报
    // `exploitRoutes.guards.test.js` cancelled，单跑却 7/7 通过）。限 4 后 349/349、8.7s，
    // 且比默认并发更快 —— 门禁跑不完等于没有门禁。
    { name: 'wiring', cmd: ['node', '--test', '--test-concurrency=4', ...wiringTestFiles(root)] },
    { name: 'facts', cmd: ['npm', 'run', '--silent', 'facts:check'] },
    { name: 'refs', cmd: ['node', 'scripts/ref-integrity.mjs'] },
    { name: 'e2e-wiring', cmd: ['node', 'scripts/e2e-wiring-check.mjs'] },
    { name: 'e2e-wiring:selftest', cmd: ['node', 'scripts/e2e-wiring-check.mjs', '--selftest'] },
    // [D276 2026-11-08] AI 报告链路的确定性 CI 套件：真网关套件（acceptance ai-gateway）
    // 在 CI 里长期 SKIP；本套件用 mock 网关跑真实 HTTP + 真实 ReportAI 代码，断言
    // 脱敏 / 边界章节 / 分步 5+5 / usage。--selftest 用「reviewer 空响应」证明判据能红。
    { name: 'ai-mock', cmd: ['node', 'e2e/ai-gateway-lab/run-mock.mjs'] },
    { name: 'ai-mock:selftest', cmd: ['node', 'e2e/ai-gateway-lab/run-mock.mjs', '--selftest'] },
    // [D143 2026-10-23] 便携包两个脚本的自证（交付件链路判据不能空转；真冒烟属 CI）。
    { name: 'portable-build:selftest', cmd: ['node', 'scripts/build-portable.mjs', '--selftest'] },
    { name: 'portable-smoke:selftest', cmd: ['node', 'scripts/portable-smoke.mjs', '--selftest'] },
    // [D144 2026-10-23] 本机靶场体检判据的自证（纯函数，不探测也不起进程）。
    { name: 'labs:selftest', cmd: ['node', 'scripts/labs.mjs', '--selftest'] },
    // [D232 2026-11-02] 检测器正则的 ReDoS 审计：正则跑在**目标可控**的响应体上，
    // 一条灾难性回溯就是被目标拖死的 DoS 面。静态打分排序 + worker 限时动态探测，
    // 只对候选跑（12 条，1.4s）；异常退出码 2 = 确认有危险正则。
    { name: 'redos', cmd: ['node', 'scripts/redos-audit.mjs'] },
    { name: 'redos:selftest', cmd: ['node', 'scripts/redos-audit.mjs', '--selftest'] },
    // [D343 2026-11-30] perf 请求预算基线：离线 stub 探针数出的**确定性**请求数落盘
    // （docs/_perf-budget.json），判据「只许持平或下降」——请求预算悄悄上涨（多探测、
    // 多重发、误加循环）从此在收口就红，不再依赖有人记得跑 perf:budget 看打印。
    // D343 之前它「测了但不钉住」：数字打印完就散，基线/门禁都没有。探针抛错或
    // 基线键缺失 = 结构漂移 exit 2（人工重建基线须在批次里说明原因）。
    { name: 'perf-budget', cmd: ['node', 'e2e/perf/request-budget.probe.mjs', '--check'] },
    { name: 'perf-budget:selftest', cmd: ['node', 'e2e/perf/request-budget.probe.mjs', '--selftest'] },
    // [D234 2026-11-02] 已作废口径不得复述回当前文档：D130 只修了主 README，e2e 下两份
    // README 把「Benchmark 4/12、参考靶场不接门禁」写了 13 天；2026-10-22 的会话记录
    // 甚至已经记下这个矛盾却没落地 —— 光靠"记得改"不行，钉成判据。
    { name: 'stale-claims', cmd: ['node', 'scripts/stale-claim-check.mjs'] },
    { name: 'stale-claims:selftest', cmd: ['node', 'scripts/stale-claim-check.mjs', '--selftest'] },
    // [D280 2026-11-09] 批内快门禁 gate:fast（分层第一档，pre-commit 1.2s 与 gate:close
    // 25min 之间）：恒跑组 = 全仓静态判据 + 受影响组 = 按改动推导。它自己是编排器，
    // 判据在受影响面推导——其自证必须进收口，否则映射口径坏了没人知道（「只活在
    // 别处」形态第 N 次重演的预防位）。
    { name: 'gate-fast:selftest', cmd: ['node', 'scripts/gate-fast.mjs', '--selftest'] },
  ];
  // [D347] 全量清单先构造再断言：断言必须覆盖 57 项的完整口径，不能只看 quick 的 54 项。
  // 放在分支之前 ⇒ --list / --quick / gate:close / quality-ledger 任何调用都过这一关。
  const full = [
    ...list,
    { name: 'typecheck', cmd: ['npm', 'run', '--silent', 'typecheck'] },
    { name: 'lint', cmd: ['npm', 'run', '--silent', 'lint'] },
    // [D260 2026-11-06] CI-only 的服务端覆盖率门禁：此前只在 ci.yml / ci-local 跑，
    // gate:close 看不见 ⇒ D259 实测「本地 51/51 全绿、CI Server coverage gate 红」。
    // 同一形态第 5 次重演。它由 server/package.json 的 test:coverage 委托给
    // scripts/server-coverage-gate.mjs（排除 ?query 隔离实例，校准多进程合并口径）。
    // 放最后：一次全量带覆盖率的服务端测试约 3~4 分钟，失败早停要省时间。
    //
    // [D363 2026-12-03] 本项扩为**前后端两段覆盖率**（`scripts/coverage-gate.mjs`）：
    // 前端阈值（vitest.config.ts 88/77/67/88）此前只在 CI 生效，D362 实测
    // 「本地 57/57 全绿、前端 statements 85.53% < 88%」红了两周没人知道。
    // 项名与项数保持不动（D347 零增长：不新增清单项，只在既有项内加强判据）；
    // 名称沿用 `server-coverage` 是因为 CHANGELOG 按它记录历史红绿，改名等于让旧记录指向空。
    { name: 'server-coverage', cmd: ['npm', 'run', '--silent', 'test:coverage:all'] },
  ];
  assertGateCap(full);
  if (quick) return list.filter((g) => !SLOW.has(g.name));
  return full;
}
