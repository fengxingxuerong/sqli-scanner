// ============================================================================
// tests/configOrphanKeys.guard.test.js —— 「引擎真读、任何入口都设不了」的机器判据
// ============================================================================
// 为什么必须有：本仓这类缺陷已经吃过六批（P1 白名单漂移 / CFG-REACH 九键 / E2 extractScope /
// P0-REACH secondUrl / 2026-09-24 的 http2+disableKeepAlive+xpAutoEnable+noSql.concurrency
// 与这批八键），**每一批都是人肉交叉比对抓出来的**，而既有的
// configReachability.guard.test.js 只交叉「CLI 能写的键 ∩ 引擎读的键」——
// 于是**没有 CLI 旋钮的键天然不在它的分母里**（http2 就是这么漏的：它的注释甚至写着
// "已补白名单+透传"，而白名单里根本没有）。
//
// 本守卫把判据换成不依赖 CLI 的版本：
//   可达 = KNOWN_CFG_KEYS ∪ defaults ∪ CLI 写入 ∪ 前端声明 ∪ 同文件内部字段
//   孤儿 = 引擎读取点里所有不在"可达"里的键
//   断言 = 孤儿集合**逐个实名豁免 + 写理由**；出现新孤儿即红；豁免项不再是孤儿也即红
//        （与 README/契约测试里 KNOWN_MISSING_UI_KEYS 同一套防腐烂口径）。
//
// 「同文件内部字段」这条是刻意窄的：`model` / `role` / `apiKey` 属于 ReportAI 自己的配置对象，
// `windowSize` 等 7 个属于 scanValidityGuard 的常量组（现已经 config.scanValidity 可达），
// 它们在**读取点所在文件里就有写入者**，不是用户旋钮。跨文件的内部字段（onlyPoint）
// 必须走显式豁免，好让每次新增都有人写一句为什么。
// ============================================================================
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { pathToFileURL } from 'node:url';

const SERVER = fileURLToPath(new URL('..', import.meta.url));
const ROOT = fileURLToPath(new URL('../..', import.meta.url));

const jsFiles = [];
const walk = (dir) => {
  for (const e of readdirSync(dir)) {
    const p = join(dir, e);
    if (statSync(p).isDirectory()) walk(p);
    else if (p.endsWith('.js')) jsFiles.push(p);
  }
};
walk(join(SERVER, 'src'));

const readSource = (f) => readFileSync(f, 'utf8');
// 目录不存在时返回 null（拆分目录理论上恒存在，此处只防未来再挪动时的硬崩）
const readdirSyncSafe = (dir) => { try { return readdirSync(dir); } catch { return null; } };

// ── 入口侧：四个能"写进 config"的地方各算一份键集 ──────────────────────────
const routesSrc = readSource(join(SERVER, 'src/api/scanRoutes.js'));
const WL_BLOCK = routesSrc.match(/const KNOWN_CFG_KEYS = new Set\(\[([\s\S]*?)\]\)/);
assert.ok(WL_BLOCK, '定位不到 KNOWN_CFG_KEYS，本守卫会退化成空判据');
const WHITELIST = new Set(Array.from(WL_BLOCK[1].matchAll(/'([^']+)'/g)).map((x) => x[1]));

const { defaults } = await import(pathToFileURL(join(SERVER, 'src/config/defaults.js')).href);

const cliSrc = ['bin/cli/config.js', 'bin/cli.js', 'bin/cli/args.js']
  .map((f) => readSource(join(SERVER, f))).join('\n');
const cliWritten = new Set(Array.from(cliSrc.matchAll(/\bconfig\.([A-Za-z_][A-Za-z0-9_]*)\s*=[^=]/g)).map((m) => m[1]));

// [2026-09-27 拆分适配] ScanConfigPanel 拆为主面板 + src/components/scanConfig/ 下的分段组件
// 与处理器工厂；「面板有没有入口」的取数源改为**整个目录 + 主面板 + 共享层**，
// 新增分段文件自动进入扫描范围（守卫强度不变）。
const feDir = join(ROOT, 'src/components/scanConfig');
const feFiles = [
  'src/shared/constants.ts',
  'src/shared/scanConfig.ts',
  'src/components/ScanConfigPanel.tsx',
  ...(readdirSyncSafe(feDir)
    ? readdirSyncSafe(feDir).filter((f) => /\.(ts|tsx)$/.test(f)).map((f) => `src/components/scanConfig/${f}`)
    : []),
];
const feSrc = feFiles
  .map((f) => { try { return readSource(join(ROOT, f)); } catch { return ''; } }).join('\n');
const feWritten = new Set([
  ...Array.from(feSrc.matchAll(/^\s*([A-Za-z_][A-Za-z0-9_]*)(\??):\s/gm)).map((m) => m[1]),
  ...Array.from(feSrc.matchAll(/'([A-Za-z_][A-Za-z0-9_]*)'/g)).map((m) => m[1]),
]);

// ── 读取侧：引擎/核心里所有 `config.X` / `cfg.X` / `ctx.config?.X` 形态 ──────
// 先把**字符串字面量**抠掉再匹配：给使用者的建议文案里写着
// 「重新登录并携带有效 Cookie（config.cookie 或 requestFile 原始包）」，
// 那是一条**给人看的说明**，不是读取点 —— 不抠掉的话本守卫会把它当成孤儿键，
// 而"为了让守卫变绿去改文案"是最糟糕的修法（模板串里的 ${config.X} 插值必须保留，
// 它是真读取点）。
const READ_RE = /\b(?:config|cfg|scanConfig|target\.config|ctx\.config)\??\.([A-Za-z_][A-Za-z0-9_]*)\b/g;
const stripLiterals = (line) =>
  line
    .replace(/'[^']*'/g, "''")
    .replace(/"[^"]*"/g, '""')
    .replace(/`[^`]*`/g, (m) => (m.match(/\$\{[^}]*\}/g) || []).join(' '));
const reads = new Map(); // key -> [{file, line}]
for (const f of jsFiles) {
  const rel = relative(SERVER, f).replace(/\\/g, '/');
  if (rel === 'src/api/scanRoutes.js' || rel === 'src/config/defaults.js') continue; // 入口与默认值本体
  readSource(f).split(/\r?\n/).forEach((line, i) => {
    if (/^\s*(\/\/|\*|\/\*)/.test(line)) return; // 注释里的"读取"不算
    for (const m of stripLiterals(line).matchAll(READ_RE)) {
      if (!reads.has(m[1])) reads.set(m[1], []);
      reads.get(m[1]).push({ file: rel, line: i + 1 });
    }
  });
}

// 同文件内既有读取点又有写入者 ⇒ 内部字段（不是用户旋钮）
const writesByFile = new Map(); // `${file}#${key}` -> true
for (const f of jsFiles) {
  const rel = relative(SERVER, f).replace(/\\/g, '/');
  const src = readSource(f);
  for (const m of src.matchAll(/\bconfig\.([A-Za-z_][A-Za-z0-9_]*)\s*=[^=]/g)) writesByFile.set(`${rel}#${m[1]}`, true);
  for (const m of src.matchAll(/^\s*([A-Za-z_][A-Za-z0-9_]*)(\??):\s/gm)) writesByFile.set(`${rel}#${m[1]}`, true);
  for (const m of src.matchAll(/[,{\s]([A-Za-z_][A-Za-z0-9_]*)(\??):\s/gm)) writesByFile.set(`${rel}#${m[1]}`, true);
}

// ── 显式豁免（每条必须有理由；不再成立时必须删掉，否则本文件红） ─────────────
// 注：ReportAI 的 apiKey/model/role/keyIdx 与复测路由的 onlyPoint、tamper 的 _postpon
// 都**不需要**列在这里 —— 它们在读取点所在文件里就有写入者，属于"同文件内部字段"，
// 由上面的规则自动排除。豁免清单只留真正跨文件、且刻意不经 REST 的东西。
const EXEMPT = {
  // [2026-12-24] rateBypassLocal：回环目标限速放开的**内部逃生口**，只给测试/嵌入方直传 config 用；
  // 不开放 CLI/REST/面板（本地扫描默认放开，公网/私网不受影响）。传 false 可恢复 10 rps 语义。
  // 不接入口的原因：它只影响"本地靶场要不要礼貌限速"，不是检测/覆盖旋钮，做成 UI 开关只会增加认知负担。
  rateBypassLocal: '回环限速放开的内部逃生口（测试/嵌入方直传 config）；默认放开，false 恢复 10 rps；不开放 UI',
  // [D181] 'audit'（只读安全配置审计）：仅直连模式（-d 连接串）有意义，而 Web UI 是单目标 HTTP 面板（无连接串输入）⇒ 
  // 接控件等于给一个永远不生效的开关。不跑审计不会造成检测层假阴性（默认 false = 历史行为） ⇒ 归「调优/无入口」类。
  audit: '仅直连模式有效；Web UI 是单目标 HTTP 面板（无连接串输入），接控件等于永远无效开关；不跑审计不造成假阴性',
  // 直连模式（-d）：sanitizeStart 的直连分支原样带底透传 config，不过白名单，
  // 所以这个键在直连模式下**可达**；HTTP 模式没有直连查询概念，不进白名单是刻意的。
  queryTimeout: '仅直连模式消费；该模式 config 不经白名单（scanRoutes 直连分支），已可达',
  // OOB 接收端**自己那份** options（由 ScanManager 从 config.oob 组里挑字段构造），
  // 不是顶层扫描 config —— config.oob.dnsPort / dnsDomain 的可达性由
  // configWhitelist.passthrough.test.js 的嵌套组守卫钉（那边的分母是 defaults.oob）。
  dnsPort: 'oobReceiver 自有 options（源自 config.oob 组，组内键由嵌套组守卫覆盖）',
  // [D87] interactsh 外部隧道：同样是「组内键」形态 —— 它是 config.oob.interactsh 子组，
  // 顶层 defaults 没有这个键名，故上面的 `k in defaults` 兜不住。
  // 可达性由两处保证：① REST 白名单 guardOob 里的 guardInteractsh（净化后逐键落 config.oob.interactsh）；
  // ② CLI --oob-interactsh 旗标（server/bin/cli/config.js 的 patchGroup）。
  // 组内各子键的可达性由 configWhitelist.passthrough.test.js 的嵌套组守卫钉（分母 = defaults.oob.interactsh）。
  interactsh: 'config.oob 子组（D87 外部 OOB 隧道）：入口 = REST guardInteractsh + CLI --oob-interactsh；组内键由嵌套组守卫覆盖',
  server: 'config.oob.interactsh 组内键（协作端域名）；组内键由嵌套组守卫按 defaults.oob.interactsh 覆盖',
  servers: 'config.oob.interactsh 组内键（候选协作端列表）；同上',
  pollIntervalMs: 'config.oob.interactsh 组内键（轮询间隔）；同上',
  receivedMax: 'config.oob.interactsh 组内键（回连记录上限）；同上',
  httpPort: 'config.oob 组内键（OobTunnel 本地模式派生 callbackBase 时读取）；由嵌套组守卫覆盖',
  // sqlmap 互操作层的子配置组：外部执行文件的路径/参数**刻意不由网络调用方指定**
  // （走 env SQLMAP_PATH / SQLMAP_PYTHON / SQLMAP_ALLOW_EVAL，且 eval 默认关）。
  sqlmap: 'sqlmapBridge 自有子配置组；外部二进制参数刻意不经 REST（见 env SQLMAP_*）',
};

test('自证：判据真的扫到了东西（正则/路径失效时不得空转全绿）', () => {
  assert.ok(reads.size >= 100, `只扫到 ${reads.size} 个引擎读取键 —— 判据正则或扫描目录失效了`);
  assert.ok(WHITELIST.size >= 90, `白名单只解析出 ${WHITELIST.size} 个键 —— KNOWN_CFG_KEYS 提取失效`);
  assert.ok(cliWritten.size >= 20, `CLI 写入键只解析出 ${cliWritten.size} 个 —— 判据失效`);
});

test('孤儿配置键必须逐个实名豁免（新键没有入口就红；豁免过期也红）', () => {
  const orphans = [];
  for (const [k, sites] of reads) {
    if (WHITELIST.has(k) || k in defaults || cliWritten.has(k) || feWritten.has(k)) continue;
    // 同文件有写入者 ⇒ 内部字段
    if (sites.every((s) => writesByFile.has(`${s.file}#${k}`))) continue;
    orphans.push([k, sites]);
  }
  const unexpected = orphans.filter(([k]) => !(k in EXEMPT));
  assert.deepEqual(
    unexpected.map(([k, s]) => `${k} ← ${s[0].file}:${s[0].line}`),
    [],
    `这些键引擎真读、但 defaults / REST 白名单 / CLI / 面板四处都没有 —— 传了会拿到 200 + 一个` +
      `正常跑完的扫描，只是设置**根本没生效**（假阴性）。要么接上入口，要么删掉读取点，` +
      `要么在本文件 EXEMPT 里写清它为什么不是用户旋钮。\n  ` +
      unexpected.map(([k, s]) => `${k} ← ${s.map((x) => `${x.file}:${x.line}`).join(', ')}`).join('\n  ')
  );
  // 反向：豁免清单不得腐烂
  const orphanKeys = new Set(orphans.map(([k]) => k));
  const stale = Object.keys(EXEMPT).filter((k) => !orphanKeys.has(k));
  assert.deepEqual(
    stale,
    [],
    `这些豁免项已经不是孤儿键（键被删了 / 已接上入口 / 变成了同文件内部字段），请把 EXEMPT 里对应条目删掉：${stale.join(', ')}`
  );
});
