#!/usr/bin/env node
// ============================================================================
// build-npm-package.mjs —— 生成可 `npm i -g` 的 CLI 包（D370 / D427）
//
// 为什么不在仓库根直接 publish：
//   根包是 monorepo（private:true，含前端/桌面壳/靶场/测试），发布它会把 14 万行
//   测试与靶场一起塞给用户，也让 `npm i -g sqli-scanner` 的版本口径失去意义。
//   本脚本从**同一份源码**裁出最小交付面：one-click-scan 入口 + server/src +
//   server/bin + 运行时依赖（来自 server/package.json，不抄数字）。
//
// 产物：dist-npm/package.json、dist-npm/bin/sqli-scanner.mjs、dist-npm/scripts/one-click-scan.mjs、
//       dist-npm/server/{src,bin}。
// 校验：`npm pack ./dist-npm --pack-destination dist-npm` 生成 tarball（D427 修正：此前
//       根目录 `npm pack` 会把整个 monorepo 打包），再用独立 prefix 全局安装跑 --help 与真靶场。
// 不在这里 publish / push —— 那是外部动作，须单独确认。
// ============================================================================
import { cpSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { resetOutputDir, pruneOutputArchives } from '../e2e/lib/resetOutputDir.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '..');
const OUT = join(ROOT, 'dist-npm');

/** 根包绝不能变成可发布包：那会把整个 monorepo 发出去。 */
export function auditRootManifest(root) {
  const bad = [];
  if (root.private !== true) bad.push('根包 private 不是 true —— npm publish 会把 monorepo 整个发出去');
  if (root.bin || root.files) bad.push('根包不应带 bin/files —— 交付清单由本脚本生成到 dist-npm');
  return bad;
}

/** 交付包清单：运行时依赖以 server/package.json 为唯一真源。 */
export function buildManifest(root, engine) {
  return {
    name: root.name,
    version: root.version,
    description: 'SQL 注入检测工具 CLI 交付包（自研检测引擎 + 结构化报告 + Agent 门禁）',
    type: 'module',
    license: 'MIT',
    engines: root.engines,
    bin: { 'sqli-scanner': 'bin/sqli-scanner.mjs' },
    files: ['bin', 'scripts/one-click-scan.mjs', 'scripts/lib', 'server/src', 'server/bin', 'server/package.json', 'README.md', 'LICENSE'],
    dependencies: { ...engine.dependencies },
  };
}

/**
 * D434 修：one-click-scan 运行时从 scripts/lib/ 引用的文件（相对 scripts/ 的路径）。
 * D429/D431 把 sqlmap 一键入口与 diff 门禁抽进 scripts/lib 后，构建脚本只拷了
 * one-click-scan.mjs 单文件 ⇒ 全局安装 `--help` 直接报 ERR_MODULE_NOT_FOUND。
 * 由 server/tests/npmPackage.guard.test.js ⑥ 递归追踪相对 import 盯住，新增依赖漏拷会判红。
 */
export const RUNTIME_SCRIPTS = [
  'one-click-scan.mjs',
  'lib/diffGateRun.mjs',
  'lib/manifestFields.mjs',
  'lib/oneClickSqlmap.mjs',
];

/** D427：构建目录里混入了宿主标记、测试日志与临时脚本；这些不能进 npm 交付包。 */
const IGNORED_PACKAGE_FILE = [
  /\.artifact\.json$/i,
  /\.log$/i,
  /(^|[\\/])\.tmp-/i,
  /(^|[\\/])\.DS_Store$/i,
  /(^|[\\/])Thumbs\.db$/i,
];

export function isIgnoredPackagePath(filePath) {
  return IGNORED_PACKAGE_FILE.some((re) => re.test(String(filePath)));
}

export const SHIM = `#!/usr/bin/env node
// 由 scripts/build-npm-package.mjs 生成；入口与本地 npm run scan 同源。
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const entry = path.resolve(HERE, '..', 'scripts', 'one-click-scan.mjs');
const r = spawnSync(process.execPath, [entry, ...process.argv.slice(2)], {
  stdio: 'inherit',
  windowsHide: true,
  // 报告落盘按调用方 cwd 解析（one-click-scan 的 SQLI_SCANNER_CWD 分支），
  // 否则全局安装后相对 -o 会写进 node_modules/sqli-scanner/。
  env: { ...process.env, SQLI_SCANNER_CWD: process.cwd() },
});
if (r.error) {
  console.error('[sqli-scanner] ' + r.error.message);
  process.exit(1);
}
process.exit(r.status ?? 1);
`;

function main() {
  const root = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'));
  const engine = JSON.parse(readFileSync(join(ROOT, 'server/package.json'), 'utf8'));
  const bad = auditRootManifest(root);
  if (bad.length) {
    for (const x of bad) console.error(`[npm-package] ${x}`);
    process.exit(1);
  }
  const manifest = buildManifest(root, engine);

  resetOutputDir(OUT);
  mkdirSync(join(OUT, 'bin'), { recursive: true });
  mkdirSync(join(OUT, 'scripts'), { recursive: true });
  mkdirSync(join(OUT, 'server'), { recursive: true });
  writeFileSync(join(OUT, 'package.json'), `${JSON.stringify(manifest, null, 2)}\n`);
  writeFileSync(join(OUT, 'bin', 'sqli-scanner.mjs'), SHIM, { mode: 0o755 });

  for (const rel of RUNTIME_SCRIPTS) {
    const dest = join(OUT, 'scripts', rel);
    mkdirSync(dirname(dest), { recursive: true });
    cpSync(join(ROOT, 'scripts', rel), dest);
  }
  for (const [from, to] of [
    ['server/src', 'server/src'],
    ['server/bin', 'server/bin'],
  ]) {
    cpSync(join(ROOT, from), join(OUT, to), {
      recursive: true,
      filter: (src) => !isIgnoredPackagePath(src),
    });
  }
  for (const f of ['README.md', 'LICENSE']) cpSync(join(ROOT, f), join(OUT, f));
  cpSync(join(ROOT, 'server/package.json'), join(OUT, 'server/package.json'));

  // [D430] 构建成功后再清旧备份：失败时保留上一份可回退，成功时交付目录只留当前版本。
  const pruned = pruneOutputArchives(OUT);
  if (pruned.length) console.log(`[npm-package] 已清理旧版本备份 ${pruned.length} 个`);

  console.log(`[npm-package] ${manifest.name}@${manifest.version} → ${OUT}`);
  console.log(`[npm-package] 运行时依赖 ${Object.keys(manifest.dependencies).length} 项（取自 server/package.json）`);
  console.log('[npm-package] 下一步：npm pack ./dist-npm --pack-destination dist-npm → 独立 prefix 全局安装 → sqli-scanner --help');
}

function selftest() {
  const root = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'));
  const engine = JSON.parse(readFileSync(join(ROOT, 'server/package.json'), 'utf8'));
  const manifest = buildManifest(root, engine);
  const checks = [
    ['根包必须 private', auditRootManifest(root).length === 0],
    ['交付清单版本与根包一致', manifest.version === root.version],
    ['交付清单运行时依赖取自 server/package.json', JSON.stringify(manifest.dependencies) === JSON.stringify(engine.dependencies)],
    ['宿主标记必须过滤', isIgnoredPackagePath('server/src/engine/.detect.js.artifact.json') === true],
    ['正常源码不得过滤', isIgnoredPackagePath('server/src/engine/detect.js') === false],
  ];
  const failed = checks.filter(([, ok]) => !ok);
  if (failed.length) {
    console.error('[npm-package] ✗ selftest 失败：' + failed.map(([label]) => label).join('、'));
    process.exit(1);
  }
  console.log(`[npm-package] ✓ selftest 通过（${checks.length} 条判据）`);
}

if (process.argv.includes('--selftest')) selftest();
else if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main();
