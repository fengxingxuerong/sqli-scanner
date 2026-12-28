// D370 守卫：npm 全局包必须从同一份源码裁出，且根包保持 private。
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const read = (rel) => readFileSync(path.join(REPO, rel), 'utf8');
const { auditRootManifest, buildManifest, isIgnoredPackagePath, SHIM, RUNTIME_SCRIPTS } = await import(new URL('../../scripts/build-npm-package.mjs', import.meta.url).href);

test('① 根包 private、交付清单取 server 依赖真源，且不含 devDependencies', () => {
  const root = JSON.parse(read('package.json'));
  const engine = JSON.parse(read('server/package.json'));
  assert.deepEqual(auditRootManifest(root), [], `根包口径退化：${auditRootManifest(root).join('；')}`);
  const manifest = buildManifest(root, engine);
  assert.equal(manifest.name, root.name);
  assert.equal(manifest.version, root.version);
  assert.deepEqual(manifest.dependencies, engine.dependencies, '运行时依赖必须同源，不许抄数字');
  assert.equal(manifest.devDependencies, undefined, '全局包不得带 devDependencies');
  assert.deepEqual(manifest.bin, { 'sqli-scanner': 'bin/sqli-scanner.mjs' });
  assert.ok(manifest.files.includes('scripts/one-click-scan.mjs'), '入口脚本必须白名单纳入');
  assert.ok(!manifest.files.includes('scripts'), '不得整目录分发开发/门禁脚本');
  assert.match(manifest.description, /CLI 交付包/);
  assert.match(read('.gitignore'), /dist-npm\//, '构建产物未忽略');
});

test('② shim 用当前 Node 执行同源入口，并把 cwd 传给报告落盘', () => {
  for (const token of ['process.execPath', 'one-click-scan.mjs', 'SQLI_SCANNER_CWD', 'windowsHide', "stdio: 'inherit'"]) {
    assert.ok(SHIM.includes(token), `生成的 shim 缺 ${token}`);
  }
  const entry = read('scripts/one-click-scan.mjs');
  // 断言的是「outputBase 里有 cwd 分支并 resolve」而不是某个字面量写法：
  // D370 的实现把它抽成 `outputBase(env = process.env)`（便于注入），
  // 旧断言只认 `process.env.SQLI_SCANNER_CWD` 会误杀正确实现（本机实测 1 fail）。
  assert.match(
    entry,
    /function outputBase\([\s\S]{0,200}?SQLI_SCANNER_CWD[\s\S]{0,200}?resolve\(/,
    'one-click-scan 没有 cwd 分支 —— 全局安装会把报告写进 node_modules',
  );
});

test('③ 反例自证：根包丢失 private 或私设 bin 必须判红', () => {
  const root = JSON.parse(read('package.json'));
  const notPrivate = { ...root, private: false };
  assert.ok(auditRootManifest(notPrivate).some((x) => /private/.test(x)));
  const withBin = { ...root, bin: { 'sqli-scanner': 'evil.mjs' } };
  assert.ok(auditRootManifest(withBin).some((x) => /bin\/files/.test(x)));
});

test('④ npm:pack 必须打包 dist-npm，不能把根 monorepo 打包进 tarball', () => {
  const root = JSON.parse(read('package.json'));
  const script = root.scripts?.['npm:pack'] || '';
  assert.match(script, /npm pack \.\/dist-npm --pack-destination dist-npm/, 'npm:pack 打包对象必须是 dist-npm');
  assert.ok(!/npm pack --pack-destination/.test(script), '裸 `npm pack` 会打包根 monorepo（D427 实测 2303 文件）');
});

test('⑤ 宿主标记 / 测试日志 / 临时脚本不得进 npm 交付包', () => {
  for (const rel of [
    'server/src/engine/.detect.js.artifact.json',
    'server/src/core/tamper/logs/engine.log',
    'server/src/.DS_Store',
    'server/src/Thumbs.db',
    'scripts/.tmp-probe.mjs',
  ]) {
    assert.equal(isIgnoredPackagePath(rel), true, `应过滤：${rel}`);
  }
  for (const rel of [
    'server/src/engine/scan/detect.js',
    'server/bin/cli.js',
    'scripts/one-click-scan.mjs',
  ]) {
    assert.equal(isIgnoredPackagePath(rel), false, `不应过滤：${rel}`);
  }
});

test('⑥ one-click-scan 在 scripts/ 内的相对 import 必须全部被交付包收录（D434 回归）', () => {
  // 递归追踪 scripts/one-click-scan.mjs 的相对 import（scripts/ 内）；
  // 任何漏拷的文件都会让全局安装后的 `sqli-scanner --help` 直接 ERR_MODULE_NOT_FOUND
  // （D431 把 diff 门禁抽进 scripts/lib/diffGateRun.mjs 后，D433 发版冒烟实测踩中）。
  const seen = new Set();
  const queue = ['scripts/one-click-scan.mjs'];
  while (queue.length) {
    const rel = queue.pop();
    if (seen.has(rel)) continue;
    seen.add(rel);
    const src = read(rel);
    for (const m of src.matchAll(/from\s+['"](\.[^'"]+)['"]/g)) {
      const target = path.posix.normalize(path.posix.join(path.posix.dirname(rel), m[1]));
      if (target.startsWith('scripts/')) queue.push(target);
    }
  }
  const shipped = new Set(RUNTIME_SCRIPTS.map((rel) => `scripts/${rel}`));
  const missing = [...seen].filter((rel) => !shipped.has(rel));
  assert.deepEqual(missing, [], `交付包遗漏 scripts 运行时依赖：${missing.join('、')}`);
  assert.ok(RUNTIME_SCRIPTS.includes('lib/diffGateRun.mjs'), 'D431 抽出的 diffGateRun 必须在交付清单内');
});
