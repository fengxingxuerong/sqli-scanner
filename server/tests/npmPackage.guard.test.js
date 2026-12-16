// D370 守卫：npm 全局包必须从同一份源码裁出，且根包保持 private。
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const read = (rel) => readFileSync(path.join(REPO, rel), 'utf8');
const { auditRootManifest, buildManifest, SHIM } = await import(new URL('../../scripts/build-npm-package.mjs', import.meta.url).href);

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
