#!/usr/bin/env node
// ensure-env-test.mjs —— 服务端测试开箱自举：缺 server/.env.test 时从模板生成。
//
// 背景：`.env.test` 被 gitignore（防真实凭据误入库），全新 clone 里不存在；
// 而测试命令带 `node --env-file=.env.test`，Node 会在加载任何测试代码
// （包括 tests/_setup.mjs）之前就因文件缺失以 exit 9 退出 —— setup 里补救
// 来不及。CI 有自己的重建步骤所以不暴露，本地首次跑测试却直接撞墙。
//
// 修法：由 npm 的 pre<script> 钩子在测试命令之前调用本脚本（见
// server/package.json 的 pretest / pretest:fast / pretest:coverage*）。
// 只在缺失时从入库模板 `.env.test.example` 复制（模板只有本机回环/私网
// 与利用面开关，无密钥）；已存在则原样保留，绝不覆盖本地改动。
// 直接跑覆盖率门禁脚本（scripts/server-coverage-gate.mjs）时由它调用
// 本模块的 ensureEnvTest()，同一口径，不写第二份复制逻辑。
//
// 用法：
//   node scripts/ensure-env-test.mjs            # 缺失则生成，存在则无操作
//   node scripts/ensure-env-test.mjs --selftest # 判据自证（临时目录，不碰真实文件）
import { copyFileSync, constants, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const SERVER_DIR = resolve(dirname(fileURLToPath(import.meta.url)), '..');

/**
 * 确保 `<dir>/.env.test` 存在：缺失时从同目录 `.env.test.example` 复制。
 * @param {string} [dir] server 目录（默认本脚本所在的 server/）
 * @returns {'created'|'exists'} 本次是新建还是原本就有
 */
export function ensureEnvTest(dir = SERVER_DIR) {
  const target = join(dir, '.env.test');
  if (existsSync(target)) return 'exists';
  const template = join(dir, '.env.test.example');
  if (!existsSync(template)) {
    throw new Error(
      `[ensure-env-test] 缺少 ${target}，且模板 ${template} 也不存在 —— ` +
      '无法自动生成测试环境文件，请确认仓库完整（.env.test.example 应随仓库入库）。',
    );
  }
  try {
    // COPYFILE_EXCL：并发跑多个测试命令时只有一个真正复制，其余走 exists，
    // 不会出现两个进程同时写同一文件。
    copyFileSync(template, target, constants.COPYFILE_EXCL);
  } catch (err) {
    if (err && err.code === 'EEXIST') return 'exists';
    throw err;
  }
  return 'created';
}

function selftest() {
  const failures = [];
  const check = (name, fn) => { try { if (fn() !== true) failures.push(`${name}：判据未命中`); } catch (e) { failures.push(`${name}：${e.message}`); } };
  const dir = mkdtempSync(join(tmpdir(), 'ensure-env-test-'));
  try {
    check('模板缺失时明确报错', () => {
      try { ensureEnvTest(dir); return false; } catch (e) { return /模板/.test(e.message); }
    });
    writeFileSync(join(dir, '.env.test.example'), 'SSRF_ALLOW_PRIVATE=1\n');
    check('缺失时从模板生成', () =>
      ensureEnvTest(dir) === 'created' &&
      readFileSync(join(dir, '.env.test'), 'utf8') === 'SSRF_ALLOW_PRIVATE=1\n');
    writeFileSync(join(dir, '.env.test'), 'LOCAL_OVERRIDE=1\n');
    check('已存在时绝不覆盖本地改动', () =>
      ensureEnvTest(dir) === 'exists' &&
      readFileSync(join(dir, '.env.test'), 'utf8') === 'LOCAL_OVERRIDE=1\n');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
  if (failures.length) {
    console.error('[ensure-env-test] ✗ 自证失败：');
    for (const f of failures) console.error('  · ' + f);
    process.exit(1);
  }
  console.log('[ensure-env-test] ✓ 自证通过（3 条：模板缺失报错 / 缺失生成 / 不覆盖已有）');
}

const isMain = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  if (process.argv.includes('--selftest')) {
    selftest();
  } else {
    try {
      if (ensureEnvTest() === 'created') {
        console.log('[ensure-env-test] 已从 .env.test.example 生成 server/.env.test（gitignore，不入库；本地改动不会被覆盖）。');
      }
    } catch (err) {
      console.error(err.message);
      process.exit(1);
    }
  }
}
