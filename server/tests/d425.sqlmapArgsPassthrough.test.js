// ============================================================================
// d425.sqlmapArgsPassthrough.test.js —— [D425] sqlmap 全量选项透传判据
//   · 目录完整性：274 组 / 283 旗标，关键高危与枚举选项均在目录内；
//   · 合法透传：枚举/拖库/绕 WAF/代理文件/引号/数组/短参内联值；
//   · 恒拒：目标替换、辅助 URL、爬虫扩展、元模式、宿主写文件、--alert；
//   · 双闸：利用类 EXPLOIT_ENABLED=1；代码执行类 SQLMAP_ALLOW_EVAL=1 + API 鉴权；
//   · 边界：未知旗标、缺值、布尔带值、超长/控制字符、--file-write 成对与本地存在校验。
// ============================================================================
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import catalog from '../src/engine/sqlmapOptionCatalog.json' with { type: 'json' };
import {
  validateSqlmapExtraArgs,
  listSqlmapGatedFlags,
  wantsExplicitProxyConfig,
} from '../src/engine/sqlmapArgsPassthrough.js';
import { buildArgs } from '../src/engine/sqlmapBridge.js';
import { setAuthEnabled } from '../src/core/apiAuthState.js';

const baseInput = (sqlmap = {}) => ({
  target: { url: 'http://target.local/app?id=1' },
  config: { sqlmap },
});

/** 临时设置 env，返回恢复函数（node:test 并发跑时也不污染其它用例）。 */
function withEnv(patch) {
  const saved = {};
  for (const k of Object.keys(patch)) { saved[k] = process.env[k]; }
  for (const [k, v] of Object.entries(patch)) {
    if (v === undefined) delete process.env[k]; else process.env[k] = v;
  }
  return () => {
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k]; else process.env[k] = v;
    }
  };
}

test('[D425] 目录来自 sqlmap 1.10.12：274 组 / 283 旗标，关键选项齐全且无重复', () => {
  assert.equal(catalog.source.version, '1.10.12');
  assert.equal(catalog.optionCount, 274);
  assert.equal(catalog.flagCount, 283);
  const flags = catalog.options.flatMap((o) => o.flags);
  assert.equal(new Set(flags).size, flags.length, '旗标不得重复');
  for (const f of ['--dbs', '--tables', '--columns', '--schema', '--dump-all', '--passwords', '--proxy-file',
    '--proxy-freq', '--sql-query', '--base64', '--hpp', '--oob-server', '--os-shell', '--eval']) {
    assert.ok(flags.includes(f), `目录缺少 ${f}`);
  }
});

test('[D425] 合法透传：枚举/拖库/代理文件/格式 按序进入 argv，不触发门控', () => {
  const r = validateSqlmapExtraArgs('--dbs --tables --dump-format=SQLITE --proxy-file proxies.txt --proxy-freq 5');
  assert.deepEqual(r.tokens, ['--dbs', '--tables', '--dump-format', 'SQLITE', '--proxy-file', 'proxies.txt', '--proxy-freq', '5']);
  assert.deepEqual(r.exploitFlags, []);
  assert.deepEqual(r.evalFlags, []);
  const args = buildArgs(baseInput({ level: 2, extraArgs: '--dbs --tables' }));
  const iDbs = args.indexOf('--dbs');
  assert.ok(iDbs > args.indexOf('--level'), '附加参数追加在结构化参数之后');
  assert.deepEqual(args.slice(iDbs, iDbs + 2), ['--dbs', '--tables']);
  assert.equal(args[args.length - 1], '--batch');
});

test('[D425] 引号/数组/短参内联值 与 布尔短参 解析', () => {
  assert.deepEqual(validateSqlmapExtraArgs('--where "id > 1" --dump').tokens, ['--where', 'id > 1', '--dump']);
  assert.deepEqual(validateSqlmapExtraArgs(['--dbs', '--passwords']).tokens, ['--dbs', '--passwords']);
  assert.deepEqual(validateSqlmapExtraArgs('-v3 -Dtest -p id').tokens, ['-v', '3', '-D', 'test', '-p', 'id']);
  assert.deepEqual(validateSqlmapExtraArgs('-o --smart').tokens, ['-o', '--smart']);
  assert.deepEqual(validateSqlmapExtraArgs('').tokens, []);
});

test('[D425] 恒拒清单：目标替换、辅助 URL、爬虫扩展、元模式、宿主写文件、--alert', () => {
  const cases = [
    '-u http://evil.local/', '--url=http://evil.local/', '-r req.txt', '-m urls.txt', '-l proxy.log', '-c cfg.ini',
    '--openapi spec.json', '--second-url http://evil.local/', '--second-req req.txt', '--safe-url http://evil.local/',
    '--safe-post a=1', '--safe-req req.txt', '--csrf-url http://evil.local/', '--crawl 2', '--forms', '--mine-params',
    '--batch', '--api', '--gui', '--wizard', '--shell', '--update', '--purge', '--list-tampers', '--crack hashes.txt',
    '--output-dir x', '-t traffic.log', '--har x.har', '--dump-file x.csv', '--report-json x.json', '--save cfg.ini',
    '--results-file x.csv', '-s session.sqlite', '--tmp-dir x', '--alert "calc"',
    '-z bat', '-z "url=http://evil.local/"',
  ];
  for (const raw of cases) {
    assert.throws(() => validateSqlmapExtraArgs(raw), /不能附加透传/, `应拒绝：${raw}`);
  }
  assert.throws(() => validateSqlmapExtraArgs('--help'), /不能附加透传/);
  assert.throws(() => validateSqlmapExtraArgs('-h'), /不能附加透传/);
});

// [2026-12-24] sqlmap 本机安装不入库（D405），CI checkout 没有 tools/sqlmap/tamper：
// 白名单正例依赖该目录，缺失时只跳正例，路径/未知脚本的拒绝断言仍照跑。
const builtinTamperDir = process.env.SQLMAP_PATH
  ? path.join(path.dirname(process.env.SQLMAP_PATH), 'tamper')
  : path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../tools/sqlmap/tamper');
const hasBuiltinTamper = fs.existsSync(builtinTamperDir);

test('[D425] --tamper 仅允许内置 tamper 名称，拒绝任意本地 .py 路径/未知脚本', (t) => {
  if (hasBuiltinTamper) {
    const r = validateSqlmapExtraArgs('--tamper space2comment,space2plus --dbs');
    assert.deepEqual(r.tokens, ['--tamper', 'space2comment,space2plus', '--dbs']);
    assert.deepEqual(validateSqlmapExtraArgs('--tamper=space2comment.py').tokens, ['--tamper', 'space2comment.py']);
  } else {
    t.diagnostic(`本机未安装 sqlmap（${builtinTamperDir} 不存在），跳过内置 tamper 白名单正例`);
  }
  const bad = [
    '--tamper /tmp/evil.py', '--tamper ../evil.py', '--tamper "C:\\evil\\x.py"', '--tamper evil.py',
    '--tamper space2comment,../evil.py', '--tamper space2comment,',
  ];
  for (const raw of bad) assert.throws(() => validateSqlmapExtraArgs(raw), /tamper/, `应拒绝：${raw}`);
});

test('[D425] 未知旗标/缺值/布尔带值/引号未闭合/位置参数/控制字符 显式报错', () => {
  assert.throws(() => validateSqlmapExtraArgs('--definitely-not-a-flag'), /未知的 sqlmap 参数/);
  assert.throws(() => validateSqlmapExtraArgs('--level'), /缺少取值/);
  assert.throws(() => validateSqlmapExtraArgs('--where --dump'), /缺少取值/);
  assert.throws(() => validateSqlmapExtraArgs('--dbs=1'), /布尔参数不接受取值/);
  assert.throws(() => validateSqlmapExtraArgs('--where "id > 1'), /引号未闭合/);
  assert.throws(() => validateSqlmapExtraArgs('select 1'), /意外的位置参数/);
  assert.throws(() => validateSqlmapExtraArgs('--where "a\nb"'), /控制字符/);
  assert.throws(() => validateSqlmapExtraArgs(12345), /必须是字符串或字符串数组/);
});

test('[D425] 利用类参数默认拒绝（EXPLOIT_UNAUTHORIZED），开启 EXPLOIT_ENABLED=1 后放行并标记', () => {
  const restore = withEnv({ EXPLOIT_ENABLED: undefined });
  try {
    for (const raw of ['--os-shell', '--os-cmd id', '--file-read /etc/passwd', '--sql-query "SELECT 1"',
      '--sql-shell', '--reg-read', '--udf-inject', '--cleanup', '--priv-esc']) {
      assert.throws(() => validateSqlmapExtraArgs(raw), (e) => e.code === 'EXPLOIT_UNAUTHORIZED' || /利用|EXPLOIT_ENABLED/.test(e.message), `默认应拒绝：${raw}`);
    }
  } finally { restore(); }
  const restoreOn = withEnv({ EXPLOIT_ENABLED: '1' });
  try {
    const r = validateSqlmapExtraArgs('--os-shell --sql-query "SELECT version()"');
    assert.deepEqual(r.exploitFlags, ['--os-shell', '--sql-query']);
    assert.deepEqual(r.tokens, ['--os-shell', '--sql-query', 'SELECT version()']);
    assert.deepEqual(listSqlmapGatedFlags('--os-shell --dbs'), { exploitFlags: ['--os-shell'], evalFlags: [] });
  } finally { restoreOn(); }
});

test('[D425] 附加参数里的 --file-write/--file-dest 必须成对且本地源文件存在', () => {
  const restoreOn = withEnv({ EXPLOIT_ENABLED: '1' });
  const tmp = path.join(os.tmpdir(), `d425-write-${process.pid}.txt`);
  fs.writeFileSync(tmp, 'hello');
  try {
    assert.throws(() => validateSqlmapExtraArgs(`--file-write "${tmp}"`), /成对/);
    assert.throws(() => validateSqlmapExtraArgs('--file-dest /tmp/x'), /成对/);
    assert.throws(() => validateSqlmapExtraArgs(`--file-write "${tmp}.missing" --file-dest /tmp/x`), /不存在/);
    const r = validateSqlmapExtraArgs(`--file-write "${tmp}" --file-dest /tmp/x`);
    assert.deepEqual(r.exploitFlags, ['--file-write', '--file-dest']);
    assert.equal(r.tokens[1], tmp, '引号内 Windows 路径反斜杠应保留');
  } finally {
    restoreOn();
    try { fs.unlinkSync(tmp); } catch { /* ignore */ }
  }
});

test('[D425] 代码执行类（--eval/--preprocess/--postprocess）需 SQLMAP_ALLOW_EVAL=1 且已启用 API 鉴权', () => {
  const restore1 = withEnv({ SQLMAP_ALLOW_EVAL: undefined });
  setAuthEnabled(false);
  try {
    assert.throws(() => validateSqlmapExtraArgs('--eval "x=1"'), /SQLMAP_ALLOW_EVAL=1/);
  } finally { restore1(); }
  const restore2 = withEnv({ SQLMAP_ALLOW_EVAL: '1' });
  try {
    assert.throws(() => validateSqlmapExtraArgs('--preprocess pre.py'), /API 鉴权/);
    setAuthEnabled(true);
    const r = validateSqlmapExtraArgs('--postprocess post.py --dbs');
    assert.deepEqual(r.evalFlags, ['--postprocess']);
    assert.deepEqual(r.tokens, ['--postprocess', 'post.py', '--dbs']);
  } finally {
    restore2();
    setAuthEnabled(false);
  }
});

test('[D425] wantsExplicitProxyConfig：结构化 proxy 或 extraArgs 含 --proxy/--proxy-file/--tor 都算显式代理', () => {
  assert.equal(wantsExplicitProxyConfig(baseInput({ proxy: 'http://127.0.0.1:8080' })), true);
  assert.equal(wantsExplicitProxyConfig(baseInput({ extraArgs: '--proxy http://127.0.0.1:8080' })), true);
  assert.equal(wantsExplicitProxyConfig(baseInput({ extraArgs: '--proxy=http://127.0.0.1:8080' })), true);
  assert.equal(wantsExplicitProxyConfig(baseInput({ extraArgs: '--proxy-file proxies.txt' })), true);
  assert.equal(wantsExplicitProxyConfig(baseInput({ extraArgs: '--tor' })), true);
  assert.equal(wantsExplicitProxyConfig(baseInput({ extraArgs: '--dbs --tables' })), false);
  assert.equal(wantsExplicitProxyConfig(baseInput({})), false);
});