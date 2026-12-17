// ============================================================================
// e2eLabInfra.guard.test.js —— [D365] 靶场基础设施三类缺陷的源码级守卫
//
// 为什么必须有：
//   F-1 弹窗 —— 无控制台宿主（IDE / 代理）下，DETACHED_PROCESS 起的 postgres/mysqld
//     没有控制台，孙进程（COPY TO PROGRAM / sys_eval('cmd /c …')）各自拿到**新可见窗口**。
//     这会让「全程后台隐藏执行」的验证在第一分钟就被劝退，也污染任何窗口枚举判据。
//   F-1 附带坑 —— CREATE_NO_WINDOW + 不传 stdio 会静默吞掉子进程输出（Node 装黑洞流
//     不报错），于是靶场断言文本消失，失败原因不可见。必须用对照实验钉死stdin 的传递。
//   F-2 超时 —— redteam-lab 两轮实测都在默认 300000ms 被强杀（300.4s），最后一对照点
//     没跑到 ⇒ 一个每次必红的门禁等于没有门禁；brief() 无报告分支漏 ms ⇒ 打印 undefinedms。
//   F-8 覆盖缺口 —— 参数面三靶场标 deps:['mysql']，宿主 3306 不通就整轮跳过，而同一轮
//     redteam-lab 随后自起 MySQL ⇒ 覆盖面取决于"谁先跑"，不是判据。
//
// 判据三向（缺一不可）：
//   ① 检出：源码形态真被修正；
//   ② 不空转：读到的确实是哪几个文件、内容非空（分母守卫）；
//   ③ 反例自证：把修正回退成旧形态，断言必须红（scratch 文本，不碰真源码）。
// ============================================================================

import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { createServer } from 'node:net';
import path from 'node:path';

const { pickLabPort } = await import(new URL('../../e2e/lib/pickLabPort.mjs', import.meta.url).href);

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HERE, '..', '..');
const read = (rel) => readFileSync(path.join(REPO, rel), 'utf8').replace(/\r\n/g, '\n');

/** 只留代码行（剥整行注释），避免把说明文字当成实现 —— 本仓 D21 教训。 */
const codeOnly = (src) => src.split('\n').filter((l) => !/^\s*#/.test(l) && !/^\s*\/\//.test(l)).join('\n');

// ── ① 分母守卫 ────────────────────────────────────────────────────────────────
const SRC = {
  pg: codeOnly(read('e2e/run-with-pg.py')),
  mysql: codeOnly(read('e2e/udf-lab/mysql_sandbox.py')),
  sandbox: codeOnly(read('e2e/run-with-sandbox.py')),
  bench: codeOnly(read('scripts/ci-benchmark.mjs')),
  dvwa: codeOnly(read('scripts/ci-dvwa.mjs')),
  redteam: codeOnly(read('e2e/redteam-lab/run-scan.mjs')),
  runAll: codeOnly(read('e2e/run-all.mjs')),
  detectServer: codeOnly(read('e2e/detect-surface-lab/server.mjs')),
  redteamEnv: codeOnly(read('e2e/redteam-lab/env.mjs')),
  sqlmapBridge: codeOnly(read('server/src/engine/sqlmapBridge.js')),
};

test('分母守卫：读到的确实是目标文件且内容非空（否则下面所有断言都在空转）', () => {
  for (const [name, src] of Object.entries(SRC)) {
    assert.ok(src.length > 500, `${name} 源码只有 ${src.length} 字符 —— 路径变了`);
  }
  assert.match(SRC.pg, /def start_pg\(/, 'run-with-pg.py 里找不到 start_pg');
  assert.match(SRC.mysql, /def do_start\(/, 'mysql_sandbox.py 里找不到 do_start');
  assert.match(SRC.redteam, /const brief =/, 'run-scan.mjs 里找不到 brief');
  assert.match(SRC.runAll, /LAB_TIMEOUT_OVERRIDES_MS/, 'run-all.mjs 里找不到超时覆盖表');
});

// ── ② 检出：F-1 ────────────────────────────────────────────────────────────────
test('F-1 两处原生数据库启动器不得再用 DETACHED_PROCESS（孙进程弹窗根因）', () => {
  for (const [name, src] of [['run-with-pg.py', SRC.pg], ['mysql_sandbox.py', SRC.mysql]]) {
    assert.ok(
      !/creationflags\s*=\s*getattr\(subprocess,\s*["']DETACHED_PROCESS["']/.test(src),
      `${name} 仍在用 DETACHED_PROCESS —— 它派生的 cmd.exe 会弹可见窗口`,
    );
    assert.match(
      src,
      /creationflags\s*=\s*getattr\(subprocess,\s*["']CREATE_NO_WINDOW["']/,
      `${name} 没有换成 CREATE_NO_WINDOW`,
    );
  }
});

test('F-1 两处 detached Node 启动器必须带 windowsHide', () => {
  for (const [name, src] of [['ci-benchmark.mjs', SRC.bench], ['ci-dvwa.mjs', SRC.dvwa]]) {
    // 结构性紧邻：detached 与 windowsHide 必须出现在同一个 spawn 选项对象里，
    // 不能用「文件里出现过 windowsHide」这种文本出现次数判据（多供给源会假绿）。
    const spawns = src.match(/spawn\([^;]*?\)/gs) || [];
    const detached = spawns.filter((s) => /\bdetached:\s*true/.test(s));
    assert.ok(detached.length > 0, `${name} 找不到 detached spawn —— 判据失去分母`);
    for (const s of detached) {
      assert.match(s, /\bwindowsHide:\s*true/, `${name} 有 detached spawn 没带 windowsHide：${s.slice(0, 120)}`);
    }
  }
});

test('F-1 残余：redteam env / sqlmap 旁路的控制台子进程必须带 windowsHide', () => {
  // 2026-12-05 全量体检：run-all 期间看门狗曾记到 2 个新增可见 Terminal 窗口。
  // 两次隔离复跑均 0 窗口（无法归因到具体代码路径），但这两处 spawn 的控制台子进程
  // 确实没有 windowsHide —— 属于同一类隐患，先结构性堵死。
  for (const [name, src] of [['redteam-lab/env.mjs', SRC.redteamEnv], ['sqlmapBridge.js', SRC.sqlmapBridge]]) {
    const spawns = src.match(/spawn\([^;]*?\)/gs) || [];
    assert.ok(spawns.length > 0, `${name} 找不到 spawn —— 判据失去分母`);
    for (const s of spawns) {
      assert.match(s, /\bwindowsHide:\s*true/, `${name} 的控制台子进程 spawn 没带 windowsHide：${s.slice(0, 140)}`);
    }
  }
});

test('F-1 附带坑：run-with-sandbox.py 的子进程必须显式传 stdin', () => {
  const m = SRC.sandbox.match(/subprocess\.run\([\s\S]*?\)\s*\n/);
  assert.ok(m, '找不到 subprocess.run 调用');
  assert.match(m[0], /stdin\s*=\s*subprocess\.DEVNULL/, 'CREATE_NO_WINDOW 宿主下不传 stdio 会静默吞输出');
});

// ── ③ 检出：F-2 ────────────────────────────────────────────────────────────────
test('F-2 无报告分支必须带 ms（否则逐靶点打印 undefinedms）', () => {
  const m = SRC.redteam.match(/const brief =[\s\S]*?\n\};/);
  assert.ok(m, '截不到 brief 函数体');
  const noReport = m[0].match(/if \(!r\.report\) return \{[^}]*\}/);
  assert.ok(noReport, '找不到无报告分支');
  assert.match(noReport[0], /\bms:\s*r\.ms\b/, '无报告分支漏 ms');
});

test('F-2 brief() 两条返回分支都必须带 ms（命中靶点原先打印 undefinedms）', () => {
  const m = SRC.redteam.match(/const brief =[\s\S]*?\n\};/);
  assert.ok(m, '截不到 brief 函数体');
  const returns = [...m[0].matchAll(/return \{[\s\S]*?\};/g)].map((x) => x[0]);
  assert.ok(returns.length >= 2, `brief 只有 ${returns.length} 条 return 分支 —— 判据失去分母`);
  for (const ret of returns) {
    assert.match(ret, /\bms:\s*r\.ms\b/, `brief 分支漏 ms：${ret.slice(0, 120)}`);
  }
});

test('F-2 redteam-lab 必须有单独超时覆盖（默认 300s 实测稳定被强杀）', () => {
  const m = SRC.runAll.match(/const LAB_TIMEOUT_OVERRIDES_MS\s*=\s*\{[\s\S]*?\};/);
  assert.ok(m, '找不到超时覆盖表');
  assert.match(m[0], /['"]redteam-lab['"]\s*:\s*\d+/, 'redteam-lab 没有单独超时');
  const ms = Number(m[0].match(/['"]redteam-lab['"]\s*:\s*(\d+)/)[1]);
  assert.ok(ms > 300000, `覆盖值 ${ms} 不大于默认 300000 —— 没有真的放宽`);
  assert.ok(ms <= 25 * 60 * 1000, `覆盖值 ${ms} 超过 CI job 25min 上限`);
});

// ── ④ 检出：F-8 ────────────────────────────────────────────────────────────────
test('F-8 参数面三靶场必须走自起沙箱，且 detect-surface 口令兼容沙箱', () => {
  for (const name of ['detect-surface-lab', 'param-name-lab', 'param-mine-lab']) {
    const line = SRC.runAll.split('\n').find((l) => l.includes(`name: '${name}'`) && l.includes('entry:'));
    assert.ok(line, `run-all 里找不到 ${name} 的登记行`);
    assert.match(line, /deps:\s*\[['"]sandbox['"]\]/, `${name} 仍标 mysql 依赖 —— 宿主无 3306 时会整轮跳过`);
  }
  // 沙箱注入 MYSQL_PASSWORD=sandbox；detect-surface 原先只读 LAB_DB_PASSWORD ⇒ 认证失败。
  const pwLine = SRC.detectServer.split('\n').find((l) => /password:\s*process\.env/.test(l));
  assert.ok(pwLine, 'detect-surface 找不到 password 配置');
  assert.match(pwLine, /MYSQL_PASSWORD/, 'detect-surface 没读沙箱注入的 MYSQL_PASSWORD');
});

// ── D377：宿主 safe-delete 阈值导致的靶场假失败 ─────────────────────────────────
test('靶场清理不得用 rmSync 批量删目录（宿主 >50 文件阈值会让断言没跑就红）', () => {
  for (const rel of [
    'e2e/detect-surface-lab/run.mjs',
    'e2e/api-range-lab/run.mjs',
    'e2e/batch-lab/run.mjs',
    'e2e/login-lab/run.mjs',
    'e2e/signed-api-lab/run.mjs',
    'e2e/bearer-lab/run.mjs',
  ]) {
    const src = codeOnly(read(rel));
    assert.ok(!/rmSync\([^)]*recursive:\s*true/.test(src), `${rel} 仍在批量删目录`);
    assert.match(src, /resetOutputDir/, `${rel} 没走归档式清理`);
  }
  const fileWrite = codeOnly(read('e2e/fileops/exploit-file-write.e2e.mjs'));
  assert.ok(!/rmSync\(/.test(fileWrite), 'fileWrite 不应删除旧文件，应用唯一文件名');
  assert.match(fileWrite, /pwned-\$\{process\.pid\}/, 'fileWrite 没用唯一文件名');
});

// ── 2026-12-05：外部常驻进程占端口时靶场必须避让（8899/8281 实测被占）──────────
test('端口占用避让：默认端口被占时靶场改绑空闲端口，且回连地址同源', async () => {
  const oob = codeOnly(read('e2e/oob-real-lab/verify.mjs'));
  const csrf = codeOnly(read('e2e/csrf-lab/e2e.mjs'));
  assert.match(oob, /pickLabPort\(/, 'oob-real-lab 没走端口避让');
  assert.match(oob, /callbackBase:\s*CALLBACK_BASE/, '回连地址没有跟随避让后的端口');
  assert.match(oob, /httpPort:\s*OOB_HTTP_PORT/, '监听端口没有跟随避让后的端口');
  assert.match(csrf, /pickLabPort\(/, 'csrf-lab 没走端口避让');
  assert.match(csrf, /const BASE = `http:\/\/127\.0\.0\.1:\$\{PORT\}`/, 'csrfUrl 与靶站不同端口');
    // [D378] fileRead/fileWrite 同口径：CI master 两轮 acceptance 里 fileWrite 派到的
    // 127.0.0.1:8205 已被占用，宿主实例 EADDRINUSE 崩掉被记成能力 FAIL（外部裁判全满分）。
    for (const rel of ['e2e/fileops/exploit-file-read.e2e.mjs', 'e2e/fileops/exploit-file-write.e2e.mjs']) {
      const src = codeOnly(read(rel));
      assert.match(src, /const PORT = await pickLabPort\(/, `${rel} 没走端口避让`);
    assert.match(src, /const BASE = `http:\/\/127\.0\.0\.1:\$\{PORT\}`/, `${rel} BASE 与监听不同端口`);
      }

  // 动态自证：先占一个内核分配的端口，pickLabPort 必须换一个；释放后必须回到原端口。
  const holder = createServer();
  await new Promise((resolve, reject) => {
    holder.once('error', reject);
    holder.listen(0, '127.0.0.1', resolve);
  });
  const occupied = holder.address().port;
  const picked = await pickLabPort(occupied);
  assert.notEqual(picked, occupied, '端口已占用却仍返回原端口 —— 避让失效');
  assert.ok(picked >= 1 && picked <= 65535);
  await new Promise((resolve) => holder.close(resolve));
  assert.equal(await pickLabPort(occupied), occupied, '端口释放后应回到首选端口');
});

// ── D366 F-5：AGENTS.md 口径与 stale 规则 ─────────────────────────────────────
test('F-5 AGENTS.md §0 声明结构化授权；§4 不再写死台账计数（stale 规则）', () => {
  const agents = read('AGENTS.md');
  const s0 = agents.slice(0, agents.indexOf('## 1.'));
  assert.match(s0, /AUTH_DECLARATION_STRICT/, '§0 没写 strict 默认档');
  assert.match(s0, /authDeclaration/, '§0 没写结构化声明');
  assert.match(s0, /authorized: true/, '§0 应保留旧口径作为反例（仅它不够），不能整句删掉');

  const s4 = agents.slice(agents.indexOf('## 3.5'), agents.indexOf('## 4.'));
  assert.ok(!/\d+\s*条\s*=\s*\d+\s*verified/.test(s4), '§3.5/§4 仍写死台账状态计数（D284 漂移形态）');
  assert.match(s4, /stale 规则/, '没有 stale 规则，下一位还会写死数字');
  assert.match(s4, /质量台账/, '没有指向质量台账真源');
});

// ── ⑤ 反例自证：判据对旧形态必须敏感 ──────────────────────────────────────────
test('反例自证：把三处修正回退成旧形态，各断言必须红（scratch 文本，不碰真源码）', () => {
  const oldPy = 'creationflags=getattr(subprocess, "DETACHED_PROCESS", 0)';
  assert.ok(/creationflags\s*=\s*getattr\(subprocess,\s*["']DETACHED_PROCESS["']/.test(oldPy));
  assert.ok(!/creationflags\s*=\s*getattr\(subprocess,\s*["']CREATE_NO_WINDOW["']/.test(oldPy));

  const oldSpawn = "spawn(cmd, args, { cwd, detached: true, stdio: ['ignore', fd, fd] })";
  const spawns = oldSpawn.match(/spawn\([^;]*?\)/gs) || [];
  assert.ok(spawns.some((s) => /\bdetached:\s*true/.test(s) && !/windowsHide/.test(s)), '旧形态应被检出');

  const oldBrief = 'if (!r.report) return { hit: false, techs: "", ms: undefined };';
  // 旧的真实分支根本没有 ms 键 —— 用「无 ms 键」的合成串验证判据能红。
  const noMs = 'if (!r.report) return { hit: false, techs: "" };';
  assert.ok(!/\bms:\s*r\.ms\b/.test(noMs), '无 ms 键的旧形态必须不满足判据');
  assert.ok(!oldBrief.includes('ms: r.ms'));
  const oldMain = 'return { hit: true, techs: "union", reqs: 78 };';
  assert.ok(!/\bms:\s*r\.ms\b/.test(oldMain), '有报告分支漏 ms 的旧形态必须判红');
  const oldConsoleSpawn = "spawn(MYSQLD, ['--console'], { cwd, stdio: ['ignore', 'ignore', 'ignore'] })";
  assert.ok(!/\bwindowsHide:\s*true/.test(oldConsoleSpawn), '未隐藏的控制台子进程旧形态必须判红');

  const oldDeps = "{ name: 'param-name-lab', entry: '...', deps: ['mysql'] }";
  assert.ok(!/deps:\s*\[['"]sandbox['"]\]/.test(oldDeps), 'mysql 依赖的旧形态必须不满足判据');

  const staleLine = '当前 34 条 = 25 verified / 8 refuted / 1 unverified（D284 时点）。';
  assert.ok(/\d+\s*条\s*=\s*\d+\s*verified/.test(staleLine), 'D284 的旧口径必须被 D365/D366 判据判红');
});
