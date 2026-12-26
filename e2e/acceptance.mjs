#!/usr/bin/env node
// ============================================================================
// e2e/acceptance.mjs —— 全方位验收门禁（可进 CI）
// ============================================================================
// 存在理由（2026-09-12 评估结论落地）：
//   项目已有 1719 条单测 + 8 套靶场，却仍漏掉五类真实缺陷——因为它们全在**组件接缝**上，
//   而接缝处的共同病征是「中间层自报成功、无人校验外部事实」（wrote:true 但文件不存在、
//   探针发出但没闭合、靶场存在但硬编码端口跑不起来）。
//   因此本门禁的核心纪律：**不采信任何套件自报的 PASS 字样**，只解析可独立核对的事实数字
//   （漏洞场景数 / 安全误报数 / 技术位 / 文件是否真的存在），并据此判定。
//
// 另两条设计约束：
//   ① 前置依赖不可用时输出 SKIP + 原因（不静默跳过、不假装通过）；
//   ② 任一必需套件失败 → 非零退出码，可直接作为 CI 门禁。
//
// 用法：
//   node e2e/acceptance.mjs                 # 全量
//   node e2e/acceptance.mjs --skip-heavy    # 跳过最慢的 CRS 套件
//   环境变量：MYSQL_HOST/PORT/USER/PASSWORD/DATABASE（默认 127.0.0.1:3306 root/root sqli_lab）
// ============================================================================
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import { mkdirSync, writeFileSync, readFileSync, rmSync, existsSync } from 'node:fs';
import { dirname, resolve, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import net from 'node:net';
// [DECISION-2026-09-22] 套件状态判定（含「沙箱起不来」三形态识别）抽成可单测模块
import { classifySuite, evaluateExpect } from './lib/suiteVerdict.mjs';
import { ensureSqliSchema } from './lib/sqliSchema.mjs';
// [D134 2026-10-23] 红队输出四形态判定（pass / fail / skip / blocked）抽成可单测模块：
// 实测过一次「靶场库不可用 → 19 个真值点全漏 → 记成 0% 检出率 FAIL」，环境缺失被伪装成能力退化。
import { classifyRedteamOutput } from './lib/redteamVerdict.mjs';
import { judgeDvga } from './lib/dvgaVerdict.mjs'; // [D350] GraphQL 外部裁判判定真源（可单测）
// [D148] 靶场体检判据与 scripts/labs.mjs 共用同一份（不在这里另写一套）
import { judgeLabs, labSpecs, planAll, renderRows } from '../scripts/lib/labs.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '..');
const require = createRequire(resolve(ROOT, 'server/package.json'));
const mysql = require('mysql2/promise');

const MYSQL = {
  host: process.env.MYSQL_HOST ?? '127.0.0.1',
  port: Number(process.env.MYSQL_PORT) || 3306,
  user: process.env.MYSQL_USER ?? 'root',
  password: process.env.MYSQL_PASSWORD ?? 'root',
  database: process.env.MYSQL_DATABASE || 'sqli_lab',
};
const SKIP_HEAVY = process.argv.includes('--skip-heavy');
// --only=waf-real,waf-auto —— 只跑指定套件（改完某模块后做定向门禁，省掉全量几分钟）
const ONLY = (() => {
  const a = process.argv.find((x) => x.startsWith('--only='));
  return a ? new Set(a.slice('--only='.length).split(',').map((s) => s.trim()).filter(Boolean)) : null;
})();
// --expect=fileRead,fileWrite —— 「本轮这些套件必须真跑到」。optional 套件缺环境只打 SKIP
// 而退出码仍是 0，于是文件读写 / OOB 这类头条能力可以整轮不测而门禁仍绿；CI 用它把自己
// 确实 provisioning 过的套件变成硬要求（判据在 lib/suiteVerdict.mjs:evaluateExpect）。
const EXPECT = (() => {
  const a = process.argv.find((x) => x.startsWith('--expect='));
  return a ? a.slice('--expect='.length).split(',').map((s) => s.trim()).filter(Boolean) : [];
})();
// [D148] --require-labs=dvwa,juice —— 「这些外部靶场必须在线」。
// 为什么需要：没起的靶场在验收里只表现为 SKIP/BLOCKED（SKIP 不计通过，但很容易被读成
// 「没问题」）。想真正覆盖外部裁判时，先用这个把「必须在」声明出来；判据与
// `node scripts/labs.mjs --require=` 共用同一份（scripts/lib/labs.mjs:judgeLabs），
// 不在这里另写一套。
//   --labs-only            只做靶场体检并退出（不起进程；用于跑验收前的前置确认）
//   --require-labs=<ids>   体检 + 把指定靶场变硬要求（没起 → exit 1，并给出 --up 处置命令）
const REQUIRE_LABS = (() => {
  const a = process.argv.find((x) => x.startsWith('--require-labs='));
  return a ? a.slice('--require-labs='.length).split(',').map((s) => s.trim()).filter(Boolean) : [];
})();
const LABS_ONLY = process.argv.includes('--labs-only');
// [FIX 2026-12-27 端口冲突] 原实现 `8200 + (pid % 200)`：不同进程会算出同一段 base，
// 且残留靶站不退场时 base+1 被别人占着 —— run 51817923364 attempt 1 的 acceptance 就是
// `list EADDRINUSE 127.0.0.1:8205` 直接死在「报告契约」套件（子进程没跑到汇总行，套件自报
// 通过=null）。改为**启动时探测一段真正空闲的端口块**（连续 4 个），探测失败回退旧算法。
let PORT_BASE = 8200 + (process.pid % 200);

/**
 * 找一段连续空闲的端口块（逐个 bind+close 探测）。
 * @param {number} count 需要的连续端口数
 * @returns {Promise<number|null>} 起始端口；找不到返回 null
 */
async function allocatePortBlock(count = 4) {
  const canBind = (port) =>
    new Promise((resolve) => {
      const srv = net.createServer();
      srv.once('error', () => resolve(false));
      srv.once('listening', () => srv.close(() => resolve(true)));
      srv.listen(port, '127.0.0.1');
    });
  for (let start = 8300; start <= 8999 - count; start += 1) {
    let ok = true;
    for (let i = 0; i < count; i++) {
      // 必须逐个探测：并发 bind 同一段端口会互相干扰
      if (!(await canBind(start + i))) { ok = false; break; }
    }
    if (ok) return start;
  }
  return null;
}

// ── 工具 ────────────────────────────────────────────────────────────────────
function portOpen(port, host = '127.0.0.1', timeout = 1200) {
  return new Promise((ok) => {
    const s = net.connect({ port, host });
    const done = (v) => { s.destroy(); ok(v); };
    s.setTimeout(timeout, () => done(false));
    s.once('connect', () => done(true));
    s.once('error', () => done(false));
  });
}

function run(cmd, args, env = {}, timeoutMs = 900000, cwd = ROOT) {
  return new Promise((done) => {
    const child = spawn(cmd, args, {
      cwd,
      env: { ...process.env, ...env },
      shell: process.platform === 'win32',
      // [FIX 2026-11-03] shell:true 在 win32 会拉起 cmd.exe；不声明 windowsHide 时
      // 在无控制台的调用方下会**弹出可见控制台窗口**（用户已三次反馈）。只改执行方式。
      windowsHide: true,
    });
    let out = '';
    let settled = false;
    const finish = (r) => {
      if (settled) return;
      settled = true;
      done(r);
    };
    const timer = setTimeout(() => {
      // 到点强杀。**只 child.kill() 不够**：win32 上 spawn 走 cmd.exe，kill 打死的是 shell，
      // 真正的 node 孙进程还活着并继续持有 stdout/stderr 管道 → 'close' 永不触发 →
      // 这个"带超时的包装层"自己变成无限等待（2026-09-25 实测：套件卡死时 60s 已到期，
      // 门禁仍在 200s 外原地等）。故：win32 用 taskkill /T 连树杀，外加 5s 兜底结算。
      try {
        if (process.platform === 'win32' && child.pid) {
          spawn('taskkill', ['/pid', String(child.pid), '/T', '/F'], { stdio: 'ignore', windowsHide: true });
        } else {
          child.kill('SIGKILL');
        }
      } catch { /* 杀不掉时走下面的兜底结算 */ }
      setTimeout(() => {
        finish({
          code: -2,
          out: `${out}\n[TIMEOUT] 套件超过 ${timeoutMs}ms 未完成，已强杀（上面是它截止时被收到的全部输出）`,
        });
      }, 5000).unref();
    }, timeoutMs);
    child.stdout.on('data', (d) => (out += d.toString('utf8')));
    child.stderr.on('data', (d) => (out += d.toString('utf8')));
    child.on('close', (code) => {
      clearTimeout(timer);
      finish({ code, out });
    });
    child.on('error', (e) => {
      clearTimeout(timer);
      finish({ code: -1, out: `${out}\n[spawn error] ${e.message}` });
    });
  });
}

const num = (re, s, g = 1) => {
  const m = String(s).match(re);
  return m ? Number(m[g]) : null;
};

// ── 代码版本凭证 ────────────────────────────────────────────────────────────
// [2026-09-20 新增] 报告此前只有时间戳，回答不了「这份 N PASS 是哪一版代码跑出来的」。
// 与 facts 那次假绿同源（TODO §Q）：结论没绑到版本上，代码变了报告还留着旧结论。
// 更麻烦的是**工作区 dirty 时跑出的报告会被提交进库** —— 读的人会以为它对应某个提交。
// 故：记录 HEAD + 未提交清单，dirty 时显式标注「本报告不对应任何提交」。
//
// 时序要求：必须在**验收开始前**采集。跑验收本身会写 e2e/*/results/*，
// 结束时再采集会把「运行产物」误读成「跑之前的未提交改动」，反过来说谎。
async function gitStamp() {
  const head = await run('git', ['rev-parse', '--short', 'HEAD']);
  if (head.code !== 0) return { head: '(非 git 工作区)', dirty: [] };
  const st = await run('git', ['status', '--porcelain']);
  // porcelain 每行 = `XY<space>path`，故 slice(3)。行尾 \r 要剥掉（Windows 上 git 仍输出 LF，
  // 但不值得为它赌一次），空行必须滤掉（输出尾部一定有）。
  const dirty = st.out
    .split('\n').map((l) => l.replace(/\r$/, '')).filter((l) => l.trim())
    .map((l) => l.slice(3).trim());
  return { head: head.out.trim(), dirty };
}

// ── 前置检查：依赖不可用必须显式 SKIP 并给出原因 ──────────────────────────────
// [2026-09-17 FIX] 依赖键必须与 SUITES[].needs 的拼写**逐字一致**。
// 原实现 pre 里只有驼峰键 secureFilePriv，而 redteam/file-read/file-write 三个套件的
// needs 写的是 'secure_file_priv' —— `!pre['secure_file_priv']` 恒为 true，
// 于是这三个套件**无论 MySQL 怎么配都被判 SKIP**（假 SKIP：门禁声称"因环境跳过"，
// 实际是键名拼错，能力从未被验证过）。故这里同时提供：
//   · secureFilePriv    —— 原值（null / '' / '/path'），供报告展示；
//   · secure_file_priv  —— 布尔判据，供 needs 消费。
// [2026-09-20] 代码版本凭证：必须在任何套件开跑**之前**采集（跑起来会写 e2e/*/results/*，
// 之后再采集就把运行产物当成未提交改动了）。详见 gitStamp() 注释。
const git = await gitStamp();

const pre = {
  mysql: false, mysqlReason: '', secureFilePriv: null, secure_file_priv: false, mysqlVersion: null,
  mysqlSchemaNote: '',
  redteamLab: false,
  // [OOB 套件 2026-09-23] OOB 必须真 PG（`COPY TO PROGRAM` 只有真服务端才会执行系统命令回连），
  // 不能退回嵌入式引擎。缺 PG 时该套件走 optional SKIP 并写明原因 —— 与 redteam 同一口径。
  pg: false, pgReason: '',
};
{
  if (await portOpen(MYSQL.port)) {
    try {
      const c = await mysql.createConnection(MYSQL);
      const [r] = await c.query('SELECT @@version v, @@secure_file_priv s');
      pre.mysql = true;
      pre.mysqlVersion = r[0].v;
      pre.secureFilePriv = r[0].s;
      // [2026-09-17 FIX] MySQL 语义：NULL=禁止导入导出；''=不限制；'/path'=限定该目录。
      // 后两者都算「已放行」，故判据是「非 null/undefined」而不是「非空字符串」——
      // 用真值语义会把 ''（完全放行）误判成未放行，正好和实际能力相反。
      pre.secure_file_priv = r[0].s !== null && r[0].s !== undefined;
      // [D126 2026-10-22] 表与种子数据同样属于前置：只连得上库、没有 users/products 表时，
      // 靶站每条查询都 SQL 报错 ⇒ 真/假响应同形（都是错误页）⇒ boolean/time 全 miss，
      // 依赖数据的套件会把「环境缺失」报成「真值漏检」（实测空库 1/11、有表 11/11）。
      // 这里开跑前幂等补齐（缺库建库/缺表建表/空表灌种子，既有数据不覆盖），并在报告前置行留痕。
      try {
        const schema = await ensureSqliSchema(c, { database: MYSQL.database, quiet: true });
        if (schema.created.length || schema.seeded.length) {
          pre.mysqlSchemaNote =
            `schema 自愈：新建表[${schema.created.join('、') || '无'}] ` +
            `灌种子[${schema.seeded.join('、') || '无'}]`;
        }
      } catch (e) {
        // 自愈失败不阻断（只读账号等）——但要留痕，别让后续套件的「漏检」看起来像引擎问题
        pre.mysqlSchemaNote = `schema 自愈失败（${e.code || e.message}）：依赖表数据的套件结论不可信`;
      }
      await c.end();
    } catch (e) {
      pre.mysqlReason = `端口开放但连接失败（${e.code || e.message}）——检查 MYSQL_USER/MYSQL_PASSWORD`;
    }
  } else {
    pre.mysqlReason = `端口 ${MYSQL.port} 未监听——请先启动 MySQL`;
  }
}

// 真 PostgreSQL：OOB 套件的前置。判据与 MySQL 同款（先探端口，再真连一次）——
// 只探端口会把「端口被别的进程占着」误判成可用。
{
  const PGPORT = Number(process.env.PGPORT) || 5432;
  if (await portOpen(PGPORT)) {
    try {
      const { Client } = require('pg');
      const c = new Client({
        host: process.env.PGHOST || '127.0.0.1',
        port: PGPORT,
        user: process.env.PGUSER || 'postgres',
        password: process.env.PGPASSWORD ?? 'postgres',
        database: 'postgres',
        connectionTimeoutMillis: 5000,
      });
      await c.connect();
      const r = await c.query('select version() v');
      await c.end();
      pre.pg = true;
      pre.pgVersion = String(r.rows[0].v).split(' ').slice(0, 2).join(' ');
    } catch (e) {
      pre.pgReason = `端口开放但连接失败（${e.code || e.message}）——检查 PGUSER/PGPASSWORD`;
    }
  } else {
    pre.pgReason = `端口 ${PGPORT} 未监听（CI 需先启动 PostgreSQL）`;
  }
}

// 红队评测靶场（ground-truth 真值对照 + sqlmap 同题对比）：独立进程常驻，需预先拉起
const REDTEAM_PORT = Number(process.env.REDTEAM_LAB_PORT) || 8231;
pre.redteamLab = await portOpen(REDTEAM_PORT, '127.0.0.1', 1500);

// ── [D148] 外部靶场体检（判据与 node scripts/labs.mjs 同源）───────────────────
// 三档用法：默认只在有靶场没起时打一行提示；`--labs-only` 只体检并退出；
// `--require-labs=ids` 把指定靶场变硬要求（没起则**开跑前**失败，而不是等一堆 SKIP 出来才看）。
{
  const labs = labSpecs({ env: process.env, repoRoot: ROOT });
  const openPorts = new Map(
    await Promise.all(labs.map(async (l) => [l.port, await portOpen(l.port, '127.0.0.1', 900)]))
  );
  const rows = planAll(labs, { portOpen: (p) => Boolean(openPorts.get(p)), pathExists: (p) => existsSync(p) });
  const shown = LABS_ONLY || REQUIRE_LABS.length > 0;
  if (shown) {
    console.log('\n靶场体检（与 scripts/labs.mjs 同源判据）：');
    console.log(renderRows(rows));
  }
  if (REQUIRE_LABS.length) {
    const v = judgeLabs(rows, REQUIRE_LABS);
    if (v.unknown.length) {
      console.error(`❌ --require-labs 里有不认识的靶场 id：${v.unknown.join(', ')}（node scripts/labs.mjs --list 看可用 id）`);
      process.exit(2);
    }
    if (!v.ok) {
      console.error(`❌ --require-labs 指定的靶场没起：${v.missing.join(', ')}`);
      console.error(`   处置：node scripts/labs.mjs --up=${v.missing.join(',')}`);
      process.exit(2);
    }
    console.log('✅ --require-labs 指定的靶场均在监听');
  }
  if (LABS_ONLY) {
    console.log('\n（--labs-only：只做体检，未跑套件）');
    process.exit(0);
  }
  const down = rows.filter((r) => r.status !== 'up').map((r) => r.id);
  if (!REQUIRE_LABS.length && down.length) {
    console.log(`\n提示：${down.length} 个靶场未在线（${down.join(', ')}）⇒ 对应套件会 SKIP/BLOCKED；拉起：node scripts/labs.mjs --up\n`);
  }
}

const envDb = {
  MYSQL_HOST: MYSQL.host,
  MYSQL_PORT: String(MYSQL.port),
  MYSQL_USER: MYSQL.user,
  MYSQL_PASSWORD: MYSQL.password,
  MYSQL_DATABASE: MYSQL.database,
};

// CRS 靶场的技术位基线（按 PL 分别锁，只减不增）。缺文件就**直接终止**而不是"没基线就当通过"——
// 那正是本仓栽过的假绿形态。改档：WAF_GATE_PL=3 npm run acceptance。
const WAF_GATE_PL = Number(process.env.WAF_GATE_PL) || 1;
let WAF_BASELINE;
try {
  WAF_BASELINE = JSON.parse(readFileSync(resolve(ROOT, 'e2e/waf-real/waf-bits-baseline.json'), 'utf8'));
} catch (e) {
  console.error(`❌ 读不到 e2e/waf-real/waf-bits-baseline.json（${e.message}）—— WAF 两套件无基线可判，拒绝跑`);
  process.exit(2);
}

// 红队靶场是独立常驻进程（PG + 8231）。以前"没常驻"就 SKIP —— 于是这一格既不会红、也永远不测。
// 现在缺就自己拉起来，跑完收掉；只有真起不动（典型：本机没有 PostgreSQL）才落回 SKIP 并写明原因。
async function withRedteamLab(body) {
  if (pre.redteamLab) return body();
  console.log('    （红队靶场未常驻：自己拉起 env.mjs，跑完会收掉）');
  // [D134] 捕获 env.mjs 的输出（原来 stdio: 'ignore' 把它的诊断全丢了）：
  // env.mjs 现在会在「靶场库不可用」时打 [BLOCKED] 并退出，这个标记必须传得上来，
  // 否则套件只能看到一个"跑完了但 0 检出"的靶场，把缺依赖记成检出率退化。
  const proc = spawn('node', ['e2e/redteam-lab/env.mjs'], {
    cwd: ROOT,
    stdio: ['ignore', 'pipe', 'pipe'],
    shell: process.platform === 'win32',
    // [FIX 2026-11-03] 同上：win32 + shell 会拉起 cmd 控制台，必须隐藏。
    windowsHide: true,
  });
  let envOut = '';
  proc.stdout?.on('data', (d) => { envOut += d.toString(); });
  proc.stderr?.on('data', (d) => { envOut += d.toString(); });
  let up = false;
  for (let i = 0; i < 60; i++) {
    if (await portOpen(REDTEAM_PORT, '127.0.0.1', 1000)) { up = true; break; }
    await new Promise((r) => setTimeout(r, 1000));
  }
  try {
    if (!up) {
      const marker = /\[BLOCKED\]/.test(envOut) ? '[BLOCKED]' : '[SKIP]';
      return { code: 0, out: `${envOut}\n${marker} 自起红队靶场失败（120s 内 ${REDTEAM_PORT} 未就绪）` };
    }
    const r = await body();
    return { ...r, out: `${envOut}\n${r.out}` };
  } finally {
    try { proc.kill(); } catch { /* 已退出 */ }
  }
}

// ── 套件定义：assert 只吃「事实数字」，不看套件自报的 PASS 字样 ─────────────────
const SUITES = [
  {
    id: 'unit',
    title: '服务端单测',
    needs: [],
    // 单测须在 server/ 目录下跑（其 package.json 与相对导入路径都以此为根）
    // [GATE-FIX 2026-09-19] 必须显式钉 `--test-reporter=tap`：下面的断言只认 TAP 汇总行
    // （`# tests/# pass/# fail/# skipped`），而 node:test 的 reporter 选型取决于 stdout 的 TTY
    // 探测 —— 本机（Windows + Git Bash）子进程走管道时输出的是 spec 格式（`ℹ tests 1885`），
    // 于是四个 num() 全取到 null → `fail === 0` 判假 → **门禁假红**，报告里那行写着
    // 「FAIL　tests=null pass=null fail=null」，一眼看不出是没测到而不是测挂了。
    // 同一坑已在此前的 scripts/facts-sync.mjs 修过一次（还咬过 3d63b7 那轮回流解析），
    // 三处共同的前置修复应是给 run() 统一加 reporter/stdout 口径。
    // 单线程全量在 Windows + 并行负载下会撞 20 分钟上限；与 facts/全量测试统一为 3 并发。
    run: () => run('node', ['--test', '--test-reporter=tap', '--test-concurrency=3'], {}, 1200000, resolve(ROOT, 'server')),
    // 事实：通过数、失败数与跳过数
    assert: (out) => {
      const tests = num(/# tests (\d+)/, out);
      const pass = num(/# pass (\d+)/, out);
      const fail = num(/# fail (\d+)/, out);
      // [2026-09-17 FIX] 原断言是 `pass === tests`，与「环境依赖缺失显式 skip」自相矛盾：
      // 只要存在 1 条 skip 就恒判 FAIL。实测 1838 tests / 1835 pass / 0 fail / 3 skip 被判
      // FAIL（原因却打印「断言未通过」）。**门禁假红比没有门禁更糟**——团队会习惯性忽略它，
      // 真失败也随之被淹没。正确口径：pass + skipped === tests 且 fail === 0。
      const skipped = num(/# skipped (\d+)/, out);
      // 取不到汇总行 = **门禁自己坏了**，绝不能报成「单测失败」（也不该报成通过）。
      // 与本次 reporter 修复配套：以后格式再漂，报的是「解析不到」这个真原因，而不是 null 条失败。
      if (tests == null || pass == null || fail == null) {
        return {
          facts: { tests, pass, fail, skipped },
          pass: false,
          reason: '解析不到 TAP 汇总行（门禁取数口径与测试输出格式不符，非单测失败）',
        };
      }
      return {
        facts: { tests, pass, fail, skipped },
        pass: tests != null && fail === 0 && pass + (skipped || 0) === tests && tests > 1000,
        reason: fail === 0 ? null : `${fail} 条失败`,
      };
    },
    cwd: 'server',
  },
  {
    id: 'pentest-lab',
    title: '独立刁钻靶场（12 漏洞场景 + 静默过滤对照）',
    needs: ['mysql'],
    run: () => run('node', ['e2e/pentest-lab/verify.mjs'], { ...envDb, PENTEST_LAB_PORT: String(PORT_BASE) }),
    assert: (out) => {
      const vuln = num(/漏洞场景检出 (\d+)\/(\d+)/, out, 1);
      const total = num(/漏洞场景检出 (\d+)\/(\d+)/, out, 2);
      const fp = num(/安全场景误报 (\d+)/, out);
      const ab = /静默过滤 A\/B：off=(\d+) off-adaptive=(\d+) on-boolean=(\d+) on-adaptive=(\d+) probe=(\d+)/.exec(out);
      const abOk = !!ab && ab.slice(1).map(Number).every((n, i) => n === [0, 0, 1, 1, 1][i]);
      return {
        facts: { 漏洞场景: `${vuln}/${total}`, 安全误报: fp, 静默过滤A_B: abOk ? 'PASS' : 'FAIL' },
        pass: vuln != null && vuln === total && fp === 0 && abOk,
        reason: fp !== 0 ? `安全场景误报 ${fp} 次`
          : !abOk ? '静默过滤 A/B 未满足 off=0 / on-boolean=1 / adaptive=1 / probe=1'
            : vuln !== total ? `漏检 ${total - vuln} 个场景` : null,
      };
    },
  },
  {
    id: 'detection-runner',
    title: '检测回归（19 场景）',
    needs: ['mysql'],
    run: () => run('node', ['e2e/detection-runner/run.js'], envDb),
    assert: (out) => {
      const pass = num(/统计：(\d+) PASS/, out);
      const fail = num(/(\d+) FAIL/, out);
      return {
        facts: { PASS: pass, FAIL: fail },
        pass: pass != null && pass >= 19 && fail === 0,
        reason: fail ? `${fail} 个场景失败` : null,
      };
    },
  },
  {
    id: 'real-mysql-lab',
    title: '真 MySQL 靶场',
    needs: ['mysql'],
    run: () => run('node', ['e2e/real-mysql-lab/verify.mjs'], envDb),
    assert: (out) => {
      const pass = (out.match(/\[PASS\]/g) || []).length;
      const fail = (out.match(/\[FAIL\]/g) || []).length;
      return { facts: { PASS: pass, FAIL: fail }, pass: pass >= 10 && fail === 0, reason: fail ? `${fail} 项失败` : null };
    },
  },
  {
    // [D95] D93 建了参数名注入真靶场（run.mjs 判据注释里自己写着「acceptance 读文本判据」），
    // 却漏了这一行接线 —— CI lint 的 e2e:wiring 门禁在 D94 修复 typecoverage 后才第一次跑到
    // 第 43 步，当场实锤「有入口、从不执行」（该门禁存在的意义正是堵这个形态）。
    // 靶场自带幂等夹具（D95 起自建 paramname_lab，不再要求宿主预置 blackbox_lab），
    // 与 recall-lab 同惯例：只需要一个可连的 mysqld 就能真跑。
    id: 'param-name-lab',
    title: '参数名注入真靶场（键名拼 SQL 检出 + 白名单对照零检出 + 开关语义）',
    needs: ['mysql'],
    run: () => run('node', ['e2e/param-name-lab/run.mjs'], envDb),
    assert: (out) => {
      const skip = /\[SKIP\]\s*(.+)/.exec(out);
      if (skip) return { facts: { 跳过: 1 }, pass: false, skipped: true, skipReason: skip[1].trim() };
      const pass = /\[PASS\] 参数名注入/.test(out);
      const fail = /\[FAIL\]/.test(out);
      return {
        facts: { PASS: pass ? 1 : 0, FAIL: fail ? 1 : 0 },
        pass: pass && !fail,
        reason: fail ? '参数名注入断言未通过（详见 run.mjs 输出）' : pass ? null : '解析不到 [PASS] 行（套件没真跑）',
      };
    },
  },
  {
    id: 'param-mine-lab',
    title: '参数挖掘真靶场（零告知发现隐藏参数检出 + 开关语义 + 安全点零检出）',
    needs: ['mysql'],
    run: () => run('node', ['e2e/param-mine-lab/run.mjs'], envDb),
    assert: (out) => {
      const skip = /\[SKIP\]\s*(.+)/.exec(out);
      if (skip) return { facts: { 跳过: 1 }, pass: false, skipped: true, skipReason: skip[1].trim() };
      const pass = /\[PASS\] 参数挖掘/.test(out);
      const fail = /\[FAIL\]/.test(out);
      const line = /\[param-mine\] on=(\d+\/\d+) off=(\d+) safe=(\d+)/.exec(out);
      return {
        facts: { 开挖掘检出轮次: line?.[1] || 'n/a', 关挖掘检出: line?.[2] || 'n/a', 安全点检出: line?.[3] || 'n/a' },
        pass: pass && !fail,
        reason: fail ? '参数挖掘断言未通过（详见 run.mjs 输出）' : pass ? null : '解析不到 [PASS] 行（套件没真跑）',
      };
    },
  },
  {
    id: 'real-world-lab',
    title: '真 PG 靶场（含二阶注入）',
    needs: [],
    run: () => run('node', ['e2e/real-world-lab/verify.mjs'], {}),
    assert: (out) => {
      const allPass = /全部通过/.test(out);
      const dbOk = /PGlite/.test(out);
      return { facts: { 全部通过: allPass, 引擎: dbOk ? 'PGlite' : '?' }, pass: allPass && dbOk, reason: allPass ? null : '存在未通过项' };
    },
  },
  {
    // [2026-10-02] 批量编排（-m / URL 列表）的故障隔离。为什么值得进 acceptance：
    // 批量是「一次交付 N 个站点结论」的形态，而旧实现在**任一目标抛错时整批中断** ——
    // 100 个目标里第 3 个不通 ⇒ 97 个白等，且已跑完的报告全丢。单测（cli.batch.test.js）
    // 验的是池的语义，本套件验的是**真 CLI 进程跑完之后的外部事实**：退出码正常、
    // 报告真的落盘 N 份、死目标的结论是 inconclusive（不是「无漏洞」）。
    // deps 为空：靶站用 sql.js（SQLite WASM）自起，不需要宿主 MySQL。
    id: 'batch-lab',
    title: '批量编排故障隔离（-m：死目标不拖垮整批，结论不乱写）',
    needs: [],
    run: () => run('node', ['e2e/batch-lab/run.mjs'], {}),
    assert: (out) => {
      // 判据读文本而不是退出码：run.mjs 失败时自行 exit(1)，但「0 条断言被跑」与
      // 「断言跑了且全过」在退出码上无法区分 —— 必须认 [PASS] 行。
      const pass = (out.match(/\[PASS\]/g) || []).length;
      const fail = (out.match(/\[FAIL\]/g) || []).length;
      return {
        facts: { PASS: pass, FAIL: fail },
        pass: pass >= 1 && fail === 0,
        reason: fail ? '批量故障隔离断言未通过（详见 run.mjs 输出）' : pass ? null : '解析不到 [PASS] 行（套件没真跑）',
      };
    },
  },
  {
    // [2026-10-02] 登录编排（--login-url）。为什么进 acceptance：认证此前只有「静态注入 cookie」
    // 与「会话失效**检测**」（scanValidityGuard 报 authLost 后让人手工重取）—— token 会过期的
    // 目标扫到一半全变 401 ⇒ 后半程全判「不可注入」，且**报不出来原因**。本模块补自动重登+重试。
    // 判据读文本：套件自带**对照组**（不给 --login-url 必须 0 检出），A/B 两条一起才算数 ——
    // 只跑 A 的话，靶站若不真校验会话，它会天然绿。
    id: 'login-lab',
    title: '登录编排自动重登（真表单登录 + 会话反复过期，含「不给登录则 0 检出」对照）',
    needs: [],
    run: () => run('node', ['e2e/login-lab/run.mjs'], {}),
    assert: (out) => {
      const pass = (out.match(/\[PASS\]/g) || []).length;
      const fail = (out.match(/\[FAIL\]/g) || []).length;
      return {
        facts: { PASS: pass, FAIL: fail },
        pass: pass >= 1 && fail === 0,
        reason: fail ? '登录编排断言未通过（详见 run.mjs 输出）' : pass ? null : '解析不到 [PASS] 行（套件没真跑）',
      };
    },
  },
  {
    // [2026-09-23] OOB 带外通道此前**只在 run-all.mjs 里**（本地手工跑），acceptance 12 套件里没有它
    // —— 于是这条「唯一能在无回显+WAF 场景下可达」的通道从来没有常态化验收：
    // 改坏了不会红，只能靠人记得去跑。故纳入门禁。
    // ⚠️ 判据必须读**文本**而不是退出码：verify.mjs 结尾是无条件 `process.exit(0)`，
    //    退出码恒 0 —— 拿它当判据等于「永远绿」（本仓已栽过一次同类）。
    id: 'oob-real',
    title: 'OOB 带外通道真机（真 PG COPY TO PROGRAM 真实回连）',
    needs: ['pg'],
    optional: true, // 缺真 PG 属环境常态 → SKIP 并写明原因，不判红也不算通过
    run: () => run('node', ['e2e/oob-real-lab/verify.mjs'], { PGUSER: 'postgres', PGPASSWORD: 'postgres' }),
    assert: (out) => {
      const hit = /OOB 通道检出：✅ 全链路回连命中/.test(out);
      const ctrlZero = /对照组（无回显\+WAF，默认技术）：0 检出/.test(out);
      const ctrlOther = /对照组（无回显\+WAF，默认技术）：有检出：(.+)/.exec(out);
      const ctrl = ctrlZero ? '0 检出（OOB 唯一可达）' : ctrlOther ? `有检出：${ctrlOther[1].trim()}` : '取不到对照组结论（输出格式变了？）';
      return {
        facts: { OOB真实回连: hit ? '✅' : '❌', 对照组: ctrl },
        pass: hit && ctrlZero,
        reason:
          !hit ? 'OOB 未命中（回连链路断了？现场见 e2e/oob-real-lab/results/）'
            : !ctrlZero ? `对照组有检出（${ctrl}）→「OOB 是唯一可达通道」的前提不成立，场景构造失效`
            : null,
      };
    },
  },
  {
    // [D87] OOB 外部隧道（interactsh 协议）整链验收。与上面 oob-real 的分工是**回连拓扑**：
    // 上面验「目标能回连本机接收端」，本套验「只要求扫描器能出网」（云上/NAT 后目标的唯一可行形态）。
    // ⚠️ 判据读**文本**而非退出码：脚本在「无法访问协作端」时按设计 exit 0（SKIP），
    //    拿退出码当判据会把「没测」认成「通过」——这正是本仓栽过的「永远绿」形状。
    id: 'oob-interactsh',
    title: 'OOB 外部隧道真机（interactsh 协作端回连 → 轮询取回 → 检出）',
    needs: [],
    optional: true, // 需出网；CI/内网环境无外网属常态 → SKIP 并写明原因，不判红也不算通过
    run: () => run('node', ['e2e/oob-interactsh-lab/run.mjs']),
    assert: (out) => {
      if (/\[SKIP\] 无法访问协作端/.test(out)) {
        // 用仓库既有的第三态 skipped（与 fileRead/fileWrite 同口径）：SKIP 不判红、也不计入 PASS
        return { facts: { OOB外部隧道: '跳过（无外网）' }, pass: false, skipped: true, reason: '无法访问协作端（离线环境）' };
      }
      const hit = /OOB 外部隧道整链通过（场景 A \+ B）/.test(out);
      const hitA = /✅ OOB 外部隧道整链通过：无回显目标经协作端回连被检出/.test(out);
      const hitB = /✅ OOB 背景哨兵整链通过/.test(out);
      const lab = /靶站收到请求 (\d+) 次（DNS 解析 (\d+) · HTTP 回连 (\d+)）/.exec(out);
      const bg = /背景哨兵 (\d+) 条（头面 (\d+) 条）/.exec(out);
      return {
        facts: {
          OOB外部隧道: hitA ? '✅ 检出' : '❌ 未检出',
          OOB背景哨兵: hitB ? '✅ 检出' : '❌ 未检出',
          靶站回连: lab ? `${lab[2]} DNS + ${lab[3]} HTTP` : '取不到',
          ...(bg ? { 背景哨兵: `${bg[1]} 条（头面 ${bg[2]}）` } : {}),
        },
        pass: hit && hitA && hitB,
        reason: hit && hitA && hitB ? null : '整链未检出（隧道链路/归因判据/哨兵面收集失效，现场见 stdout）',
      };
    },
  },
  {
    // [D88 2026-10-18] 第三方真框架靶场（外部裁判）。补的是本仓最硬的一类缺口：
    // 此前除 sqli-labs（本项目自写的 Python 复刻，真值自证）外，37 个靶场**全部自建**
    // ⇒ 误报率/检出率只有「自己出题自己判卷」的证据。本套件用 OWASP Juice Shop
    // （Angular + Sequelize ORM + SQLite，第三方活跃项目）当外部裁判，真值非本项目编写。
    // 首跑即抓到一条真漏检（闭合候选缺 %')) 档 ⇒ 该点 UNION 通道从未启动），修复后转回归判据。
    // ⚠️ 判据读**文本**而非退出码：未就绪时脚本按设计 exit 0（SKIP），
    //    用退出码当判据会把「没测」认成「通过」——本仓栽过的「永远绿」形状。
    id: 'juice-shop',
    title: '第三方真框架外部裁判（Juice Shop：真漏洞须检出 + 安全端点零误报）',
    needs: [],
    optional: true, // 需目标在跑（外部项目，非本仓依赖）→ 未就绪 SKIP 并写明原因
    run: () => run('node', ['e2e/juice-shop-lab/run.mjs']),
    assert: (out) => {
      if (/\[SKIP\] Juice Shop 靶场不可达/.test(out)) {
        return { facts: { 外部裁判: '跳过（靶场未就绪）' }, pass: false, skipped: true, reason: 'Juice Shop 未构建/未启动' };
      }
      const m = /真值漏洞端点：检出 (\d+)\/(\d+)（漏检 (\d+)）/.exec(out);
      const fp = /安全端点误报：(\d+)/.exec(out);
      // 分母防缩水：套件自报「通过」还不够，搜索与登录两条真值端点都必须实际跑到。
      // 否则删掉一条端点后分母从 2 变 1，1/1 仍会打印「外部裁判通过」。
      const ranSearch = /GET \/rest\/products\/search\?q=apple/.test(out);
      const ranLogin = /POST \/rest\/user\/login/.test(out);
      const both = ranSearch && ranLogin;
      const pass = /外部裁判通过/.test(out) && both;
      return {
        facts: {
          外部裁判: pass ? '✅ 通过' : '❌ 未通过',
          真值端点: both ? '搜索+登录' : '缺失（端点清单被改？）',
          真漏洞检出: m ? `${m[1]}/${m[2]}（漏检 ${m[3]}）` : '取不到',
          安全端点误报: fp ? fp[1] : '取不到',
        },
        pass,
        reason: pass ? null : both
          ? '外部裁判未通过（漏检或误报，见 stdout）'
          : '外部裁判端点未实际执行（搜索/登录真值端点缺失）',
      };
    },
  },
  {
    // [D110 2026-10-19] 外部裁判 2 号：VAmPI（Flask + SQLAlchemy + SQLite）。
    // 补的不是「再找一个靶场」，而是 Juice Shop 没有的注入点形态 —— URL 路径段
    // （`/users/v1/{username}`）。最硬的一点：官方自带 vulnerable 开关 ⇒ 同路径起
    // 两个实例（vuln=1 拼接 / vuln=0 参数化），零误报证据钉在**同一注入点形态**上。
    // ⚠ 判据读**文本**（未就绪时脚本按设计 exit 0），且新增两条防自欺：
    //   ① 安全端点必须真打满请求（<30 请求视为证据不足，不是通过）；
    //   ② 同源复检单列，不并入真值分母（防把 1 个真值灌成 2 个）。
    id: 'vampi',
    title: '外部裁判 2 号（VAmPI：路径段注入须检出 + 同形态参数化实例零误报）',
    needs: [],
    optional: true, // 需两个外部实例在跑（非本仓依赖）→ 未就绪 SKIP 并写明原因
    run: () => run('node', ['e2e/vampi-lab/run.mjs']),
    assert: (out) => {
      if (/\[SKIP\] VAmPI 靶场不可达/.test(out)) {
        return { facts: { 外部裁判2: '跳过（靶场未就绪）' }, pass: false, skipped: true, reason: 'VAmPI 双实例未启动' };
      }
      const m = /真值漏洞端点：检出 (\d+)\/(\d+)（漏检 (\d+)）/.exec(out);
      const fp = /安全端点误报：(\d+)\/(\d+)/.exec(out);
      const weak = /安全端点证据不足（请求<\d+）：(\d+)/.exec(out);
      const untested = /Bearer 认证端点：(\d+) 个（未测 (\d+)/.exec(out);
      // 分母防缩水：真值端点必须实际跑到（删掉后 1/1 会变 0/0 而打印"通过"）
      const ranTruth = /GET http:\/\/[^ ]*\/users\/v1\/zzz/.test(out);
      const ranSafe = /vulnerable=0/.test(out);
      // [D113] Bearer 形态必须实际跑到：认证链路不可用时该端点会被记为「未测」，
      // 未测不等于零误报（「没测过」是本仓栽过三次的形状）。
      const ranAuthTruth = /\[真值漏洞\+Bearer\]/.test(out);
      const ranAuthSafe = /\[安全端点\+Bearer\]/.test(out);
      const noUntested = untested ? untested[2] === '0' : false;
      const pass =
        /VAmPI 外部裁判通过/.test(out) && ranTruth && ranSafe && ranAuthTruth && ranAuthSafe && noUntested;
      return {
        facts: {
          外部裁判2: pass ? '✅ 通过' : '❌ 未通过',
          真值漏洞: m ? `${m[1]}/${m[2]}（漏检 ${m[3]}）` : '取不到',
          安全端点误报: fp ? `${fp[1]}/${fp[2]}` : '取不到',
          证据不足: weak ? weak[1] : '取不到',
          Bearer端点: untested ? `${untested[1]} 个（未测 ${untested[2]}）` : '取不到',
        },
        pass,
        reason: pass ? null : !ranTruth || !ranSafe
          ? '外部裁判端点未实际执行（真值/对照端点缺失）'
          : !ranAuthTruth || !ranAuthSafe || !noUntested
            ? 'Bearer 认证端点未实际执行或认证链路不可用（未测 ≠ 零误报）'
            : '外部裁判未通过（漏检／误报／安全端点没真测，见 stdout）',
      };
    },
  },
  {
    // [D112 2026-10-20] 外部裁判 3 号：DVWA（PHP 8.3 + MariaDB + mysqli/PDO）。
    // 前两个裁判都是 **SQLite** + 非 PHP 栈 ⇒ 「检出率」结论实际只证明「在 SQLite 上能打」。
    // DVWA 补三件它们都没有的事：① MySQL/MariaDB 方言与 mysqli_error 回显形态；
    // ② **cookie 位置注入点**（官方 high.php 把 $_COOKIE['id'] 直接拼进 WHERE）；
    // ③ 官方四档难度开关 ⇒ impossible 档（PDO 参数化）是**同路径**的零误报对照。
    // 首跑即抓到一条真漏检（POST 表单伴随字段 Submit 被丢弃 ⇒ 124 探针全打在未执行查询的
    // 页面上 ⇒ 静默 0 检出），修复后转回归判据。
    // ⚠ 判据读**文本**而非退出码：未就绪时脚本按设计 exit 0（SKIP）。
    id: 'dvwa',
    title: '外部裁判 3 号（DVWA：PHP+MySQL 栈真漏洞须检出 + 同路径 impossible 档零误报）',
    needs: [],
    optional: true, // 需外部靶场在跑（非本仓依赖）→ 未就绪 SKIP 并写明原因
    run: () => run('node', ['e2e/dvwa-lab/run.mjs']),
    assert: (out) => {
      if (/\[SKIP\] DVWA 靶场不可达/.test(out)) {
        return { facts: { 外部裁判3: '跳过（靶场未就绪）' }, pass: false, skipped: true, reason: 'DVWA 未启动（需 PHP + MySQL）' };
      }
      const m = /真值漏洞端点：检出 (\d+)\/(\d+)（漏检 (\d+)）/.exec(out);
      const fp = /安全端点误报：(\d+)/.exec(out);
      const weak = /安全端点证据不足（请求<\d+）：(\d+)/.exec(out);
      // 分母防缩水：四种形态的端点必须都实际跑到——删掉任一种后 5/5 仍会打印「通过」。
      //   · 真值漏洞 / cookie 注入点（本靶场独有的形态，本仓此前从未被外部证据覆盖）
      //   · 真值漏洞 / medium（POST 表单 + 转义绕过；D112 抓到漏检的就是这一条）
      //   · 真值漏洞 / medium 盲注（POST 表单 + 无错误回显 ⇒ 仅布尔可分，D113 新增）
      //   · 安全端点 / impossible（同路径 A/B 对照，缺它则零误报无从谈起）
      const ranCookie = /\[真值漏洞\/high\].*cookie/.test(out);
      const ranMedium = /\[真值漏洞\/medium\].*POST/.test(out);
      const ranBlindMedium = /POST \/vulnerabilities\/sqli_blind\//.test(out);
      const ranImpossible = /\[安全端点\/impossible\]/.test(out);
      const both = ranCookie && ranMedium && ranBlindMedium && ranImpossible;
      const pass = /DVWA 外部裁判通过/.test(out) && both;
      return {
        facts: {
          外部裁判3: pass ? '✅ 通过' : '❌ 未通过',
          真值漏洞: m ? `${m[1]}/${m[2]}（漏检 ${m[3]}）` : '取不到',
          安全端点误报: fp ? fp[1] : '取不到',
          证据不足: weak ? weak[1] : '取不到',
          形态覆盖: both
            ? 'cookie+POST+盲注POST+impossible'
            : `缺失（cookie=${ranCookie} medium=${ranMedium} blindMedium=${ranBlindMedium} impossible=${ranImpossible}）`,
        },
        pass,
        reason: pass ? null : !both
          ? '外部裁判端点未实际执行（cookie/POST/盲注POST/impossible 形态缺失）'
          : '外部裁判未通过（漏检／误报／安全端点没真测，见 stdout）',
      };
    },
  },
  {
    // [D115 2026-10-20] 外部裁判 4 号：OWASP Benchmark（Java + Spring + HSQLDB）。
    // 前三号裁判技术栈各异，但**都没有 HTTP header 位置的注入点**。Benchmark 补这块，
    // 且带来前三号都没有的东西：官方 `expectedresults-1.2.csv` 逐条标注 real vulnerability。
    // 首跑 9/12：三条漏检全因「参数名注入」变体（官方 `param = name`，值是标记串）——
    // 按普通 query 参数发时服务端 param 恒为空，注入根本没进查询（基线/真/假响应全同）。
    // 改用 testParamNames 后 12/12。
    // ⚠ 判据读**文本**而非退出码：未就绪时脚本按设计 exit 0（SKIP）。
    id: 'benchmark',
    title: '外部裁判 4 号（OWASP Benchmark：官方标注真值须全检出 + 同族安全用例零误报）',
    needs: [],
    optional: true, // 需外部靶场在跑（非本仓依赖）→ 未就绪 SKIP 并写明原因
    run: () => run('node', ['e2e/benchmark-lab/run.mjs']),
    assert: (out) => {
      if (/\[SKIP\] OWASP Benchmark 靶场不可达/.test(out)) {
        return { facts: { 外部裁判4: '跳过（靶场未就绪）' }, pass: false, skipped: true, reason: 'Benchmark 未编译/未部署（需 JDK17 + Maven + HSQLDB）' };
      }
      const m = /真值漏洞用例：检出 (\d+)\/(\d+)（漏检 (\d+)/.exec(out);
      const fp = /安全对照误报：(\d+)\/(\d+)/.exec(out);
      const weak = /安全对照证据不足（请求<\d+）：(\d+)/.exec(out);
      // [D116 单列 → D284 起 run.mjs 内置判据] `{call <过程名>}` 形态：真值 N/N 必须
      // 全检出（run.mjs 的 pass 行只有在其成立时才打「Benchmark 外部裁判通过」），
      // 且**安全侧误报必须为 0**（误报是真的缺陷，不是边界）。这里解析两个数字只作披露。
      const callLine = /\{call <过程名>\} 形态.*?安全对照 (\d+)\/(\d+) 误报/.exec(out);
      const callTruth = /\{call <过程名>\} 形态.*?真值 (\d+)\/(\d+)/.exec(out);
      const pn = /参数名注入面用例：(\d+)/.exec(out);
      // 分母防缩水：两种非默认注入面必须实际跑到——删掉后 10/10 仍会打印「通过」
      //   · header 形态（前三个外部裁判从未覆盖的注入面）
      //   · 参数名形态（官方 `param = name` 变体，需 testParamNames）
      const ranHeader = /\[真值漏洞\/header\]/.test(out);
      const ranParamName = /\[真值漏洞\/query\].*BenchmarkTest0003[789]/.test(out);
      const both = ranHeader && ranParamName;
      const callSafeOk = callLine ? callLine[1] === '0' : false;
      const pass = /Benchmark 外部裁判通过/.test(out) && both && callSafeOk;
      return {
        facts: {
          外部裁判4: pass ? '✅ 通过' : '❌ 未通过',
          真值漏洞: m ? `${m[1]}/${m[2]}（漏检 ${m[3]}）` : '取不到',
          安全对照误报: fp ? `${fp[1]}/${fp[2]}` : '取不到',
          证据不足: weak ? weak[1] : '取不到',
          形态覆盖: both ? `header+参数名（${pn ? pn[1] : '?'} 条）` : `缺失（header=${ranHeader} paramName=${ranParamName}）`,
          call形态: callLine ? `安全侧误报 ${callLine[1]}/${callLine[2]}；真值 ${callTruth ? `${callTruth[1]}/${callTruth[2]}` : '取不到'}` : '取不到',
        },
        pass,
        reason: pass ? null : !both
          ? '外部裁判端点未实际执行（header/参数名形态缺失）'
          : !callSafeOk
            ? `{call <过程名>} 形态出现安全侧误报（${callLine ? callLine[1] : '取不到'}）—— 边界不豁免误报`
            : '外部裁判未通过（漏检／误报／安全端点没真测，见 stdout）',
      };
    },
  },
  {
    // [D156 2026-10-25] 外部裁判 5 号：VulnLab（PHP + pdo_sqlite，W43 对标排队项落地）。
    // 补的形态：**同一应用里的三档实现**（low 直拼 / medium 可绕黑名单 / high 参数化修复），
    // 修复档即误报诱饵——真值来自对方 benchmark/manifest.yaml（非本仓断言），且对方 CI
    // 用 52 条绕过断言守护修复档。与前四位最大的差别：**自拉自收**（自动 clone + php -S
    // 独立 ini 加载 pdo_sqlite）⇒ CI ubuntu 自带 php 即可真实执行，不是环境性 SKIP。
    id: 'vulnlab',
    title: '外部裁判 5 号（VulnLab：三档真值 low/medium 须检出 + high 参数化修复档零误报）',
    needs: [],
    optional: true, // php 缺失时 SKIP（自拉自收，正常环境应可执行）
    run: () => run('node', ['e2e/vulnlab-lab/run.mjs']),
    assert: (out) => {
      // 两类合法 SKIP：php 未就绪 / [D162] 靶场行为与官方真值不符（部署环境问题 ≠ 引擎漏检，
      // 见 vulnlab-lab 自证探针——CI 上 SQLite 种子失败曾被误归因为漏检，本分支防重演）
      if (/\[SKIP\] VulnLab 靶场不可/.test(out)) {
        return { facts: { 外部裁判5: '跳过（php 未就绪）' }, pass: false, skipped: true, reason: 'VulnLab 需要 php -S + pdo_sqlite（PHP_EXE 可指定路径）' };
      }
      if (/\[SKIP\] VulnLab 靶场行为与官方真值不符/.test(out)) {
        return { facts: { 外部裁判5: '跳过（靶场自证探针未过：部署环境问题）' }, pass: false, skipped: true, reason: 'VulnLab 靶场行为不符合其 manifest 最低真值（见 runner 的自诊断输出）——不计通过亦不计失败' };
      }
      const m = /真值漏洞档位：检出 (\d+)\/(\d+)（漏检 (\d+)）/.exec(out);
      const fp = /修复档误报：(\d+)\/1/.exec(out);
      const weak = /证据不足（请求<\d+ 或结论不可信）：(\d+)/.exec(out);
      // 分母防缩水：三档必须各自真跑（请求计数随行打印）——删档后 1/1 也能打印「通过」
      const ranLow = /\[真值档\] low\.php.*请求 \d+/.test(out);
      const ranMedium = /\[真值档\] medium\.php.*请求 \d+/.test(out);
      const ranHigh = /\[修复档\] high\.php.*请求 \d+/.test(out);
      const allTiers = ranLow && ranMedium && ranHigh;
      const pass = /VulnLab 外部裁判通过/.test(out) && allTiers;
      return {
        facts: {
          外部裁判5: pass ? '✅ 通过' : '❌ 未通过',
          真值档位: m ? `${m[1]}/${m[2]}（漏检 ${m[3]}）` : '取不到',
          修复档误报: fp ? `${fp[1]}/1` : '取不到',
          证据不足: weak ? weak[1] : '0',
          档位覆盖: allTiers ? 'low+medium+high（三档真跑）' : '缺失',
        },
        pass,
        reason: pass ? null : !allTiers
          ? '三档未全部实际执行（low/medium/high 必须各自真跑并打印请求计数）'
          : '外部裁判未通过（漏检/修复档误报/证据不足，见 stdout）',
      };
    },
  },
  {
    // [D350 2026-12-01] 外部裁判 6 号：DVGA（Flask + SQLite + GraphQL）。
    // 补的是前五位裁判都没有的注入面：**POST body 里的 GraphQL 查询串内部值位**
    // （`{ pastes(filter: "…") { … } }`）——Query 参数、路径段、表单、header 都不是这个形态。
    // 真值来自官方 core/views.py 的 `text("title = '%s' ..." % filter)` 字符串拼接（非本仓断言）。
    // D121 曾手工验证真值点 1/1、安全点 0 误报，但一直留在 reference-labs：
    // 只有一次性 stdout、无回归判据。本批把它接进 acceptance，判定抽到可单测的
    // e2e/lib/dvgaVerdict.mjs（SKIP 三态 / 文本判据 / 端点防缩水 / 证据下限四道防自欺）。
    id: 'dvga',
    title: '外部裁判 6 号（DVGA：GraphQL 查询串内联注入须检出 + 同 resolver 无拼接档零误报）',
    needs: [],
    optional: true, // 需外部靶场在跑（非本仓依赖）→ 未就绪 SKIP 并写明原因
    run: () => run('node', ['e2e/dvga-lab/run.mjs']),
    assert: judgeDvga,
  },
  {
    // [D118 2026-10-20] 「数据泄露实证」验收：报告里最有说服力的一块，必须是真数据。
    // 此前 DVWA low 上 `--dbs` 拿到的是 **payload 残片**（响应回显 payload ⇒ 标记匹配命中
    // payload 自身），修复（提取前 stripEchoedPayload）后拿到真库名。本套件把这条钉在
    // 真靶场上：真库名 ≥1、无 payload 残片、且必须真发过请求。
    id: 'extract-proof',
    title: '数据泄露实证（提取到的必须是真库名，不得是 payload 残片）',
    needs: [],
    optional: true,
    run: () => run('node', ['e2e/extract-proof/run.mjs']),
    assert: (out) => {
      if (/\[SKIP\] DVWA 不可达/.test(out)) {
        return { facts: { 数据实证: '跳过（DVWA 未就绪）' }, pass: false, skipped: true, reason: 'DVWA 未起（需 PHP 8.3 + MariaDB）' };
      }
      const dbs = /data\.databases = (\[[^\]]*\])/.exec(out);
      const residue = /payload 残片：(\d+)/.exec(out);
      const vulns = /检出漏洞：(\d+) 条/.exec(out);
      const req = /请求 (\d+)/.exec(out);
      const pass = /数据泄露实证成立/.test(out);
      return {
        facts: {
          数据实证: pass ? '✅ 成立' : '❌ 不成立',
          databases: dbs ? dbs[1] : '取不到',
          残片: residue ? residue[1] : '取不到',
          漏洞: vulns ? vulns[1] : '取不到',
          请求: req ? req[1] : '取不到',
        },
        pass,
        reason: pass ? null : '数据泄露实证不成立（未检出漏洞 / 未拿到真库名 / 拿到 payload 残片，见 stdout）',
      };
    },
  },
  {
    id: 'report-contract',
    title: '报告契约（自报字段必须与真实状态一致）',
    needs: ['mysql'],
    run: () => run('node', ['e2e/contract/report-contract.e2e.mjs'], { ...envDb, PENTEST_LAB_PORT: String(PORT_BASE + 1) }),
    assert: (out) => {
      const ok = num(/\[contract\] 校验通过 (\d+)/, out);
      const bad = num(/\[contract\] 不一致 (\d+)/, out);
      return { facts: { 通过: ok, 不一致: bad }, pass: ok != null && ok >= 5 && bad === 0, reason: bad ? `${bad} 项字段与真实状态不符` : null };
    },
  },
  {
    id: 'waf-real',
    title: `CRS 人工挂链 A/B（PL${WAF_GATE_PL} 档基线）`,
    needs: ['mysql'],
    heavy: true,
    run: () => run('node', ['e2e/waf-real/waf-verify.mjs'], { ...envDb, CRS_PL: String(WAF_GATE_PL) }),
    assert: (out) => {
      // [BASELINE-FIX 2026-09-19] 原断言是 `on > off`（"挂链必须有增益"）。用 CRS 官方回归集把执行器
      // 修准之后该断言在两档上都不成立：PL1 下 off=on=8（探针本来就能通过默认部署的 CRS，无需绕过）、
      // PL3 下 off=on=0（全规则档全拦）。所以旧口径那句「tamper off 2 → on 8，绕过生效」是
      // **宽松执行器白给的假收益**（保真度 60.7% 时测的）。现在锁的是"不低于该档基线 + 安全对照零误拦"，
      // 基线按 PL 分别写在 e2e/waf-real/waf-bits-baseline.json（只减不增）。
      const off = num(/\[tamper off\] 技术位合计 (\d+)/, out);
      const on = num(/\[tamper on\] 技术位合计 (\d+)/, out);
      const noFp = /安全对照误拦：无/.test(out);
      const b = WAF_BASELINE.bits?.[String(WAF_GATE_PL)];
      if (!b) return { facts: { 错误: '基线缺该档' }, pass: false, reason: `waf-bits-baseline.json 里没有 PL${WAF_GATE_PL} 的条目` };
      return {
        facts: { off, on, 基线: `off≥${b.realOff} on≥${b.realOn}`, 安全对照误拦: !noFp },
        pass: off != null && on != null && noFp && off >= b.realOff && on >= b.realOn,
        reason: !noFp ? '安全对照存在误拦' : off < b.realOff || on < b.realOn ? `低于 PL${WAF_GATE_PL} 基线（off ${off}/${b.realOff}，on ${on}/${b.realOn}）` : null,
      };
    },
  },
  {
    id: 'waf-auto',
    title: `CRS 自动选链绕过（PL${WAF_GATE_PL} 档基线）`,
    needs: ['mysql'],
    heavy: true,
    run: () => run('node', ['e2e/waf-real/waf-auto-check.mjs'], { ...envDb, CRS_PL: String(WAF_GATE_PL) }),
    assert: (out) => {
      const bits = num(/自动绕过技术位合计 (\d+)/, out);
      const fp = num(/安全误报 (\d+)/, out);
      // [GATE-FIX 2026-09-25] 原来是 `?.auto ?? 0`：该档没记 auto 时 floor 静默变成 0，
      //   于是"缺基线"被当成"下限为零 ⇒ 一定通过"。这正是本文件在 waf-real 那条上明确拒绝的
      //   形状（`基线缺该档` 直接 FAIL），两条判据对同一件事不该一个严一个松。
      //   现在要求逐档逐字段齐全；新增一档没量过就是红，逼着要么补测要么别挂。
      // [D225] 方言分档：waf-auto-check 打印「数据库方言=」行。MySQL 8 有真 GTID_SUBTRACT
      //   报错（auto floor=8）；MariaDB 没有（诚实 7 档，物证见基线 autoMariaDB说明）。
      //   方言行缺失（旧版套件输出）时按 auto（更严）判——缺判据不当通过。
      const b = WAF_BASELINE.bits?.[String(WAF_GATE_PL)];
      if (!b) {
        return { facts: { 错误: '基线缺该档' }, pass: false, reason: `waf-bits-baseline.json 里没有 PL${WAF_GATE_PL} 的条目` };
      }
      const dialect = (out.match(/数据库方言=(mariadb|mysql)/) || [])[1] || null;
      const rawAuto = dialect === 'mariadb' ? (b.autoMariaDB ?? null) : (b.auto ?? null);
      if (rawAuto == null) {
        return { facts: { 错误: '基线缺该档 auto', 方言: dialect ?? '未知' }, pass: false, reason: `waf-bits-baseline.json 的 PL${WAF_GATE_PL} 条目没有${dialect === 'mariadb' ? ' autoMariaDB' : ' auto'} 值 —— 缺基线不当通过，请先补测` };
      }
      const floor = rawAuto;
      return {
        facts: { 技术位: bits, 基线: `≥${floor}${dialect ? `（${dialect}）` : ''}`, 安全误报: fp },
        pass: bits != null && bits >= floor && fp === 0,
        reason: fp ? `安全误报 ${fp}` : bits < floor ? `技术位 ${bits} < PL${WAF_GATE_PL} 基线 ${floor}${dialect ? `（${dialect}）` : ''}` : null,
      };
    },
  },
  {
    // [P1-ADD 2026-09-19] 本仓所有 WAF 数字都出自**自实现 SecRule 执行器**（本机无 Docker/Go，
    // 跑不了真 ModSecurity/Coraza）。执行器不可信 → 那些数字全部作废。此套件用 CRS 官方回归集
    // （805 条带"该拦/不该拦"期望的用例，规则作者写的断言，不是我们自证的循环）验收保真度，
    // 并把分歧按"只减不增"基线点名。它不需要 MySQL，属于任何环境都该跑的一类。
    id: 'crs-fidelity',
    title: 'CRS 执行器保真度（官方回归集）',
    needs: [],
    run: () => run('node', ['e2e/waf-real/crs-equivalence.mjs'], {}),
    assert: (out) => {
      const rate = num(/剔除后逐规则一致率 ([\d.]+)%/, out);
      const unknown = num(/未点名 (\d+) 条/, out);
      const stale = num(/已消失 (\d+) 条/, out);
      const fp = num(/误触该规则 (\d+)（/, out);
      return {
        facts: { 保真度: rate == null ? null : `${rate}%`, 未点名分歧: unknown, 已消失: stale, 误触: fp },
        pass: rate != null && rate >= 90 && unknown === 0,
        reason:
          rate == null ? '取不到保真度行（输出格式变了？）' :
          rate < 90 ? `保真度 ${rate}% < 90%，WAF 数字不可对外引用` :
          unknown ? `出现 ${unknown} 条未点名分歧（看 e2e/waf-real/crs-equivalence.md）` : null,
      };
    },
  },
  {
    // [A2-ENDPOINT 2026-09-23] 定向变异搜索（T2）的端到端验收。
    // 与上面两个 CRS 套件**不重复**：它们答的是「绕过之后检出多少」，本套件答的是
    // 「引擎到底有没有去试那些按被拦词组合出来的链」——没有它，A2 可以接了线却一次都不生效，
    // 而所有套件照样绿（真实成因：静态候选 4 条 > MAX_CHAINS 3 条，生成链永远排在第 5 位）。
    // A/B 双向：开档必须验到生成链、关档必须一条都没有，且两档验证总条数相同（预算纪律）。
    // 自包含（不需要 MySQL/DB）—— 验的是选链层，故任何环境都该跑。
    id: 'waf-bypass-search',
    title: 'WAF 定向变异搜索（A2）端到端',
    needs: [],
    run: () => run('node', ['e2e/waf-real/waf-bypass-search.e2e.mjs'], {}),
    assert: (out) => {
      // 前提不满足（裸探针没被拦 / 靶场没起来）→ 一条断言都没执行，算 SKIP 不是通过
      if (/\[BLOCKED\]/.test(out)) {
        return {
          pass: false,
          skipped: true,
          skipReason: (/\[BLOCKED\] (.+)/.exec(out)?.[1] ?? 'CRS 未生效，未执行断言').trim(),
        };
      }
      const on = num(/生成链验证 A档=(\d+) 条/, out);
      const off = num(/B档=(\d+) 条/, out);
      const nOn = num(/验证总数 on=(\d+)/, out);
      const nOff = num(/off=(\d+)/, out);
      const reason =
        on == null || off == null ? '取不到生成链计数（输出格式变了？）'
          : on < 1 ? `A 档未验证到任何生成链（A2 未生效：静态链占满名额？）`
          : off !== 0 ? `B 档（关闭开关）仍出现 ${off} 条生成链 —— 开关失效`
          : nOn !== nOff ? `开启定向搜索改变了验证条数（${nOn} vs ${nOff}）—— 违反预算纪律`
          : null;
      return {
        facts: { 'A档生成链': on, 'B档生成链': off, 验证条数: `${nOn}/${nOff}` },
        pass: reason === null,
        reason,
      };
    },
  },
  {
    // [A3-2026-09-25] 通道降级编排的端到端验收。
    // 与上面的 CRS 套件**不重复**：CRS 答的是「绕过之后检出多少」，本套件答的是
    // 「真实 HTTP 测出来的拦截画像，能不能正确驱动通道降级」——单测里画像是 mock 的，
    // 证明得了「决策逻辑对」，证明不了「画像对」；画像错了，决策就是对着错误事实推理。
    // 靶场规则是写死的（双拦 / 单拦两个靶场），故「哪些词被拦」有唯一正确答案 = ground truth。
    // 断言含反向对照：只拦 union 不拦 select 时 union **不得**降级（防降级过激）。
    // 自包含（不需要 MySQL/DB，WAF 为自建规则）—— 任何环境都该跑。
    id: 'waf-channel-degrade',
    title: 'WAF 通道降级编排（A3）端到端',
    needs: [],
    run: () => run('node', ['e2e/waf-real/waf-channel-degrade.e2e.mjs'], {}, 60000),
    assert: (out) => {
      if (/\[BLOCKED\]/.test(out)) {
        return {
          pass: false,
          skipped: true,
          skipReason: (/\[BLOCKED\] (.+)/.exec(out)?.[1] ?? '靶场未生效，未执行断言').trim(),
        };
      }
      // 只吃事实数字：画像内容 + 两档决策结果（正则取自脚本自己的输出行）
      const mDual = /双拦=\[([^\]]*)\]/.exec(out);
      const mSingle = /单拦=\[([^\]]*)\]/.exec(out);
      const mRunDual = /决策 双拦 run=\[([^\]]*)\]/.exec(out);
      const mRunSingle = /单拦 run=\[([^\]]*)\]/.exec(out);
      // ⚠️ 「一行事实都没打出来」和「打出来了但值不对」是两类故障，归成一句
      //   「输出格式变了？」会把人支使去改正则（2026-09-25 CI 实测：那次真实原因是
      //   靶场 `listening` 竞态挂死，输出为空，被读成了输出格式问题）。
      const reason =
        !out.includes('[channel-degrade]')
          ? `套件未跑到打结论那行（无 [channel-degrade] 输出）—— 挂死或提前崩溃；` +
            `stdout 尾部：${out.trim() ? `…${out.trim().slice(-200)}` : '（空）'}`
          : !mDual || !mSingle || !mRunDual || !mRunSingle ? '取不到画像/决策行（输出格式变了？）'
          : !/\bunion\b/.test(mDual[1]) || !/\bselect\b/.test(mDual[1]) ? `双拦靶场画像未同时含 union/select：[${mDual[1]}]`
          : /\bselect\b/.test(mSingle[1]) ? `单拦靶场画像误含 select（探针未逐词区分）：[${mSingle[1]}]`
          : !mRunDual[1].includes('error') ? `双拦后 error 通道也被降级了（降级过激）：run=[${mRunDual[1]}]`
          : mRunDual[1].includes('union') ? `union+select 皆被拦却未降级（A3 未生效）：run=[${mRunDual[1]}]`
          : !mRunSingle[1].includes('union') ? `只拦 union 时 union 被降级（OR 组语义失效）：run=[${mRunSingle[1]}]`
          : null;
      return {
        facts: {
          画像双拦: mDual ? mDual[1] : null,
          画像单拦: mSingle ? mSingle[1] : null,
          决策双拦: mRunDual ? mRunDual[1] : null,
          决策单拦: mRunSingle ? mRunSingle[1] : null,
        },
        pass: reason === null,
        reason,
      };
    },
  },
  {
    id: 'redteam',
    title: '红队实战评测（ground-truth 真值对照 + sqlmap 同题）',
    needs: [],          // 自己会拉起 env（缺 PG 时才落回 SKIP），不再要求外部常驻
    optional: true,     // 起不动时算 SKIP（环境常态），不判红
    heavy: true,
    // 顺序：调参口径扫描 → 由 gate-check 直接读文件算准确率
    // 不跑 selftest（它会重写真值表）
    run: () => withRedteamLab(async () => {
      await run('node', ['e2e/redteam-lab/run-scan.mjs', 'r2']);
      return run('node', ['e2e/redteam-lab/gate-check.mjs', 'r2']);
    }),
    assert: (out) => {
      // [D134] 判定收敛到可单测的 classifyRedteamOutput（四种形态）：
      //   · pass —— 全中且零误报（D92 判据：必须全中，阈值容错会吞掉整类注入点的静默假阴性）
      //   · fail —— 漏检 / 误报 / 取不到事实数字（判据失效也要红，不许静默通过）
      //   · skip —— 自起失败且无 round 行（典型：本机没 PG；没测过不该判红，但也不能算通过）
      //   · blocked —— 靶场**起来了但库不可用**（D134 实测形态：root 口令未知 ⇒ 19 点全漏，
      //      若按 fail 记账就是把「环境缺失」写成「检出率 0%」的能力退化）
      const v = classifyRedteamOutput(out);
      if (v.status === 'pass') return { pass: true, facts: v.facts, reason: null };
      if (v.status === 'fail') return { pass: false, facts: v.facts, reason: v.reason };
      return {
        pass: false,
        skipped: true,
        facts: v.facts,
        skipReason: v.reason ?? (v.status === 'blocked' ? '红队靶场库不可用' : '红队靶场未就绪'),
      };
    },
  },
  {
    id: 'file-read',
    title: 'fileRead 真闭环',
    needs: ['secure_file_priv'],
    optional: true,
    // [SELF-HEAL 2026-09-19] 宿主 mysqld 没放行 secure_file_priv 时不再直接 SKIP：
    // 改用仓库自带的隔离 MySQL 沙箱重试一次（沙箱把 secure_file_priv 指到自己的 plugin 目录，
    // 套件会把标记文件放进那个目录）。2026-09-19 实测：两套件在沙箱内均真跑 PASS。
    // 只有"沙箱也起不来"（缺 python / 缺 mysqld 二进制）才落到 SKIP，并写清缺什么。
    run: async () => {
      const r1 = await run('node', ['e2e/fileops/exploit-file-read.e2e.mjs'], { ...envDb, PENTEST_LAB_PORT: String(PORT_BASE + 2) });
      if (!/\[SKIP\]/.test(r1.out)) return r1;
      const r2 = await run('python', ['e2e/run-with-sandbox.py', 'e2e/fileops/exploit-file-read.e2e.mjs'], {}, 600000);
      return { ...r2, out: `${r1.out}\n—— 宿主未放行，改用隔离沙箱重试 ——\n${r2.out}` };
    },
    assert: (out) => {
      // 走过沙箱重试时，判定只看**重试那一段**：否则第一次的 [SKIP] 文案会和最终的 [PASS] 混在
      // 同一行事实里，报出「PASS=true SKIP=true」这种看着就自相矛盾的东西。
      const tail = out.includes('改用隔离沙箱重试') ? out.split('改用隔离沙箱重试 ——').pop() : out;
      const viaSandbox = tail !== out;
      const passed = /\[PASS\] fileRead/.test(tail);
      const skipped = /\[SKIP\]/.test(tail);
      // [SKIP-FIX 2026-09-19] 只跳过、未执行断言时不再报 PASS（见下面 skippedOnly 的处理）。
      const v = {
        facts: { PASS: passed, SKIP: skipped, 方式: viaSandbox ? '隔离沙箱重试' : '宿主实例' },
        pass: passed || skipped,
        reason: skipped ? null : passed ? null : '断言未通过',
      };
      if (skipped && !passed) {
        v.skipped = true;
        v.skipReason = 'secure_file_priv 未放行（MySQL 8 默认 NULL）→ 本套件未执行任何断言';
      }
      return v;
    },
  },
  {
    id: 'file-write',
    title: 'fileWrite 真闭环（文件系统侧断言）',
    needs: ['secure_file_priv'],
    optional: true,
    // 与 fileRead 同一套自愈路径：宿主没放行 → 隔离沙箱重试（实测沙箱内真跑 PASS）。
    run: async () => {
      const r1 = await run('node', ['e2e/fileops/exploit-file-write.e2e.mjs'], { ...envDb, PENTEST_LAB_PORT: String(PORT_BASE + 3) });
      if (!/\[SKIP\]/.test(r1.out)) return r1;
      const r2 = await run('python', ['e2e/run-with-sandbox.py', 'e2e/fileops/exploit-file-write.e2e.mjs'], {}, 600000);
      return { ...r2, out: `${r1.out}\n—— 宿主未放行，改用隔离沙箱重试 ——\n${r2.out}` };
    },
    assert: (out) => {
      const tail = out.includes('改用隔离沙箱重试') ? out.split('改用隔离沙箱重试 ——').pop() : out;
      const viaSandbox = tail !== out;
      const passed = /\[PASS\] fileWrite/.test(tail);
      const skipped = /\[SKIP\]/.test(tail);
      const landed = /文件存在=true/.test(tail);
      // [SKIP-FIX 2026-09-19] 同 fileRead：只跳过就报 SKIP，不再冒充通过。
      const v = {
        facts: { PASS: passed, SKIP: skipped, 文件落盘: landed, 方式: viaSandbox ? '隔离沙箱重试' : '宿主实例' },
        pass: passed || skipped,
        reason: passed ? null : skipped ? null : '文件未落盘或断言失败',
      };
      if (skipped && !passed) {
        v.skipped = true;
        v.skipReason = 'secure_file_priv 未放行（MySQL 8 默认 NULL）→ 本套件未执行任何断言';
      }
      return v;
    },
  },
  {
    // [D228 2026-11-01] AI 报告网关端到端（opt-in）：ReportAI 三角色流水线此前只有 stub 单测，
    // 「本地网关 × 真报告」全链路无验收。本套件用真实 HTTP 网关跑完
    // 探活 → 三角色调用 → 脱敏 → 审阅标记 → 落盘，并核对 ai-report.md 元数据头。
    // 网关/模型未就绪 → [SKIP] + exit 0（未就绪不是失败，但必须写明原因，不得冒充通过）。
    // 断言的是链路事实（实调回声/脱敏/审阅/元数据/落盘），不判报告文风质量。
    id: 'ai-gateway',
    title: 'AI 报告网关端到端（opt-in：本地网关 × 真报告 → 元数据头+脱敏+审阅+落盘全链路）',
    needs: [],
    optional: true, // 需本地 LLM 网关 + 对话模型（非本仓依赖）→ 未就绪 SKIP 并写明原因
    // 0.5B reviewer 在整轮负载后会偶发空响应/超时；保留首次现场并仅整体重试一次，
    // 两次仍执行同一严格断言，不放宽审阅、脱敏或实调判据。
    run: async () => {
      const first = await run('node', ['e2e/ai-gateway-lab/run.mjs']);
      if (first.code === 0 || /\[SKIP\] AI 网关不可用/.test(first.out)) return first;
      const second = await run('node', ['e2e/ai-gateway-lab/run.mjs']);
      return { ...second, out: `${second.out}\n[AI gateway retry] 首次失败现场：\n${first.out}` };
    },
    assert: (out) => {
      if (/\[SKIP\] AI 网关不可用/.test(out)) {
        return { facts: { AI网关: '跳过（网关/模型未就绪）' }, pass: false, skipped: true, reason: '本地 LLM 网关或对话模型未就绪（AI_GATEWAY_URL/AI_GATEWAY_MODEL 可注入）' };
      }
      const reviewed = /审阅角色校验：✅/.test(out);
      const meta = /元数据头：(\d)\/4/.exec(out);
      const mask = /数据脱敏：on/.test(out);
      const disk = /落盘：true \((\d+) bytes/.exec(out);
      const real = /网关实调：true \(([^)]+)\)/.exec(out);
      const ranPipeline = /网关：http/.test(out); // 实际发起过网关探活（防 stub 假通过）
      const pass = ranPipeline && reviewed && !!meta && meta[1] === '4' && mask && !!disk && !!real;
      return {
        facts: {
          AI网关: pass ? '✅ 通过' : '❌ 未通过',
          网关实调: real ? real[1] : '取不到',
          元数据头: meta ? `${meta[1]}/4` : '取不到',
          数据脱敏: mask ? 'on' : '取不到',
          落盘: disk ? `${disk[1]} bytes` : '取不到',
        },
        pass,
        reason: pass ? null : !ranPipeline
          ? '网关探活从未执行（runner 未输出网关行）'
          : !reviewed ? '审阅角色未通过（reviewer 未返回 ✅）'
          : !meta || meta[1] !== '4' ? 'ai-report.md 元数据头不完整'
          : !mask ? '数据脱敏标记缺失（默认必须 on）'
          : !real ? '网关实调回声缺失（model 链不匹配，可能被 stub）'
          : 'AI 网关链路断言失败（见 stdout）',
      };
    },
  },
];

// ── 执行 ────────────────────────────────────────────────────────────────────
const results = [];
console.log('═══ 全方位验收门禁（事实断言模式：不采信套件自报 PASS）═══\n');
console.log(
  `前置：MySQL ${pre.mysql ? `✅ ${pre.mysqlVersion} @${MYSQL.host}:${MYSQL.port}` : `❌ ${pre.mysqlReason}`}` +
    `　secure_file_priv=${JSON.stringify(pre.secureFilePriv)}` +
    (pre.mysqlSchemaNote ? `　${pre.mysqlSchemaNote}` : '') +
    '\n'
);

const selected = ONLY ? SUITES.filter((s) => ONLY.has(s.id)) : SUITES;
if (ONLY && !selected.length) {
  console.error(`--only 未匹配任何套件。可用 id：${SUITES.map((s) => s.id).join(', ')}`);
  process.exit(2);
}

// [FIX 2026-12-27] 跑套件前先抢一段连续空闲端口（见文件头 allocatePortBlock 注释）
{
  const block = await allocatePortBlock(4);
  if (block) {
    PORT_BASE = block;
    console.log(`端口段：${PORT_BASE}–${PORT_BASE + 3}（启动时实测空闲）`);
  } else {
    console.log(`端口段：${PORT_BASE}–${PORT_BASE + 3}（未探测到空闲块，回退 pid 取模）`);
  }
}

for (const s of selected) {
  const missing = (s.needs || []).filter((n) => !pre[n]);
  if (missing.length) {
    // [P0-FIX 2026-09-18] 原因必须按**实际缺失的依赖**生成。
    // 旧实现只在缺 mysql 时用真实原因，其余一律兜底成「secure_file_priv 未放行」——
    // 于是「红队靶场没起」会被报成「MySQL 8 默认 NULL」，排障方向直接被带偏
    // （本次全量验收实测：10 PASS / 0 FAIL，唯一的 SKIP 就被贴错原因）。
    const MISSING_REASONS = {
      mysql: () => pre.mysqlReason,
      secure_file_priv: () => 'secure_file_priv 未放行（MySQL 8 默认 NULL）',
      redteamLab: () => `红队评测靶场未常驻（127.0.0.1:${REDTEAM_PORT}）——先执行 npm run lab:redteam`,
      pg: () => pre.pgReason,
    };
    const why = missing
      .map((n) => (MISSING_REASONS[n] ? MISSING_REASONS[n]() : `缺少依赖：${n}`))
      .join('；');
    // [P0-FIX 2026-09-12] SKIP 必须分两类，否则会出现**假绿**：
    //   ① optional 套件（fileRead/fileWrite）因 secure_file_priv=NULL 跳过 —— 环境常态，不影响结论；
    //   ② 必需依赖缺失（MySQL 没起）导致 8 个套件全跳 —— 此时若仍退出码 0，CI 会**绿灯放过**
    //      一个什么都没验的流水线。故必需依赖缺失一律判 BLOCKED 并计入失败。
    if (s.optional) {
      results.push({ ...s, status: 'SKIP', facts: { 原因: why } });
      console.log(`⏭  SKIP  ${s.title}\n        原因：${why}`);
    } else {
      results.push({ ...s, status: 'BLOCKED', facts: { 缺失依赖: why }, reason: `必需依赖缺失：${why}` });
      console.log(`⛔ BLOCKED  ${s.title}\n        必需依赖缺失：${why}`);
    }
    continue;
  }
  if (s.heavy && SKIP_HEAVY) {
    results.push({ ...s, status: 'SKIP', facts: { 原因: '--skip-heavy' } });
    console.log(`⏭  SKIP  ${s.title}（--skip-heavy）`);
    continue;
  }
  process.stdout.write(`▶  运行  ${s.title} ... `);
  const r = await s.run();
  // 文本断言与子进程退出码必须同时成立；非零退出不能被“数字看起来通过”覆盖。
  // 显式 SKIP 仍优先，由 classifySuite 保留第三态。
  const verdict = s.assert(r.out);
  // [SKIP-FIX 2026-09-19] 第三态：断言根本没执行就是 SKIP，不是 PASS。
  // 原实现 `pass: passed || skipped` 让 fileRead / fileWrite 在 secure_file_priv=NULL 时以
  // 「✅ PASS　PASS=false　SKIP=true」进报告并计入顶部「11 PASS」——一行断言都没跑却算通过，
  // 与本仓 e2e/run-all.mjs 自己那句「跳过的不算通过」相互矛盾。
  // optional 的原意保留：SKIP 不进 failed、不改退出码（环境常态不该让门禁红），
  // 但必须数在 SKIP 名下（本机现状：9 PASS / 2 SKIP，而不是 11 PASS / 0 SKIP）。
  const skippedOnly = verdict.skipped === true;
  // [DECISION-2026-09-22] 「沙箱起不来」的判定抽到 e2e/lib/suiteVerdict.mjs（可单测）。
  // 旧实现只匹配「栈顶在 mysql_sandbox.py 的 traceback」一种形态 —— 实测（见该模块单测）
  // 漏掉了另外两种，且它们恰是 CI 容器最常见的：
  //   ② 启动器自身 import 失败（缺模块 / python 版本不对）
  //   ③ 连 python 都没起来（无 traceback，只剩 [sandbox-run] 前缀 + 非零退出）
  // 漏检的后果是把「验证装置没起来」误判成 FAIL —— 正是 §G「把环境问题归给被测代码」的重演。
  // 口径（回答 TODO §Y 的待决策项）：**既不是 SKIP 也不是 FAIL，是 BLOCKED**。
  //   · 不该 SKIP：SKIP 不进 failed，等于让这项能力的覆盖静默归零 ——
  //     而「静默地没在做事」是本项目最贵的一类错（见 facts 假绿 / 空转门禁）。
  //   · 不该 FAIL：一条断言都没执行，记 FAIL 会把下一个人引去查产品代码。
  //   · BLOCKED 与 FAIL 一样进 failed、一样让门禁非零退出，区别只在标签 —— 不是放水。
  const cls = classifySuite(verdict, r.out, r.code);
  const status = cls.status;
  const reason = cls.reason;
  results.push({
    ...s,
    status,
    facts: skippedOnly ? { 原因: verdict.skipReason || '环境不满足，未执行断言' } : verdict.facts,
    reason: status === 'PASS' ? null : reason,
    code: r.code,
    out: r.out,
  });
  if (skippedOnly) {
    console.log(`SKIP  原因：${verdict.skipReason || '环境不满足，未执行断言'}`);
    continue;
  }
  // [DIAG-FIX 2026-09-19] 失败时必须把该套件的原始输出留在盘上。
  // 此前 assert() 只回传「事实数字」，报告里就只剩一行 `服务端单测 fail=1` —— 到底是哪一条用例
  // 失败，得自己再手跑一遍才知道；而实测恰恰是这么丢的：acceptance 里 1883 pass / 1 fail，
  // 单独连跑 4 次全绿，失败现场已经没了。**门禁留不下现场，就等于把偶发缺陷变成了不可查。**
  // [ENV-BLOCK] 现场保留范围从 FAIL 扩到 FAIL+BLOCKED：上面那次定性靠的就是这份 dump，
  // 少了它就只能看到一个查不出原因的红灯。
  const dumpPath = resolve(HERE, 'results', `last-failure-${s.id}.log`);
  if (status === 'FAIL' || status === 'BLOCKED') {
    try {
      mkdirSync(resolve(HERE, 'results'), { recursive: true });
      // [现场卫生 2026-09-20] dump 必须带时间戳：否则三天前那次失败的现场会被下一个人当成
      // "刚刚又红了一次"的证据。本轮就差点这么被骗——file-write 的现场是 20:04 那次全量
      // 跑留下的，之后 `--only=file-write` 连跑 3 次全绿，但文件一直躺在那儿没变。
      writeFileSync(
        dumpPath,
        `$ ${s.title}\n状态：${status}\n失败于 ${new Date().toISOString()}\n退出码：${r.code}\n\n${r.out}`,
        'utf8'
      );
      console.log(`${status}  → ${reason}\n        现场已存 ${relative(ROOT, dumpPath)}`);
      continue;
    } catch { /* 落盘失败不阻断门禁 */ }
  }
  // [现场卫生 2026-09-20] 本套件这次过了，就把它的旧现场删掉。
  // 留着比没有更坏：一份"看起来是最新"的失败日志会误导排查方向（而它对应的那次运行早已作废）。
  if (status === 'PASS') {
    try { if (existsSync(dumpPath)) rmSync(dumpPath); } catch { /* 删不掉不影响门禁 */ }
  }
  console.log(`${status}  ${verdict.pass ? '' : `→ ${reason}`}`);
}

// ── 报告 ────────────────────────────────────────────────────────────────────
// BLOCKED 与 FAIL 必须分开计数：两者都让门禁不通过（都对），但**语义完全不同** ——
// FAIL = 断言没通过（被测代码有问题）；BLOCKED = 必需依赖缺失、套件根本没能执行。
// 此前终端汇总把两者合并成 "N FAIL"，与它上方刚打印的 `⛔ BLOCKED` 标签自相矛盾，
// 也与文档里写的 "6 BLOCKED" 不一致 —— 读的人会误以为有 6 项真的失败了。
// 报告文件里本来就带了 "(含 BLOCKED)" 限定词，终端那行漏了，现统一为分列。
const blocked = results.filter((r) => r.status === 'BLOCKED');
const realFailed = results.filter((r) => r.status === 'FAIL');
const failed = [...realFailed, ...blocked]; // 供退出码使用：两类都算不通过
const skipped = results.filter((r) => r.status === 'SKIP');
const passed = results.filter((r) => r.status === 'PASS');

const tally = () =>
  `${passed.length} PASS / ${blocked.length} BLOCKED / ${realFailed.length} FAIL / ${skipped.length} SKIP`;

const badge = { PASS: '✅ PASS', SKIP: '⏭ SKIP', BLOCKED: '⛔ BLOCKED', FAIL: '❌ FAIL' };
const row = (r) =>
  `| ${badge[r.status]} | ${r.title} | ` +
  `${Object.entries(r.facts || {}).map(([k, v]) => `${k}=${v}`).join('　')} |`;

// 套件范围：判据是「几个套件真跑出了断言 / 一共注册几个」，**不是文件名**（文件名可以被改）。
// 起因是实测到的一次假绿：`--only=file-write` 定向跑验收时，报告被写进
// `acceptance-report.md`（全量报告的位置），内容只有一行「✅ PASS fileWrite 真闭环」
// 加汇总「1 PASS / 0 FAIL」—— 看着全绿，实际 12 个套件只跑了 1 个。
// 与 TODO §Q 同源：**结论看着正常，语义完全不同**。
const trulyRan = results.filter((r) => r.status === 'PASS' || r.status === 'FAIL').length;
const isFullRun = !ONLY && !SKIP_HEAVY;
const scopeNotes = [
  ONLY ? `定向 --only=${[...ONLY].join(',')}` : '',
  SKIP_HEAVY ? '--skip-heavy' : '',
].filter(Boolean);
const scopeLine =
  `> 套件范围：**${trulyRan}/${SUITES.length} 跑出断言**` +
  (scopeNotes.length ? `（${scopeNotes.join('、')}）` : '') +
  (trulyRan === SUITES.length && isFullRun
    ? '　｜　判定：**全量**'
    : '　｜　⚠️ **判定：不完整 —— 不得当作该代码版本的整体验收结论**');
// 版本凭证：dirty 时报告**不对应任何提交**，必须让人一眼看到，否则它入库后会被读成
// 「某版代码的验收结论」。注意 dirty 是「跑之前」采集的，不含本次运行写出的产物。
const versionLine = git.dirty.length
  ? `> 代码版本：\`${git.head}\`　⚠️ **工作区 dirty**（跑验收前有 ${git.dirty.length} 个未提交改动：` +
    `${git.dirty.slice(0, 3).join('、')}${git.dirty.length > 3 ? ' 等' : ''}）—— **本报告不对应任何提交**`
  : `> 代码版本：\`${git.head}\`（工作区 clean）`;

const md = [
  isFullRun ? '# 全方位验收门禁报告' : '# 全方位验收门禁报告（⛔ 非全量运行）',
  '',
  `> 生成：${new Date().toISOString()}　｜　执行器：\`node e2e/acceptance.mjs\`　｜　Node ${process.version}`,
  versionLine,
  scopeLine,
  `> 前置：MySQL ${pre.mysql ? `${pre.mysqlVersion} @${MYSQL.host}:${MYSQL.port}` : `不可用（${pre.mysqlReason}）`}；secure_file_priv=${JSON.stringify(pre.secureFilePriv)}${pre.mysqlSchemaNote ? `；${pre.mysqlSchemaNote}` : ''}`,
  '',
  '> **判定纪律**：不采信各套件自报的 PASS 字样，只解析可独立核对的事实数字并据此断言。',
  '',
  '| 结果 | 套件 | 事实 |',
  '|---|---|---|',
  ...results.map(row),
  '',
  `**汇总：${passed.length} PASS / ${failed.length} FAIL(含 BLOCKED) / ${skipped.length} SKIP**`,
  failed.length ? '\n## 失败详情\n' + failed.map((f) => `- **${f.title}**：${f.reason || '断言未通过'}`).join('\n') : '',
  skipped.length ? '\n## 跳过原因\n' + skipped.map((f) => `- **${f.title}**：${Object.values(f.facts || {})[0]}`).join('\n') : '',
  '',
].join('\n');

// 只有**真全量**运行才写这份入库证据文件。定向 / 跳过 heavy 的写到 .partial.md ——
// 否则一次 `--only` 就会把库里那份全量结论覆盖掉（实测发生过，见上）。
mkdirSync(resolve(HERE, 'results'), { recursive: true });
const reportPath = resolve(HERE, 'results', isFullRun ? 'acceptance-report.md' : 'acceptance-report.partial.md');
writeFileSync(reportPath, md);

console.log('\n═══ 汇总 ═══');
for (const r of results) {
  console.log(
    `${r.status.padEnd(5)} ${r.title}　${Object.entries(r.facts || {}).map(([k, v]) => `${k}=${v}`).join(' ')}`
  );
}
// [WIRE-FIX 2026-09-19] 用 tally()。上一批提交（381afdb）写好了 tally() 却没接上调用点，
// 于是终端仍输出合并版「N FAIL」—— 与它自己上方刚打的 ⛔ BLOCKED 标签依旧矛盾，
// 也就是那条"BLOCKED 与 FAIL 分列"的修复实际没生效。e2e/acceptance.mjs 当时在 eslint 的 ignores
// 里（该目录级 ignore 已于 2026-09-19 撤掉），所以 `tally is assigned but never used` 这条 error 谁也没看见。
console.log(`\n${tally()}`);
console.log(`套件范围：${trulyRan}/${SUITES.length} 跑出断言${isFullRun ? '' : '（**非全量**，未覆盖全量报告）'}`);
// 「必须真跑到」清单：SKIP / BLOCKED / FAIL / 缺席都算未兑现 —— optional 套件不能被读成"跳过即通过"
const expectViolations = evaluateExpect(EXPECT, results, SUITES);
if (expectViolations.length) {
  console.log(`\n⛔ --expect 未兑现（${expectViolations.length} 项，本门禁判红）：`);
  for (const v of expectViolations) console.log(`   · ${v}`);
} else if (EXPECT.length) {
  console.log(`\n✅ --expect 全部兑现：${EXPECT.join('、')}`);
}
console.log(`报告：${relative(ROOT, reportPath)}`);
process.exit(failed.length || expectViolations.length ? 1 : 0);
