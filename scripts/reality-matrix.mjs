#!/usr/bin/env node
// ============================================================================
// reality-matrix.mjs —— [D430] 真实环境（DBMS）验证矩阵
//
// 为什么要它：单测/模拟靶场全绿只证明「在自己造的世界里对」；评审最常问的是
// 「真 MySQL / 真 SQLite / 真 SQL Server / 真 Oracle 跑过没有、结果在哪」。
// 仓库里已有各真机套件，但入口分散、缺项时各脚本口径不一。本脚本把「当前这台
// 机器上哪些真库套件可跑、哪些因环境缺项跳过、结果如何」收敛成一张可重复的表：
//   · 可跑的 → 真跑（不 mock、不放水；失败 exit 1）
//   · 端口/服务不在的 → 明确 SKIP + 原因 + 如何补（不算通过、不污染失败）
//   · 退出码：有 FAIL = 1；全 PASS/SKIP = 0；--selftest 纯函数自证
//
// 用法：
//   node scripts/reality-matrix.mjs
//   node scripts/reality-matrix.mjs --json .box-agent-scratch/reality-matrix.json
//   node scripts/reality-matrix.mjs --selftest
// ============================================================================
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import net from 'node:net';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const NODE = process.execPath;

/** 各真库套件定义：port 探针只在提供时启用；不提供端口 = 始终可跑（如内置 SQLite）。 */
const SUITES = [
  {
    id: 'sqlite',
    label: 'SQLite（sql.js 真引擎 · 专有靶场 11 靶点）',
    file: join('e2e', 'dedicated-lab', 'verify.mjs'),
    args: [],
  },
  {
    id: 'mysql-mariadb',
    label: 'MySQL / MariaDB（真库全链路）',
    file: join('e2e', 'real-mysql-lab', 'verify.mjs'),
    args: [],
    port: Number(process.env.MYSQL_PORT) || 3306,
    hint: '先运行 node scripts/labs.mjs --up=mariadb（或自备 MySQL 并把 MYSQL_HOST/MYSQL_PORT/MYSQL_USER/MYSQL_PASSWORD 指过去）',
  },
  {
    id: 'postgresql',
    label: 'PostgreSQL（真库 OOB 回连 A/B）',
    file: join('e2e', 'oob-real-lab', 'verify.mjs'),
    args: [],
    port: Number(process.env.PGPORT) || 5432,
    hint: '需要本机 PostgreSQL 超管（PGHOST/PGPORT/PGUSER/PGPASSWORD）',
  },
  {
    id: 'mssql',
    label: 'SQL Server（真库全链路）',
    file: join('e2e', 'mssql-lab', 'e2e.mjs'),
    args: [],
    port: Number(process.env.MSSQL_TCP_PORT) || 65039,
    hint: '需要本机 SQL Server 2022 Express（或改 MSSQL_TCP_PORT 指向已有实例）',
  },
  {
    id: 'oracle',
    label: 'Oracle（真库全链路）',
    file: join('e2e', 'oracle-lab', 'e2e.mjs'),
    args: [],
    port: 1521,
    hint: '需要本机 Oracle 26ai Free（1521/FREEPDB1）',
  },
];

/** TCP 探活：只判断端口是否接受连接，不发送应用层数据。 */
function probePort(port, host = '127.0.0.1', timeoutMs = 800) {
  return new Promise((resolve) => {
    if (!port) return resolve(false);
    const sock = net.connect({ host, port });
    const done = (ok) => {
      sock.removeAllListeners();
      sock.destroy();
      resolve(ok);
    };
    sock.setTimeout(timeoutMs, () => done(false));
    sock.once('connect', () => done(true));
    sock.once('error', () => done(false));
  });
}

/**
 * 把子进程结果归为 PASS / FAIL / SKIP（纯函数，--selftest 覆盖）。
 * 沿用仓库口径：exit 0 且输出 [SKIP] 记 SKIP；exit 0 记 PASS；非 0 记 FAIL。
 * @param {{status:number|null, output:string}} r
 */
function classifyRun(r) {
  const output = String(r?.output || '');
  if (r?.status === 0) {
    return /\bSKIP\b/i.test(output) ? 'SKIP' : 'PASS';
  }
  return 'FAIL';
}

/** 汇总状态计数（纯函数）。 */
function summarizeRows(rows) {
  const count = (s) => rows.filter((r) => r.status === s).length;
  return {
    total: rows.length,
    passed: count('PASS'),
    skipped: count('SKIP'),
    failed: count('FAIL'),
  };
}

/** 本机 PostgreSQL 便携沙箱（e2e/run-with-pg.py 的默认路径，可被 PG_BIN 覆盖）。 */
function pgRunnerBin() {
  return process.env.PG_BIN || 'D:/pg-smoke/bin/bin/postgres.exe';
}

/**
 * 决定某个套件怎么跑：端口没开时，PostgreSQL 若有本机沙箱则走 run-with-pg.py
 * （起库→跑靶场→停库同一进程，避免后台进程被宿主回收）；其余端口不通直接 SKIP。
 * @returns {Promise<{skip?: string, cmd?: string, args?: string[]}>}
 */
async function resolveRunner(suite, { portOpen, hasPgBin, python }) {
  const direct = { cmd: NODE, args: [join(ROOT, suite.file), ...suite.args] };
  if (!suite.port || portOpen) return direct;
  if (suite.id === 'postgresql' && hasPgBin) {
    return { cmd: python || 'python', args: [join('e2e', 'run-with-pg.py'), join('e2e', 'oob-real-lab', 'verify.mjs')] };
  }
  return { skip: `127.0.0.1:${suite.port} 未监听；${suite.hint}` };
}

function selftest() {
  const bad = [];
  const assert = (cond, msg) => { if (!cond) bad.push(msg); };
  assert(classifyRun({ status: 0, output: 'all ok' }) === 'PASS', 'exit 0 无 SKIP 应 PASS');
  assert(classifyRun({ status: 0, output: '[SKIP] 环境缺项' }) === 'SKIP', 'exit 0 带 [SKIP] 应 SKIP');
  assert(classifyRun({ status: 1, output: 'boom' }) === 'FAIL', '非 0 应 FAIL');
  assert(classifyRun({ status: null, output: '' }) === 'FAIL', 'null 状态应 FAIL');
  const sum = summarizeRows([
    { status: 'PASS' }, { status: 'SKIP' }, { status: 'FAIL' }, { status: 'PASS' },
  ]);
  assert(sum.total === 4 && sum.passed === 2 && sum.skipped === 1 && sum.failed === 1, '汇总计数错误');
  assert(SUITES.every((s) => s.id && s.label && s.file), '套件定义缺字段');
  const pg = SUITES.find((s) => s.id === 'postgresql');
  assert(Boolean(pg), '缺 postgresql 套件');
  if (bad.length) {
    console.error('[reality-matrix] ✗ 自证失败：' + bad.join('；'));
    process.exit(1);
  }
  Promise.all([
    resolveRunner(pg, { portOpen: true, hasPgBin: false, python: 'python' }),
    resolveRunner(pg, { portOpen: false, hasPgBin: true, python: 'python' }),
    resolveRunner(pg, { portOpen: false, hasPgBin: false, python: 'python' }),
    resolveRunner(SUITES.find((s) => s.id === 'mysql-mariadb'), { portOpen: false, hasPgBin: true, python: 'python' }),
  ]).then(([direct, viaPg, skipped, mysqlSkip]) => {
    assert(direct.cmd === NODE, 'PG 端口开时应直跑');
    assert(viaPg.cmd === 'python' && String(viaPg.args[0]).replace(/\\/g, '/').endsWith('run-with-pg.py'), 'PG 端口关但沙箱在时应走 run-with-pg.py');
    assert(Boolean(skipped.skip), 'PG 既无端口又无沙箱应 SKIP');
    assert(Boolean(mysqlSkip.skip), 'MySQL 端口关应 SKIP');
    if (bad.length) {
      console.error('[reality-matrix] ✗ 自证失败：' + bad.join('；'));
      process.exit(1);
    }
    console.log(`[reality-matrix] ✓ 自证通过：PASS/SKIP/FAIL 分类、汇总与 PG 沙箱分流正确（${SUITES.length} 个真库套件定义齐全）`);
  });
}

if (process.argv.includes('--selftest')) {
  selftest();
} else {
  await main();
}

async function main() {
  const jsonIdx = process.argv.indexOf('--json');
  const jsonPath = jsonIdx >= 0 ? process.argv[jsonIdx + 1] : '';
  const rows = [];
  for (const suite of SUITES) {
    const portOpen = suite.port ? await probePort(suite.port) : true;
    const runner = await resolveRunner(suite, {
      portOpen,
      hasPgBin: existsSync(pgRunnerBin()),
      python: process.env.PYTHON || 'python',
    });
    if (runner.skip) {
      rows.push({ id: suite.id, label: suite.label, status: 'SKIP', reason: runner.skip });
      console.log(`[SKIP] ${suite.id.padEnd(14)} ${suite.label} —— ${runner.skip}`);
      continue;
    }
    console.log(`[RUN ] ${suite.id.padEnd(14)} ${suite.label}`);
    const t0 = Date.now();
    const child = spawnSync(runner.cmd, runner.args, {
      cwd: ROOT,
      encoding: 'utf8',
      env: { ...process.env },
      timeout: 300000,
      maxBuffer: 32 * 1024 * 1024,
    });
    const output = `${child.stdout || ''}\n${child.stderr || ''}`;
    const tail = output.trim().split(/\r?\n/).slice(-8).join('\n');
    if (tail) console.log(tail);
    const status = classifyRun({ status: child.status, output });
    const reason = status === 'SKIP'
      ? '靶场自检报告依赖缺项（[SKIP]）'
      : status === 'FAIL' ? `退出码 ${child.status}${child.error ? ` / ${child.error.message}` : ''}` : '';
    rows.push({ id: suite.id, label: suite.label, status, elapsedMs: Date.now() - t0, reason });
    console.log(`[${status}] ${suite.id.padEnd(14)} 耗时 ${Date.now() - t0}ms${reason ? ' —— ' + reason : ''}`);
  }

  const summary = summarizeRows(rows);
  console.log('\n=== 真实环境矩阵汇总 ===');
  for (const r of rows) console.log(`${r.status.padEnd(4)}  ${r.id.padEnd(14)}  ${r.label}${r.reason ? ' —— ' + r.reason : ''}`);
  console.log(`合计 ${summary.total}：PASS ${summary.passed} / SKIP ${summary.skipped} / FAIL ${summary.failed}`);
  if (jsonPath) {
    const abs = resolve(ROOT, jsonPath);
    mkdirSync(dirname(abs), { recursive: true });
    writeFileSync(abs, JSON.stringify({ at: new Date().toISOString(), summary, rows }, null, 2) + '\n');
    console.log(`[reality-matrix] 结果 JSON：${abs}`);
  }
  process.exit(summary.failed ? 1 : 0);
}