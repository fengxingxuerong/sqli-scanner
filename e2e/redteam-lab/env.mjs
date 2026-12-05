// ============================================================================
// env.mjs —— 红队评测环境一键拉起（MySQL + 靶场，同一进程内常驻）
//
// 为什么要这个脚本：mysqld 若用「单独的后台命令 + detached」启动，父进程一退出
// 就会被回收（本机实测：连着被杀两次），靶场随后连不上 3306。
// 这里在同一个 node 进程里先后拉起两者并常驻，进程活着 → 两个服务都活着。
//
// 用法：
//   node e2e/redteam-lab/env.mjs            # 前台常驻（Ctrl+C 结束）
//   也可由 CI/Agent 作为后台任务启动
// ============================================================================
import { spawn } from 'node:child_process';
import net from 'node:net';
import { existsSync } from 'node:fs';
import { createRequire } from 'node:module';

const MYSQLD = process.env.MYSQLD_PATH || 'D:/mysql/bin/mysqld.exe';
const MYSQL_CWD = process.env.MYSQL_CWD || 'D:/mysql';
const LAB_PORT = Number(process.env.REDTEAM_LAB_PORT) || 8231;

// PostgreSQL（OOB 带外验证 e2e/oob-real-lab 需要，真实 PG 16.2）
// 与 MySQL 同理：后台 spawn 的进程会随父命令结束被回收，必须在同一常驻进程里拉起。
// 用 postgres.exe 前台运行（不用 pg_ctl start —— 它会 fork 后退出，同样被回收）。
const PG_EXE = process.env.PG_EXE || 'D:/pg-smoke/bin/bin/postgres.exe';
const PG_DATA = process.env.PG_DATA || 'D:/pg-smoke/data';

const waitPort = (port, timeoutMs = 60000) =>
  new Promise((resolve, reject) => {
    const t0 = Date.now();
    const tryOnce = () => {
      const s = net.connect(port, '127.0.0.1');
      s.on('connect', () => { s.end(); resolve(true); });
      s.on('error', () => {
        s.destroy();
        if (Date.now() - t0 > timeoutMs) reject(new Error(`端口 ${port} 等待超时`));
        else setTimeout(tryOnce, 1000);
      });
    };
    tryOnce();
  });

// 1) MySQL：已监听则复用，否则拉起
let mysqld = null;
try {
  await waitPort(3306, 1500);
  console.log('[env] MySQL 已在运行，复用');
} catch {
  // [CI-FIX 2026-09-21] 先做**存在性检查**再 spawn。
  // 原实现：路径不存在时 `spawn` 的 'error' 事件只打一行日志，紧接着仍 `waitPort(3306, 60000)`
  // 硬等 60 秒才抛错。CI（ubuntu-latest）上 MYSQLD 默认值是 `D:/mysql/bin/mysqld.exe`
  // —— Windows 绝对路径，必然不存在 → 白等 60s 后 env.mjs 崩溃 → run-with-env 继续
  // 等 8231 到 90s 超时 → run-all 报 `redteam-lab ❌ 失败(code=1) 90.6s`。
  // 而真实性质是「本环境没有 mysqld 二进制」= 缺依赖，不是靶场或产品有缺陷。
  // 本仓对缺依赖的既定口径是**跳过**（run-all 认 `[SKIP]` + exit 0，见 needsSandbox 上方注释），
  // 故这里如实打印 [SKIP] 并以 0 退出，让跳过理由出现在 CI 日志里而不是一个查不出原因的 90s 红灯。
  if (!existsSync(MYSQLD)) {
    console.log(`[SKIP] 未找到 mysqld 二进制：${MYSQLD}`);
    console.log('[SKIP] 该路径是本地默认值；CI/Linux 请用 MYSQLD_PATH 指定，或让 3306 常驻供复用');
    process.exit(0);
  }
  console.log(`[env] 启动 MySQL：${MYSQLD}`);
  // --skip-grant-tables：本机 MySQL 实例的 root 口令未知，而靶场代码里是空口令连。
  // 加这个参数后免密即可连接，**不去改用户的 root 密码**（最小侵入，仅本次进程生效）。
  // 靶场是本地一次性评测用库，权限系统关闭无影响。
  // ⚠️ 不要加 --skip-grant-tables：它会顺带禁用 TCP（日志里 port: 0、
  // "TCP/IP, --shared-memory, or --named-pipe should be configured"），靶场用的正是 TCP。
  // 口令问题改由 LAB_DB_PASSWORD 解决。
  mysqld = spawn(MYSQLD, ['--console'], { cwd: MYSQL_CWD, stdio: ['ignore', 'ignore', 'ignore'], windowsHide: true });
  mysqld.on('error', (e) => console.error(`[env] mysqld 启动失败：${e.message}`));
  await waitPort(3306, 60000);
  console.log('[env] MySQL 就绪（3306）');
}

// 1.2) PostgreSQL（OOB 靶场依赖）：已监听则复用
let pgProc = null;
try {
  await waitPort(5432, 1500);
  console.log('[env] PostgreSQL 已在运行，复用');
} catch {
  // [CI-FIX 2026-09-21] 同 MySQL：缺二进制就别 spawn + 白等 60 秒（PG_EXE 默认也是 Windows 路径）。
  // PG 在本靶场是**可选**依赖 —— 缺了只影响 OOB 靶点，MySQL 靶场照常，故只降级告警不退出。
  if (!existsSync(PG_EXE)) {
    console.warn(`[env] 未找到 postgres 二进制：${PG_EXE} → 跳过（OOB 相关 e2e 不可用，MySQL 靶场不受影响）`);
  } else {
    console.log(`[env] 启动 PostgreSQL：${PG_EXE}`);
    pgProc = spawn(PG_EXE, ['-D', PG_DATA], { cwd: PG_DATA, stdio: ['ignore', 'ignore', 'ignore'], windowsHide: true });
    pgProc.on('error', (e) => console.error(`[env] postgres 启动失败：${e.message}`));
    try {
      await waitPort(5432, 60000);
      console.log('[env] PostgreSQL 就绪（5432）');
    } catch {
      console.warn('[env] PostgreSQL 未就绪：OOB 相关 e2e 将不可用（MySQL 靶场不受影响）');
    }
  }
}

// 1.5) 探测 root 口令（本机实例未必是空口令；其它 e2e 靶场用的是 root/root）
process.env.LAB_DB_PASSWORD = process.env.LAB_DB_PASSWORD || '';
let dbReady = false;
try {
  // mysql2 装在 server/node_modules：用 createRequire 按 server 包解析（与 lab-app.mjs 同源）
  const req = createRequire(new URL('../../server/package.json', import.meta.url));
  const mysql2 = req('mysql2/promise');
  const candidates = [process.env.LAB_DB_PASSWORD, 'root', ''];
  for (const pw of candidates) {
    try {
      const c = await mysql2.createConnection({ host: '127.0.0.1', port: 3306, user: 'root', password: pw, connectTimeout: 3000 });
      await c.query('SELECT 1');
      await c.end();
      process.env.LAB_DB_PASSWORD = pw;
      dbReady = true;
      console.log(`[env] MySQL 口令探测成功（${pw === '' ? '空口令' : 'root'}）`);
      break;
    } catch { /* 换下一个候选 */ }
  }
} catch (e) {
  console.warn(`[env] 口令探测跳过：${e.message}`);
}

// [D134 2026-10-23] 库不可用必须**显形**，不能带着一个查不了库的靶场往下跑：
// 靶场 19 个端点会全部返回错误页 ⇒ 门禁看到 `vuln=19 hit=0 rate=0%` ⇒
// 把「环境缺失」记成「检出率 0%（=能力退化）」。实测形态：3306 没起时本文件自己
// 拉起一个口令未知的 mysqld，三个候选口令全失败，然后靶场照常"跑完"。
// 判定口径与 D126 一致：环境缺失要么 BLOCKED 要么 SKIP，绝不冒充能力结论。
if (!dbReady) {
  console.log('[BLOCKED] 靶场库不可用：root 口令探测全部失败（候选：LAB_DB_PASSWORD / root / 空口令）');
  console.log('[BLOCKED] 处置：让 3306 常驻一个可连实例并设 LAB_DB_PASSWORD（+ MYSQLD_PATH），或先起库再跑');
  process.exit(3);
}

// 2) 靶场：内联启动（与 mysqld 同进程生命周期）
const { createLabApp } = await import('./lab-app.mjs');
const app = await createLabApp();
const server = app.listen(LAB_PORT, () => {
  console.log(`[env] 靶场就绪 http://127.0.0.1:${LAB_PORT}`);
});

// 3) 优雅退出
const shutdown = () => {
  server.close(() => {
    if (pgProc) try { pgProc.kill(); } catch { /* noop */ }
    if (mysqld) try { mysqld.kill(); } catch { /* noop */ }
    process.exit(0);
  });
  setTimeout(() => process.exit(0), 3000);
};
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
