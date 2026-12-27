// ============================================================================
// oneclick-sqlmap-parity.mjs —— [D429] 一键 sqlmap 报告 vs sqlmap 原始输出对账
//
// 目的：证明 `one-click-scan --engine sqlmap` 落盘的报告不是「另一套解析」，
// 而是与 sqlmap 自己打印的注入点/类型/细分标题一一对应。
//
// 用法：先 `npm run lab:dedicated`（8140），再
//   node e2e/dedicated-lab/oneclick-sqlmap-parity.mjs
// 判据：参数名、位置、技术类型集合、细分标题集合完全一致 → exit 0；任一不一致 → exit 1。
// 该脚本不进 gate（依赖靶场 + sqlmap 运行时），属于真机验收工具。
// ============================================================================
import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '..', '..');
const BASE = process.env.DEDICATED_LAB_BASE || 'http://127.0.0.1:8140';
const TARGET = `${BASE}/product?id=1`;
const OUT = resolve(HERE, 'results');
const REPORT_DIR = resolve(OUT, 'oneclick-sqlmap');
const SQLMAP_TMP = join(tmpdir(), `sqli-oneclick-parity-${process.pid}`);

function run(cmd, args, timeoutMs = 240000) {
  return new Promise((done) => {
    const child = spawn(cmd, args, {
      cwd: ROOT,
      env: { ...process.env, NO_PROXY: '*', PYTHONIOENCODING: 'utf-8', PYTHONUTF8: '1' },
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let out = '';
    let timedOut = false;
    const timer = setTimeout(() => { timedOut = true; try { child.kill('SIGKILL'); } catch { /* noop */ } }, timeoutMs);
    child.stdout.on('data', (d) => { out += d.toString(); });
    child.stderr.on('data', (d) => { out += d.toString(); });
    child.on('error', (e) => { clearTimeout(timer); done({ code: -1, out: String(e), timedOut }); });
    child.on('close', (code) => { clearTimeout(timer); done({ code, out, timedOut }); });
  });
}

/** 原始 sqlmap 输出 → {params, locations, types, titles} */
function parseSqlmapLog(text) {
  const params = new Set();
  const locations = new Set();
  const types = new Set();
  const titles = new Set();
  let current = null;
  for (const line of text.split(/\r?\n/)) {
    const p = line.match(/^Parameter:\s*(.+?)(?:\s*\(([^)]+)\))?\s*$/);
    if (p) { current = p[1].trim(); params.add(current); if (p[2]) locations.add(p[2].toUpperCase()); continue; }
    const t = line.match(/^\s*Type:\s*(.+)$/);
    if (t) { types.add(t[1].trim().toLowerCase()); continue; }
    const ti = line.match(/^\s*Title:\s*(.+)$/);
    if (ti) titles.add(ti[1].trim());
  }
  return { params: [...params], locations: [...locations], types: [...types].sort(), titles: [...titles].sort() };
}

/** 我方 report.json → 同形状 */
function parseOurReport(report) {
  const params = new Set();
  const locations = new Set();
  const types = new Set();
  const titles = new Set();
  for (const v of report.vulns || []) {
    if (v.param) params.add(v.param);
    if (v.location) locations.add(String(v.location).toUpperCase());
    for (const t of String(v.technique || '').split('/').map((s) => s.trim()).filter(Boolean)) types.add(t.toLowerCase());
    for (const t of v.titles || []) titles.add(String(t).trim());
  }
  return { params: [...params], locations: [...locations], types: [...types].sort(), titles: [...titles].sort() };
}

function same(a, b) {
  return JSON.stringify([...a].sort()) === JSON.stringify([...b].sort());
}

/** 选 sqlmap 入口：仓库内置 python + sqlmap.py 优先，否则 PATH 上的 sqlmap */
function sqlmapCmd() {
  const py = join(ROOT, 'server', 'tools', 'python', 'python.exe');
  const script = join(ROOT, 'server', 'tools', 'sqlmap', 'sqlmap.py');
  if (existsSync(py) && existsSync(script)) return { cmd: py, prefix: [script] };
  return { cmd: 'sqlmap', prefix: [] };
}

async function main() {
  mkdirSync(OUT, { recursive: true });
  rmSync(REPORT_DIR, { recursive: true, force: true });
  rmSync(SQLMAP_TMP, { recursive: true, force: true });

  const ours = await run(process.execPath, [
    'scripts/one-click-scan.mjs', '-u', TARGET, '--engine', 'sqlmap',
    '--technique', 'union,error,boolean', '--level', '1', '--risk', '1',
    '--timeout', '180000', '-o', REPORT_DIR, '--quiet',
  ]);
  if (ours.timedOut || ![0, 2].includes(ours.code)) {
    console.error(`[parity] 一键 sqlmap 失败（code=${ours.code}）\n${ours.out.slice(-2000)}`);
    process.exit(1);
  }
  const reportFile = join(REPORT_DIR, 'report.json');
  if (!existsSync(reportFile)) {
    console.error('[parity] 未产出 report.json');
    process.exit(1);
  }
  const report = JSON.parse(readFileSync(reportFile, 'utf8'));

  const { cmd, prefix } = sqlmapCmd();
  const raw = await run(cmd, [
    ...prefix, '-u', TARGET, '--batch', '--technique=BEU', '--level=1', '--risk=1',
    '--flush-session', '--threads=1', '--output-dir', SQLMAP_TMP,
  ]);
  if (raw.timedOut) {
    console.error('[parity] 原始 sqlmap 超时');
    process.exit(1);
  }

  const oursParsed = parseOurReport(report);
  const rawParsed = parseSqlmapLog(raw.out);
  const checks = {
    params: same(oursParsed.params, rawParsed.params),
    locations: same(oursParsed.locations, rawParsed.locations),
    types: same(oursParsed.types, rawParsed.types),
    titles: same(oursParsed.titles, rawParsed.titles),
  };
  const ok = Object.values(checks).every(Boolean);
  const result = {
    generatedAt: new Date().toISOString(),
    target: TARGET,
    ourExitCode: ours.code,
    ourStatus: report.status,
    ourVulns: (report.vulns || []).length,
    our: oursParsed,
    raw: rawParsed,
    checks,
    ok,
  };
  writeFileSync(join(OUT, 'oneclick-sqlmap-parity.json'), JSON.stringify(result, null, 2), 'utf8');
  rmSync(SQLMAP_TMP, { recursive: true, force: true });

  console.log(`[parity] 我方 exit=${ours.code} status=${report.status} vulns=${result.ourVulns}`);
  for (const [k, v] of Object.entries(checks)) console.log(`  ${v ? 'PASS' : 'FAIL'} ${k}: ours=${JSON.stringify(oursParsed[k])} raw=${JSON.stringify(rawParsed[k])}`);
  if (!ok) {
    console.error('[parity] 报告与 sqlmap 原始输出不一致');
    process.exit(1);
  }
  console.log('[parity] 参数/位置/类型/细分标题四项完全一致');
}

main().catch((e) => { console.error('[parity] 异常：', e); process.exit(1); });