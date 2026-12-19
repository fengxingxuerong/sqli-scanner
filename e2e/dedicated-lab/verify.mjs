#!/usr/bin/env node
// ============================================================================
// e2e/dedicated-lab/verify.mjs —— 专属靶场自动验收（真 CLI 进程 × 真 SQLite 靶站）
//
// 判据（逐靶点）：
//   · 注入点：CLI 退出码 0/2、有注入点、结论非 inconclusive、命中参数与预期一致；
//     二阶靶点必须出现 technique=second_order。
//   · 安全对照：CLI 退出码 0、有注入点（证明真测了）、0 条命中、结论非 inconclusive。
//   · 靶站侧裁判：该路径请求计数必须增长（证明请求真的打到靶站，不是本地空转）。
//
// 用法：
//   node e2e/dedicated-lab/verify.mjs            # 全量（11 靶点）
//   node e2e/dedicated-lab/verify.mjs --only query-num,safe-product
//   node e2e/dedicated-lab/verify.mjs --list     # 只列靶点
// ============================================================================
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createLab } from './lab.mjs';
import { TARGETS, COMMON_CLI_ARGS, findTarget } from './targets.mjs';
import { resetOutputDir } from '../lib/resetOutputDir.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..', '..');
const RESULTS = path.join(HERE, 'results');
const CLI = path.join(ROOT, 'server', 'bin', 'cli.js');

const argv = process.argv.slice(2);
if (argv.includes('--list')) {
  for (const t of TARGETS) {
    console.log(`${t.id.padEnd(14)} ${t.method.padEnd(4)} ${(t.path + (t.query ? `?${t.query}` : '')).padEnd(24)} ${t.expect.padEnd(10)} ${t.surface}`);
  }
  process.exit(0);
}

function argValue(flag) {
  const i = argv.indexOf(flag);
  return i >= 0 && argv[i + 1] && !argv[i + 1].startsWith('--') ? argv[i + 1] : null;
}

const onlyRaw = argValue('--only');
const selected = onlyRaw
  ? onlyRaw.split(',').map((s) => s.trim()).filter(Boolean).map((id) => {
      const t = findTarget(id);
      if (!t) {
        console.error(`[verify] 未知靶点 id：${id}（--list 查看全部）`);
        process.exit(1);
      }
      return t;
    })
  : TARGETS;

/** spawn 真 CLI 进程 */
function runCli(args) {
  return new Promise((resolve) => {
    const p = spawn(process.execPath, [CLI, ...args], {
      cwd: ROOT,
      stdio: ['ignore', 'pipe', 'pipe'],
      env: { ...process.env, NO_PROXY: '127.0.0.1,localhost' },
    });
    let stdout = '';
    let stderr = '';
    p.stdout.on('data', (d) => (stdout += d));
    p.stderr.on('data', (d) => (stderr += d));
    p.once('exit', (code) => resolve({ code, stdout, stderr }));
  });
}

function buildArgs(target, baseUrl, outFile) {
  const url = `${baseUrl}${target.path}${target.query ? `?${target.query}` : ''}`;
  const extra = (target.cli || []).map((a) => (a === '__TRIGGER__' ? `${baseUrl}/panel?item=1` : a));
  return ['-u', url, '--out', outFile, ...COMMON_CLI_ARGS, ...extra];
}

/** 校验单个靶点的报告（纯函数，便于排查） */
function judge(target, { code, report, pathHits }) {
  const reasons = [];
  if (pathHits <= 0) reasons.push(`靶站侧请求计数未增长（路径 ${target.path}）`);
  if (!report) {
    reasons.push('未产出可解析的 report.json');
    return { ok: false, reasons };
  }
  const vulns = Array.isArray(report.vulns) ? report.vulns : [];
  const points = Array.isArray(report.points) ? report.points : [];
  const verdict = report.summary?.verdict || '(missing)';
  if (points.length < 1) reasons.push('注入点数为 0（目标没被测到）');
  if (verdict === 'inconclusive' || verdict === '(missing)') reasons.push(`结论不可信：verdict=${verdict}`);

  if (target.expect === 'safe') {
    if (code !== 0) reasons.push(`安全对照退出码应为 0，实得 ${code}`);
    if (vulns.length !== 0) {
      reasons.push(`安全对照出现 ${vulns.length} 条误报：${vulns.map((v) => `${v.technique}:${v.param}`).join(', ')}`);
    }
    return { ok: reasons.length === 0, reasons, vulns, verdict };
  }

  if (code !== 0 && code !== 2) reasons.push(`注入点退出码应为 0/2，实得 ${code}`);
  if (vulns.length < 1) reasons.push('未检出任何漏洞');
  const wantParams = [target.param, ...(target.params || [])].map((s) => String(s).toLowerCase());
  if (vulns.length && !vulns.some((v) => wantParams.includes(String(v.param || '').toLowerCase()))) {
    reasons.push(`命中参数不符：期望 ${wantParams.join('/')}，实得 ${vulns.map((v) => v.param).join(',') || '（空）'}`);
  }
  if (target.expectTechnique && !vulns.some((v) => v.technique === target.expectTechnique)) {
    reasons.push(`未出现预期技术位 ${target.expectTechnique}（实得 ${vulns.map((v) => v.technique).join(',') || '（空）'}）`);
  }
  return { ok: reasons.length === 0, reasons, vulns, verdict };
}

const lab = await createLab();
const port = await lab.listen(0);
const baseUrl = `http://127.0.0.1:${port}`;
resetOutputDir(RESULTS);

console.log(`[verify] 专属靶场自动验收：${selected.length} 个靶点 · ${baseUrl}`);
console.log('[verify] 判据：注入点必中（参数/技术位匹配）· 安全对照 0 误报 · 靶站侧计数增长\n');

const CONCURRENCY = Math.max(1, Math.min(Number(process.env.VERIFY_CONCURRENCY) || 4, selected.length || 1));

/** 跑一个靶点并打印结论（各靶点路径互不重叠，可并发；路径请求计数按路径独立统计） */
async function runTarget(target) {
  const outFile = path.join(RESULTS, `${target.id}.json`);
  const beforeHits = lab.stats.byPath[target.path] || 0;
  const beforeErrors = lab.stats.sqlErrors;
  const t0 = Date.now();
  const { code, stderr } = await runCli(buildArgs(target, baseUrl, outFile));
  const elapsedMs = Date.now() - t0;
  const pathHits = (lab.stats.byPath[target.path] || 0) - beforeHits;
  const sqlErrors = lab.stats.sqlErrors - beforeErrors;

  let report = null;
  if (fs.existsSync(outFile)) {
    try { report = JSON.parse(fs.readFileSync(outFile, 'utf8')); } catch { report = null; }
  }
  const verdict = judge(target, { code, report, pathHits });
  const found = (verdict.vulns || []).map((v) => v.technique);
  const params = [...new Set((verdict.vulns || []).map((v) => v.param))];
  const row = {
    id: target.id,
    name: target.name,
    expect: target.expect,
    ok: verdict.ok,
    code,
    verdict: verdict.verdict,
    found,
    params,
    pathHits,
    sqlErrors,
    elapsedMs,
    reasons: verdict.reasons,
  };

  const mark = verdict.ok ? 'PASS' : 'FAIL';
  const detail = target.expect === 'safe'
    ? `误报=${(verdict.vulns || []).length} 请求=${pathHits}`
    : `检出=[${found.join(',') || '-'}] 参数=[${params.join(',') || '-'}] 请求=${pathHits}`;
  console.log(`[${mark}] ${target.id.padEnd(14)} ${detail} 耗时=${elapsedMs}ms`);
  for (const reason of verdict.reasons) console.log(`       ↳ ${reason}`);
  if (!verdict.ok && stderr) console.log(`       ↳ CLI stderr 尾部：${stderr.trim().split('\n').slice(-3).join(' | ')}`);
  return row;
}

const rowsByIndex = new Array(selected.length);
let cursor = 0;
async function worker() {
  while (cursor < selected.length) {
    const idx = cursor;
    cursor += 1;
    rowsByIndex[idx] = await runTarget(selected[idx]);
  }
}
await Promise.all(Array.from({ length: CONCURRENCY }, () => worker()));
const rows = rowsByIndex.filter(Boolean);

const failed = rows.filter((r) => !r.ok);
const summary = {
  at: new Date().toISOString(),
  baseUrl,
  total: rows.length,
  passed: rows.length - failed.length,
  failed: failed.length,
  rows,
};
fs.writeFileSync(path.join(RESULTS, 'summary.json'), JSON.stringify(summary, null, 2) + '\n', 'utf8');

console.log(`\n[verify] 结果：${summary.passed}/${summary.total} 通过${failed.length ? `，失败：${failed.map((r) => r.id).join(', ')}` : ''}`);
console.log(`[verify] 报告与摘要已写入 ${path.relative(ROOT, RESULTS)}/`);

await lab.close();
process.exit(failed.length ? 1 : 0);
