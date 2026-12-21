// ============================================================================
// d430.engineeringBaseline.test.js —— D430 工程基线判据
// 覆盖：发版旧产物自动清理、便携旧版本匹配、多参数规模扫描基线、真实环境矩阵自证。
// ============================================================================
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { pruneOutputArchives, resetOutputDir } from '../../e2e/lib/resetOutputDir.mjs';
import { stalePortableArtifacts } from '../../scripts/lib/portable.mjs';
import { judgeScale } from '../../e2e/perf/scanScaleBaseline.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');

test('D430 发版清理：pruneOutputArchives 清掉旧备份且保留 keep 指定的较新归档', () => {
  const root = mkdtempSync(join(tmpdir(), 'd430-prune-'));
  const dir = join(root, 'dist-npm');
  try {
    resetOutputDir(dir);
    writeFileSync(join(dir, 'a.txt'), '1');
    resetOutputDir(dir);
    writeFileSync(join(dir, 'b.txt'), '2');
    const archives = readdirSync(root).filter((n) => n.startsWith('dist-npm.prev-')).sort();
    assert.equal(archives.length, 1);
    writeFileSync(join(root, 'unrelated.txt'), 'keep');
    const removed = pruneOutputArchives(dir);
    assert.deepEqual(removed, archives);
    assert.equal(existsSync(join(root, archives[0])), false);
    assert.equal(existsSync(join(root, 'unrelated.txt')), true);
  } finally {
    for (const n of readdirSync(root)) rmSync(join(root, n), { recursive: true, force: true });
    rmSync(root, { recursive: true, force: true });
  }
});

test('D430 便携清理：同名旧版本目录/zip 被识别，当前版本与其它平台不误伤', () => {
  const names = [
    'sqli-v1.4.7-portable-win32-x64',
    'sqli-v1.4.7-portable-win32-x64.zip',
    'sqli-v1.4.6-portable-win32-x64',
    'sqli-v1.4.6-portable-win32-x64.zip',
    'sqli-v1.4.6-portable-linux-x64',
    'notes.txt',
  ];
  assert.deepEqual(stalePortableArtifacts(names, '1.4.7', 'win32', 'x64'), [
    'sqli-v1.4.6-portable-win32-x64',
    'sqli-v1.4.6-portable-win32-x64.zip',
  ]);
});

test('D430 规模基线：docs/_perf-scale.json 结构完整，观测值可过判据', () => {
  const doc = JSON.parse(readFileSync(join(ROOT, 'docs', '_perf-scale.json'), 'utf8'));
  assert.equal(doc.baseline.params, 8);
  assert.equal(doc.baseline.concurrency, 4);
  assert.ok(doc.baseline.maxRequests > 0);
  assert.equal(doc.baseline.maxVulns, 0);
  const cur = {
    requests: doc.observed.requests,
    medianMs: doc.observed.medianMs,
    vulns: doc.observed.vulns,
    timedOut: false,
  };
  assert.equal(judgeScale(doc, cur).ok, true);
  assert.equal(judgeScale(doc, { ...cur, requests: doc.baseline.maxRequests + 1 }).ok, false);
  assert.equal(judgeScale(doc, { ...cur, vulns: 1 }).ok, false);
  assert.equal(judgeScale(doc, { ...cur, timedOut: true }).ok, false);
});

test('D430 真实环境矩阵：--selftest 通过且 5 个真库套件定义齐全', () => {
  const r = spawnSync(process.execPath, [join(ROOT, 'scripts', 'reality-matrix.mjs'), '--selftest'], {
    cwd: ROOT,
    encoding: 'utf8',
  });
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.match(r.stdout, /5 个真库套件定义齐全/);
});

test('D430 性能门禁：perf-gate 已接入第四条规模扫描探针', () => {
  const src = readFileSync(join(ROOT, 'scripts', 'perf-gate.mjs'), 'utf8');
  assert.match(src, /scan-scale\.probe\.mjs/);
  const r = spawnSync(process.execPath, [join(ROOT, 'scripts', 'perf-gate.mjs'), '--selftest'], {
    cwd: ROOT,
    encoding: 'utf8',
  });
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.match(r.stdout, /四探针齐全/);
});

test('D430 真实环境矩阵 JSON 口径：PASS/SKIP/FAIL 汇总与行状态一致', () => {
  const p = join(ROOT, '.box-agent-scratch', 'reality-matrix.json');
  if (!existsSync(p)) return;
  const doc = JSON.parse(readFileSync(p, 'utf8'));
  const count = (s) => doc.rows.filter((r) => r.status === s).length;
  assert.equal(doc.summary.total, doc.rows.length);
  assert.equal(doc.summary.passed, count('PASS'));
  assert.equal(doc.summary.skipped, count('SKIP'));
  assert.equal(doc.summary.failed, count('FAIL'));
});

test('D430 打包脚本自证：build-npm-package 与 build-portable 均存在 --selftest 入口', () => {
  for (const file of ['build-npm-package.mjs', 'build-portable.mjs']) {
    const r = spawnSync(process.execPath, [join(ROOT, 'scripts', file), '--selftest'], { cwd: ROOT, encoding: 'utf8' });
    assert.equal(r.status, 0, `${file}: ${r.stdout}${r.stderr}`);
  }
});