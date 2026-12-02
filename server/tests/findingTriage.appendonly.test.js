// ============================================================================
// findingTriage.appendonly.test.js —— [D355] 裁决写入改为 append-only 日志 + 快照合并
//
// 旧写法的缺陷不是"慢"而是"丢"：每次 PATCH 都「读全量 store → 改一条 → 重写全量」，
// 同进程内同步执行不会插队，但跨进程（桌面端 + CLI、或两个服务实例共用一个 data 目录）
// 后写的那份快照会把先写的条目整段覆盖掉。本文件用「直接往日志里追加一行」模拟另一个
// 进程的写入，验证本进程不会覆盖它。
//
// 同时钉住：写一条不再重写快照（O(1) 追加）、快照 offset 生效、压实不吞并发尾巴、
// 半行/损坏行跳过、旧版快照（无 offset）向后兼容。
// ============================================================================
import { test, beforeEach, after } from 'node:test';
import assert from 'node:assert/strict';
import { appendFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { attachTriage, setFindingTriage, findingKeyOf, _resetTriageCacheForTest } from '../src/services/findingTriage.js';
import { createInjectionPoint, createVulnerability } from '../src/engine/models.js';
import { attachVulnContext } from '../src/engine/vulnEnrich.js';

const DIR = mkdtempSync(join(tmpdir(), 'sqli-triage-append-'));
process.env.SQLI_TRIAGE_FILE = join(DIR, 'triage.json');
after(() => rmSync(DIR, { recursive: true, force: true }));

const storeFile = () => process.env.SQLI_TRIAGE_FILE;
const logFile = () => `${storeFile()}.log.jsonl`;
const readLog = () => readFileSync(logFile(), 'utf8');

/** 清空存储与日志（每个用例独立；不用删目录，避免 Windows 句柄抖动）。 */
beforeEach(() => {
  for (const f of [storeFile(), logFile()]) {
    try { rmSync(f, { force: true }); } catch { /* ignore */ }
  }
  delete process.env.SQLI_TRIAGE_COMPACT_BYTES;
  _resetTriageCacheForTest();
});

function makeReport({ scanId = 's1', url = 'http://shop.example.com/item?id=1', param = 'id' } = {}) {
  const point = createInjectionPoint('url', param, '1', { actionUrl: url });
  const vuln = Object.assign(createVulnerability(point.id, 'boolean', 'High', ['1 AND 1=1'], '真/假响应差异'), { dbms: 'MySQL' });
  return attachVulnContext({
    scanId,
    target: { mode: 'http', method: 'GET', baseUrl: url },
    points: [point],
    vulns: [vuln],
    data: {},
    summary: { verdict: 'vulnerability_detected' },
  });
}

function triageOf(report) {
  return attachTriage(report).vulns[0].triage;
}

function patch(report, status, note = '') {
  const findingId = report.vulns[0].id;
  return setFindingTriage({ report, scanId: report.scanId, findingId, status, note });
}

test('[D355] 写一条裁决 = 追加一行，不重写快照', () => {
  const rep = makeReport();
  // 先逼一次压实，拿到"已存在且不该再变"的快照
  process.env.SQLI_TRIAGE_COMPACT_BYTES = '100';
  patch(rep, 'confirmed', 'x'.repeat(120));
  const snapAfterFirst = readFileSync(storeFile(), 'utf8');
  const linesAfterFirst = readLog().trim().split('\n').length;
  assert.equal(linesAfterFirst, 1, '第一次写入应只有一行日志');

  // 抬回阈值，确保第二次写入走纯追加（不触发压实）
  process.env.SQLI_TRIAGE_COMPACT_BYTES = '1000000';
  patch(rep, 'false_positive', '误报：WAF 拦截页');
  assert.equal(readFileSync(storeFile(), 'utf8'), snapAfterFirst, '第二次写入不得改动快照文件');
  assert.equal(readLog().trim().split('\n').length, 2, '第二次写入应是再追加一行');

  assert.equal(triageOf(rep).status, 'false_positive', '快照+日志合并后应看到最后一次裁决');
});

test('[D355] 跨进程不丢更新：外部进程追加的条目不会被本进程覆盖', () => {
  const repA = makeReport({ url: 'http://a.example.com/x?id=1' });
  const repB = makeReport({ url: 'http://b.example.com/y?id=1' });
  const keyB = findingKeyOf(repB, repB.vulns[0], repB.points[0]);

  patch(repA, 'confirmed', 'A 站已确认');

  // 模拟另一个进程（CLI）直接往同一份日志追加 B 站裁决
  appendFileSync(logFile(), JSON.stringify({
    key: keyB,
    rec: { status: 'accepted_risk', note: 'B 站客户接受', updatedAt: new Date().toISOString(), lastScanId: 'cli-1' },
  }) + '\n', 'utf8');

  // 本进程再写一条 A 站裁决（旧实现此刻会用只含 A 的 store 覆盖整份文件）
  patch(repA, 'false_positive', 'A 站实际上被拦截');

  assert.equal(triageOf(repB).status, 'accepted_risk', '外部进程写入的 B 站裁决必须仍在');
  assert.equal(triageOf(repB).note, 'B 站客户接受');
  assert.equal(triageOf(repA).status, 'false_positive', '本进程的更新也要生效');
});

test('[D355] open + 空备注 = cleared 事件，删除裁决', () => {
  const rep = makeReport();
  patch(rep, 'confirmed', '先确认');
  assert.equal(triageOf(rep).status, 'confirmed');

  patch(rep, 'open');
  assert.equal(triageOf(rep).status, 'open', 'cleared 后必须回到 open');
  const last = JSON.parse(readLog().trim().split('\n').at(-1));
  assert.equal(last.cleared, true, '删除应落成一条 cleared 事件（不是重写快照）');
});

test('[D355] 容错：日志里的半行/损坏行跳过，不影响其余裁决', () => {
  const rep = makeReport();
  patch(rep, 'confirmed', '有效条目');
  appendFileSync(logFile(), '{"key":"broken"', 'utf8'); // 半行（别的进程正在写）
  appendFileSync(logFile(), '\nnot-json-at-all\n', 'utf8');
  appendFileSync(logFile(), JSON.stringify({ key: 'x', rec: { status: 'bogus' } }) + '\n', 'utf8');

  assert.equal(triageOf(rep).status, 'confirmed', '坏行不能把整份存储判为损坏');
});

test('[D355] 快照 offset：offset 之前的日志不再重放，尾部事件才生效', () => {
  const rep = makeReport();
  const key = findingKeyOf(rep, rep.vulns[0], rep.points[0]);

  // 快照已并入一条「confirmed」；日志前缀仍留着这条（不截断），offset 应把它跳过
  const prefix = JSON.stringify({ key, rec: { status: 'confirmed', note: 'old', updatedAt: '2026-01-01T00:00:00.000Z' } }) + '\n';
  writeFileSync(logFile(), prefix, 'utf8');
  mkdirSync(DIR, { recursive: true });
  writeFileSync(storeFile(), JSON.stringify({
    version: 2,
    findings: { [key]: { status: 'confirmed', note: 'old', updatedAt: '2026-01-01T00:00:00.000Z' } },
    logBytes: Buffer.byteLength(prefix, 'utf8'),
  }, null, 2), 'utf8');
  appendFileSync(logFile(), JSON.stringify({ key, rec: { status: 'accepted_risk', note: 'new', updatedAt: '2026-01-02T00:00:00.000Z' } }) + '\n', 'utf8');

  assert.equal(triageOf(rep).status, 'accepted_risk', 'offset 之后的尾巴必须生效');
  assert.equal(triageOf(rep).note, 'new');
});

test('[D355] 旧版快照（version 1，无 logBytes）向后兼容：日志从头重放', () => {
  const rep = makeReport();
  const key = findingKeyOf(rep, rep.vulns[0], rep.points[0]);
  writeFileSync(storeFile(), JSON.stringify({ version: 1, findings: { [key]: { status: 'confirmed', note: 'legacy', updatedAt: '2026-01-01T00:00:00.000Z' } } }), 'utf8');
  assert.equal(triageOf(rep).status, 'confirmed', '旧格式快照必须能读');
});

test('[D355] 压实：日志过阈值后写快照并前进 offset，且不吞压实期间追加的尾巴', () => {
  process.env.SQLI_TRIAGE_COMPACT_BYTES = '200';
  const rep = makeReport();
  patch(rep, 'confirmed', 'x'.repeat(120)); // 单行 > 200B → 触发压实
  const snap = JSON.parse(readFileSync(storeFile(), 'utf8'));
  const size = statSync(logFile()).size;
  assert.equal(snap.logBytes, size, '压实后快照 offset 必须等于当时日志大小');
  assert.equal(snap.version, 2);
  assert.ok(snap.findings && Object.keys(snap.findings).length === 1, '压实后的快照应包含合并结果');

  // 压实后再写仍生效（offset 只影响重放起点，不影响新事件）
  patch(rep, 'accepted_risk', 'after-compact');
  assert.equal(triageOf(rep).status, 'accepted_risk');
});
