// ============================================================================
// server/tests/scanLedger.count.test.js —— [D413] 台账全量有效登记条数 countScans()
//
// 为什么需要它：GET /api/scans 的 total 改为「全量去重条数」（旧实现 = 本页返回行数）。
// listScans 走 D231 尾部块读，不能为了一个总数每请求全量解析索引；countScans 用
// 「路径 + size + mtimeMs」缓存，只在索引变动后重新计数。本文件钉住四条契约：
//   ① 缺失索引 / 空文件 ⇒ 0（不抛）；
//   ② 坏行 / falsy 行不计入，重复 scanId 去重 —— 与 ledgerSummary().entries 同口径；
//   ③ 索引追加后缓存失效，计数跟上（不返回陈旧值）；
//   ④ 切换台账目录后各算各的（缓存键含路径，不串目录）。
// ============================================================================
import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, appendFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { countScans, ledgerSummary } from '../src/services/scanLedger.js';

const TMP = mkdtempSync(join(tmpdir(), 'sqli-count-test-'));
const PREV = process.env.SQLI_LEDGER_DIR;
after(() => {
  if (PREV === undefined) delete process.env.SQLI_LEDGER_DIR;
  else process.env.SQLI_LEDGER_DIR = PREV;
  try { rmSync(TMP, { recursive: true, force: true }); } catch { /* ignore */ }
});

let seq = 0;
function freshDir() {
  seq += 1;
  const dir = join(TMP, `l${seq}`);
  mkdirSync(dir, { recursive: true });
  process.env.SQLI_LEDGER_DIR = dir;
  return dir;
}

const line = (id) => JSON.stringify({ scanId: id, target: `http://t/${id}` });

test('① 缺失索引 / 空索引 ⇒ 0（不抛）', () => {
  freshDir();
  assert.equal(countScans(), 0);
  writeFileSync(join(process.env.SQLI_LEDGER_DIR, 'index.jsonl'), '', 'utf8');
  assert.equal(countScans(), 0);
});

test('② 坏行 / falsy 行不计入；重复 scanId 去重（与 ledgerSummary().entries 同口径）', () => {
  freshDir();
  writeFileSync(
    join(process.env.SQLI_LEDGER_DIR, 'index.jsonl'),
    [line('a'), '{bad', 'null', '0', 'false', '', line('b'), line('a'), line('c')].join('\n'),
    'utf8'
  );
  assert.equal(countScans(), 3);
  assert.equal(countScans(), ledgerSummary().entries);
});

test('③ 追加新登记后缓存失效，计数跟上（同目录、文件变大）', () => {
  const dir = freshDir();
  writeFileSync(join(dir, 'index.jsonl'), `${line('s1')}\n${line('s2')}\n`, 'utf8');
  assert.equal(countScans(), 2);
  appendFileSync(join(dir, 'index.jsonl'), `${line('s3')}\n`, 'utf8');
  assert.equal(countScans(), 3);
  assert.equal(countScans(), ledgerSummary().entries);
});

test('④ 切换台账目录各算各的（缓存键含路径，不串目录）', () => {
  const d1 = freshDir();
  writeFileSync(join(d1, 'index.jsonl'), `${line('x1')}\n${line('x2')}\n`, 'utf8');
  assert.equal(countScans(), 2);
  const d2 = freshDir();
  writeFileSync(join(d2, 'index.jsonl'), `${line('y1')}\n`, 'utf8');
  assert.equal(countScans(), 1);
  process.env.SQLI_LEDGER_DIR = d1;
  assert.equal(countScans(), 2);
});