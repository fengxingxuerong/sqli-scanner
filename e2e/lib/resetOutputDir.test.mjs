import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pruneOutputArchives, resetOutputDir } from './resetOutputDir.mjs';

test('resetOutputDir：旧目录改名归档，当前目录变空，旧文件仍可查', () => {
  const root = mkdtempSync(join(tmpdir(), 'reset-output-dir-'));
  const dir = join(root, 'out');
  try {
    resetOutputDir(dir);
    writeFileSync(join(dir, 'a.txt'), 'previous run');
    resetOutputDir(dir);

    assert.deepEqual(readdirSync(dir), [], '当前产物目录必须是空的');
    const archives = readdirSync(root).filter((n) => n.startsWith('out.prev-'));
    assert.equal(archives.length, 1, '上一轮应被归档一份');
    assert.ok(existsSync(join(root, archives[0], 'a.txt')), '归档里应保留旧产物');
  } finally {
    for (const name of readdirSync(root)) {
      rmSync(join(root, name), { recursive: true, force: true });
    }
    rmSync(root, { recursive: true, force: true });
  }
});

test('pruneOutputArchives：只清同名 .prev-* 归档，默认全清，可保留最近 N 份', () => {
  const root = mkdtempSync(join(tmpdir(), 'prune-output-dir-'));
  const dir = join(root, 'out');
  try {
    resetOutputDir(dir);
    writeFileSync(join(dir, 'run1.txt'), '1');
    resetOutputDir(dir);
    writeFileSync(join(dir, 'run2.txt'), '2');
    resetOutputDir(dir);
    writeFileSync(join(root, 'out.keep'), 'unrelated');
    const before = readdirSync(root).filter((n) => n.startsWith('out.prev-')).sort();
    assert.equal(before.length, 2);

    const kept = pruneOutputArchives(dir, { keep: 1 });
    assert.deepEqual(kept, [before[0]], 'keep=1 只应删除较旧的一份');
    assert.ok(existsSync(join(root, before[1])), '较新的归档应保留');
    assert.ok(existsSync(join(root, 'out.keep')), '非同形态文件不得误删');

    const rest = pruneOutputArchives(dir);
    assert.deepEqual(rest, [before[1]], '默认 keep=0 应清掉剩余归档');
    assert.deepEqual(readdirSync(root).filter((n) => n.startsWith('out.prev-')), []);
  } finally {
    for (const name of readdirSync(root)) {
      rmSync(join(root, name), { recursive: true, force: true });
    }
    rmSync(root, { recursive: true, force: true });
  }
});
