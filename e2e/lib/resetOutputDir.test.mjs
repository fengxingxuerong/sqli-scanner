import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { resetOutputDir } from './resetOutputDir.mjs';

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
