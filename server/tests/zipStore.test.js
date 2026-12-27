// ============================================================================
// zipStore.test.js —— 最小 ZIP 写入器的格式正确性
//
// 没有引第三方解压库：测试自己按 ZIP 规范读「本地头 + store 数据」，逐条核对
// 文件名 / 内容 / CRC32。这样既验证了产物结构，又不会让测试和实现共用同一套
// 解析代码（共用会让同一个错误互相掩盖）。
// ============================================================================
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createZip, crc32 } from '../src/services/zipStore.js';

/** 读取 store 模式 ZIP 的条目（本地头顺序扫描）。 */
function readStoreZip(buf) {
  const out = new Map();
  let off = 0;
  while (off + 30 <= buf.length && buf.readUInt32LE(off) === 0x04034b50) {
    assert.equal(buf.readUInt16LE(off + 8), 0, '本写入器只产出 store（method=0）');
    assert.equal(buf.readUInt16LE(off + 6) & 0x0800, 0x0800, '文件名必须是 UTF-8 标志');
    const crc = buf.readUInt32LE(off + 14);
    const size = buf.readUInt32LE(off + 18);
    const nameLen = buf.readUInt16LE(off + 26);
    const extraLen = buf.readUInt16LE(off + 28);
    const name = buf.subarray(off + 30, off + 30 + nameLen).toString('utf8');
    const start = off + 30 + nameLen + extraLen;
    const data = buf.subarray(start, start + size);
    assert.equal(crc32(data), crc, `${name} 的 CRC 与头不一致`);
    out.set(name, data);
    off = start + size;
  }
  assert.equal(buf.readUInt32LE(buf.length - 22), 0x06054b50, '缺 EOCD');
  return out;
}

test('生成可解析的 ZIP：中文名、目录层级、内容与 CRC 全对', () => {
  const zip = createZip([
    { name: 'pkg/report.html', data: '<html>漏洞报告</html>' },
    { name: 'pkg/manifest.json', data: '{"ok":true}' },
  ], { mtime: new Date('2026-12-27T10:00:00Z') });
  const entries = readStoreZip(zip);
  assert.equal(entries.size, 2);
  assert.equal(entries.get('pkg/report.html').toString('utf8'), '<html>漏洞报告</html>');
  assert.equal(entries.get('pkg/manifest.json').toString('utf8'), '{"ok":true}');
});

test('固定 mtime 时产物可复现（缓存/对比不会因下载时间抖动）', () => {
  const entries = [{ name: 'a.txt', data: 'x' }];
  const t = new Date('2026-01-02T03:04:06Z');
  assert.deepEqual(createZip(entries, { mtime: t }), createZip(entries, { mtime: t }));
});

test('拒绝路径逃逸与绝对路径（条目名来自调用方拼装，必须在写入前拦住）', () => {
  for (const name of ['../evil.txt', 'pkg/../../evil.txt', '/etc/passwd', 'C:/win.ini', 'pkg//a.txt']) {
    assert.throws(() => createZip([{ name, data: 'x' }]), /条目名非法/, name);
  }
});

test('空条目列表直接拒绝（避免产出 0 字节、解压器打不开的伪 ZIP）', () => {
  assert.throws(() => createZip([]), /至少需要一个条目/);
});