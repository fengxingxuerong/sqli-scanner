// ============================================================================
// zipStore.js —— 最小 ZIP 打包器（store 模式，不压缩）
//
// 为什么自己写：报告包只有 5~6 个文本文件（HTML/JSON/Markdown/CSV/SARIF），
// 体积在百 KB 级，压缩收益远小于再引一个 zip 依赖（打包体积、锁文件、供应链面）。
// ZIP 的 store 模式只需要「本地头 + 中央目录 + EOCD + CRC32」，标准库无覆盖，
// 但实现不到 100 行，且能用 PowerShell Expand-Archive / Python zipfile 交叉验证。
//
// 约定：
//   - 文件名统一 UTF-8（general purpose bit 11），中文文件名在各解压器都能正确显示；
//   - 拒绝绝对路径、`..` 段和反斜杠逃逸，避免调用方把外部输入拼进包内路径；
//   - 时间戳可注入，测试用固定值做确定性断言。
// ============================================================================

import { AppError, ErrorCode } from '../core/errors.js';

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i += 1) {
    let c = i;
    for (let k = 0; k < 8; k += 1) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[i] = c >>> 0;
  }
  return table;
})();

/**
 * 计算 CRC32（ZIP 用的 IEEE 802.3 多项式）。
 * @param {Buffer} buf 输入字节
 * @returns {number} 无符号 32 位校验值
 */
export function crc32(buf) {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) crc = CRC_TABLE[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8);
  return (crc ^ 0xffffffff) >>> 0;
}

/**
 * 规范化并校验 ZIP 条目名。
 * @param {string} name 原始条目名
 * @returns {string} 正斜杠分隔的安全相对路径
 */
function normalizeName(name) {
  const raw = String(name || '').replace(/\\/g, '/');
  if (!raw || raw.startsWith('/') || /^[A-Za-z]:/.test(raw)) throw new AppError(ErrorCode.INVALID_PARAM, `ZIP 条目名非法：${name}`);
  const parts = raw.split('/');
  if (parts.some((p) => p === '' || p === '.' || p === '..')) throw new AppError(ErrorCode.INVALID_PARAM, `ZIP 条目名非法：${name}`);
  return raw;
}

/**
 * DOS 日期/时间（ZIP 头只有这两项，秒精度为 2s）。
 * @param {Date} [date] 文件时间（缺省当前时间）
 * @returns {{time: number, date: number}} ZIP 头用的 16 位时间/日期
 */
function dosDateTime(date) {
  const d = date instanceof Date && !Number.isNaN(date.getTime()) ? date : new Date();
  const year = Math.max(1980, d.getFullYear());
  const time = (d.getHours() << 11) | (d.getMinutes() << 5) | Math.floor(d.getSeconds() / 2);
  const day = ((year - 1980) << 9) | ((d.getMonth() + 1) << 5) | d.getDate();
  return { time, date: day };
}

/**
 * 写 16 位小端整数。
 * @param {number} n 数值
 * @returns {Buffer} 2 字节
 */
function u16(n) {
  const b = Buffer.alloc(2);
  b.writeUInt16LE(n >>> 0, 0);
  return b;
}

/**
 * 写 32 位小端整数。
 * @param {number} n 数值
 * @returns {Buffer} 4 字节
 */
function u32(n) {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(n >>> 0, 0);
  return b;
}

/**
 * 生成 ZIP（store 模式）。
 * @param {{name: string, data: string|Buffer}[]} entries 条目列表（按给定顺序写入）
 * @param {{mtime?: Date}} [opts] mtime 固定后产物可复现
 * @returns {Buffer} ZIP 字节
 */
export function createZip(entries, opts = {}) {
  if (!Array.isArray(entries) || entries.length === 0) throw new AppError(ErrorCode.INVALID_PARAM, 'ZIP 至少需要一个条目');
  if (entries.length > 0xffff) throw new AppError(ErrorCode.INVALID_PARAM, 'ZIP 条目过多（store 模式上限 65535）');
  const { time, date } = dosDateTime(opts.mtime);
  const locals = [];
  const centrals = [];
  let offset = 0;

  for (const entry of entries) {
    const name = normalizeName(entry?.name);
    const data = Buffer.isBuffer(entry.data) ? entry.data : Buffer.from(String(entry.data ?? ''), 'utf8');
    if (data.length > 0xffffffff) throw new AppError(ErrorCode.INVALID_PARAM, `ZIP 条目过大：${name}`);
    const nameBuf = Buffer.from(name, 'utf8');
    const crc = crc32(data);

    const local = Buffer.concat([
      u32(0x04034b50), u16(20), u16(0x0800), u16(0), u16(time), u16(date),
      u32(crc), u32(data.length), u32(data.length), u16(nameBuf.length), u16(0), nameBuf,
    ]);
    locals.push(local, data);

    centrals.push(Buffer.concat([
      u32(0x02014b50), u16(20), u16(20), u16(0x0800), u16(0), u16(time), u16(date),
      u32(crc), u32(data.length), u32(data.length), u16(nameBuf.length), u16(0), u16(0),
      u16(0), u16(0), u32(0), u32(offset), nameBuf,
    ]));
    offset += local.length + data.length;
  }

  const central = Buffer.concat(centrals);
  const end = Buffer.concat([
    u32(0x06054b50), u16(0), u16(0), u16(entries.length), u16(entries.length),
    u32(central.length), u32(offset), u16(0),
  ]);
  return Buffer.concat([...locals, central, end]);
}