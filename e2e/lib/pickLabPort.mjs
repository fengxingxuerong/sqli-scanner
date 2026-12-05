// e2e/lib/pickLabPort.mjs —— 靶场端口避让（2026-12-05）
//
// 背景：本机 8899 被 Doubao 的 python 常驻占用、8281 被 Marvis 占用，
// oob-real-lab / csrf-lab 一开跑就 EADDRINUSE；「先杀残留进程」在这种
// 外部 GUI 常驻进程上不可行，也不该为了靶场去动用户桌面应用。
// 口径：优先用调用方给的固定端口（保留可复现命令），被占则退到临时端口；
// 临时端口由内核分配，调用方必须把选出的端口用于**所有**相关配置
// （监听端 + 回连地址），不能只改监听端。
import { createServer } from 'node:net';

function probe(port, host) {
  return new Promise((resolve) => {
    const s = createServer();
    s.once('error', () => resolve(false));
    s.listen(port, host, () => s.close(() => resolve(true)));
  });
}

function ephemeral(host) {
  return new Promise((resolve, reject) => {
    const s = createServer();
    s.once('error', reject);
    s.listen(0, host, () => {
      const { port } = s.address();
      s.close(() => resolve(port));
    });
  });
}

/**
 * 选出可监听的端口：preferred 空闲则原样返回；被占/非法则返回内核分配的空闲端口。
 * @param {number|string} preferred 首选端口（通常来自 env 或历史默认值）
 * @param {string} [host] 默认 127.0.0.1
 * @returns {Promise<number>}
 */
export async function pickLabPort(preferred, host = '127.0.0.1') {
  const n = Number(preferred);
  if (Number.isInteger(n) && n >= 1 && n <= 65535 && await probe(n, host)) return n;
  return ephemeral(host);
}
