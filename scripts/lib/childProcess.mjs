import { existsSync } from 'node:fs';
import { dirname, join } from 'node:path';

/**
 * 把逻辑命令解析成可直接 spawn 的可执行文件与参数。
 *
 * Windows 上不能把 process.execPath 交给 shell：Node 常装在 C:\Program Files\...，
 * cmd.exe 会把未加引号的路径拆成 C:\Program。Node 24 直接 spawn npm.cmd 又可能
 * 返回 EINVAL，因此优先用当前 Node 执行 npm-cli.js，全程不经过 shell。
 *
 * @param {string} command 逻辑命令（node / npm / 其他可执行文件）
 * @param {string[]} args 原始参数
 * @returns {{bin:string, args:string[], shell:boolean}}
 */
export function resolveChildProcess(command, args = []) {
  if (command === 'node') {
    return { bin: process.execPath, args, shell: false };
  }
  if (command === 'npm' && process.platform === 'win32') {
    const candidates = [
      process.env.npm_execpath,
      join(dirname(process.execPath), 'node_modules', 'npm', 'bin', 'npm-cli.js'),
    ].filter(Boolean);
    const npmCli = candidates.find((p) => /npm-cli\.js$/i.test(p) && existsSync(p));
    if (npmCli) {
      return { bin: process.execPath, args: [npmCli, ...args], shell: false };
    }
    // 便携 Node 可能不带 npm；保留系统 npm.cmd 作为最后回退。
    return { bin: 'npm.cmd', args, shell: true };
  }
  return { bin: command, args, shell: false };
}
