import { existsSync, mkdirSync, renameSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';

/**
 * 为靶场准备空的产物目录。
 *
 * 不用 rmSync(recursive:true)：在本机 WorkBuddy 宿主下，删除超过 50 个文件会被
 * node-safe-delete-shim 判为 SAFE_DELETE_BULK_CONFIRM_REQUIRED 并抛错，导致靶场
 * 「没跑断言就红」。改名归档不删除任何文件，既拿到空目录，又保留上一轮现场可排障。
 * 改名失败时保留旧目录（旧产物可能混入），也不触发批量删除守卫。
 */
export function resetOutputDir(dir) {
  if (existsSync(dir)) {
    const archive = join(dirname(dir), `${basename(dir)}.prev-${process.pid}-${Date.now()}`);
    try {
      renameSync(dir, archive);
    } catch {
      // 保留旧目录：宁可旧产物混入，也不要在宿主守卫下整轮失败。
    }
  }
  mkdirSync(dir, { recursive: true });
}
