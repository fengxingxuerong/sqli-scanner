import { existsSync, mkdirSync, readdirSync, renameSync, rmSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';

/**
 * 为靶场准备空的产物目录。
 *
 * 不用 rmSync(recursive:true)：在本机 WorkBuddy 宿主下，删除超过 50 个文件会被
 * node-safe-delete-shim 判为 SAFE_DELETE_BULK_CONFIRM_REQUIRED 并抛错，导致靶场
 * 「没跑断言就红」。改名归档不删除任何文件，既拿到空目录，又保留上一轮现场可排障。
 * 改名失败时保留旧目录（旧产物可能混入），也不触发批量删除守卫。
 */
// [2026-12-24] 同毫秒内多次 reset 会撞名（Linux rename 到已存在目录会失败，旧目录留在原地，
// 归档数少一份）：加进程内自增序号，顺带保证同毫秒归档的字典序 = 创建顺序。
let archiveSeq = 0;

export function resetOutputDir(dir) {
  if (existsSync(dir)) {
    archiveSeq += 1;
    const suffix = `${process.pid}-${Date.now()}-${String(archiveSeq).padStart(4, '0')}`;
    const archive = join(dirname(dir), `${basename(dir)}.prev-${suffix}`);
    try {
      renameSync(dir, archive);
    } catch {
      // 保留旧目录：宁可旧产物混入，也不要在宿主守卫下整轮失败。
    }
  }
  mkdirSync(dir, { recursive: true });
}

/**
 * 清理 resetOutputDir 产生的旧目录归档（`<name>.prev-*`）。
 *
 * 为什么单独提供而不是改 resetOutputDir 的默认行为：靶场需要「保留上一轮现场」；
 * 构建交付物则相反 —— 旧版本备份留着会堆积成用户看到的「旧版本没删干净」。
 * 清理失败不抛错（调用方构建已成功，不能因为旧备份被占用而把整轮判失败），
 * 未删掉的目录留在原地，下次构建再试。
 *
 * @param {string} dir 原产物目录（如 dist-npm）
 * @param {{keep?: number}} [opts] 保留最近 N 份归档，默认 0 = 全清
 * @returns {string[]} 实际删掉的归档目录名
 */
export function pruneOutputArchives(dir, { keep = 0 } = {}) {
  const parent = dirname(dir);
  const prefix = `${basename(dir)}.prev-`;
  if (!existsSync(parent)) return [];
  const archives = readdirSync(parent)
    .filter((name) => name.startsWith(prefix))
    .sort();
  const cut = keep > 0 ? Math.max(0, archives.length - keep) : archives.length;
  const removed = [];
  for (const name of archives.slice(0, cut)) {
    try {
      rmSync(join(parent, name), { recursive: true, force: true, maxRetries: 2, retryDelay: 100 });
      removed.push(name);
    } catch {
      // 被占用/权限不足：保底跳过，不阻断已经成功的构建。
    }
  }
  return removed;
}
