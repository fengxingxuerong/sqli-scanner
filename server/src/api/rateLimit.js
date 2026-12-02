// ============================================================================
// rateLimit.js —— API 速率限制（固定窗口 · 默认进程内 · 多 Worker 可共享文件 · 零新增依赖）
//
// [D356-4] 多 API/Worker 进程时，进程内 Map 会把同一 token 的配额放大 N 倍；
// `SQLI_MULTI_WORKER=1` 时 `scanStartLimiter` 改用 rateLimitStore 的共享文件计数器
// （文件锁内读-判-写，key 仍是 token 摘要）。默认 0 保持单进程零磁盘开销。
//
// [全方位优化建议 2026-09-30 §1.2] 审计认定「持有 token 即可无限调 /scan/start、
// /exploit/*、/report/ai」是唯一明显的安全缺口。修法与审计建议的差异（有意为之）：
//   ① 不用 express-rate-limit 依赖——服务端依赖清单刻意极简，且本仓已有
//      core/http/tokenBucket.js 同类先例；固定窗口计数器 ~80 行完全可测。
//   ② 限流挂到**具体路由**上而不是整个 router 前面：scanRoutes 同时承载
//      GET /scan/:id/status（UI 每秒轮询）与 /scan/:id/report 读取，整 router 限流
//      会直接打断前端。只限「贵」端点：POST /scan/start（新建扫描）。
//      ⚠️ /exploit/* 与 /report/ai **不在本模块**：两者各有独立且早已在用的限流实现
//      （exploitRoutes.js 令牌桶 EXPLOIT_RATE_PER_SEC、reportAiRoutes.js checkAiRate 每 IP 3 次/分）。
//      本模块曾定义 exploitLimiter/aiReportLimiter 并声称会被挂载，实际从未挂载 ——
//      已于 2026-10-05 删除，理由见文件末尾注释。
//   ③ 鉴权/CSRF 在中间件链上游（index.js），被 401/403/415 拒绝的请求到不了这里，
//      不消耗配额——未持有 token 的攻击者无法用 429 枯竭受害者的合法配额。
//
// 计额 key：token 的 SHA-256 摘要前 16 hex 位（x-api-token / x-scan-token / Bearer）|| req.ip。
// [D-QUOTA 2026-10-12] 旧实现取前 8 位原文有碰撞面（同前缀不同 token 共享配额，spec 5.2.1 规则 5）；
// 改为 SHA-256 摘要：不暴露完整凭据、无前缀碰撞、不同凭据独立计额。
//
// 环境变量：RATE_LIMIT_SCAN_MAX（默认 10 / 分钟；显式设 0 = 关闭，本地压测用）。
//   RATE_LIMIT_EXPLOIT_MAX / RATE_LIMIT_AI_MAX 随 2026-10-05 的死代码清理一并移除，
//   它们此前从未生效（见文件末尾）。exploit 档请改用 EXPLOIT_RATE_PER_SEC。
// ============================================================================

import { createHash } from 'node:crypto';
import { ErrorCode } from '../core/errors.js';
import { logger } from '../core/logger.js';
import { ledgerFile } from '../services/jobStore.js';
import { createFileCounter } from './rateLimitStore.js';

/**
 * 从请求中提取 token 计额键（与 index.js 鉴权中间件的取值顺序一致：x-api-token 优先，
 * x-scan-token 其次，Authorization Bearer 最后）。取前 8 位做键——既隔离不同持有者，
 * 又避免完整凭据落进内存键与日志；无 token 回落 req.ip（本地/无鉴权部署仍有限流语义）。
 * @param {import('express').Request} req
 * @returns {string}
 */
export function tokenKeyOf(req) {
  const token =
    req.headers['x-api-token'] ||
    req.headers['x-scan-token'] ||
    String(req.headers['authorization'] || '').replace(/^Bearer\s+/i, '') ||
    '';
  const t = String(token).trim();
  if (!t) return req.ip || 'anonymous';
  // [D-QUOTA 2026-10-12] SHA-256 摘要前 16 hex（64 位）作键：无前缀碰撞，不暴露完整凭据。
  return 'h:' + createHash('sha256').update(t).digest('hex').slice(0, 16);
}

/**
 * 构造固定窗口限流中间件。
 * @param {object} opts
 * @param {number} opts.windowMs 窗口长度（毫秒）
 * @param {number} opts.max 窗口内允许的最大请求数；<=0 时返回直通中间件（限流关闭）
 * @param {string} opts.name 限流档名（日志与错误文案用，如 'scan-start'）
 * @param {(req: import('express').Request) => string} [opts.keyOf] 计额键（默认 tokenKeyOf）
 * @param {string} [opts.file] 共享窗口文件（多 Worker）；不传则进程内 Map
 * @returns {(req: import('express').Request, res: import('express').Response, next: import('express').NextFunction) => void} Express 中间件（带 `enabled` 标记）
 */
export function createRateLimiter({ windowMs, max, name, keyOf = tokenKeyOf, file }) {
  // 关闭档（max<=0）：直通。测试/本地压测可用环境变量显式关掉。
  if (!Number.isFinite(max) || max <= 0) {
    /** @param {any} _req @param {any} _res @param {Function} next @returns {void} */
    const passthrough = (_req, _res, next) => next();
    passthrough.enabled = false;
    return passthrough;
  }
  /** @type {Map<string, {count:number, windowStart:number}>} */
  const hits = new Map();
  const shared = file ? createFileCounter(file, windowMs) : null;

  /**
   * 进程内计数；共享模式下失败时回落到这里，保证限流不会把扫描启动带崩。
   * @param {string} key
   * @param {number} now
   * @returns {{count:number, windowStart:number}}
   */
  const memoryHit = (key, now) => {
    if (hits.size > 10000) {
      for (const [k, v] of hits) {
        if (v.windowStart + windowMs <= now) hits.delete(k);
      }
    }
    const cur = hits.get(key);
    if (!cur || cur.windowStart + windowMs <= now) {
      const fresh = { count: 1, windowStart: now };
      hits.set(key, fresh);
      return fresh;
    }
    cur.count += 1;
    return cur;
  };

  /** @param {string} key @param {number} now @returns {{count:number, windowStart:number}} */
  const hit = (key, now) => {
    if (!shared) return memoryHit(key, now);
    try {
      return shared.hit(key, now);
    } catch (e) {
      logger.warn(`共享限速窗口不可用，回落进程内计数（${name}）：${e?.message || e}`);
      return memoryHit(key, now);
    }
  };

  /** @param {import('express').Request} req @param {import('express').Response} res @param {import('express').NextFunction} next @returns {void} */
  const middleware = (req, res, next) => {
    // CORS 预检不计额（它不代表业务动作）
    if (req.method === 'OPTIONS') return next();
    const now = Date.now();
    const key = keyOf(req);
    const entry = hit(key, now);
    const resetSec = Math.max(1, Math.ceil((entry.windowStart + windowMs - now) / 1000));
    res.setHeader('RateLimit-Limit', String(max));
    res.setHeader('RateLimit-Reset', String(resetSec));
    if (entry.count > max) {
      res.setHeader('RateLimit-Remaining', '0');
      res.setHeader('Retry-After', String(resetSec));
      logger.warn(`速率限制触发（${name}）：429，ip=${req.ip}，path=${req.originalUrl || req.url}`);
      return res.status(429).json({
        code: ErrorCode.RATE_LIMITED,
        data: null,
        message: `请求过于频繁（${name}：每 ${Math.round(windowMs / 1000)} 秒最多 ${max} 次），请 ${resetSec} 秒后重试`,
      });
    }
    res.setHeader('RateLimit-Remaining', String(max - entry.count));
    return next();
  };
  middleware.enabled = true;
  return middleware;
}

/** @param {string} v 环境变量名 @param {number} dflt 缺省值 @returns {number} 解析后的数值（非法回落缺省） */
const envMax = (v, dflt) => {
  const n = Number(process.env[v]);
  return Number.isFinite(n) ? n : dflt;
};

// —— 三个预配置档（审计 §1.2 的阈值；挂载点见各路由文件内的同名标注）——

/** POST /scan/start：每分钟最多 10 次新扫描（并发槽之外的滥用面） */
export const scanStartLimiter = createRateLimiter({
  windowMs: 60_000,
  max: envMax('RATE_LIMIT_SCAN_MAX', 10),
  name: 'scan-start',
  // [D356-4] 多进程部署显式开 SQLI_MULTI_WORKER=1 才落共享文件；默认单进程零磁盘开销。
  file: process.env.SQLI_MULTI_WORKER === '1' ? ledgerFile('rate-limit.json') : undefined,
});

// [2026-10-05 删除] 原先此处还导出了 exploitLimiter（30/分钟）与 aiReportLimiter（20/小时），
// 注释写着"挂载点见各路由文件内的同名标注"。实测：**两个都从未被挂载**，且对应端点各有独立机制：
//   · POST /exploit/*          → exploitRoutes.js 的令牌桶 exploitRateLimit()，
//                                上限 EXPLOIT_RATE_PER_SEC（默认 5/秒，可调）。
//                                与原先声称的 30/分钟不是一回事：令牌桶允许突发 5 个，
//                                固定窗口 30/分钟均值仅 0.5/秒 —— **实际限流宽松约 10 倍**。
//   · POST /scan/:id/report/ai → reportAiRoutes.js 的 checkAiRate()，
//                                每 IP 每分钟 3 次（AI_RATE_LIMIT/AI_RATE_WINDOW，硬编码常量）。
// 保留这两个"未挂载的限流器"有两个害处：
//   ① RATE_LIMIT_EXPLOIT_MAX / RATE_LIMIT_AI_MAX 两个环境变量被头部文档承诺、却无任何效果 ——
//      e2e/api-range-lab/run.mjs 设 RATE_LIMIT_EXPLOIT_MAX=500 想放开压测限流，实际什么都没放开。
//   ② 读代码的人会以为"限流已由 rateLimit.js 统一管理"，从而忽略真正生效的那两处。
// 这是本仓反复治理的"文档承诺 ≠ 实际接线"同型问题，故连同文档一并更正为如实描述。
// ── 现存的唯一 env：RATE_LIMIT_SCAN_MAX（默认 10/分钟，显式设 0 = 关闭，本地压测用）。
