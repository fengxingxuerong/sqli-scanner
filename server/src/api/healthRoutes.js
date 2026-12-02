import { Router } from 'express';
import { ENGINE_VERSION, VERSION_SOURCE } from '../core/version.js';
import { isAuthEnabled } from '../core/apiAuthState.js';
import { getEventLoopStats } from '../core/eventLoopWatch.js';
import { defaults } from '../config/defaults.js';
// [P1-1 收口 2026-09-29] 利用能力开关的判据必须**唯一**：本文件曾自己写
// `process.env.EXPLOIT_ENABLED === '1' || === 'true'`，而 `bin/cli.js` 写 `!== '1'`
// —— 于是 `EXPLOIT_ENABLED=true`（.env.example 之外的常见写法）会出现
// 「REST 可用 / CLI 拒绝 / 这里回显 false」三方不一致；而 /health 是给监控看的，
// 它回显的状态与真实能力不符，等于把排障引向错误方向。
import { isExploitEnabled } from '../core/exploitFlag.js';
// [D-SSRF-IPV6-CIDR 2026-10-12] 出站策略态可观测（spec 5.4.1 规则 5）：
// 配置了内网放行 → 暴露"策略放宽"信号，运维一眼看出 SSRF 严格层被打开。
import { getEgressPolicy } from '../core/http/egressGuard.js';
// [D344] 台账概况（只含计数，无路径）：保留策略默认关闭 ⇒ 台账无限累积，
// 监控不看点名就看不见——health 暴露 entries 与 retention 让「台账多大」可观测。
import { ledgerSummary } from '../services/scanLedger.js';
// [D355] 落盘队列水位（失败/丢弃可观测）
import { ledgerQueueHealth } from '../services/ledgerQueue.js';
// [D356-3] 心跳回收器：只暴露开关/阈值/轮询计数，证明"running 不会永久挂着"在跑。
import { jobReaperHealth } from '../services/jobReaper.js';
// [D354] 请求级在飞计数：health 是运维唯一能"当场"看到并发水位的地方（仍只放计数）。
import httpClient from '../core/httpClient.js';
// [D357] MCP 工具 JSON Schema 只读出口：外部客户端不必先跑 stdio 握手就能生成强类型客户端。
import { buildToolDispatch, createToolContext } from '../mcp/tools.js';
// [D357] REST OpenAPI 清单：从真实 Express 路由表生成，随 app 挂载自动更新。
import { buildOpenApiDocument } from './openApi.js';

export const healthRoutes = Router();

/**
 * [D357] GET /mcp/tools —— MCP 工具清单 + inputSchema 的只读 JSON 出口。
 *
 * 为什么放在 REST：MCP stdio 先握手的成本对 CI/代码生成器太高；schema 本身不含目标/凭据，
 * 且工具定义与 stdio `tools/list` 同源（buildToolDispatch.listTools），不会出现两份漂移。
 * 注意：这是“工具契约”不是扫描入口，不接收任何参数、不启动扫描。
 */
healthRoutes.get('/mcp/tools', (_req, res) => {
  const dispatch = buildToolDispatch(createToolContext());
  res.json({
    code: 0,
    data: {
      schemaVersion: '2026-12-02',
      tools: dispatch.listTools(),
    },
    message: 'ok',
  });
});

/**
 * [D357] GET /openapi.json —— REST 端点的 OpenAPI 3.1 清单（公开只读）。
 *
 * 从 `req.app` 的真实路由表生成，不维护第二份手写 YAML；`app.locals.publicPaths`
 * 由 index.js 注入 PUBLIC_READONLY，用来标公开端点。清单不含目标/凭据/运行时数据。
 */
healthRoutes.get('/openapi.json', (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.json(
    buildOpenApiDocument(req.app, {
      publicPaths: req.app.locals.publicPaths || new Set(),
    }),
  );
});
// GET /api/health —— 健康检查
// 字段口径：只放**布尔/计数**，不放绝对路径/命令行/环境变量原文（历史上 /sqlmap/status
// 就因回显脚本绝对路径被列为信息泄露 P2-6，同一个坑不在公开只读端点上重踩一次）。
// 这些字段是运维真正要看的：桌面 sidecar 起没起、鉴权开没开、利用能力开没开、有没有扫描在跑。
healthRoutes.get('/health', (req, res) => {
  res.json({
    code: 0,
    data: {
      status: 'up',
      version: ENGINE_VERSION,
      versionSource: VERSION_SOURCE,
      node: process.versions.node,
      authEnabled: isAuthEnabled(),
      // 每次请求现读（见 core/exploitFlag.js 的取值时机说明）：运维改完 env 不必重启，
      // 且回显的就是**此刻**的真实能力，与 /exploit/* 的实际判定同源。
      exploitEnabled: isExploitEnabled(),
      ratePerSec: defaults.ratePerSec,
      // 出站策略态：strict=基础层+严格层全开；relaxed=SSRF_ALLOW_PRIVATE 或 allowCidrs 非空。
      // 云元数据状态由 egressGuard 按实际判定计算，避免监控与行为漂移。
      egressPolicy: getEgressPolicy(),
      // [D236] 事件循环滞后观测（最近一个采样窗口的 p99/max/采样数，毫秒）：超阈值时
      // 服务端已有节流 warn 日志，这里是同源指标——运维不用翻日志就能看到卡顿水位。
      // CLI/MCP 未启动观测时全零（形状恒定）。仍属「布尔/计数」字段口径。
      eventLoop: getEventLoopStats(),
      // [D344] 台账概况：entries=去重扫描条数（索引不可读时 null，不拖垮 health）、
      // retention=当前生效的保留策略（null=未配策略=不淘汰）。仍是「布尔/计数」口径。
      // [D355] queue=落盘队列水位（pending/inFlight/completed/failed/dropped/lastError）：
      // "写盘失败可观测"的落地口径 —— failed 或 dropped>0 就说明审计在丢，必须排查磁盘。
      // lastError 只给类别（queue-overloaded / write-failed），原始错误串可能含路径，只进日志。
      ledger: { ...ledgerSummary(), queue: ledgerQueueHealth() },
      // [D354] 请求级信号量水位：inFlight=当前在飞、peakInFlight=进程内峰值、
      // queued=排队数、scans=按在飞排序的前 20 个扫描（只含 scanId 与计数，不含目标）。
      requests: typeof httpClient.gateStats === 'function' ? httpClient.gateStats() : null,
      // [D356-3] 心跳过期回收：enabled=回收器是否启动、maxAgeMs=阈值、checks=轮询次数、
      // lastSwept/totalSwept=收掉的 running 任务数（只给计数，不给 scanId）。enabled=false
      // 且 totalSwept 恒 0 说明当前进程没启用回收（CLI/测试 import createApp 时不启动）。
      jobs: jobReaperHealth(),
    },
    message: 'ok',
  });
});
