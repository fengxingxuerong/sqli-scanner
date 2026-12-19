#!/usr/bin/env node
// ============================================================================
// e2e/dedicated-lab/server.mjs —— 专属靶场启动入口
//
//   node e2e/dedicated-lab/server.mjs              # 默认 http://127.0.0.1:8140
//   DEDICATED_LAB_PORT=8150 node e2e/dedicated-lab/server.mjs
//
// 只监听 127.0.0.1：靶场故意包含 SQL 注入漏洞，不提供对外监听开关。
// ============================================================================
import { createLab } from './lab.mjs';
import { DEFAULT_PORT, LAB_NAME, TARGETS } from './targets.mjs';

const port = Number(process.env.DEDICATED_LAB_PORT) || DEFAULT_PORT;
const lab = await createLab();
const actual = await lab.listen(port);
const base = `http://127.0.0.1:${actual}`;

console.log(`[dedicated-lab] 优选商城（${LAB_NAME}）已启动：${base}`);
console.log(`[dedicated-lab] 靶场控制台：${base}/__lab（页脚「站点说明」；${TARGETS.length} 靶点）`);
console.log(`[dedicated-lab] 仅监听 127.0.0.1，故意包含 SQL 注入漏洞，请勿对外暴露`);
console.log(`[dedicated-lab] 自动验收：npm run lab:dedicated:verify`);
console.log(`[dedicated-lab] 单点扫描：node scripts/one-click-scan.mjs -u "${base}/product?id=1"`);

const shutdown = async () => {
  await lab.close();
  process.exit(0);
};
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
