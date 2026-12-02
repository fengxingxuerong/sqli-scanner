// [D357] 跨进程幂等夹具：两个真实 node 进程同键同时 run，验证文件锁只放一个 start。
// stdout 只输出一行 JSON，避免测试解析日志。
import { createMcpIdempotencyStore } from '../../src/mcp/mcpIdempotency.js';

const [dir, key, target] = process.argv.slice(2);
if (!dir || !key || !target) {
  process.stderr.write('usage: idempotencyChild.mjs <dir> <key> <target>\n');
  process.exit(2);
}

const store = createMcpIdempotencyStore({ dir, timeoutMs: 5000, staleMs: 10_000 });
let started = 0;
const result = await store.run(key, target, async () => {
  started += 1;
  await new Promise((resolve) => setTimeout(resolve, 40));
  return `scan-${process.pid}`;
});
process.stdout.write(JSON.stringify({ ...result, started, pid: process.pid }));
