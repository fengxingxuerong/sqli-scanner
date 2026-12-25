// ============================================================================
// mcp.stdoutPurity.test.js —— [2026-12-25] MCP stdio 的 stdout 只能有协议消息
//
// 真机踩到的坑：`node server/bin/cli.js mcp` 起来后，一旦真的跑扫描，opsec 那条
// `[info] [opsec] 目标 127.0.0.1 为本地/私网地址…` 会走 winston 的 Console 默认通道
// **写进 stdout**，宿主按 NDJSON 解析就会「Expected ',' or ']'」。本进程看起来一切正常，
// 只有宿主那边炸——所以必须有一条判据钉住「stdout 每一行都是合法 JSON-RPC」。
//
// 判据不看日志内容，只看：把 stdout 按行解析，每一行都必须是带 jsonrpc 的 JSON 对象。
// 这样无论以后哪条日志/调试输出误入 stdout，都会在这里变红。
// ============================================================================
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const CLI = fileURLToPath(new URL('../bin/cli.js', import.meta.url));

test('[MCP] stdout 只有 JSON-RPC：跑真扫描时日志不得混进协议通道', async (t) => {
  // 极简目标：任何请求都回固定页面。只要扫描真的启动，opsec 那条 info 日志就会触发。
  const target = createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'text/html' });
    res.end('<html><body>ok</body></html>');
  });
  await new Promise((resolve) => target.listen(0, '127.0.0.1', resolve));
  const port = /** @type {any} */ (target.address()).port;
  const dir = mkdtempSync(join(tmpdir(), 'sqli-mcp-stdout-'));
  t.after(() => {
    rmSync(dir, { recursive: true, force: true });
    target.close();
  });

  const child = spawn(process.execPath, [CLI, 'mcp'], {
    env: {
      ...process.env,
      SSRF_ALLOW_PRIVATE: '1',
      SQLI_NO_FILE_LOG: '1',
      SQLI_MCP_IDEMPOTENCY_DIR: join(dir, 'idem'),
      SQLI_LEDGER_DIR: join(dir, 'ledger'),
    },
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  t.after(() => child.kill());

  const stdoutLines = [];
  const parsed = [];
  let buf = '';
  const waiters = new Map();
  child.stdout.on('data', (c) => {
    buf += c;
    let i;
    while ((i = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, i);
      buf = buf.slice(i + 1);
      if (!line.trim()) continue;
      stdoutLines.push(line);
      let msg = null;
      try {
        msg = JSON.parse(line);
      } catch {
        msg = null; // 交给下面统一断言报错（不在这里抛，避免错误信息丢行号）
      }
      parsed.push(msg);
      const w = msg && waiters.get(msg.id);
      if (w) { waiters.delete(msg.id); w(msg); }
    }
  });
  child.stderr.resume();

  const rpc = (id, method, params) => new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`等 ${method} 超时；stdout 已收 ${stdoutLines.length} 行`)), 20000);
    waiters.set(id, (msg) => { clearTimeout(timer); resolve(msg); });
    child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`);
  });

  await rpc(1, 'initialize', { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'purity', version: '0' } });
  child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' })}\n`);
  const res = await rpc(2, 'tools/call', {
    name: 'run_scan',
    arguments: { url: `http://127.0.0.1:${port}/search?q=1`, idempotencyKey: 'stdout-purity', config: { maxDepth: 0 } },
  });
  assert.notEqual(res.result?.isError, true, 'run_scan 本身应当成功');
  const payload = JSON.parse(res.result.content[0].text);
  assert.ok(payload.scanId, '应当拿到 scanId（说明扫描真的启动了，opsec 那条 info 日志也已经触发）');

  const bad = parsed
    .map((msg, idx) => ({ msg, line: stdoutLines[idx] }))
    .filter((x) => !x.msg || typeof x.msg !== 'object' || x.msg.jsonrpc !== '2.0');
  assert.equal(
    bad.length,
    0,
    `stdout 混进了非协议输出（宿主会解析失败）：${bad.map((x) => x.line.slice(0, 120)).join(' | ')}`,
  );
});