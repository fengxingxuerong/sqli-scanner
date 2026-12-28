import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import http from 'node:http';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const CLI = fileURLToPath(new URL('../bin/cli.js', import.meta.url));
const DNS_FIXTURE = new URL('./fixtures/dnsFail.mjs', import.meta.url).href;
const REPO = fileURLToPath(new URL('../../', import.meta.url));

function runCli(args, nodeArgs = [], timeout = 15000) {
  const env = { ...process.env };
  for (const key of ['HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy', 'all_proxy']) env[key] = '';
  return new Promise((resolve, reject) => {
    execFile(process.execPath, [...nodeArgs, CLI, ...args], { cwd: REPO, env, timeout }, (error, stdout, stderr) => {
      if (error && typeof error.code !== 'number') return reject(error);
      resolve({ code: error?.code ?? 0, stdout, stderr });
    });
  });
}

test('CLI DNS 失败：数秒内 exit 1，allow-inconclusive 不放行，也不落结果报告', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'sqli-d329-dns-'));
  const out = join(dir, 'report.json');
  try {
    const started = Date.now();
    const result = await runCli([
      '-u', 'http://sqli-scanner-d329.invalid/items?id=1',
      '--timeout', '5000', '--allow-inconclusive', '--out', out,
    ], ['--import', DNS_FIXTURE]);
    assert.equal(result.code, 1, result.stderr);
    // [D436] 阈值 10s → 20s：E 盘（USB 机械盘）wiring 并发 4 文件时 CLI 冷启动 + 模块加载实测
    // ~12s（同机单跑 ~2s）。10s 会把「机器慢」误判成「DNS 失败拖到分钟级」；20s 仍能抓住真回归。
    assert.ok(Date.now() - started < 20000, 'DNS 失败不应拖到分钟级');
    assert.match(result.stderr, /DNS 解析失败/);
    assert.doesNotMatch(result.stderr, /未检出漏洞/);
    assert.equal(existsSync(out), false, '失败报告不得落盘为结果交付件');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('CLI 总超时：停止扫描、exit 1、不落未完成报告', async () => {
  const sockets = new Set();
  let requests = 0;
  const server = http.createServer((req) => {
    requests += 1;
    sockets.add(req.socket);
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const dir = mkdtempSync(join(tmpdir(), 'sqli-d329-timeout-'));
  const out = join(dir, 'report.json');
  try {
    const result = await runCli([
      '-u', `http://127.0.0.1:${server.address().port}/items?id=1`,
      '--timeout', '1000', '--http-timeout', '10000', '--retries', '0',
      '--allow-inconclusive', '--out', out,
    ]);
    assert.equal(result.code, 1, result.stderr);
    assert.ok(requests > 0, '必须先真实发起扫描请求，才能证明是总超时路径');
    assert.match(result.stderr, /扫描总超时|报告未完成/);
    assert.doesNotMatch(result.stderr, /未检出漏洞/);
    assert.equal(existsSync(out), false, '超时截断报告不得落盘');
  } finally {
    for (const socket of sockets) socket.destroy();
    await new Promise((resolve) => server.close(resolve));
    rmSync(dir, { recursive: true, force: true });
  }
});
