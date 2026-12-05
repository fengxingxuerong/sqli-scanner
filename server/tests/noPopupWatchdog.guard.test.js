// D368 续：零弹窗判据必须按进程树过滤，且「无结论」不得当成通过。
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const { parseWatchdogLog } = await import(new URL('../../e2e/verify-nopopup.mjs', import.meta.url).href);

test('① 包装器与进程树看门狗都在仓库内，且判据只认树内窗口', () => {
  const wrapper = readFileSync(path.join(REPO, 'e2e/verify-nopopup.mjs'), 'utf8');
  const psRaw = readFileSync(path.join(REPO, 'e2e/lib/watchdog3.ps1'), 'utf8');
  // PowerShell 5.1 的 here-string 在 LF 文件上会把 C# 源码当 PS 语句解析（实测启动失败），必须 CRLF。
  assert.ok(psRaw.includes('\r\n'), 'watchdog3.ps1 被改成 LF —— here-string 会解析失败');
  const ps = psRaw;
  assert.match(wrapper, /RootPid/, '没有把调用方 PID 传给看门狗');
  assert.match(wrapper, /newInTree > 0 \? 1/, '树内弹窗没有判红');
  assert.match(ps, /Test-InTree/, '看门狗没做进程树过滤');
  assert.match(ps, /EXTERNAL/, '外部会话窗口没有单列记录');
});

test('② 日志解析：0 树内窗口通过；>0 与缺 stop 行必须判红', () => {
  const good = [
    'watchdog start 2026-12-05T00:00:00 rootpid=1 baseline=4 visibleNow=4',
    'EXTERNAL 2026-12-05T00:00:01 hwnd=1 hostpid=999 class=Terminal title=Terminal',
    'watchdog stop 2026-12-05T00:00:02 polls=42 newVisibleConsoleWindowsInTree=0',
  ].join('\n');
  const parsed = parseWatchdogLog(good);
  assert.equal(parsed.newInTree, 0);
  assert.equal(parsed.external, 1);
  assert.equal(parsed.polls, 42);

  const bad = good.replace('newVisibleConsoleWindowsInTree=0', 'newVisibleConsoleWindowsInTree=2');
  assert.equal(parseWatchdogLog(bad).newInTree, 2, '树内弹窗必须能被解析出来判红');
  assert.equal(parseWatchdogLog(good.replace(/watchdog stop.*\n?/, '')), null, '看门狗没结束不得返回通过');
});
