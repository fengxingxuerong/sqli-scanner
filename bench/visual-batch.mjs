// bench/visual-batch.mjs —— 批量扫描 + LLM 设置的可复跑视觉走查（真浏览器）。
//
// 背景：这两个界面是 D411 带进来的新面，原先只有单测；2026-12-24 真机走查发现
// 「整批结束后右栏不可见 ⇒ 用户不知道跑完了」的缺口，补了 BatchDoneBanner。
// 本脚本把当时的走查固化成可复跑的判据：跑不完、断言不中，都要红。
//
// 用法（先起专属靶场 + 后端 + 前端，见 README「本机靶场」）：
//   npm run bench:visual:batch
//   VISUAL_BASE=http://127.0.0.1:5180 BATCH_LAB=http://127.0.0.1:8140 PW_CHANNEL=chrome npm run bench:visual:batch
//
// 产物：bench/results/visual/batch-*.png（含 LLM 分区、清单导入、整批运行、收口提示、逐项状态）
import { chromium } from 'playwright';
import { mkdirSync } from 'node:fs';
import { join } from 'node:path';

const OUT = join(process.cwd(), 'bench', 'results', 'visual');
const APP_BASE = process.env.VISUAL_BASE || 'http://127.0.0.1:5180';
const LAB = process.env.BATCH_LAB || 'http://127.0.0.1:8140';
const TARGETS = [`${LAB}/search?q=1`, `${LAB}/product?id=1`, `${LAB}/safe/search?q=1`];
// 靶场真值：前两个各 3 个漏洞（union/error/boolean），第三个是安全对照 0 漏洞
const EXPECT = [3, 3, 0];

mkdirSync(OUT, { recursive: true });

let pass = 0;
const fails = [];
function check(name, ok, detail = '') {
  if (ok) {
    pass += 1;
    console.log(`  ✓ ${name}${detail ? ' — ' + detail : ''}`);
  } else {
    fails.push(`${name}${detail ? ' — ' + detail : ''}`);
    console.log(`  ✗ ${name}${detail ? ' — ' + detail : ''}`);
  }
}

async function preflight() {
  for (const [name, url] of [['前端', APP_BASE], ['专属靶场', LAB]]) {
    try {
      const res = await fetch(url, { signal: AbortSignal.timeout(5000) });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
    } catch (e) {
      console.error(`[visual-batch] 前置缺失：${name} ${url} 不可达（${e.message}）`);
      console.error('[visual-batch] 先跑：npm run lab:dedicated / (cd server && node index.js) / npx vite --port 5180');
      process.exit(2);
    }
  }
}

async function openScanPage(page) {
  await page.goto(`${APP_BASE}/scan`, { waitUntil: 'networkidle' });
  const ack = page.getByText('我已阅读并知晓以上内容，承诺仅在授权环境下使用');
  if (await ack.count()) {
    await ack.first().click();
    await page.getByRole('button', { name: '进入应用' }).click();
    await page.waitForTimeout(600);
  }
  await page.goto(`${APP_BASE}/scan`, { waitUntil: 'networkidle' });
  await page.getByPlaceholder('http://example.com/item.php?id=1').first().waitFor({ timeout: 20000 });
  await page.waitForTimeout(400);
}

await preflight();
const browser = await chromium.launch({ channel: process.env.PW_CHANNEL || 'chrome', headless: true });
const page = await browser.newPage({ viewport: { width: 1440, height: 2200 } });
const pageErrors = [];
page.on('pageerror', (e) => pageErrors.push(String(e)));
await openScanPage(page);

console.log('[visual-batch] 1) LLM 设置（两层「高级设置」：外层请求编辑器 → 内层参数分区）');
await page.getByText('高级设置', { exact: true }).first().click();
await page.waitForTimeout(500);
await page.getByText('高级设置', { exact: true }).nth(1).click();
await page.waitForTimeout(600);
const llmStatus = await page.getByText(/AI 报告(已启用|未启用)/).first().textContent().catch(() => '');
check('LLM 状态芯片存在', /AI 报告(已启用|未启用)/.test(llmStatus), llmStatus.trim());
const apiBase = page.getByLabel('API 地址（完整 chat/completions 端点）');
check('API 地址输入框存在', (await apiBase.count()) > 0);
await page.screenshot({ path: join(OUT, 'batch-llm-section.png') });
await page.getByText('高级设置', { exact: true }).nth(1).click();
await page.waitForTimeout(250);
await page.getByText('高级设置', { exact: true }).first().click();
await page.waitForTimeout(250);

console.log('[visual-batch] 2) 批量扫描：粘贴 3 个目标');
await page.getByText(/^批量扫描/).first().click();
await page.waitForTimeout(400);
await page.getByRole('button', { name: '粘贴 URL 列表' }).click();
await page.getByRole('textbox', { name: '粘贴目标列表' }).fill(TARGETS.join('\n'));
await page.getByRole('button', { name: '导入', exact: true }).click();
await page.waitForTimeout(600);
const imported = await page.locator('text=/已导入 \\d+ 个目标/').first().textContent().catch(() => '');
check('导入 3 个目标', /已导入 3 个目标/.test(imported), imported.trim());
await page.screenshot({ path: join(OUT, 'batch-imported.png') });

console.log('[visual-batch] 3) 开始整批');
const startBtn = page.getByRole('button', { name: /开始批量扫描/ });
check('开始按钮可点', (await startBtn.count()) > 0, ((await startBtn.textContent()) || '').trim());
await startBtn.click();
// 回环目标 1s 内可能已经跑完，所以不能硬等「停止整批」——要求二者必居其一
const runningOrDone = await Promise.race([
  page.getByRole('button', { name: /停止整批/ }).waitFor({ timeout: 4000 }).then(() => 'running').catch(() => null),
  page.getByText(/整批已结束 \d+\/\d+/).waitFor({ timeout: 4000 }).then(() => 'done').catch(() => null),
]);
check('进入运行态或已完成（回环目标可能秒级跑完）', runningOrDone !== null, String(runningOrDone));
await page.screenshot({ path: join(OUT, 'batch-running.png') });

console.log('[visual-batch] 4) 等整批结束，验会话视图的收口提示');
await page.waitForFunction(
  () => !Array.from(globalThis.document.querySelectorAll('button')).some((b) => (b.textContent || '').includes('停止整批')),
  null,
  { timeout: 180000 },
);
await page.waitForTimeout(1000);
const banner = await page.getByText(/整批已结束 \d+\/\d+，累计 \d+ 个漏洞/).first().textContent().catch(() => '');
check('会话视图出现「整批已结束 N/N」', /整批已结束 3\/3/.test(banner), banner.trim());
check('收口提示带「查看清单」', (await page.getByRole('button', { name: '查看清单' }).count()) > 0);
await page.screenshot({ path: join(OUT, 'batch-done-banner.png') });

console.log('[visual-batch] 5) 回向导看逐项状态与漏洞数');
await page.getByRole('button', { name: '查看清单' }).click();
await page.waitForTimeout(800);
await page.getByText(/^批量扫描/).first().click();
await page.waitForTimeout(400);
const listText = await page.evaluate(() => globalThis.document.body.innerText || '');
check('3 个目标都标「已完成」', (listText.match(/已完成/g) || []).length >= 3);
for (const [i, n] of EXPECT.entries()) {
  check(
    `第 ${i + 1} 个目标漏洞数 = ${n}（靶场真值）`,
    new RegExp(`${n} 个漏洞`).test(listText),
    n === 0 ? '安全对照应为 0' : '可注入目标应为 3',
  );
}
await page.screenshot({ path: join(OUT, 'batch-list-status.png') });

check('页面无未捕获异常', pageErrors.length === 0, pageErrors.slice(0, 2).join(' | '));
await browser.close();

console.log(`\n[visual-batch] ${pass} 通过 / ${fails.length} 失败`);
if (fails.length) {
  fails.forEach((f) => console.error(`  FAIL ${f}`));
  process.exit(1);
}
console.log('[visual-batch] 产物：bench/results/visual/batch-*.png');
