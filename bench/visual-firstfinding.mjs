// bench/visual-firstfinding.mjs —— 浏览器实测：首个命中实时展示的视觉证据
// 用真实 Chromium（msedge channel）打开本地 Web 面板，对 Juice Shop 发起真实扫描，
// 轮询「首个命中」文案出现即截图，再等完成截第二张。
import { chromium } from 'playwright';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const OUT = join(process.cwd(), 'bench', 'results', 'visual');
mkdirSync(OUT, { recursive: true });
const TARGET = process.env.VISUAL_TARGET || 'http://127.0.0.1:3000/rest/products/search?q=apple';
const APP_BASE = process.env.VISUAL_BASE || 'http://127.0.0.1:5180';
const log = (...a) => console.log('[visual]', ...a);

const browser = await chromium.launch({ channel: process.env.PW_CHANNEL || 'msedge', headless: true });
const page = await browser.newPage({ viewport: { width: 1440, height: 1000 } });
page.on('pageerror', (e) => log('pageerror', e.message.slice(0, 200)));

await page.goto(`${APP_BASE}/`, { waitUntil: 'networkidle' });
if (await page.getByRole('checkbox').count()) {
  await page.getByRole('checkbox').check();
  await page.getByRole('button', { name: '进入应用' }).click();
}
await page.getByRole('button', { name: '开始扫描' }).waitFor({ timeout: 20000 });
await page.getByRole('button', { name: '开始扫描' }).click();
await page.waitForURL('**/scan', { timeout: 20000 });
await page.waitForTimeout(1200);

// 扫描页懒加载：等目标输入框真正可见再填
const urlInput = page.getByPlaceholder('http://example.com/item.php?id=1').first();
await urlInput.waitFor({ state: 'visible', timeout: 20000 });
await urlInput.fill(TARGET);
log('target filled:', TARGET);
// 选「深度审计」：多点/多面扫描，首个命中后会继续测其余面，LiveActivity 才有可观察窗口
try {
  await page.getByText('深度审计', { exact: true }).first().click();
  log('strength: 深度审计');
} catch { log('strength: 保持默认'); }

await page.screenshot({ path: join(OUT, 'scan-before.png'), fullPage: true });
const startBtn = page.getByRole('button', { name: '开始扫描' }).last();
await startBtn.click();
log('scan started at', new Date().toISOString());

const t0 = Date.now();
let firstShot = null;
let text = '';
for (let i = 0; i < 600; i++) {
  await page.waitForTimeout(100);
  text = await page.evaluate(() => globalThis.document.body.innerText);
  const card = page.locator('[data-testid="live-activity"]');
  if (await card.count()) {
    const cardText = await card.first().innerText().catch(() => '');
    if (cardText.includes('首个命中')) {
      firstShot = join(OUT, 'first-finding.png');
      await page.screenshot({ path: firstShot, fullPage: true });
      log('first_finding captured at', Date.now() - t0, 'ms');
      break;
    }
  }
}
if (!firstShot) log('未捕获到「首个命中」文案（扫描可能过快或页面未展示）');
await page.screenshot({ path: join(OUT, 'scan-running.png'), fullPage: true });

// 等完成：状态栏「扫描完成」出现且不再显示「扫描中」
for (let i = 0; i < 120; i++) {
  await page.waitForTimeout(500);
  text = await page.evaluate(() => globalThis.document.body.innerText);
  if (text.includes('扫描完成') && !text.includes('扫描中')) break;
}
await page.waitForTimeout(600);
const doneShot = join(OUT, 'scan-completed.png');
await page.screenshot({ path: doneShot, fullPage: true });
log('completed screenshot:', doneShot);

const summary = {
  at: new Date().toISOString(),
  target: TARGET,
  firstFindingCaptured: !!firstShot,
  firstFindingShot: firstShot,
  runningShot: join(OUT, 'scan-running.png'),
  completedShot: doneShot,
  bodySnippet: text.slice(0, 1200),
};
writeFileSync(join(OUT, 'summary.json'), JSON.stringify(summary, null, 2));
log('summary:', JSON.stringify({ firstFindingCaptured: summary.firstFindingCaptured, firstFindingShot: firstShot }));
await browser.close();