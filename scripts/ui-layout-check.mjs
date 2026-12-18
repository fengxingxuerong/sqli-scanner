/* global document, innerWidth, getComputedStyle */
import assert from 'node:assert/strict';
import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';
import { preview } from 'vite';

const root = fileURLToPath(new URL('../', import.meta.url));
const output = path.join(root, 'output/ui-layout');
const report = {
  scanId: 'layout-fixture', engine: 'builtin',
  target: { baseUrl: 'https://example.test/items?id=1', method: 'GET', bodyParams: {}, cookieParams: {}, headerParams: {} },
  startedAt: '2026-12-01T00:00:00Z', finishedAt: '2026-12-01T00:01:00Z',
  dbms: null, points: [], vulns: [], data: null, riskLevel: 'Low',
  summary: { verdict: 'no_vulnerability_detected' },
};

async function measure(page) {
  return page.evaluate(() => ({
    viewport: innerWidth, width: document.documentElement.scrollWidth,
    overflowing: [...document.querySelectorAll('body *')]
      .filter((el) => el.getBoundingClientRect().right > innerWidth + 1)
      .slice(0, 8).map((el) => ({ tag: el.tagName, text: el.textContent?.slice(0, 60) })),
  }));
}

function assertFits(result) {
  assert.ok(result.width <= result.viewport + 1, `Horizontal overflow: ${JSON.stringify(result)}`);
}

async function selftest(browser) {
  const page = await browser.newPage({ viewport: { width: 390, height: 844 } });
  try {
    await page.setContent('<div style="width:661px">overflow regression</div>');
    const bad = await measure(page);
    assert.throws(() => assertFits(bad), /Horizontal overflow/);
    await page.setContent('<div style="max-width:100%">fits</div>');
    assertFits(await measure(page));
    console.log('PASS ui-layout selftest: real browser overflow rejected; fitting layout accepted');
  } finally { await page.close(); }
}

const SCAN_ROWS = [
  {
    scanId: 'layout-fixture-row-1', target: 'https://example.test/a/very/long/path/for/layout/overflow/check?query=value',
    method: 'GET', startedAt: null, finishedAt: '2026-12-17T00:00:00Z', points: 2, vulns: 1,
    riskLevel: 'High', dbms: 'MySQL', verdict: 'vulnerability_detected', source: 'ledger',
  },
  {
    scanId: 'layout-fixture-row-2', target: 'https://example.test/中文路径/页面',
    method: 'POST', startedAt: null, finishedAt: '2026-12-16T00:00:00Z', points: 0, vulns: 0,
    riskLevel: 'Low', dbms: null, verdict: 'no_vulnerability_detected', source: 'local',
  },
];

async function mockApi(page) {
  await page.route('**/api/**', async (route) => {
    assert.equal(route.request().method(), 'GET', 'Layout checks must never start scans or perform actions');
    const url = new URL(route.request().url());
    let data = {};
    if (url.pathname.endsWith('/report')) data = report;
    if (url.pathname.endsWith('/scans')) data = { scans: SCAN_ROWS, total: SCAN_ROWS.length, ledgerRoot: '' };
    if (url.pathname.endsWith('/capabilities')) data = { enabled: false };
    if (url.pathname.endsWith('/tampers')) data = [];
    if (url.pathname.endsWith('/health')) {
      data = {
        status: 'up', version: '1.4.2', versionSource: 'layout-fixture',
        ledger: { entries: 2, queue: { failed: 0, dropped: 0 }, integrity: { badLines: 0, tornTail: false, duplicateLines: 0, backupPresent: false } },
      };
    }
    if (url.pathname.endsWith('/mcp/tools')) data = { schemaVersion: '2026-12-02', tools: [] };
    await route.fulfill({ json: { code: 0, message: 'ok', data } });
  });
}

async function ready(page) {
  await page.locator('#main-content').waitFor();
  await page.getByRole('status', { name: /页面加载中|Loading page/ }).waitFor({ state: 'hidden' });
  await page.locator('#main-content .MuiContainer-root').first().waitFor();
  await page.getByText('加载报告中...', { exact: true }).waitFor({ state: 'hidden' });
  await page.evaluate(() => document.fonts.ready);
}

async function checkNavigation(page) {
  const menu = page.getByRole('button', { name: '打开菜单', exact: true });
  await menu.click();
  const drawer = page.getByRole('dialog');
  await drawer.waitFor();
  assert.equal(await drawer.getAttribute('aria-label'), '导航与设置');
  await drawer.getByRole('button', { name: 'English', exact: true }).click();
  await drawer.getByRole('button', { name: 'Light theme', exact: true }).click();
  await page.waitForFunction(() => {
    const link = document.querySelector('[role="dialog"] a[href="/history"]');
    return link && getComputedStyle(link).color === 'rgb(15, 23, 42)';
  });
  await page.screenshot({ path: path.join(output, 'mobile-menu-en-light.png'), fullPage: true, animations: 'disabled' });
  await drawer.getByRole('button', { name: 'Chinese', exact: true }).click();
  await drawer.getByRole('button', { name: 'Dark theme', exact: true }).click();
  await drawer.getByRole('link', { name: '历史', exact: true }).click();
  await drawer.waitFor({ state: 'hidden' });
  await page.waitForURL('**/history');
  await ready(page);
  assertFits(await measure(page));
  await menu.click();
  await page.keyboard.press('Escape');
  await drawer.waitFor({ state: 'hidden' });
  assert.equal(await menu.evaluate((element) => element === document.activeElement), true, 'Closing the menu must restore focus');
  await page.keyboard.press('Enter');
  await drawer.waitFor();
  await drawer.getByRole('button', { name: '关闭菜单', exact: true }).click();
  await drawer.waitFor({ state: 'hidden' });
}

// [D387] Windows 缩放比例对应的 CSS 视口（默认 1200×800 窗口）：125%→960×640、150%→800×533、200%→600×400
const VIEWPORT_HEIGHT = { 390: 844, 600: 400, 768: 900, 800: 533, 960: 640, 1440: 900 };

async function capture(browser, base, theme, width, routePath) {
  const page = await browser.newPage({ viewport: { width, height: VIEWPORT_HEIGHT[width] ?? 900 }, reducedMotion: 'reduce' });
  const errors = [];
  page.on('pageerror', (error) => errors.push(error.message));
  page.on('console', (message) => { if (message.type() === 'error') errors.push(message.text()); });
  await page.addInitScript(({ savedTheme }) => {
    localStorage.setItem('sqli_disclaimer', '1');
    localStorage.setItem('sqli_onboarded', '1');
    localStorage.setItem('sqli_lang', 'zh');
    localStorage.setItem('sqli_theme', savedTheme);
  }, { savedTheme: theme });
  try {
    await mockApi(page);
    await page.goto(`${base}${routePath}`, { waitUntil: 'domcontentloaded' });
    await ready(page);
    const result = { theme, route: routePath, ...await measure(page) };
    const name = routePath.replaceAll('/', '-').replace(/^-/, '') || 'home';
    await page.screenshot({ path: path.join(output, `${theme}-${width}-${name}.png`), fullPage: true, animations: 'disabled' });
    assertFits(result);
    if (width === 390 && routePath === '/scan' && theme === 'dark' && !process.argv.includes('--measure-only')) {
      await checkNavigation(page);
    }
    assert.deepEqual(errors, [], 'Browser console/page errors');
    return result;
  } finally { await page.close(); }
}

async function main() {
  const channel = process.env.UI_BROWSER_CHANNEL || (process.platform === 'win32' ? 'msedge' : undefined);
  const browser = await chromium.launch({ channel, headless: true });
  let server;
  try {
    if (process.argv.includes('--selftest')) return await selftest(browser);
    await mkdir(output, { recursive: true });
    server = await preview({ root, preview: { host: '127.0.0.1', port: 0, strictPort: false }, clearScreen: false });
    const base = server.resolvedUrls.local[0].replace(/\/$/, '');
    const results = [];
    // 标准视口覆盖全部路由；125%/150%/200% 缩放视口覆盖核心页面与诊断中心。
    const matrix = [
      // [D406] 去掉 '/exploit'：D392 已移除利用台前端入口（router.tsx 无此路由），
      // 留着只会等 #main-content 超时（390/768/1440 × 双主题 6 条恒红）。
      { widths: [390, 768, 1440], routes: ['/', '/scan', '/history', '/report/layout-fixture', '/diagnostics'] },
      { widths: [600, 800, 960], routes: ['/', '/scan', '/history', '/diagnostics'] },
    ];
    for (const theme of ['dark', 'light']) {
      for (const { widths, routes } of matrix) {
        for (const width of widths) {
          for (const routePath of routes) {
            try {
              const result = await capture(browser, base, theme, width, routePath);
              results.push({ ...result, passed: true });
              console.log(`PASS ${theme} ${width} ${routePath}: ${result.width}px`);
            } catch (error) {
              results.push({ theme, width, route: routePath, passed: false, error: error.message });
              console.error(`FAIL ${theme} ${width} ${routePath}: ${error.message}`);
            }
          }
        }
      }
    }
    await writeFile(path.join(output, 'results.json'), JSON.stringify(results, null, 2));
    assert.equal(results.filter((result) => !result.passed).length, 0, 'Layout checks failed; see output/ui-layout/results.json');
    console.log(`PASS ${results.length} layout checks; screenshots in output/ui-layout (review candidates, not approved baselines)`);
  } finally {
    if (server) await new Promise((resolve, reject) => server.httpServer.close((error) => error ? reject(error) : resolve()));
    await browser.close();
  }
}

main().catch((error) => { console.error(error); process.exitCode = 1; });
