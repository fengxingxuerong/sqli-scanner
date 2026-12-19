// ============================================================================
// e2e/dedicated-lab/ui.mjs —— 页面渲染
//
// 对外：一个看起来正常的「优选商城」站点（首页商品列表 / 商品详情 / 搜索 / 登录 /
// 会员中心 / 评价）。靶场控制台挪到 /__lab，首页只在页脚留一个低调的「站点说明」。
// 注入点照旧把 SQL 结果渲染进页面（union 行可见、报错正文可见），验收判据不变。
// ============================================================================
import { COMMON_CLI_ARGS } from './targets.mjs';

/** HTML 文本转义（只转会影响标签结构的字符，SQL 报错原文保留） */
export function esc(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

/** 商城样式（外链，避免共享 CSS 前缀让 prefilter 把基线页/报错页判同构） */
export const SHOP_CSS = `
:root{color-scheme:light}
*{box-sizing:border-box}
body{margin:0;background:#f6f7fb;color:#222;font:14px/1.6 "Segoe UI","Microsoft YaHei",system-ui,sans-serif}
a{color:#1a6dd4;text-decoration:none}
.site-head{display:flex;align-items:center;gap:18px;padding:10px 24px;background:#fff;border-bottom:1px solid #e3e6ee}
.brand{font-size:20px;font-weight:700;color:#e8590c}
.site-head nav{display:flex;gap:14px;font-size:13px}
.search{margin-left:auto;display:flex;gap:6px}
.search input{padding:6px 10px;border:1px solid #ccd3e0;border-radius:4px;width:190px}
.search button,.btn{padding:6px 14px;border:1px solid #e8590c;background:#e8590c;color:#fff;border-radius:4px;cursor:pointer;font-size:13px}
.btn.secondary{background:#fff;color:#e8590c}
main{max-width:1080px;margin:0 auto;padding:20px 24px 50px}
.hero{background:#fff;border:1px solid #e3e6ee;border-radius:8px;padding:18px 20px;margin-bottom:18px}
.hero h1{margin:0 0 4px;font-size:22px}
.hero p{margin:0;color:#666}
.product-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(220px,1fr));gap:16px}
.product-card{background:#fff;border:1px solid #e3e6ee;border-radius:8px;padding:12px}
.thumb{height:110px;border-radius:6px;background:linear-gradient(135deg,#ffe3d0,#ffc9a8);display:flex;align-items:center;justify-content:center;font-size:34px;color:#c2410c;margin-bottom:10px}
.product-card h3{margin:0 0 6px;font-size:15px}
.price{color:#e03131;font-weight:700}
.muted{color:#777;font-size:12px}
.panel{background:#fff;border:1px solid #e3e6ee;border-radius:8px;padding:18px 20px;margin:14px 0}
.panel h2{margin:0 0 10px;font-size:17px}
table{border-collapse:collapse;width:100%;background:#fff;font-size:13px;margin:10px 0}
th,td{border:1px solid #e3e6ee;padding:7px 10px;text-align:left}
th{background:#f1f3f8}
form.field{display:flex;flex-direction:column;gap:8px;max-width:360px}
form.field input{padding:7px 10px;border:1px solid #ccd3e0;border-radius:4px}
form.field button{padding:7px 14px;border:1px solid #e8590c;background:#e8590c;color:#fff;border-radius:4px;cursor:pointer}
.alert{background:#fff1f0;border:1px solid #ffccc7;color:#a8071a;border-radius:6px;padding:12px;margin:12px 0}
.alert pre{margin:0;white-space:pre-wrap;word-break:break-word;font:12.5px/1.6 Consolas,monospace}
.empty{color:#888}
footer{max-width:1080px;margin:0 auto;padding:14px 24px 30px;color:#888;font-size:12px;border-top:1px solid #e3e6ee}
footer .quiet{color:#aaa}
`;

/** 靶场控制台样式（仅 /__lab 使用，普通页面看不到） */
export const CSS = `
:root{color-scheme:dark}
*{box-sizing:border-box}
body{margin:0;background:#0f1117;color:#e6e8ee;font:14px/1.6 "Segoe UI","Microsoft YaHei",system-ui,sans-serif}
a{color:#7db7ff}
.wrap{max-width:1100px;margin:0 auto;padding:28px 20px 60px}
header.hero{border:1px solid #262b3a;background:linear-gradient(135deg,#171b26,#11141c);border-radius:14px;padding:22px 24px}
.hero h1{margin:0 0 6px;font-size:24px}
.hero p{margin:0;color:#9aa3b5}
.tags{display:flex;flex-wrap:wrap;gap:8px;margin-top:14px}
.tag{font-size:12px;padding:2px 10px;border-radius:999px;border:1px solid #2d3446;color:#aab3c5;background:#141824}
.tag.ok{color:#7ee2a8;border-color:#245c3d;background:#10241a}
.tag.warn{color:#ffd166;border-color:#6b5420;background:#261f0e}
.warnbox{margin:16px 0;border:1px solid #6b3b3b;background:#2a1414;color:#ffb4b4;border-radius:10px;padding:10px 14px;font-size:13px}
.cmd{margin:14px 0;border:1px solid #262b3a;background:#0b0d13;border-radius:10px;padding:12px 14px;overflow:auto}
.cmd code{font:12.5px/1.7 Consolas,monospace;color:#c8d3ea;white-space:pre}
h2.sec{margin:30px 0 12px;font-size:17px}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(320px,1fr));gap:14px}
.card{border:1px solid #262b3a;background:#141824;border-radius:12px;padding:14px 16px}
.card.safe{border-color:#214a35;background:#111c16}
.card h3{margin:0 0 8px;font-size:15px}
.m{font:11px Consolas,monospace;padding:3px 7px;border-radius:5px;background:#2a3247;color:#9fc2ff}
.badge{font-size:11px;padding:2px 8px;border-radius:999px}
.badge.v{background:#3a1717;color:#ff9b9b}
.badge.s{background:#123122;color:#7ee2a8}
.path{font:12.5px Consolas,monospace;color:#c8d3ea;word-break:break-all}
.desc,.note{color:#9aa3b5;font-size:12.5px}
.meta{display:flex;flex-wrap:wrap;gap:6px;font-size:11.5px;color:#8b95a8;margin:6px 0}
.meta span{border:1px solid #2a3142;border-radius:6px;padding:1px 7px}
.btn{display:inline-block;border:1px solid #34507a;background:#17233a;color:#9fc2ff;border-radius:8px;padding:5px 12px;font-size:12.5px}
form.mini{display:flex;flex-wrap:wrap;gap:6px;align-items:center}
form.mini input{background:#0b0d13;border:1px solid #2a3142;color:#e6e8ee;border-radius:6px;padding:4px 8px;font-size:12px;width:120px}
form.mini button{background:#17233a;border:1px solid #34507a;color:#9fc2ff;border-radius:6px;padding:4px 10px;font-size:12px}
details{margin-top:6px}
summary{cursor:pointer;color:#8b95a8;font-size:12px}
details pre{margin:6px 0 0;background:#0b0d13;border-radius:8px;padding:8px 10px;overflow:auto;font:11.5px/1.6 Consolas,monospace;color:#c8d3ea;white-space:pre-wrap;word-break:break-all}
table{border-collapse:collapse;width:100%;margin:12px 0;font-size:13px}
th,td{border:1px solid #2a3142;padding:6px 10px;text-align:left}
th{background:#1a2030;color:#9fc2ff}
footer{margin-top:36px;color:#6d7688;font-size:12px;display:flex;gap:14px;flex-wrap:wrap}
`;

/** 商城页面骨架（导航保持短，页面正文靠前，确保基线/报错页差异不被共享前缀吃掉） */
function shopLayout(title, inner) {
  return `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(title)}</title><link rel="stylesheet" href="/assets/shop.css"></head><body>
<header class="site-head"><a class="brand" href="/">优选商城</a><nav><a href="/">首页</a><a href="/search?q=">全部商品</a><a href="/profile">会员中心</a><a href="/login">登录</a></nav><form class="search" action="/search" method="get"><input name="q" placeholder="搜索商品"><button type="submit">搜索</button></form></header>
<main>${inner}</main>
<footer>© 2026 优选商城　服务条款 · 隐私政策　<a class="quiet" href="/__lab">站点说明</a></footer>
</body></html>`;
}

/** 靶场控制台骨架（仅 /__lab） */
function labLayout(title, inner) {
  return `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(title)}</title><link rel="stylesheet" href="/assets/lab.css"></head><body><div class="wrap">${inner}<footer><a href="/">返回商城</a><a href="/__lab/targets">真值清单</a></footer></div></body></html>`;
}

/** 普通内容页（商城版） */
export function page(title, inner) {
  return shopLayout(title, `<section class="panel"><h2>${esc(title)}</h2>${inner}</section>`);
}

/** SQL 报错页：HTTP 200 页内回显，保持报错检测器可读 */
export function errorPage(title, err) {
  return shopLayout(
    title,
    `<section class="panel"><h2>${esc(title)}</h2><div class="alert"><pre>Query failed: ${esc(err)}</pre></div></section>`
  );
}

/** 行数组 → HTML 表格（union 行会原样出现在表里，供检测器比对） */
export function tableHtml(rows, emptyText = '暂无数据') {
  if (!rows || rows.length === 0) return `<p class="empty">${esc(emptyText)}</p>`;
  const cols = Object.keys(rows[0]);
  const head = cols.map((c) => `<th>${esc(c)}</th>`).join('');
  const body = rows
    .map((r) => `<tr>${cols.map((c) => `<td>${esc(r[c])}</td>`).join('')}</tr>`)
    .join('');
  return `<table><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table>`;
}

/** 商城首页：正常商品列表 */
export function renderHome(products) {
  const cards = products
    .map(
      (p) => `<article class="product-card"><div class="thumb">${esc(String(p.name).slice(0, 1))}</div>
<h3>${esc(p.name)}</h3><div class="price">¥${esc(p.price)}</div><div class="muted">${esc(p.category)}</div>
<a class="btn secondary" href="/product?id=${esc(p.id)}">查看详情</a></article>`
    )
    .join('');
  return shopLayout(
    '优选商城',
    `<section class="hero"><h1>优选商城</h1><p>数码、家居、图书，一站式选购。正品保障，七天无理由退换。</p></section>
<h2>热门商品</h2><div class="product-grid">${cards}</div>`
  );
}

/** 商品详情：结果表 + 评价表单（表单落 /comment，触发页 /panel） */
export function renderProduct({ rows, itemId }) {
  const table = rows.length
    ? `<table><thead><tr><th>编号</th><th>名称</th><th>价格</th></tr></thead><tbody>${rows
        .map((r) => `<tr><td>${esc(r.id)}</td><td>${esc(r.name)}</td><td>¥${esc(r.price)}</td></tr>`)
        .join('')}</tbody></table>`
    : '<p class="empty">商品不存在或已下架</p>';
  return shopLayout(
    '商品详情',
    `<section class="panel"><h2>商品详情</h2>${table}
<p class="muted">商品编号 ${esc(itemId)} · 品质保障 · 七天退换 · <a href="/user/1/profile">卖家信息</a></p></section>
<section class="panel"><h2>商品评价</h2><form class="field" method="POST" action="/comment">
<input type="hidden" name="item_id" value="${esc(itemId)}"><input name="author" placeholder="昵称"><input name="content" placeholder="评价内容">
<button type="submit">发表评价</button></form></section>`
  );
}

/** 搜索结果页 */
export function renderSearch({ q, rows }) {
  return shopLayout(
    '搜索结果',
    `<section class="hero"><h1>搜索结果</h1><p>关键词：${esc(q)} · 共 ${rows.length} 件商品</p></section>
<section class="panel">${tableHtml(rows, '没有找到相关商品')}</section>`
  );
}

/** 登录页（GET 展示表单，POST 仍由原路由处理） */
export function renderLogin() {
  return shopLayout(
    '会员登录',
    `<section class="hero"><h1>会员登录</h1><p>登录后可查看订单与会员资料。</p></section>
<section class="panel"><form class="field" method="POST" action="/login">
<input name="username" placeholder="用户名"><input name="password" type="password" placeholder="密码">
<button type="submit">登录</button></form></section>`
  );
}

/** 账户类页面（会员中心 / 卖家主页共用） */
export function renderAccount({ title, subtitle, rows }) {
  return shopLayout(
    title,
    `<section class="hero"><h1>${esc(title)}</h1><p>${esc(subtitle)}</p></section>
<section class="panel"><h2>账户资料</h2>${tableHtml(rows, '未找到用户')}</section>`
  );
}

/** 评价审核页（二阶触发页，外观为正常后台） */
export function renderReviewPanel({ rows, content, itemId }) {
  return shopLayout(
    '评价审核',
    `<section class="hero"><h1>评价审核</h1><p>商品编号 ${esc(itemId)} · 最新评价：${esc(content)}</p></section>
<section class="panel"><h2>商品信息</h2>${tableHtml(rows, '暂无匹配商品')}</section>`
  );
}

/** 发表评价表单（GET /comment） */
export function renderCommentForm({ itemId }) {
  return shopLayout(
    '发表评价',
    `<section class="panel"><h2>发表评价</h2><form class="field" method="POST" action="/comment">
<input type="hidden" name="item_id" value="${esc(itemId)}"><input name="author" placeholder="昵称"><input name="content" placeholder="评价内容">
<button type="submit">提交评价</button></form></section>`
  );
}

function shellQuote(arg) {
  return /[\s"'{}]/.test(arg) ? `"${arg.replace(/"/g, '\\"')}"` : arg;
}

/** 为单个靶点生成可直接复制的 CLI 扫描命令（仅控制台页展示） */
function scanCommand(target, baseUrl) {
  const url = `${baseUrl}${target.path}${target.query ? `?${target.query}` : ''}`;
  const extra = (target.cli || []).map((a) => (a === '__TRIGGER__' ? `${baseUrl}/panel?item=1` : a));
  const args = ['-u', url, '--out', `reports/${target.id}.json`, ...COMMON_CLI_ARGS, ...extra];
  return `node server/bin/cli.js ${args.map(shellQuote).join(' ')}`;
}

function demoHtml(t) {
  const d = t.demo || {};
  if (d.kind === 'link') return `<a class="btn" href="${esc(d.href)}">${esc(d.label || '打开')}</a>`;
  if (d.kind === 'form') {
    const inputs = (d.fields || [])
      .map((f) => `<label>${esc(f.label)}<input name="${esc(f.name)}" value="${esc(f.value)}"></label>`)
      .join('');
    const trigger = t.surface === 'second-order' ? ' <a class="btn" href="/panel?item=1">触发页</a>' : '';
    return `<form class="mini" method="POST" action="${esc(d.href)}">${inputs}<button type="submit">${esc(d.label || '提交')}</button></form>${trigger}`;
  }
  return `<details><summary>${esc(d.label || '请求示例')}</summary><pre>${esc(d.curl || '')}</pre></details>`;
}

function cardHtml(t, baseUrl) {
  const cls = t.expect === 'safe' ? 'card safe' : 'card';
  const badge =
    t.expect === 'safe'
      ? '<span class="badge s">安全对照 · 应 0 检出</span>'
      : '<span class="badge v">注入点 · 应检出</span>';
  const url = `${t.path}${t.query ? `?${t.query}` : ''}`;
  return `<article class="${cls}"><h3><span class="m">${t.method}</span>${esc(t.name)} ${badge}</h3>
<div class="path">${esc(url)}</div><div class="desc">${esc(t.desc)}</div>
<div class="meta"><span>面：${esc(t.surface)}</span><span>参数：${esc(t.param)}</span><span>技术：${esc(t.techniques.join(' / ') || '绑定参数')}</span></div>
<div class="note">${esc(t.note)}</div><div>${demoHtml(t)}</div>
<details><summary>扫描命令</summary><pre>${esc(scanCommand(t, baseUrl))}</pre></details></article>`;
}

/** 隐藏控制台（/__lab）：靶点清单与扫描命令 */
export function renderDashboard({ baseUrl, targets }) {
  const vuln = targets.filter((t) => t.expect === 'vulnerable');
  const safe = targets.filter((t) => t.expect === 'safe');
  const cards = (list) => list.map((t) => cardHtml(t, baseUrl)).join('\n');
  return labLayout(
    '站点说明',
    `<header class="hero"><h1>站点说明（本地演练）</h1><p>本站点仅供本机授权演练 / 扫描器回归，请勿对外暴露。</p>
<div class="tags"><span class="tag ok">SQLite · sql.js</span><span class="tag">${targets.length} 靶点（${vuln.length} 注入 / ${safe.length} 对照）</span><span class="tag warn">127.0.0.1 only</span></div></header>
<div class="warnbox">SQL 注入漏洞故意保留在商品检索、商品详情、登录、会员中心、访问日志、卖家主页与评价链路中；商城普通页面外观与真实业务一致。</div>
<div class="cmd"><code>npm run lab:dedicated\nnpm run lab:dedicated:verify\nnode scripts/one-click-scan.mjs -u "${esc(baseUrl)}/product?id=1"</code></div>
<h2 class="sec">注入点</h2><div class="grid">${cards(vuln)}</div>
<h2 class="sec">安全对照</h2><div class="grid">${cards(safe)}</div>`
  );
}
