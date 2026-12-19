// ============================================================================
// e2e/dedicated-lab/lab.mjs —— 专属靶场核心（真 SQLite / sql.js，零外部依赖）
//
// 设计要点：
//   · 每个请求真的拼 SQL 并交给 sql.js 执行 —— 不是 mock，注入就是注入。
//   · 报错按 sqli-labs 老站形态「HTTP 200 页内回显 Query failed: ...」，
//     避免 500 + JSON 被 prefilter 当成输入校验噪声剪掉（signed-api-lab 踩过）。
//   · 安全对照与注入点同表同形态，唯一区别是绑定参数（prepared statement）。
//   · 只监听 127.0.0.1；stats 记录按路径请求数与 SQL 报错数，供 verify 做靶站侧裁判。
// ============================================================================
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { LAB_NAME, TARGETS, VULNERABLE_TARGETS, SAFE_TARGETS } from './targets.mjs';
import {
  renderDashboard,
  renderHome,
  renderProduct,
  renderSearch,
  renderLogin,
  renderAccount,
  renderReviewPanel,
  renderCommentForm,
  page,
  errorPage,
  tableHtml,
  esc,
  CSS,
  SHOP_CSS,
} from './ui.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..', '..');

/** 初始库：4 个用户 + 6 个商品 + 4 条访问日志 + 2 条给 item 2 的评论（item 1 留空保证二阶基线干净） */
const SEED_SQL = `
CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL, password TEXT NOT NULL, email TEXT, role TEXT NOT NULL);
INSERT INTO users VALUES
  (1,'admin','admin123','admin@lab.local','admin'),
  (2,'alice','alice123','alice@lab.local','user'),
  (3,'bob','bob123','bob@lab.local','user'),
  (4,'张三','zs123','zhangsan@lab.local','user');
CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT NOT NULL, price REAL NOT NULL, category TEXT);
INSERT INTO products VALUES
  (1,'机械键盘',329.0,'数码'),
  (2,'人体工学椅',699.0,'家具'),
  (3,'数据库设计指南',59.8,'图书'),
  (4,'iPad 9',1899.0,'数码'),
  (5,'降噪耳机',899.0,'数码'),
  (6,'便携显示器',1099.0,'数码');
CREATE TABLE access_log (id INTEGER PRIMARY KEY, ip TEXT NOT NULL, path TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
INSERT INTO access_log (ip, path) VALUES
  ('127.0.0.1','/'),('10.0.0.8','/product?id=1'),('192.168.1.20','/search?q=机械键盘'),('127.0.0.1','/api/item');
CREATE TABLE comments (id INTEGER PRIMARY KEY AUTOINCREMENT, item_id INTEGER NOT NULL, author TEXT NOT NULL, content TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
INSERT INTO comments (item_id, author, content) VALUES (2,'alice','质量不错'),(2,'bob','物流很快');
`;

/** 加载 sql.js（复用引擎同一加载器，wasm 定位在源码/目录包形态都一致） */
async function loadSqlJsResolved() {
  const loader = path.join(ROOT, 'server', 'src', 'core', 'sqlJsLoader.js');
  const mod = await import(pathToFileURL(loader).href);
  const init = await mod.loadSqlJs();
  return typeof init === 'function' ? init({}) : init;
}

/** 读请求体（上限 1MB，超出丢弃——靶场不需要更大） */
function readBody(req) {
  return new Promise((resolve) => {
    let raw = '';
    req.on('data', (chunk) => {
      if (raw.length < 1024 * 1024) raw += chunk;
    });
    req.on('end', () => resolve(raw));
    req.on('error', () => resolve(''));
  });
}

/** 请求体解析：JSON 或 urlencoded（JSON 以 content-type 或首字符 `{` 判定） */
function parseBody(raw, contentType) {
  const text = String(raw || '');
  if (!text) return {};
  if (/json/i.test(String(contentType || '')) || text.trim().startsWith('{')) {
    try {
      const parsed = JSON.parse(text);
      return parsed && typeof parsed === 'object' ? parsed : {};
    } catch {
      return {};
    }
  }
  const out = {};
  for (const [k, v] of new URLSearchParams(text)) out[k] = v;
  return out;
}

/** Cookie 头 → 键值对象（靶场演示用，不做解码花活） */
function parseCookies(header) {
  const out = {};
  for (const part of String(header || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}

function sendHtml(res, html, status = 200) {
  res.writeHead(status, { 'content-type': 'text/html; charset=utf-8' });
  res.end(html);
}

function sendJson(res, obj, status = 200) {
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(obj));
}

/**
 * 创建靶场实例（不直接 listen，便于 verify 用 0 端口起临时实例）。
 * @returns {Promise<{server: import('node:http').Server, stats: object, reset: () => void, listen: (port?: number) => Promise<number>, close: () => Promise<void>}>}
 */
export async function createLab() {
  const SQL = await loadSqlJsResolved();
  let db = new SQL.Database();
  db.exec(SEED_SQL);
  const stats = { total: 0, byPath: {}, sqlErrors: 0, startedAt: Date.now() };

  /** 直接执行拼接 SQL（注入点用）：返回 { rows } 或 { error } */
  const runRaw = (sql) => {
    try {
      const res = db.exec(sql);
      if (!res.length) return { rows: [] };
      const { columns, values } = res[res.length - 1];
      return { rows: values.map((row) => Object.fromEntries(columns.map((c, i) => [c, row[i]]))) };
    } catch (e) {
      stats.sqlErrors += 1;
      return { error: String(e?.message || e) };
    }
  };

  /** 绑定参数执行（安全对照用） */
  const runBound = (sql, params) => {
    const stmt = db.prepare(sql);
    try {
      stmt.bind(params);
      const rows = [];
      while (stmt.step()) rows.push(stmt.getAsObject());
      return { rows };
    } catch (e) {
      stats.sqlErrors += 1;
      return { error: String(e?.message || e) };
    } finally {
      stmt.free();
    }
  };

  /** 重置库与计数（/__lab/reset 与 verify 复用） */
  const reset = () => {
    try { db.close(); } catch { /* 旧库可能已不可用，忽略 */ }
    db = new SQL.Database();
    db.exec(SEED_SQL);
    stats.total = 0;
    stats.byPath = {};
    stats.sqlErrors = 0;
    stats.startedAt = Date.now();
  };

  const baseUrlOf = (req) => `http://${req.headers.host || '127.0.0.1'}`;

  // ── 商城外观：首页就是正常商品列表，靶点藏在业务动作里 ────────────────────
  const handleHome = ({ res }) => {
    const r = runBound('SELECT id, name, price, category FROM products ORDER BY id', []);
    if (r.error) return sendHtml(res, errorPage('优选商城', r.error));
    sendHtml(res, renderHome(r.rows));
  };

  // ── 注入点（故意拼接）────────────────────────────────────────────────────
  const handleProduct = ({ res, url }) => {
    const id = url.searchParams.get('id') ?? '1';
    const r = runRaw(`SELECT id, name, price FROM products WHERE id = ${id}`);
    if (r.error) return sendHtml(res, errorPage('商品详情', r.error));
    sendHtml(res, renderProduct({ rows: r.rows, itemId: id }));
  };

  const handleSearch = ({ res, url }) => {
    const q = url.searchParams.get('q') ?? '机械键盘';
    const r = runRaw(`SELECT id, name, price FROM products WHERE name = '${q}'`);
    if (r.error) return sendHtml(res, errorPage('商品检索', r.error));
    sendHtml(res, renderSearch({ q, rows: r.rows }));
  };

  const handleLoginForm = ({ res }) => sendHtml(res, renderLogin());

  const handleLogin = ({ res, body }) => {
    const username = String(body.username ?? '');
    const password = String(body.password ?? '');
    const r = runRaw(
      `SELECT id, username, role FROM users WHERE username = '${username}' AND password = '${password}'`
    );
    if (r.error) return sendHtml(res, errorPage('会员登录', r.error));
    if (!r.rows.length) return sendHtml(res, page('会员登录', '<p>用户名或密码错误，请重试。</p>'));
    sendHtml(
      res,
      page('会员登录', `<p>欢迎，${esc(r.rows[0].username)}（${esc(r.rows[0].role)}）</p>${tableHtml(r.rows)}`)
    );
  };

  const handleApiItem = ({ res, body }) => {
    const id = body.id ?? '1';
    const r = runRaw(`SELECT id, name, price FROM products WHERE id = ${id}`);
    if (r.error) return sendJson(res, { ok: false, error: `Query failed: ${r.error}` });
    sendJson(res, { ok: true, count: r.rows.length, items: r.rows });
  };

  const handleProfile = ({ req, res }) => {
    const uid = parseCookies(req.headers.cookie).uid ?? '1';
    const r = runRaw(`SELECT id, username, role FROM users WHERE id = ${uid}`);
    if (r.error) return sendHtml(res, errorPage('会员中心', r.error));
    sendHtml(res, renderAccount({ title: '会员中心', subtitle: '查看您的账户资料与订单信息', rows: r.rows }));
  };

  const handleApiLog = ({ req, res }) => {
    const xff = String(req.headers['x-forwarded-for'] ?? '127.0.0.1');
    const r = runRaw(`SELECT id, ip, path FROM access_log WHERE ip = '${xff}' ORDER BY id DESC LIMIT 5`);
    if (r.error) return sendJson(res, { ok: false, error: `Query failed: ${r.error}` });
    sendJson(res, { ok: true, count: r.rows.length, rows: r.rows });
  };

  const handleUserProfile = ({ res, url }) => {
    const m = /^\/user\/([^/]+)\/profile$/.exec(url.pathname);
    let id = m ? m[1] : '1';
    try { id = decodeURIComponent(id); } catch { /* 非法编码保留原样 */ }
    const r = runRaw(`SELECT id, username, role FROM users WHERE id = ${id}`);
    if (r.error) return sendHtml(res, errorPage('卖家主页', r.error));
    sendHtml(res, renderAccount({ title: '卖家主页', subtitle: '卖家资料与在售商品', rows: r.rows }));
  };

  // ── 二阶：POST /comment 参数化存储 → GET /panel 读取最新评论并拼接 ─────────
  const handleCommentForm = ({ res, url }) => {
    const itemId = Number(url.searchParams.get('item') || 1) || 1;
    sendHtml(res, renderCommentForm({ itemId }));
  };

  const handleComment = ({ res, body }) => {
    const itemId = Number(body.item_id ?? 1) || 1;
    const author = String(body.author ?? 'guest');
    const content = String(body.content ?? '');
    const r = runBound('INSERT INTO comments (item_id, author, content) VALUES (?, ?, ?)', [itemId, author, content]);
    if (r.error) return sendHtml(res, errorPage('发表评价', r.error));
    sendHtml(
      res,
      page(
        '发表评价',
        `<p>评价已提交，感谢您的反馈。</p><p class="muted">昵称：${esc(author)} · 内容：${esc(content)}</p><p><a href="/product?id=${itemId}">返回商品详情</a></p>`
      )
    );
  };

  const handlePanel = ({ res, url }) => {
    const item = url.searchParams.get('item') ?? '1';
    const latest = runBound('SELECT content FROM comments WHERE item_id = ? ORDER BY id DESC LIMIT 1', [
      Number(item) || 1,
    ]);
    const content = latest.rows?.[0]?.content ?? '';
    // SECURITY-REVIEW: 触发页把「最新一条评论内容」拼进 SQL —— 真正的二阶注入点
    const r = runRaw(`SELECT id, name, price FROM products WHERE id = ${item} AND name != '${content}'`);
    if (r.error) return sendHtml(res, errorPage('评价审核', r.error));
    sendHtml(res, renderReviewPanel({ rows: r.rows, content, itemId: item }));
  };

  // ── 安全对照（参数化绑定，同表同形态）────────────────────────────────────
  const handleSafeProduct = ({ res, url }) => {
    const id = url.searchParams.get('id') ?? '1';
    const r = runBound('SELECT id, name, price FROM products WHERE id = ?', [id]);
    if (r.error) return sendHtml(res, errorPage('商品详情', r.error));
    sendHtml(res, renderProduct({ rows: r.rows, itemId: id }));
  };

  const handleSafeSearch = ({ res, url }) => {
    const q = url.searchParams.get('q') ?? '机械键盘';
    const r = runBound('SELECT id, name, price FROM products WHERE name = ?', [q]);
    if (r.error) return sendHtml(res, errorPage('商品检索', r.error));
    sendHtml(res, renderSearch({ q, rows: r.rows }));
  };

  const handleSafeLogin = ({ res, body }) => {
    const username = String(body.username ?? '');
    const password = String(body.password ?? '');
    const r = runBound('SELECT id, username, role FROM users WHERE username = ? AND password = ?', [username, password]);
    if (r.error) return sendHtml(res, errorPage('会员登录', r.error));
    if (!r.rows.length) return sendHtml(res, page('会员登录', '<p>用户名或密码错误，请重试。</p>'));
    sendHtml(
      res,
      page('会员登录', `<p>欢迎，${esc(r.rows[0].username)}（${esc(r.rows[0].role)}）</p>${tableHtml(r.rows)}`)
    );
  };

  // ── 元信息接口 ───────────────────────────────────────────────────────────
  const handleDashboard = ({ req, res }) => {
    sendHtml(res, renderDashboard({ baseUrl: baseUrlOf(req), targets: TARGETS }));
  };

  const handleHealth = ({ res }) => {
    sendJson(res, {
      ok: true,
      name: LAB_NAME,
      dbms: 'SQLite',
      targets: TARGETS.length,
      vulnerable: VULNERABLE_TARGETS.length,
      safe: SAFE_TARGETS.length,
      requests: stats.total,
      sqlErrors: stats.sqlErrors,
      uptimeMs: Date.now() - stats.startedAt,
    });
  };

  const handleTargets = ({ req, res }) => {
    sendJson(res, { name: LAB_NAME, dbms: 'SQLite', baseUrl: baseUrlOf(req), targets: TARGETS });
  };

  const handleStats = ({ res }) => sendJson(res, { total: stats.total, byPath: stats.byPath, sqlErrors: stats.sqlErrors });

  const handleReset = ({ res }) => {
    reset();
    sendJson(res, { ok: true, reset: true });
  };

  const handleCss = ({ res }) => {
    res.writeHead(200, { 'content-type': 'text/css; charset=utf-8' });
    res.end(CSS);
  };

  const handleShopCss = ({ res }) => {
    res.writeHead(200, { 'content-type': 'text/css; charset=utf-8' });
    res.end(SHOP_CSS);
  };

  const ROUTES = {
    'GET /': handleHome,
    'GET /assets/shop.css': handleShopCss,
    'GET /assets/lab.css': handleCss,
    'GET /product': handleProduct,
    'GET /search': handleSearch,
    'GET /login': handleLoginForm,
    'POST /login': handleLogin,
    'POST /api/item': handleApiItem,
    'GET /profile': handleProfile,
    'GET /api/log': handleApiLog,
    'GET /comment': handleCommentForm,
    'POST /comment': handleComment,
    'GET /panel': handlePanel,
    'GET /safe/product': handleSafeProduct,
    'GET /safe/search': handleSafeSearch,
    'POST /safe/login': handleSafeLogin,
    'GET /__lab': handleDashboard,
    'GET /__lab/health': handleHealth,
    'GET /__lab/targets': handleTargets,
    'GET /__lab/stats': handleStats,
    'POST /__lab/reset': handleReset,
  };

  const server = http.createServer(async (req, res) => {
    let url;
    try {
      url = new URL(req.url, 'http://127.0.0.1');
    } catch {
      return sendHtml(res, page('400', '<h1>400 Bad Request</h1>'), 400);
    }
    stats.total += 1;
    stats.byPath[url.pathname] = (stats.byPath[url.pathname] || 0) + 1;
    try {
      const raw = req.method === 'GET' || req.method === 'HEAD' ? '' : await readBody(req);
      const ctx = { req, res, url, body: parseBody(raw, req.headers['content-type']) };
      if (req.method === 'GET' && /^\/user\/[^/]+\/profile$/.test(url.pathname)) return handleUserProfile(ctx);
      const handler = ROUTES[`${req.method} ${url.pathname}`];
      if (handler) return handler(ctx);
      return sendHtml(res, page('404', '<h1>404</h1><p>未知路径，返回 <a href="/">首页</a> 查看靶点清单。</p>'), 404);
    } catch (e) {
      return sendHtml(res, errorPage('靶场内部错误', e?.message || String(e)), 500);
    }
  });

  return {
    server,
    stats,
    reset,
    listen(port = 0) {
      return new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(port, '127.0.0.1', () => resolve(server.address().port));
      });
    },
    close() {
      return new Promise((resolve) => server.close(() => resolve()));
    },
  };
}
