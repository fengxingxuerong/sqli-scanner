// bench/fixtures/pg-lab/server.mjs
// 受控 PostgreSQL 对照靶场：同一张表上并排放「拼接」与「参数化」两条路径。
// 真值由构造保证（vuln 端点字符串拼接；safe 端点参数绑定），仅用于验证 DBMS 适配，
// 不代表任何第三方应用的真实漏洞。
import http from 'node:http';
import pg from 'pg';

const PORT = Number(process.env.PG_LAB_PORT || 5055);
const pool = new pg.Pool({
  host: process.env.PGHOST || '127.0.0.1',
  port: Number(process.env.PGPORT || 5433),
  user: process.env.PGUSER || 'postgres',
  password: process.env.PGPASSWORD || 'postgres',
  database: process.env.PGDATABASE || 'peerlab',
});

const send = (res, code, obj) => {
  const body = JSON.stringify(obj);
  res.writeHead(code, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) });
  res.end(body);
};

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://127.0.0.1:${PORT}`);
  try {
    if (url.pathname === '/user') {
      const id = url.searchParams.get('id') ?? '1';
      // 故意拼接（数值上下文）
      const { rows } = await pool.query(`SELECT id, username, email FROM users WHERE id = ${id}`);
      return send(res, 200, { data: rows });
    }
    if (url.pathname === '/user-string') {
      const name = url.searchParams.get('name') ?? 'alice';
      // 故意拼接（字符串上下文）
      const { rows } = await pool.query(`SELECT id, username, email FROM users WHERE username = '${name}'`);
      return send(res, 200, { data: rows });
    }
    if (url.pathname === '/safe') {
      const name = url.searchParams.get('name') ?? 'alice';
      // 参数化（文本列：非法字符只返回空结果，不会 500，避免把「参数化」误判成报错注入）
      const { rows } = await pool.query('SELECT id, username, email FROM users WHERE username = $1', [name]);
      return send(res, 200, { data: rows });
    }
    if (url.pathname === '/health') return send(res, 200, { ok: true });
    return send(res, 404, { error: 'not found' });
  } catch (e) {
    return send(res, 500, { error: String(e.message || e) });
  }
});

server.listen(PORT, '127.0.0.1', () => console.log(`pg-lab on ${PORT}`));