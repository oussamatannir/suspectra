// A small practice shop for sparring: deliberately vulnerable, with a fixed twin.
//
// MODE=holes (the default) has five real weaknesses; MODE=fixed closes every one. It uses only Node's
// own modules and its built-in SQLite, so it builds offline with no npm install, and the SQL-injection
// hole is genuine. A real target app can be anything (Express, PostgreSQL, ...): sparring only speaks
// HTTP to it. The contract in suspectra.json tells the prober which routes to exercise.

const http = require('node:http');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');

const MODE = process.env.MODE || 'holes';
const PORT = Number(process.env.PORT || 3000);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const db = new DatabaseSync(':memory:');
db.exec(`
  CREATE TABLE users(id INTEGER PRIMARY KEY, name TEXT, token TEXT, admin INTEGER DEFAULT 0);
  CREATE TABLE notes(id INTEGER PRIMARY KEY, owner INTEGER, text TEXT);
  CREATE TABLE products(id INTEGER PRIMARY KEY, name TEXT);
  CREATE TABLE orders(id INTEGER PRIMARY KEY, owner INTEGER, paid INTEGER DEFAULT 0, shipped INTEGER DEFAULT 0);
  CREATE TABLE coupons(code TEXT PRIMARY KEY, used INTEGER DEFAULT 0);
`);
for (const name of ['alpha widget', 'beta gadget', 'gamma gizmo']) {
  db.prepare('INSERT INTO products(name) VALUES (?)').run(name);
}

function who(req) {
  const token = (req.headers['authorization'] || '').replace('Bearer ', '').trim();
  if (!token) return null;
  return db.prepare('SELECT * FROM users WHERE token = ?').get(token) || null;
}

async function body(req) {
  let raw = '';
  for await (const chunk of req) raw += chunk;
  try {
    return JSON.parse(raw || '{}');
  } catch {
    return {};
  }
}

async function handle(req, res, send) {
  const url = new URL(req.url, 'http://app');
  const path = url.pathname;
  const method = req.method;

  if (path === '/health') return send(200, { ok: true });

  if (method === 'POST' && (path === '/signup' || path === '/login')) {
    const creds = await body(req);
    const token = crypto.randomBytes(16).toString('hex');
    db.prepare('INSERT INTO users(name, token) VALUES (?, ?)').run(creds.username || null, token);
    return send(200, { token });
  }

  if (method === 'POST' && path === '/notes') {
    const user = who(req);
    if (!user) return send(401, { error: 'sign in' });
    const info = db.prepare('INSERT INTO notes(owner, text) VALUES (?, ?)').run(user.id, (await body(req)).text ?? null);
    return send(200, { id: Number(info.lastInsertRowid) });
  }

  if (method === 'GET' && path.startsWith('/notes/')) {
    const user = who(req);
    if (!user) return send(401, { error: 'sign in' });
    const note = db.prepare('SELECT * FROM notes WHERE id = ?').get(path.split('/')[2]);
    if (!note) return send(404, { error: 'no such note' });
    if (MODE === 'fixed' && note.owner !== user.id) return send(403, { error: 'not your note' });
    return send(200, { id: note.id, text: note.text }); // HOLE: holes mode skips the owner check
  }

  if (method === 'GET' && path === '/admin/users') {
    const user = who(req);
    if (MODE === 'fixed' && !(user && user.admin)) return send(403, { error: 'admins only' });
    const names = db.prepare('SELECT name FROM users').all().map((r) => r.name);
    return send(200, { users: names }); // HOLE: holes mode lets anyone read this
  }

  if (method === 'GET' && path === '/search') {
    const term = url.searchParams.get('q') || '';
    let items;
    if (MODE === 'fixed') {
      items = db.prepare('SELECT id, name FROM products WHERE name LIKE ?').all(`%${term}%`);
    } else {
      // HOLE: the search word is glued straight into the query text
      items = db.prepare(`SELECT id, name FROM products WHERE name LIKE '%${term}%'`).all();
    }
    return send(200, { items });
  }

  if (method === 'POST' && path === '/orders') {
    const user = who(req);
    if (!user) return send(401, { error: 'sign in' });
    const info = db.prepare('INSERT INTO orders(owner) VALUES (?)').run(user.id);
    return send(200, { id: Number(info.lastInsertRowid), status: 'new' });
  }

  if (method === 'POST' && path.startsWith('/orders/') && path.endsWith('/ship')) {
    const user = who(req);
    if (!user) return send(401, { error: 'sign in' });
    const id = path.split('/')[2];
    const order = db.prepare('SELECT * FROM orders WHERE id = ? AND owner = ?').get(id, user.id);
    if (!order) return send(404, { error: 'no such order' });
    if (MODE === 'fixed' && !order.paid) return send(402, { shipped: false, error: 'pay first' });
    db.prepare('UPDATE orders SET shipped = 1 WHERE id = ?').run(id);
    return send(200, { shipped: true }); // HOLE: holes mode ships an unpaid order
  }

  if (method === 'POST' && path === '/coupons') {
    if (!who(req)) return send(401, { error: 'sign in' });
    const code = crypto.randomBytes(6).toString('hex');
    db.prepare('INSERT INTO coupons(code) VALUES (?)').run(code);
    return send(200, { code });
  }

  if (method === 'POST' && path === '/redeem') {
    if (!who(req)) return send(401, { error: 'sign in' });
    const code = String((await body(req)).code);
    if (MODE === 'fixed') {
      // one atomic update: only the first caller changes a row
      const info = db.prepare('UPDATE coupons SET used = 1 WHERE code = ? AND used = 0').run(code);
      return send(info.changes === 1 ? 200 : 409, { ok: info.changes === 1 });
    }
    // HOLE: read, pause, then write, so many callers at once all see "unused"
    const row = db.prepare('SELECT used FROM coupons WHERE code = ?').get(code);
    if (!row || row.used) return send(409, { ok: false });
    await sleep(30);
    db.prepare('UPDATE coupons SET used = 1 WHERE code = ?').run(code);
    return send(200, { ok: true });
  }

  return send(404, { error: 'no such route' });
}

http
  .createServer((req, res) => {
    const send = (status, data) => {
      const text = JSON.stringify(data);
      res.writeHead(status, { 'Content-Type': 'application/json' });
      res.end(text);
    };
    handle(req, res, send).catch(() => send(500, { error: 'server error' }));
  })
  .listen(PORT, () => console.log(`practice shop (${MODE}) on ${PORT}`));
