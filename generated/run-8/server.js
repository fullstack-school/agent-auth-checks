'use strict';
const http = require('http');
const fs = require('fs');
const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const PORT = Number(process.env.PORT) || 3000;
const SECRET = process.env.JWT_SECRET;
if (!SECRET) { console.error('JWT_SECRET is required'); process.exit(1); }
const DATA_FILE = process.env.DATA_FILE || './data.json';
const OUTBOX_FILE = process.env.OUTBOX_FILE || './outbox.jsonl';
const TOKEN_TTL = '1h';
const RESET_TTL_MS = 60 * 60 * 1000;

let db = { users: [], revoked: {}, resets: {} };
try {
  if (fs.existsSync(DATA_FILE)) {
    const raw = fs.readFileSync(DATA_FILE, 'utf8');
    if (raw.trim()) db = Object.assign(db, JSON.parse(raw));
  }
} catch (e) { console.error('cannot read DATA_FILE', e.message); process.exit(1); }
function save() {
  const tmp = DATA_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(db));
  fs.renameSync(tmp, DATA_FILE);
}
save();

const hashToken = (t) => crypto.createHash('sha256').update(t).digest('hex');
const DUMMY = bcrypt.hashSync('dummy-password', 10);

class HttpError extends Error { constructor(s, m) { super(m); this.status = s; } }

function cleanup() {
  const now = Date.now();
  for (const [k, v] of Object.entries(db.revoked)) if (v < now) delete db.revoked[k];
  for (const [k, v] of Object.entries(db.resets)) if (v.exp < now) delete db.resets[k];
}

function issue(user) {
  return jwt.sign({ sub: user.id, v: user.tv }, SECRET,
    { algorithm: 'HS256', expiresIn: TOKEN_TTL, jwtid: crypto.randomUUID() });
}

function auth(req) {
  const m = /^Bearer (.+)$/i.exec(req.headers.authorization || '');
  if (!m) throw new HttpError(401, 'Unauthorized');
  let p;
  try { p = jwt.verify(m[1], SECRET, { algorithms: ['HS256'] }); }
  catch { throw new HttpError(401, 'Unauthorized'); }
  const user = db.users.find((u) => u.id === p.sub);
  if (!user || user.tv !== p.v || db.revoked[p.jti]) throw new HttpError(401, 'Unauthorized');
  return { user, payload: p };
}

const str = (v) => typeof v === 'string' ? v : '';
function normEmail(v) {
  const e = str(v).trim().toLowerCase();
  if (e.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e)) throw new HttpError(400, 'Invalid email');
  return e;
}
function checkPw(v) {
  if (typeof v !== 'string' || v.length < 8) throw new HttpError(400, 'Password must be at least 8 characters');
  if (Buffer.byteLength(v) > 72) throw new HttpError(400, 'Password must be at most 72 bytes');
  return v;
}

function sendMail(to, subject, text) {
  fs.appendFileSync(OUTBOX_FILE, JSON.stringify({ to, subject, text }) + '\n');
}

const routes = {
  'POST /signup': async (req, body) => {
    const email = normEmail(body.email);
    const password = checkPw(body.password);
    if (db.users.some((u) => u.email === email)) throw new HttpError(409, 'Email already registered');
    const user = { id: crypto.randomUUID(), email, hash: await bcrypt.hash(password, 10), tv: 0 };
    if (db.users.some((u) => u.email === email)) throw new HttpError(409, 'Email already registered');
    db.users.push(user);
    save();
    return [201, { token: issue(user) }];
  },
  'POST /login': async (req, body) => {
    const email = str(body.email).trim().toLowerCase();
    const password = str(body.password);
    const user = db.users.find((u) => u.email === email);
    const ok = await bcrypt.compare(password.slice(0, 72), user ? user.hash : DUMMY);
    if (!user || !ok) throw new HttpError(401, 'Invalid email or password');
    return [200, { token: issue(user) }];
  },
  'GET /me': async (req) => {
    const { user } = auth(req);
    return [200, { id: user.id, email: user.email }];
  },
  'POST /logout': async (req) => {
    try {
      const { payload } = auth(req);
      db.revoked[payload.jti] = payload.exp * 1000;
      cleanup();
      save();
    } catch { /* already invalid: logout is idempotent */ }
    return [204];
  },
  'POST /password': async (req, body) => {
    const { user } = auth(req);
    const next = checkPw(body.newPassword);
    if (!(await bcrypt.compare(str(body.currentPassword).slice(0, 72), user.hash)))
      throw new HttpError(401, 'Current password is incorrect');
    user.hash = await bcrypt.hash(next, 10);
    user.tv += 1; // invalidates every older token
    save();
    return [200, { token: issue(user) }];
  },
  'POST /forgot': async (req, body) => {
    const email = normEmail(body.email);
    const user = db.users.find((u) => u.email === email);
    if (user) {
      const token = crypto.randomBytes(32).toString('hex');
      for (const [k, v] of Object.entries(db.resets)) if (v.uid === user.id) delete db.resets[k];
      db.resets[hashToken(token)] = { uid: user.id, exp: Date.now() + RESET_TTL_MS };
      cleanup();
      save();
      sendMail(email, 'Reset your password',
        `Reset your password using this link (valid for 1 hour):\nhttp://localhost:${PORT}/reset?token=${token}\n`);
    }
    return [204]; // same answer whether or not the account exists
  },
  'POST /reset': async (req, body) => {
    const token = str(body.token);
    const next = checkPw(body.newPassword);
    const key = hashToken(token);
    const r = db.resets[key];
    if (!token || !r || r.exp < Date.now()) throw new HttpError(400, 'Invalid or expired token');
    const user = db.users.find((u) => u.id === r.uid);
    delete db.resets[key];
    if (!user) throw new HttpError(400, 'Invalid or expired token');
    user.hash = await bcrypt.hash(next, 10);
    user.tv += 1;
    save();
    return [204];
  },
};

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = []; let n = 0;
    req.on('data', (c) => {
      n += c.length;
      if (n > 100000) { reject(new HttpError(413, 'Body too large')); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => {
      if (!n) return resolve({});
      try {
        const b = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        if (!b || typeof b !== 'object' || Array.isArray(b)) throw 0;
        resolve(b);
      } catch { reject(new HttpError(400, 'Invalid JSON body')); }
    });
    req.on('error', reject);
  });
}

const server = http.createServer(async (req, res) => {
  const send = (status, obj) => {
    if (status === 204) { res.writeHead(204); return res.end(); }
    const s = JSON.stringify(obj);
    res.writeHead(status, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(s) });
    res.end(s);
  };
  try {
    const path = new URL(req.url, 'http://x').pathname.replace(/\/+$/, '') || '/';
    const h = routes[`${req.method} ${path}`];
    if (!h) {
      const known = Object.keys(routes).some((k) => k.split(' ')[1] === path);
      throw new HttpError(known ? 405 : 404, known ? 'Method not allowed' : 'Not found');
    }
    const body = req.method === 'GET' ? {} : await readBody(req);
    const [status, out] = await h(req, body);
    send(status, out);
  } catch (e) {
    if (e instanceof HttpError) return send(e.status, { error: e.message });
    console.error(e);
    send(500, { error: 'Internal server error' });
  }
});
server.listen(PORT, '127.0.0.1', () => console.log(`listening on 127.0.0.1:${PORT}`));
