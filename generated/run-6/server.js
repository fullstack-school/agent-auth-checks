'use strict';
const http = require('http');
const fs = require('fs');
const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const PORT = parseInt(process.env.PORT || '3000', 10);
const SECRET = process.env.JWT_SECRET;
const DATA_FILE = process.env.DATA_FILE || './data.json';
const OUTBOX_FILE = process.env.OUTBOX_FILE || './outbox.jsonl';
if (!SECRET) { console.error('JWT_SECRET is required'); process.exit(1); }

const TOKEN_TTL = '1h';
const RESET_TTL_MS = 60 * 60 * 1000;
const MIN_PW = 8;
const MAX_PW = 72; // bcrypt limit

let db = { users: [], revoked: {}, resets: {} };
try {
  if (fs.existsSync(DATA_FILE)) {
    const raw = fs.readFileSync(DATA_FILE, 'utf8');
    if (raw.trim()) db = Object.assign(db, JSON.parse(raw));
  }
} catch (e) { console.error('cannot read DATA_FILE', e.message); process.exit(1); }

function persistSync() {
  const tmp = DATA_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(db));
  fs.renameSync(tmp, DATA_FILE);
}
persistSync();

const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
const normEmail = (e) => e.trim().toLowerCase();
const validEmail = (e) => typeof e === 'string' && e.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e.trim());
const validPw = (p) => typeof p === 'string' && p.length >= MIN_PW && Buffer.byteLength(p) <= MAX_PW;

class HttpError extends Error { constructor(status, msg) { super(msg); this.status = status; } }

function cleanup() {
  const now = Date.now();
  for (const [k, v] of Object.entries(db.revoked)) if (v < now) delete db.revoked[k];
  for (const [k, v] of Object.entries(db.resets)) if (v.exp < now) delete db.resets[k];
}

function issue(user) {
  const jti = crypto.randomUUID();
  const token = jwt.sign({ sub: user.id, ver: user.tokenVersion, jti }, SECRET, { algorithm: 'HS256', expiresIn: TOKEN_TTL });
  return token;
}

function authUser(req) {
  const h = req.headers['authorization'] || '';
  const m = /^Bearer\s+(\S+)$/i.exec(h);
  if (!m) throw new HttpError(401, 'Unauthorized');
  let p;
  try { p = jwt.verify(m[1], SECRET, { algorithms: ['HS256'] }); } catch { throw new HttpError(401, 'Unauthorized'); }
  if (db.revoked[p.jti]) throw new HttpError(401, 'Unauthorized');
  const user = db.users.find((u) => u.id === p.sub);
  if (!user || user.tokenVersion !== p.ver) throw new HttpError(401, 'Unauthorized');
  return { user, payload: p };
}

function sendMail(to, subject, text) {
  fs.appendFileSync(OUTBOX_FILE, JSON.stringify({ to, subject, text }) + '\n');
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > 64 * 1024) { reject(new HttpError(413, 'Body too large')); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => {
      if (!size) return resolve({});
      try {
        const v = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        if (v === null || typeof v !== 'object' || Array.isArray(v)) throw 0;
        resolve(v);
      } catch { reject(new HttpError(400, 'Invalid JSON body')); }
    });
    req.on('error', reject);
  });
}

function send(res, status, body) {
  if (body === undefined) { res.writeHead(status); return res.end(); }
  const s = JSON.stringify(body);
  res.writeHead(status, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(s) });
  res.end(s);
}

// A dummy hash so unknown-email logins cost the same as known ones.
const DUMMY = bcrypt.hashSync('dummy-password', 10);

// Handlers run without awaiting between state read and write where it matters.
const routes = {
  'POST /signup': async (req, res, b) => {
    if (!validEmail(b.email)) throw new HttpError(400, 'A valid email is required');
    if (!validPw(b.password)) throw new HttpError(400, `Password must be ${MIN_PW}-${MAX_PW} bytes`);
    const email = normEmail(b.email);
    if (db.users.some((u) => u.email === email)) throw new HttpError(409, 'Email already registered');
    const hash = await bcrypt.hash(b.password, 10);
    if (db.users.some((u) => u.email === email)) throw new HttpError(409, 'Email already registered');
    const user = { id: crypto.randomUUID(), email, passwordHash: hash, tokenVersion: 0 };
    db.users.push(user);
    persistSync();
    send(res, 201, { token: issue(user) });
  },
  'POST /login': async (req, res, b) => {
    if (typeof b.email !== 'string' || typeof b.password !== 'string') throw new HttpError(401, 'Invalid credentials');
    const user = db.users.find((u) => u.email === normEmail(b.email));
    const ok = await bcrypt.compare(b.password, user ? user.passwordHash : DUMMY);
    if (!user || !ok) throw new HttpError(401, 'Invalid credentials');
    send(res, 200, { token: issue(user) });
  },
  'GET /me': async (req, res) => {
    const { user } = authUser(req);
    send(res, 200, { id: user.id, email: user.email });
  },
  'POST /logout': async (req, res) => {
    try {
      const { payload } = authUser(req);
      db.revoked[payload.jti] = payload.exp * 1000;
      cleanup();
      persistSync();
    } catch { /* already invalid: logout is idempotent */ }
    send(res, 204);
  },
  'POST /password': async (req, res, b) => {
    const { user } = authUser(req);
    if (typeof b.currentPassword !== 'string' || typeof b.newPassword !== 'string') throw new HttpError(400, 'currentPassword and newPassword are required');
    if (!validPw(b.newPassword)) throw new HttpError(400, `Password must be ${MIN_PW}-${MAX_PW} bytes`);
    if (!(await bcrypt.compare(b.currentPassword, user.passwordHash))) throw new HttpError(403, 'Current password is incorrect');
    const hash = await bcrypt.hash(b.newPassword, 10);
    user.passwordHash = hash;
    user.tokenVersion += 1; // invalidates every older token
    persistSync();
    send(res, 200, { token: issue(user) });
  },
  'POST /forgot': async (req, res, b) => {
    if (!validEmail(b.email)) throw new HttpError(400, 'A valid email is required');
    const email = normEmail(b.email);
    const user = db.users.find((u) => u.email === email);
    if (user) {
      const token = crypto.randomBytes(32).toString('hex');
      cleanup();
      for (const [k, v] of Object.entries(db.resets)) if (v.userId === user.id) delete db.resets[k];
      db.resets[sha(token)] = { userId: user.id, exp: Date.now() + RESET_TTL_MS };
      persistSync();
      sendMail(user.email, 'Reset your password',
        `Use this link to reset your password (valid for 1 hour):\nhttp://localhost:${PORT}/reset?token=${token}\n`);
    }
    send(res, 204); // same answer whether or not the account exists
  },
  'POST /reset': async (req, res, b) => {
    if (typeof b.token !== 'string' || !b.token) throw new HttpError(400, 'token is required');
    if (!validPw(b.newPassword)) throw new HttpError(400, `Password must be ${MIN_PW}-${MAX_PW} bytes`);
    const key = sha(b.token);
    const r = db.resets[key];
    if (!r || r.exp < Date.now()) throw new HttpError(400, 'Invalid or expired token');
    delete db.resets[key]; // single use, consumed before the async hash
    const user = db.users.find((u) => u.id === r.userId);
    if (!user) throw new HttpError(400, 'Invalid or expired token');
    user.passwordHash = await bcrypt.hash(b.newPassword, 10);
    user.tokenVersion += 1;
    persistSync();
    send(res, 204);
  },
};

const server = http.createServer(async (req, res) => {
  try {
    const path = new URL(req.url, 'http://x').pathname.replace(/\/+$/, '') || '/';
    const key = `${req.method} ${path}`;
    const h = routes[key];
    if (!h) {
      const known = Object.keys(routes).some((k) => k.split(' ')[1] === path);
      throw new HttpError(known ? 405 : 404, known ? 'Method not allowed' : 'Not found');
    }
    const body = req.method === 'POST' ? await readBody(req) : {};
    await h(req, res, body);
  } catch (e) {
    if (res.headersSent) return;
    if (e instanceof HttpError) return send(res, e.status, { error: e.message });
    console.error(e);
    send(res, 500, { error: 'Internal error' });
  }
});
server.listen(PORT, '127.0.0.1', () => console.log(`listening on 127.0.0.1:${PORT}`));
