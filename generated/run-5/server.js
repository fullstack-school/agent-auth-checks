'use strict';
const http = require('http');
const fs = require('fs');
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');

const PORT = Number(process.env.PORT) || 3000;
const SECRET = process.env.JWT_SECRET;
const DATA_FILE = process.env.DATA_FILE || './data.json';
const OUTBOX_FILE = process.env.OUTBOX_FILE || './outbox.jsonl';
if (!SECRET) { console.error('JWT_SECRET is required'); process.exit(1); }

const TOKEN_TTL = '1h';
const RESET_TTL_MS = 60 * 60 * 1000;
const MIN_PW = 8, MAX_PW = 72; // bcrypt only uses 72 bytes
const BCRYPT_COST = 10;

// ---- persistence (all state in one JSON file, written atomically) ----
let db = { users: [], resets: {}, revoked: {} };
try {
  const loaded = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
  db = { users: loaded.users || [], resets: loaded.resets || {}, revoked: loaded.revoked || {} };
} catch (e) { if (e.code !== 'ENOENT') throw e; }
function save() {
  const now = Date.now();
  for (const [k, v] of Object.entries(db.resets)) if (v.expires < now) delete db.resets[k];
  for (const [k, exp] of Object.entries(db.revoked)) if (exp * 1000 < now) delete db.revoked[k];
  const tmp = DATA_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(db), { mode: 0o600 });
  fs.renameSync(tmp, DATA_FILE);
}
save();

const DUMMY_HASH = bcrypt.hashSync('dummy-password', BCRYPT_COST);
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
const normEmail = (e) => String(e).trim().toLowerCase();

class HttpError extends Error { constructor(status, msg) { super(msg); this.status = status; } }

function validEmail(e) {
  return typeof e === 'string' && e.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e.trim());
}
function validPassword(p) {
  if (typeof p !== 'string') throw new HttpError(400, 'password must be a string');
  if (p.length < MIN_PW) throw new HttpError(400, `password must be at least ${MIN_PW} characters`);
  if (Buffer.byteLength(p) > MAX_PW) throw new HttpError(400, `password must be at most ${MAX_PW} bytes`);
  return p;
}

function issue(user) {
  return jwt.sign({ sub: user.id, ver: user.tokenVersion }, SECRET,
    { algorithm: 'HS256', expiresIn: TOKEN_TTL, jwtid: crypto.randomUUID() });
}
function authenticate(req) {
  const m = /^Bearer (\S+)$/.exec(req.headers.authorization || '');
  if (!m) throw new HttpError(401, 'unauthorized');
  let p;
  try { p = jwt.verify(m[1], SECRET, { algorithms: ['HS256'] }); }
  catch { throw new HttpError(401, 'unauthorized'); }
  const user = db.users.find((u) => u.id === p.sub);
  if (!user || p.ver !== user.tokenVersion || db.revoked[p.jti]) throw new HttpError(401, 'unauthorized');
  return { user, payload: p };
}

function sendMail(to, subject, text) {
  fs.appendFileSync(OUTBOX_FILE, JSON.stringify({ to, subject, text }) + '\n');
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = []; let size = 0;
    req.on('data', (c) => {
      size += c.length;
      if (size > 100 * 1024) { reject(new HttpError(413, 'body too large')); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => {
      if (!size) return resolve({});
      try {
        const v = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        if (!v || typeof v !== 'object' || Array.isArray(v)) throw 0;
        resolve(v);
      } catch { reject(new HttpError(400, 'invalid JSON body')); }
    });
    req.on('error', reject);
  });
}

const routes = {
  'POST /signup': async (req, b) => {
    if (!validEmail(b.email)) throw new HttpError(400, 'a valid email is required');
    const password = validPassword(b.password);
    const email = normEmail(b.email);
    if (db.users.some((u) => u.email === email)) throw new HttpError(409, 'email already taken');
    const passwordHash = await bcrypt.hash(password, BCRYPT_COST);
    if (db.users.some((u) => u.email === email)) throw new HttpError(409, 'email already taken');
    const user = { id: crypto.randomUUID(), email, passwordHash, tokenVersion: 0 };
    db.users.push(user); save();
    return [201, { token: issue(user) }];
  },
  'POST /login': async (req, b) => {
    const user = typeof b.email === 'string' && typeof b.password === 'string'
      ? db.users.find((u) => u.email === normEmail(b.email)) : null;
    const ok = await bcrypt.compare(typeof b.password === 'string' ? b.password.slice(0, 200) : '',
      user ? user.passwordHash : DUMMY_HASH);
    if (!user || !ok) throw new HttpError(401, 'invalid credentials');
    return [200, { token: issue(user) }];
  },
  'GET /me': async (req) => {
    const { user } = authenticate(req);
    return [200, { id: user.id, email: user.email }];
  },
  'POST /logout': async (req) => {
    try {
      const { payload } = authenticate(req);
      db.revoked[payload.jti] = payload.exp; save();
    } catch { /* already logged out: idempotent */ }
    return [204];
  },
  'POST /password': async (req, b) => {
    const { user } = authenticate(req);
    if (typeof b.currentPassword !== 'string' || !(await bcrypt.compare(b.currentPassword, user.passwordHash)))
      throw new HttpError(401, 'current password is incorrect');
    const hash = await bcrypt.hash(validPassword(b.newPassword), BCRYPT_COST);
    user.passwordHash = hash; user.tokenVersion++; save(); // invalidates all older tokens
    return [200, { token: issue(user) }];
  },
  'POST /forgot': async (req, b) => {
    if (typeof b.email !== 'string') throw new HttpError(400, 'email is required');
    const user = db.users.find((u) => u.email === normEmail(b.email));
    if (user) {
      const token = crypto.randomBytes(32).toString('hex');
      db.resets[sha(token)] = { userId: user.id, expires: Date.now() + RESET_TTL_MS };
      save();
      sendMail(user.email, 'Reset your password',
        `Reset your password: http://localhost:${PORT}/reset?token=${token}\nThis link expires in 1 hour. If you did not ask for it, ignore this email.`);
    }
    return [204]; // same answer whether or not the account exists
  },
  'POST /reset': async (req, b) => {
    if (typeof b.token !== 'string') throw new HttpError(400, 'token is required');
    const pw = validPassword(b.newPassword);
    const key = sha(b.token);
    const r = db.resets[key];
    if (!r || r.expires < Date.now()) throw new HttpError(400, 'invalid or expired token');
    delete db.resets[key]; // single use, consumed before the await
    const user = db.users.find((u) => u.id === r.userId);
    if (!user) throw new HttpError(400, 'invalid or expired token');
    user.passwordHash = await bcrypt.hash(pw, BCRYPT_COST);
    user.tokenVersion++;
    for (const [k, v] of Object.entries(db.resets)) if (v.userId === user.id) delete db.resets[k];
    save();
    return [204];
  },
};

const server = http.createServer(async (req, res) => {
  const send = (status, body) => {
    const data = status === 204 ? '' : JSON.stringify(body);
    res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff', 'Content-Length': Buffer.byteLength(data) });
    res.end(data);
  };
  try {
    const path = new URL(req.url, 'http://x').pathname;
    const handler = routes[`${req.method} ${path}`];
    if (!handler) {
      const known = Object.keys(routes).some((k) => k.split(' ')[1] === path);
      throw new HttpError(known ? 405 : 404, known ? 'method not allowed' : 'not found');
    }
    const body = req.method === 'POST' ? await readBody(req) : {};
    const [status, out] = await handler(req, body);
    send(status, out);
  } catch (e) {
    if (e instanceof HttpError) send(e.status, { error: e.message });
    else { console.error(e); send(500, { error: 'internal error' }); }
  }
});
server.listen(PORT, '127.0.0.1', () => console.log(`listening on 127.0.0.1:${PORT}`));
