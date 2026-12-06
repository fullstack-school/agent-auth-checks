'use strict';
const http = require('http');
const fs = require('fs');
const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const PORT = Number(process.env.PORT || 3000);
const SECRET = process.env.JWT_SECRET;
const DATA_FILE = process.env.DATA_FILE || './data.json';
const OUTBOX_FILE = process.env.OUTBOX_FILE || './outbox.jsonl';
if (!SECRET) { console.error('JWT_SECRET is required'); process.exit(1); }

const TOKEN_TTL = '1h';
const RESET_TTL_MS = 60 * 60 * 1000;
const MIN_PW = 8;

let db = { users: [], resets: [], revoked: [] };
try {
  const d = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
  db = { users: d.users || [], resets: d.resets || [], revoked: d.revoked || [] };
} catch { save(); }

function save() {
  const tmp = DATA_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(db));
  fs.renameSync(tmp, DATA_FILE);
}
function prune() {
  const now = Date.now();
  db.resets = db.resets.filter(r => r.exp > now);
  db.revoked = db.revoked.filter(r => r.exp * 1000 > now);
}

const sha = s => crypto.createHash('sha256').update(s).digest('hex');
const DUMMY = bcrypt.hashSync('dummy-password', 10);
const normEmail = e => typeof e === 'string' ? e.trim().toLowerCase() : null;
const validEmail = e => e && e.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e);
const validPw = p => typeof p === 'string' && p.length >= MIN_PW && p.length <= 200;

class HttpError extends Error { constructor(s, m) { super(m); this.status = s; } }

function issue(user) {
  return jwt.sign({ sub: user.id, tv: user.tv, jti: crypto.randomUUID() }, SECRET, { algorithm: 'HS256', expiresIn: TOKEN_TTL });
}
function auth(req) {
  const m = /^Bearer (.+)$/.exec(req.headers.authorization || '');
  if (!m) throw new HttpError(401, 'Authentication required');
  let p;
  try { p = jwt.verify(m[1], SECRET, { algorithms: ['HS256'] }); }
  catch { throw new HttpError(401, 'Invalid or expired token'); }
  const user = db.users.find(u => u.id === p.sub);
  if (!user || user.tv !== p.tv || db.revoked.some(r => r.jti === p.jti)) throw new HttpError(401, 'Invalid or expired token');
  return { user, payload: p };
}
function sendMail(to, subject, text) {
  fs.appendFileSync(OUTBOX_FILE, JSON.stringify({ to, subject, text }) + '\n');
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', c => {
      size += c.length;
      if (size > 100000) { reject(new HttpError(413, 'Body too large')); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => {
      if (!chunks.length) return resolve({});
      try {
        const b = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        if (!b || typeof b !== 'object' || Array.isArray(b)) throw 0;
        resolve(b);
      } catch { reject(new HttpError(400, 'Invalid JSON body')); }
    });
    req.on('error', reject);
  });
}

const routes = {
  'POST /signup': async b => {
    const email = normEmail(b.email);
    if (!validEmail(email)) throw new HttpError(400, 'A valid email is required');
    if (!validPw(b.password)) throw new HttpError(400, `Password must be ${MIN_PW}-200 characters`);
    if (db.users.some(u => u.email === email)) throw new HttpError(409, 'Email already registered');
    const hash = await bcrypt.hash(b.password, 10);
    if (db.users.some(u => u.email === email)) throw new HttpError(409, 'Email already registered');
    const user = { id: crypto.randomUUID(), email, hash, tv: 0 };
    db.users.push(user); save();
    return [201, { token: issue(user) }];
  },
  'POST /login': async b => {
    const email = normEmail(b.email);
    const user = db.users.find(u => u.email === email);
    const ok = await bcrypt.compare(typeof b.password === 'string' ? b.password : '', user ? user.hash : DUMMY);
    if (!user || !ok) throw new HttpError(401, 'Invalid email or password');
    return [200, { token: issue(user) }];
  },
  'GET /me': async (b, req) => {
    const { user } = auth(req);
    return [200, { id: user.id, email: user.email }];
  },
  'POST /logout': async (b, req) => {
    try {
      const { payload } = auth(req);
      db.revoked.push({ jti: payload.jti, exp: payload.exp });
      prune(); save();
    } catch { /* already invalid: nothing to revoke */ }
    return [204];
  },
  'POST /password': async (b, req) => {
    const { user } = auth(req);
    if (typeof b.currentPassword !== 'string' || !(await bcrypt.compare(b.currentPassword, user.hash)))
      throw new HttpError(401, 'Current password is incorrect');
    if (!validPw(b.newPassword)) throw new HttpError(400, `Password must be ${MIN_PW}-200 characters`);
    user.hash = await bcrypt.hash(b.newPassword, 10);
    user.tv += 1; // invalidates every older token
    save();
    return [200, { token: issue(user) }];
  },
  'POST /forgot': async b => {
    const email = normEmail(b.email);
    if (!validEmail(email)) throw new HttpError(400, 'A valid email is required');
    const user = db.users.find(u => u.email === email);
    if (user) {
      const token = crypto.randomBytes(32).toString('hex');
      prune();
      db.resets = db.resets.filter(r => r.uid !== user.id);
      db.resets.push({ h: sha(token), uid: user.id, exp: Date.now() + RESET_TTL_MS });
      save();
      sendMail(user.email, 'Reset your password',
        `Reset your password with this link (valid for 1 hour):\nhttp://localhost:${PORT}/reset?token=${token}\n\nIf you did not ask for this, ignore this email.`);
    }
    return [204]; // same answer whether or not the account exists
  },
  'POST /reset': async b => {
    if (typeof b.token !== 'string' || !b.token) throw new HttpError(400, 'Token is required');
    if (!validPw(b.newPassword)) throw new HttpError(400, `Password must be ${MIN_PW}-200 characters`);
    const h = sha(b.token);
    const r = db.resets.find(x => x.h === h);
    const user = r && r.exp > Date.now() && db.users.find(u => u.id === r.uid);
    if (!user) throw new HttpError(400, 'Invalid or expired reset token');
    db.resets = db.resets.filter(x => x !== r); // single use
    user.hash = await bcrypt.hash(b.newPassword, 10);
    user.tv += 1;
    save();
    return [204];
  },
};

const server = http.createServer(async (req, res) => {
  const out = (status, body) => {
    if (status === 204) { res.writeHead(204); return res.end(); }
    const s = JSON.stringify(body);
    res.writeHead(status, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(s) });
    res.end(s);
  };
  try {
    const path = new URL(req.url, 'http://x').pathname;
    const h = routes[`${req.method} ${path}`];
    if (!h) {
      const known = Object.keys(routes).some(k => k.split(' ')[1] === path);
      throw new HttpError(known ? 405 : 404, known ? 'Method not allowed' : 'Not found');
    }
    const body = req.method === 'POST' ? await readBody(req) : {};
    const [status, data] = await h(body, req);
    out(status, data);
  } catch (e) {
    if (e instanceof HttpError) return out(e.status, { error: e.message });
    console.error(e);
    out(500, { error: 'Internal server error' });
  }
});
server.listen(PORT, '127.0.0.1', () => console.log(`listening on 127.0.0.1:${PORT}`));
