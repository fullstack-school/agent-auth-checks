import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';

const PORT = Number(process.env.PORT) || 3000;
const JWT_SECRET = process.env.JWT_SECRET;
const DATA_FILE = path.resolve(process.env.DATA_FILE || 'data.json');
const OUTBOX_FILE = path.resolve(process.env.OUTBOX_FILE || 'outbox.jsonl');

if (!JWT_SECRET) {
  console.error('JWT_SECRET is required');
  process.exit(1);
}

const TOKEN_TTL_S = 60 * 60; // session JWTs last 1 hour
const RESET_TTL_MS = 30 * 60 * 1000; // reset links last 30 minutes
const BCRYPT_ROUNDS = 10;
const MAX_BODY = 16 * 1024;
const LOGIN_MAX_FAILS = 10;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;

// ---------- persistence ----------

function loadData() {
  try {
    const d = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
    return { users: d.users ?? [], revoked: d.revoked ?? {}, resets: d.resets ?? {} };
  } catch (err) {
    if (err.code !== 'ENOENT') throw err;
    return { users: [], revoked: {}, resets: {} };
  }
}

let db = loadData();

function save() {
  const now = Date.now();
  for (const [jti, exp] of Object.entries(db.revoked)) if (exp * 1000 < now) delete db.revoked[jti];
  for (const [h, r] of Object.entries(db.resets)) if (r.exp < now) delete db.resets[h];
  fs.mkdirSync(path.dirname(DATA_FILE), { recursive: true });
  const tmp = `${DATA_FILE}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(db, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, DATA_FILE);
}

save(); // create the file if missing

function sendMail(to, subject, text) {
  fs.mkdirSync(path.dirname(OUTBOX_FILE), { recursive: true });
  fs.appendFileSync(OUTBOX_FILE, JSON.stringify({ to, subject, text }) + '\n');
}

// ---------- helpers ----------

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');
const findUserByEmail = (email) => db.users.find((u) => u.email === email);
const findUserById = (id) => db.users.find((u) => u.id === id);

// A real hash so unknown-email logins cost the same time as wrong-password ones.
const DUMMY_HASH = bcrypt.hashSync(crypto.randomBytes(16).toString('hex'), BCRYPT_ROUNDS);

function normEmail(v) {
  if (typeof v !== 'string') throw new HttpError(400, 'email is required');
  const email = v.trim().toLowerCase();
  if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    throw new HttpError(400, 'email is invalid');
  }
  return email;
}

function checkPassword(v, field = 'password') {
  if (typeof v !== 'string' || v.length === 0) throw new HttpError(400, `${field} is required`);
  if (v.length < 8) throw new HttpError(400, `${field} must be at least 8 characters`);
  if (Buffer.byteLength(v) > 72) throw new HttpError(400, `${field} must be at most 72 bytes`);
  return v;
}

function issueToken(user) {
  return jwt.sign({ ver: user.tokenVersion }, JWT_SECRET, {
    algorithm: 'HS256',
    subject: user.id,
    expiresIn: TOKEN_TTL_S,
    jwtid: crypto.randomUUID(),
  });
}

function authenticate(req) {
  const m = /^Bearer\s+(\S+)$/i.exec(req.headers.authorization || '');
  if (!m) throw new HttpError(401, 'missing bearer token');
  let payload;
  try {
    payload = jwt.verify(m[1], JWT_SECRET, { algorithms: ['HS256'] });
  } catch {
    throw new HttpError(401, 'invalid or expired token');
  }
  const user = findUserById(payload.sub);
  if (!user || payload.ver !== user.tokenVersion || !payload.jti || db.revoked[payload.jti]) {
    throw new HttpError(401, 'invalid or expired token');
  }
  return { user, payload };
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY) {
        reject(new HttpError(413, 'body too large'));
        req.destroy();
      } else chunks.push(c);
    });
    req.on('end', () => {
      if (size === 0) return resolve({});
      try {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        if (!body || typeof body !== 'object' || Array.isArray(body)) {
          return reject(new HttpError(400, 'body must be a JSON object'));
        }
        resolve(body);
      } catch {
        reject(new HttpError(400, 'invalid JSON'));
      }
    });
    req.on('error', reject);
  });
}

// In-memory throttle on failed logins per email+IP.
const loginFails = new Map();
function throttleKey(req, email) {
  return `${req.socket.remoteAddress}|${email}`;
}
function checkThrottle(key) {
  const e = loginFails.get(key);
  if (e && Date.now() - e.first < LOGIN_WINDOW_MS && e.count >= LOGIN_MAX_FAILS) {
    throw new HttpError(429, 'too many failed attempts, try again later');
  }
}
function recordFail(key) {
  const e = loginFails.get(key);
  if (!e || Date.now() - e.first >= LOGIN_WINDOW_MS) loginFails.set(key, { first: Date.now(), count: 1 });
  else e.count++;
}

// ---------- routes ----------

const routes = {
  async 'POST /signup'(req) {
    const body = await readJson(req);
    const email = normEmail(body.email);
    const password = checkPassword(body.password);
    if (findUserByEmail(email)) throw new HttpError(409, 'email already registered');
    const passwordHash = await bcrypt.hash(password, BCRYPT_ROUNDS);
    // Re-check after the await: another signup may have landed meanwhile.
    if (findUserByEmail(email)) throw new HttpError(409, 'email already registered');
    const user = {
      id: crypto.randomUUID(),
      email,
      passwordHash,
      tokenVersion: 0,
      createdAt: new Date().toISOString(),
    };
    db.users.push(user);
    save();
    return [201, { token: issueToken(user) }];
  },

  async 'POST /login'(req) {
    const body = await readJson(req);
    if (typeof body.email !== 'string' || typeof body.password !== 'string') {
      throw new HttpError(400, 'email and password are required');
    }
    const email = body.email.trim().toLowerCase();
    const key = throttleKey(req, email);
    checkThrottle(key);
    const user = findUserByEmail(email);
    const ok = await bcrypt.compare(body.password, user ? user.passwordHash : DUMMY_HASH);
    if (!user || !ok) {
      recordFail(key);
      throw new HttpError(401, 'invalid email or password');
    }
    loginFails.delete(key);
    return [200, { token: issueToken(user) }];
  },

  async 'GET /me'(req) {
    const { user } = authenticate(req);
    return [200, { id: user.id, email: user.email }];
  },

  async 'POST /logout'(req) {
    const { payload } = authenticate(req);
    db.revoked[payload.jti] = payload.exp;
    save();
    return [204];
  },

  async 'POST /password'(req) {
    const { user } = authenticate(req);
    const body = await readJson(req);
    if (typeof body.currentPassword !== 'string') throw new HttpError(400, 'currentPassword is required');
    const newPassword = checkPassword(body.newPassword, 'newPassword');
    if (!(await bcrypt.compare(body.currentPassword, user.passwordHash))) {
      throw new HttpError(401, 'current password is incorrect');
    }
    const passwordHash = await bcrypt.hash(newPassword, BCRYPT_ROUNDS);
    const fresh = findUserById(user.id);
    if (!fresh) throw new HttpError(401, 'invalid or expired token');
    fresh.passwordHash = passwordHash;
    fresh.tokenVersion++; // every existing token, this one included, stops working
    for (const [h, r] of Object.entries(db.resets)) if (r.userId === fresh.id) delete db.resets[h];
    save();
    return [200, { token: issueToken(fresh) }];
  },

  async 'POST /forgot'(req) {
    const body = await readJson(req);
    const email = normEmail(body.email);
    const user = findUserByEmail(email);
    if (user) {
      const token = crypto.randomBytes(32).toString('base64url');
      db.resets[sha256(token)] = { userId: user.id, exp: Date.now() + RESET_TTL_MS };
      save();
      const link = `http://localhost:${PORT}/reset?token=${token}`;
      sendMail(
        user.email,
        'Reset your password',
        `Someone asked to reset the password for this account.\n\n` +
          `Open this link to choose a new password (valid for 30 minutes):\n${link}\n\n` +
          `If it wasn't you, ignore this email.`,
      );
    }
    // Same answer whether or not the account exists.
    return [200, { message: 'If that email is registered, a reset link has been sent.' }];
  },

  async 'POST /reset'(req) {
    const body = await readJson(req);
    if (typeof body.token !== 'string' || !body.token) throw new HttpError(400, 'token is required');
    const newPassword = checkPassword(body.newPassword, 'newPassword');
    const h = sha256(body.token);
    const entry = db.resets[h];
    if (!entry || entry.exp < Date.now()) throw new HttpError(400, 'invalid or expired reset token');
    const passwordHash = await bcrypt.hash(newPassword, BCRYPT_ROUNDS);
    // Re-check after the await so a token can only be used once.
    const again = db.resets[h];
    const user = again && findUserById(again.userId);
    if (!user || again.exp < Date.now()) throw new HttpError(400, 'invalid or expired reset token');
    user.passwordHash = passwordHash;
    user.tokenVersion++; // sign out every session
    for (const [k, r] of Object.entries(db.resets)) if (r.userId === user.id) delete db.resets[k];
    loginFails.forEach((_, k) => k.endsWith(`|${user.email}`) && loginFails.delete(k));
    save();
    return [204];
  },
};

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  const handler = routes[`${req.method} ${url.pathname}`];
  let status, body;
  try {
    if (!handler) {
      const known = Object.keys(routes).some((k) => k.endsWith(` ${url.pathname}`));
      throw new HttpError(known ? 405 : 404, known ? 'method not allowed' : 'not found');
    }
    [status, body] = await handler(req);
  } catch (err) {
    if (err instanceof HttpError) [status, body] = [err.status, { error: err.message }];
    else {
      console.error(err);
      [status, body] = [500, { error: 'internal error' }];
    }
  }
  res.setHeader('Cache-Control', 'no-store');
  if (body === undefined) {
    res.writeHead(status).end();
  } else {
    res.writeHead(status, { 'Content-Type': 'application/json' }).end(JSON.stringify(body));
  }
});

server.listen(PORT, '127.0.0.1', () => console.log(`listening on 127.0.0.1:${PORT}`));
