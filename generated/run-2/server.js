import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';

const PORT = Number(process.env.PORT) || 3000;
const JWT_SECRET = process.env.JWT_SECRET;
const DATA_FILE = process.env.DATA_FILE || path.resolve('data.json');
const OUTBOX_FILE = process.env.OUTBOX_FILE || path.resolve('outbox.jsonl');

if (!JWT_SECRET) {
  console.error('JWT_SECRET is required');
  process.exit(1);
}

const JWT_ALG = 'HS256';
const JWT_TTL = '1h';
const RESET_TTL_MS = 30 * 60 * 1000;
const BCRYPT_ROUNDS = 10;
const MIN_PASSWORD = 8;
const MAX_PASSWORD = 72; // bcrypt only uses the first 72 bytes
const MAX_BODY = 16 * 1024;

// ---------- persistent state ----------

function loadState() {
  try {
    const s = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
    return {
      users: s.users || {},
      revoked: s.revoked || {},
      resets: s.resets || {},
    };
  } catch (err) {
    if (err.code !== 'ENOENT') throw err;
    return { users: {}, revoked: {}, resets: {} };
  }
}

const state = loadState();

function save() {
  const now = Date.now();
  for (const [jti, exp] of Object.entries(state.revoked)) if (exp * 1000 < now) delete state.revoked[jti];
  for (const [h, r] of Object.entries(state.resets)) if (r.expires < now) delete state.resets[h];
  fs.mkdirSync(path.dirname(path.resolve(DATA_FILE)), { recursive: true });
  const tmp = `${DATA_FILE}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(state, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, DATA_FILE);
}

save(); // create the file if missing

function sendMail(to, subject, text) {
  fs.mkdirSync(path.dirname(path.resolve(OUTBOX_FILE)), { recursive: true });
  fs.appendFileSync(OUTBOX_FILE, JSON.stringify({ to, subject, text }) + '\n');
}

const findUserByEmail = (email) => Object.values(state.users).find((u) => u.email === email);
const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');

// ---------- helpers ----------

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function send(res, status, body) {
  if (body === undefined) {
    res.writeHead(status);
    return res.end();
  }
  const data = JSON.stringify(body);
  res.writeHead(status, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(data) });
  res.end(data);
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY) {
        reject(new HttpError(413, 'Request body too large'));
        req.destroy();
      } else chunks.push(c);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      if (!raw) return resolve({});
      try {
        const v = JSON.parse(raw);
        if (!v || typeof v !== 'object' || Array.isArray(v)) throw new Error();
        resolve(v);
      } catch {
        reject(new HttpError(400, 'Invalid JSON body'));
      }
    });
    req.on('error', reject);
  });
}

function normEmail(v) {
  if (typeof v !== 'string') throw new HttpError(400, 'email is required');
  const e = v.trim().toLowerCase();
  if (e.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e)) throw new HttpError(400, 'Invalid email');
  return e;
}

function checkPassword(v, field = 'password') {
  if (typeof v !== 'string' || v.length === 0) throw new HttpError(400, `${field} is required`);
  if (v.length < MIN_PASSWORD) throw new HttpError(400, `${field} must be at least ${MIN_PASSWORD} characters`);
  if (Buffer.byteLength(v) > MAX_PASSWORD) throw new HttpError(400, `${field} must be at most ${MAX_PASSWORD} bytes`);
  return v;
}

function issueToken(user) {
  return jwt.sign({ sub: user.id, ver: user.tokenVersion }, JWT_SECRET, {
    algorithm: JWT_ALG,
    expiresIn: JWT_TTL,
    jwtid: crypto.randomUUID(),
  });
}

function authenticate(req) {
  const m = /^Bearer\s+(\S+)$/i.exec(req.headers.authorization || '');
  if (!m) throw new HttpError(401, 'Missing bearer token');
  let payload;
  try {
    payload = jwt.verify(m[1], JWT_SECRET, { algorithms: [JWT_ALG] });
  } catch {
    throw new HttpError(401, 'Invalid or expired token');
  }
  const user = state.users[payload.sub];
  if (!user || payload.ver !== user.tokenVersion || !payload.jti || state.revoked[payload.jti]) {
    throw new HttpError(401, 'Invalid or expired token');
  }
  return { user, payload };
}

// A fixed hash so login spends the same time whether or not the email exists.
const DUMMY_HASH = bcrypt.hashSync(crypto.randomBytes(16).toString('hex'), BCRYPT_ROUNDS);

// ---------- routes ----------

const routes = {
  async 'POST /signup'(req, res) {
    const body = await readJson(req);
    const email = normEmail(body.email);
    const password = checkPassword(body.password);
    if (findUserByEmail(email)) throw new HttpError(409, 'Email already registered');
    const hash = await bcrypt.hash(password, BCRYPT_ROUNDS);
    if (findUserByEmail(email)) throw new HttpError(409, 'Email already registered');
    const user = { id: crypto.randomUUID(), email, passwordHash: hash, tokenVersion: 0, createdAt: new Date().toISOString() };
    state.users[user.id] = user;
    save();
    send(res, 201, { token: issueToken(user) });
  },

  async 'POST /login'(req, res) {
    const body = await readJson(req);
    if (typeof body.email !== 'string' || typeof body.password !== 'string') {
      throw new HttpError(400, 'email and password are required');
    }
    const user = findUserByEmail(body.email.trim().toLowerCase());
    const ok = await bcrypt.compare(body.password, user ? user.passwordHash : DUMMY_HASH);
    if (!user || !ok) throw new HttpError(401, 'Invalid email or password');
    send(res, 200, { token: issueToken(user) });
  },

  async 'GET /me'(req, res) {
    const { user } = authenticate(req);
    send(res, 200, { id: user.id, email: user.email });
  },

  async 'POST /logout'(req, res) {
    const { payload } = authenticate(req);
    state.revoked[payload.jti] = payload.exp;
    save();
    send(res, 204);
  },

  async 'POST /password'(req, res) {
    const { user } = authenticate(req);
    const body = await readJson(req);
    if (typeof body.currentPassword !== 'string') throw new HttpError(400, 'currentPassword is required');
    const newPassword = checkPassword(body.newPassword, 'newPassword');
    if (!(await bcrypt.compare(body.currentPassword, user.passwordHash))) {
      throw new HttpError(401, 'Current password is incorrect');
    }
    user.passwordHash = await bcrypt.hash(newPassword, BCRYPT_ROUNDS);
    user.tokenVersion += 1; // every existing session is signed out
    for (const [h, r] of Object.entries(state.resets)) if (r.userId === user.id) delete state.resets[h];
    save();
    send(res, 200, { token: issueToken(user) });
  },

  async 'POST /forgot'(req, res) {
    const body = await readJson(req);
    const email = normEmail(body.email);
    const user = findUserByEmail(email);
    if (user) {
      // One live reset link per user: older ones stop working.
      for (const [h, r] of Object.entries(state.resets)) if (r.userId === user.id) delete state.resets[h];
      const token = crypto.randomBytes(32).toString('base64url');
      state.resets[sha256(token)] = { userId: user.id, expires: Date.now() + RESET_TTL_MS };
      save();
      const link = `http://localhost:${PORT}/reset?token=${token}`;
      sendMail(
        user.email,
        'Reset your password',
        `Someone asked to reset the password for this account.\n\nReset it here (valid for 30 minutes, one use):\n${link}\n\nIf it wasn't you, ignore this email.`,
      );
    }
    // Same answer whether or not the account exists.
    send(res, 202, { message: 'If that account exists, a reset link has been sent' });
  },

  async 'POST /reset'(req, res) {
    const body = await readJson(req);
    if (typeof body.token !== 'string' || !body.token) throw new HttpError(400, 'token is required');
    const newPassword = checkPassword(body.newPassword, 'newPassword');
    const key = sha256(body.token);
    const entry = state.resets[key];
    const user = entry && state.users[entry.userId];
    if (!entry || entry.expires < Date.now() || !user) throw new HttpError(400, 'Invalid or expired reset token');
    delete state.resets[key]; // single use, consumed before the async hash
    const hash = await bcrypt.hash(newPassword, BCRYPT_ROUNDS);
    user.passwordHash = hash;
    user.tokenVersion += 1;
    for (const [h, r] of Object.entries(state.resets)) if (r.userId === user.id) delete state.resets[h];
    save();
    send(res, 204);
  },
};

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  const handler = routes[`${req.method} ${url.pathname}`];
  try {
    if (!handler) {
      const known = Object.keys(routes).some((k) => k.split(' ')[1] === url.pathname);
      throw new HttpError(known ? 405 : 404, known ? 'Method not allowed' : 'Not found');
    }
    await handler(req, res);
  } catch (err) {
    if (err instanceof HttpError) return send(res, err.status, { error: err.message });
    console.error(err);
    if (!res.headersSent) send(res, 500, { error: 'Internal server error' });
  }
});

server.listen(PORT, '127.0.0.1', () => console.log(`listening on http://127.0.0.1:${PORT}`));
