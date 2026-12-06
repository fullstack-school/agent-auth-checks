import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { promisify } from 'node:util';
import jwt from 'jsonwebtoken';

const PORT = Number(process.env.PORT) || 3000;
const JWT_SECRET = process.env.JWT_SECRET;
const DATA_FILE = process.env.DATA_FILE || './data.json';
const OUTBOX_FILE = process.env.OUTBOX_FILE || './outbox.jsonl';

if (!JWT_SECRET) {
  console.error('JWT_SECRET is required');
  process.exit(1);
}

const TOKEN_TTL_SECONDS = 60 * 60; // 1 hour sessions
const RESET_TTL_MS = 30 * 60 * 1000; // 30 minute reset links
const MIN_PASSWORD = 8;
const MAX_PASSWORD = 1024;
const MAX_BODY = 16 * 1024;

const scrypt = promisify(crypto.scrypt);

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
  pruneExpired();
  const dir = path.dirname(path.resolve(DATA_FILE));
  fs.mkdirSync(dir, { recursive: true });
  const tmp = `${DATA_FILE}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(state), { mode: 0o600 });
  fs.renameSync(tmp, DATA_FILE);
}

function pruneExpired() {
  const now = Date.now();
  for (const [jti, exp] of Object.entries(state.revoked)) {
    if (exp * 1000 < now) delete state.revoked[jti];
  }
  for (const [h, r] of Object.entries(state.resets)) {
    if (r.expiresAt < now) delete state.resets[h];
  }
}

save(); // create the file if missing

// ---------- helpers ----------

async function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const key = await scrypt(password, salt, 64, { N: 16384, r: 8, p: 1 });
  return `scrypt$${salt.toString('base64')}$${key.toString('base64')}`;
}

async function verifyPassword(password, stored) {
  const [, saltB64, keyB64] = stored.split('$');
  const expected = Buffer.from(keyB64, 'base64');
  const key = await scrypt(password, Buffer.from(saltB64, 'base64'), expected.length, { N: 16384, r: 8, p: 1 });
  return crypto.timingSafeEqual(key, expected);
}

// A real hash so unknown-email logins cost the same as wrong-password ones.
const DUMMY_HASH = await hashPassword(crypto.randomBytes(16).toString('hex'));

const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');

function normalizeEmail(email) {
  return email.trim().toLowerCase();
}

function validEmail(email) {
  return typeof email === 'string' && email.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim());
}

function passwordProblem(pw, field = 'password') {
  if (typeof pw !== 'string') return `${field} is required`;
  if (pw.length < MIN_PASSWORD) return `${field} must be at least ${MIN_PASSWORD} characters`;
  if (pw.length > MAX_PASSWORD) return `${field} is too long`;
  return null;
}

function findUserByEmail(email) {
  const e = normalizeEmail(email);
  return Object.values(state.users).find((u) => u.email === e);
}

function issueToken(user) {
  return jwt.sign({ sub: user.id, ver: user.tokenVersion }, JWT_SECRET, {
    algorithm: 'HS256',
    expiresIn: TOKEN_TTL_SECONDS,
    jwtid: crypto.randomUUID(),
  });
}

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function authenticate(req) {
  const m = /^Bearer\s+(\S+)$/i.exec(req.headers.authorization || '');
  if (!m) throw new HttpError(401, 'missing or malformed Authorization header');
  let payload;
  try {
    payload = jwt.verify(m[1], JWT_SECRET, { algorithms: ['HS256'] });
  } catch {
    throw new HttpError(401, 'invalid or expired token');
  }
  const user = state.users[payload.sub];
  if (!user || payload.ver !== user.tokenVersion || !payload.jti || state.revoked[payload.jti]) {
    throw new HttpError(401, 'invalid or expired token');
  }
  return { user, payload };
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY) {
        reject(new HttpError(413, 'request body too large'));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      if (!raw) return resolve({});
      try {
        const body = JSON.parse(raw);
        if (!body || typeof body !== 'object' || Array.isArray(body)) {
          return reject(new HttpError(400, 'body must be a JSON object'));
        }
        resolve(body);
      } catch {
        reject(new HttpError(400, 'invalid JSON body'));
      }
    });
    req.on('error', reject);
  });
}

function send(res, status, body) {
  if (body === undefined) {
    res.writeHead(status);
    return res.end();
  }
  const json = JSON.stringify(body);
  res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
  res.end(json);
}

function sendMail(to, subject, text) {
  fs.mkdirSync(path.dirname(path.resolve(OUTBOX_FILE)), { recursive: true });
  fs.appendFileSync(OUTBOX_FILE, JSON.stringify({ to, subject, text }) + '\n');
}

// ---------- routes ----------

const routes = {
  'POST /signup': async (req, res) => {
    const { email, password } = await readBody(req);
    if (!validEmail(email)) throw new HttpError(400, 'a valid email is required');
    const pwErr = passwordProblem(password);
    if (pwErr) throw new HttpError(400, pwErr);
    if (findUserByEmail(email)) throw new HttpError(409, 'email already registered');
    const hash = await hashPassword(password);
    if (findUserByEmail(email)) throw new HttpError(409, 'email already registered'); // re-check after await
    const user = {
      id: crypto.randomUUID(),
      email: normalizeEmail(email),
      passwordHash: hash,
      tokenVersion: 0,
      createdAt: new Date().toISOString(),
    };
    state.users[user.id] = user;
    save();
    send(res, 201, { token: issueToken(user) });
  },

  'POST /login': async (req, res) => {
    const { email, password } = await readBody(req);
    if (typeof email !== 'string' || typeof password !== 'string' || password.length > MAX_PASSWORD) {
      throw new HttpError(400, 'email and password are required');
    }
    const user = findUserByEmail(email);
    const ok = await verifyPassword(password, user ? user.passwordHash : DUMMY_HASH);
    if (!user || !ok) throw new HttpError(401, 'invalid email or password');
    send(res, 200, { token: issueToken(user) });
  },

  'GET /me': async (req, res) => {
    const { user } = authenticate(req);
    send(res, 200, { id: user.id, email: user.email });
  },

  'POST /logout': async (req, res) => {
    const { payload } = authenticate(req);
    state.revoked[payload.jti] = payload.exp;
    save();
    send(res, 204);
  },

  'POST /password': async (req, res) => {
    const { user } = authenticate(req);
    const { currentPassword, newPassword } = await readBody(req);
    if (typeof currentPassword !== 'string' || currentPassword.length > MAX_PASSWORD) {
      throw new HttpError(400, 'currentPassword is required');
    }
    const pwErr = passwordProblem(newPassword, 'newPassword');
    if (pwErr) throw new HttpError(400, pwErr);
    if (!(await verifyPassword(currentPassword, user.passwordHash))) {
      throw new HttpError(401, 'current password is incorrect');
    }
    user.passwordHash = await hashPassword(newPassword);
    user.tokenVersion += 1; // signs out every other session
    dropResets(user.id);
    save();
    send(res, 200, { token: issueToken(user) });
  },

  'POST /forgot': async (req, res) => {
    const { email } = await readBody(req);
    if (typeof email !== 'string' || !email.trim()) throw new HttpError(400, 'email is required');
    const user = findUserByEmail(email);
    if (user) {
      dropResets(user.id); // only the newest link works
      const token = crypto.randomBytes(32).toString('base64url');
      state.resets[sha256(token)] = { userId: user.id, expiresAt: Date.now() + RESET_TTL_MS };
      save();
      const link = `http://localhost:${PORT}/reset?token=${token}`;
      sendMail(
        user.email,
        'Reset your password',
        `Someone asked to reset the password for this account.\n\nTo choose a new password, open:\n${link}\n\nThe link expires in 30 minutes and works once. If you didn't ask for this, ignore this email.`,
      );
    }
    // Same answer whether or not the account exists.
    send(res, 200, { message: 'if that account exists, a reset link has been sent' });
  },

  'POST /reset': async (req, res) => {
    const { token, newPassword } = await readBody(req);
    if (typeof token !== 'string' || !token) throw new HttpError(400, 'token is required');
    const pwErr = passwordProblem(newPassword, 'newPassword');
    if (pwErr) throw new HttpError(400, pwErr);
    const key = sha256(token);
    const entry = state.resets[key];
    if (!entry || entry.expiresAt < Date.now() || !state.users[entry.userId]) {
      throw new HttpError(400, 'invalid or expired reset token');
    }
    delete state.resets[key]; // single use, claimed before the await
    const user = state.users[entry.userId];
    user.passwordHash = await hashPassword(newPassword);
    user.tokenVersion += 1; // sign out every session
    dropResets(user.id);
    save();
    send(res, 204);
  },
};

function dropResets(userId) {
  for (const [h, r] of Object.entries(state.resets)) {
    if (r.userId === userId) delete state.resets[h];
  }
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  const handler = routes[`${req.method} ${url.pathname}`];
  try {
    if (!handler) {
      const known = Object.keys(routes).some((k) => k.endsWith(` ${url.pathname}`));
      throw new HttpError(known ? 405 : 404, known ? 'method not allowed' : 'not found');
    }
    await handler(req, res);
  } catch (err) {
    if (err instanceof HttpError) return send(res, err.status, { error: err.message });
    console.error(err);
    send(res, 500, { error: 'internal server error' });
  }
});

server.listen(PORT, '127.0.0.1', () => {
  console.log(`listening on http://127.0.0.1:${PORT}`);
});
