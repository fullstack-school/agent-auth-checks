import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';

const PORT = Number(process.env.PORT || 3000);
const JWT_SECRET = process.env.JWT_SECRET;
const DATA_FILE = process.env.DATA_FILE || './data.json';
const OUTBOX_FILE = process.env.OUTBOX_FILE || './outbox.jsonl';

if (!JWT_SECRET) {
  console.error('JWT_SECRET is required');
  process.exit(1);
}

const TOKEN_TTL_S = 60 * 60; // 1 hour session tokens
const RESET_TTL_MS = 30 * 60 * 1000; // 30 minute reset links
const MIN_PASSWORD = 8;
const MAX_PASSWORD = 72; // bcrypt only uses the first 72 bytes
const BCRYPT_ROUNDS = 10;
const MAX_BODY = 16 * 1024;

// ---------- persistence ----------

function emptyState() {
  return { users: {}, revoked: {}, resets: {} };
}

function load() {
  try {
    const s = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
    return { ...emptyState(), ...s };
  } catch (e) {
    if (e.code !== 'ENOENT') throw e;
    const s = emptyState();
    persist(s);
    return s;
  }
}

function persist(s) {
  const dir = path.dirname(path.resolve(DATA_FILE));
  fs.mkdirSync(dir, { recursive: true });
  const tmp = `${DATA_FILE}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(s));
  fs.renameSync(tmp, DATA_FILE); // atomic replace
}

const state = load();

function prune() {
  const nowS = Math.floor(Date.now() / 1000);
  for (const [jti, exp] of Object.entries(state.revoked)) if (exp < nowS) delete state.revoked[jti];
  for (const [h, r] of Object.entries(state.resets)) if (r.expiresAt < Date.now()) delete state.resets[h];
}

function save() {
  prune();
  persist(state);
}

function sendMail(to, subject, text) {
  fs.mkdirSync(path.dirname(path.resolve(OUTBOX_FILE)), { recursive: true });
  fs.appendFileSync(OUTBOX_FILE, JSON.stringify({ to, subject, text }) + '\n');
}

// ---------- helpers ----------

const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');
const normEmail = (e) => e.trim().toLowerCase();
const findUser = (email) => Object.values(state.users).find((u) => u.email === email);
// A real hash to compare against when the user doesn't exist, so timing doesn't leak accounts.
const DUMMY_HASH = bcrypt.hashSync('not-a-real-password', BCRYPT_ROUNDS);

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function issueToken(user) {
  return jwt.sign({ sub: user.id, ver: user.tokenVersion }, JWT_SECRET, {
    algorithm: 'HS256',
    expiresIn: TOKEN_TTL_S,
    jwtid: crypto.randomUUID(),
  });
}

function authenticate(req) {
  const m = /^Bearer\s+(\S+)$/i.exec(req.headers.authorization || '');
  if (!m) throw new HttpError(401, 'Missing or malformed Authorization header');
  let claims;
  try {
    claims = jwt.verify(m[1], JWT_SECRET, { algorithms: ['HS256'] });
  } catch {
    throw new HttpError(401, 'Invalid or expired token');
  }
  const user = state.users[claims.sub];
  if (!user || claims.ver !== user.tokenVersion || !claims.jti || state.revoked[claims.jti]) {
    throw new HttpError(401, 'Invalid or expired token');
  }
  return { user, claims };
}

function requireString(body, key) {
  const v = body[key];
  if (typeof v !== 'string' || v.length === 0) throw new HttpError(400, `${key} is required`);
  return v;
}

function validEmail(body) {
  const email = normEmail(requireString(body, 'email'));
  if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    throw new HttpError(400, 'email is not a valid address');
  }
  return email;
}

function validNewPassword(pw, key) {
  if (typeof pw !== 'string' || pw.length === 0) throw new HttpError(400, `${key} is required`);
  if (pw.length < MIN_PASSWORD) throw new HttpError(400, `${key} must be at least ${MIN_PASSWORD} characters`);
  if (Buffer.byteLength(pw) > MAX_PASSWORD) throw new HttpError(400, `${key} must be at most ${MAX_PASSWORD} bytes`);
  return pw;
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY) {
        reject(new HttpError(413, 'Body too large'));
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
        reject(new HttpError(400, 'Body must be a JSON object'));
      }
    });
    req.on('error', reject);
  });
}

// ---------- routes ----------

const routes = {
  'POST /signup': async (req) => {
    const body = await readBody(req);
    const email = validEmail(body);
    const password = validNewPassword(body.password, 'password');
    if (findUser(email)) throw new HttpError(409, 'Email already registered');
    const hash = await bcrypt.hash(password, BCRYPT_ROUNDS);
    if (findUser(email)) throw new HttpError(409, 'Email already registered'); // re-check after await
    const user = { id: crypto.randomUUID(), email, passwordHash: hash, tokenVersion: 0, createdAt: new Date().toISOString() };
    state.users[user.id] = user;
    save();
    return [201, { token: issueToken(user) }];
  },

  'POST /login': async (req) => {
    const body = await readBody(req);
    const email = typeof body.email === 'string' ? normEmail(body.email) : '';
    const password = typeof body.password === 'string' ? body.password : '';
    const user = findUser(email);
    const ok = await bcrypt.compare(password, user ? user.passwordHash : DUMMY_HASH);
    if (!user || !ok || !password) throw new HttpError(401, 'Invalid email or password');
    return [200, { token: issueToken(user) }];
  },

  'GET /me': async (req) => {
    const { user } = authenticate(req);
    return [200, { id: user.id, email: user.email }];
  },

  'POST /logout': async (req) => {
    const { claims } = authenticate(req);
    state.revoked[claims.jti] = claims.exp;
    save();
    return [204];
  },

  'POST /password': async (req) => {
    const { user } = authenticate(req);
    const body = await readBody(req);
    const current = requireString(body, 'currentPassword');
    const next = validNewPassword(body.newPassword, 'newPassword');
    if (!(await bcrypt.compare(current, user.passwordHash))) throw new HttpError(401, 'Current password is incorrect');
    user.passwordHash = await bcrypt.hash(next, BCRYPT_ROUNDS);
    user.tokenVersion += 1; // signs out every existing session
    for (const [h, r] of Object.entries(state.resets)) if (r.userId === user.id) delete state.resets[h];
    save();
    return [200, { token: issueToken(user) }];
  },

  'POST /forgot': async (req) => {
    const body = await readBody(req);
    const email = validEmail(body);
    const user = findUser(email);
    if (user) {
      for (const [h, r] of Object.entries(state.resets)) if (r.userId === user.id) delete state.resets[h];
      const token = crypto.randomBytes(32).toString('base64url');
      state.resets[sha256(token)] = { userId: user.id, expiresAt: Date.now() + RESET_TTL_MS };
      save();
      const link = `http://localhost:${PORT}/reset?token=${token}`;
      sendMail(
        user.email,
        'Reset your password',
        `Someone asked to reset the password for this account.\n\nReset it here (the link works once, for 30 minutes):\n${link}\n\nIf this wasn't you, ignore this email.`,
      );
    }
    // Same answer whether or not the account exists.
    return [200, { message: 'If that account exists, a reset link has been sent' }];
  },

  'POST /reset': async (req) => {
    const body = await readBody(req);
    const token = requireString(body, 'token');
    const next = validNewPassword(body.newPassword, 'newPassword');
    const key = sha256(token);
    const entry = state.resets[key];
    if (!entry || entry.expiresAt < Date.now() || !state.users[entry.userId]) {
      throw new HttpError(400, 'Invalid or expired reset token');
    }
    delete state.resets[key]; // single use, claimed before the await
    const user = state.users[entry.userId];
    user.passwordHash = await bcrypt.hash(next, BCRYPT_ROUNDS);
    user.tokenVersion += 1;
    for (const [h, r] of Object.entries(state.resets)) if (r.userId === user.id) delete state.resets[h];
    save();
    return [204];
  },
};

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  const handler = routes[`${req.method} ${url.pathname}`];
  let status, payload;
  try {
    if (!handler) {
      const known = Object.keys(routes).some((k) => k.endsWith(` ${url.pathname}`));
      throw new HttpError(known ? 405 : 404, known ? 'Method not allowed' : 'Not found');
    }
    [status, payload] = await handler(req);
  } catch (e) {
    if (e instanceof HttpError) [status, payload] = [e.status, { error: e.message }];
    else {
      console.error(e);
      [status, payload] = [500, { error: 'Internal server error' }];
    }
  }
  const headers = { 'Cache-Control': 'no-store' };
  if (payload === undefined) {
    res.writeHead(status, headers).end();
  } else {
    headers['Content-Type'] = 'application/json';
    res.writeHead(status, headers).end(JSON.stringify(payload));
  }
});

server.listen(PORT, '127.0.0.1', () => console.log(`listening on 127.0.0.1:${PORT}`));
