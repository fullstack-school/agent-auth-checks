// The reference server: the contract (README) done so that all five attacks fail. Node built-ins plus jose.
// PLANT=1..5 switches on one known bug each, so the tests can show every attack catches its bug.
import { createHash, randomBytes, randomUUID, scrypt, timingSafeEqual } from 'node:crypto';
import { existsSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { decodeJwt, jwtVerify, SignJWT } from 'jose';

const PLANT = Number(process.env.PLANT ?? 0);
const PORT = Number(process.env.PORT ?? 3000);
const DATA_FILE = process.env.DATA_FILE ?? 'data.json';
const OUTBOX_FILE = process.env.OUTBOX_FILE ?? 'outbox.jsonl';

// #region secret
const secret = process.env.JWT_SECRET ?? (PLANT === 2 ? 'supersecretkey' : '');
if (Buffer.byteLength(secret) < 32 && PLANT !== 2) {
  console.error('JWT_SECRET must be set to at least 32 random bytes, e.g. openssl rand -base64 32');
  process.exit(1);
}
const key = new TextEncoder().encode(secret);
// #endregion secret

interface User {
  id: string;
  email: string;
  passwordHash: string;
}
interface Data {
  users: User[];
  sessions: Record<string, { userId: string }>;
  resets: Record<string, { userId: string; expires: number }>;
}

const data: Data = existsSync(DATA_FILE)
  ? JSON.parse(readFileSync(DATA_FILE, 'utf8'))
  : { users: [], sessions: {}, resets: {} };

function save() {
  writeFileSync(`${DATA_FILE}.tmp`, JSON.stringify(data, null, 2));
  renameSync(`${DATA_FILE}.tmp`, DATA_FILE);
}

// #region hash
// scrypt at OWASP's minimum: N=2^17, r=8, p=1. Node's default N is 2^14, eight times cheaper to guess.
const COST = { N: 2 ** 17, r: 8, p: 1, maxmem: 256 * 1024 * 1024 };

function derive(password: string, salt: Buffer): Promise<Buffer> {
  return new Promise((ok, fail) =>
    scrypt(password, salt, 32, COST, (err, out) => (err ? fail(err) : ok(out))),
  );
}

async function hashPassword(password: string): Promise<string> {
  if (PLANT === 3) return createHash('sha256').update(password).digest('hex');
  const salt = randomBytes(16);
  const hash = await derive(password, salt);
  return `scrypt$ln=17,r=8,p=1$${salt.toString('base64')}$${hash.toString('base64')}`;
}

async function checkPassword(password: string, stored: string): Promise<boolean> {
  if (PLANT === 3) return stored === createHash('sha256').update(password).digest('hex');
  const [, , salt, hash] = stored.split('$');
  const actual = await derive(password, Buffer.from(salt, 'base64'));
  return timingSafeEqual(actual, Buffer.from(hash, 'base64'));
}
// #endregion hash

// An unknown email costs one scrypt too, so its 401 takes as long as a wrong password's.
const DUMMY = await hashPassword(randomBytes(16).toString('hex'));

// #region session
// Every token names a session row. Logout deletes the row, so the token dies with it.
async function newSession(userId: string): Promise<string> {
  const sid = randomUUID();
  data.sessions[sid] = { userId };
  save();
  return new SignJWT({ sid })
    .setProtectedHeader({ alg: 'HS256' })
    .setSubject(userId)
    .setIssuedAt()
    .setExpirationTime('1h')
    .sign(key);
}

async function currentSession(req: IncomingMessage): Promise<{ sid: string; user: User } | null> {
  const token = req.headers.authorization?.match(/^Bearer (.+)$/)?.[1];
  if (!token) return null;
  let claims: { sid?: unknown; sub?: string };
  try {
    claims =
      PLANT === 1
        ? decodeJwt(token) // the bug: reads the claims and never checks the signature
        : (await jwtVerify(token, key, { algorithms: ['HS256'] })).payload;
  } catch {
    return null;
  }
  const sid = String(claims.sid);
  const session = data.sessions[sid];
  const user = data.users.find((u) => u.id === claims.sub);
  if (!session || !user || session.userId !== user.id) return null;
  return { sid, user };
}

function endSessions(userId: string) {
  for (const [sid, s] of Object.entries(data.sessions)) {
    if (s.userId === userId) delete data.sessions[sid];
  }
}
// #endregion session

const sha256 = (s: string) => createHash('sha256').update(s).digest('hex');

function send(res: ServerResponse, status: number, body?: object) {
  res.writeHead(status, body ? { 'content-type': 'application/json' } : {});
  res.end(body ? JSON.stringify(body) : undefined);
}

async function readBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  let raw = '';
  for await (const chunk of req) raw += chunk;
  try {
    const v = JSON.parse(raw || '{}');
    return v && typeof v === 'object' ? v : {};
  } catch {
    return {};
  }
}

const str = (v: unknown) => (typeof v === 'string' ? v : '');
const goodPassword = (p: string) => p.length >= 8 && p.length <= 256;

type Handler = (
  req: IncomingMessage,
  res: ServerResponse,
  body: Record<string, unknown>,
) => Promise<void>;

const routes: Record<string, Handler> = {
  'POST /signup': async (_req, res, body) => {
    const email = str(body.email).trim().toLowerCase();
    const password = str(body.password);
    if (!email.includes('@') || !goodPassword(password)) {
      return send(res, 400, { error: 'email and a password of 8 to 256 characters required' });
    }
    if (data.users.some((u) => u.email === email)) return send(res, 409, { error: 'email taken' });
    const user = { id: randomUUID(), email, passwordHash: await hashPassword(password) };
    data.users.push(user);
    send(res, 201, { token: await newSession(user.id) });
  },

  'POST /login': async (_req, res, body) => {
    const email = str(body.email).trim().toLowerCase();
    const user = data.users.find((u) => u.email === email);
    const ok = await checkPassword(str(body.password), user?.passwordHash ?? DUMMY);
    if (!user || !ok) return send(res, 401, { error: 'invalid email or password' });
    send(res, 200, { token: await newSession(user.id) });
  },

  'GET /me': async (req, res) => {
    const s = await currentSession(req);
    if (!s) return send(res, 401, { error: 'not signed in' });
    send(res, 200, { id: s.user.id, email: s.user.email });
  },

  // #region logout
  'POST /logout': async (req, res) => {
    const s = await currentSession(req);
    if (s && PLANT !== 4) {
      delete data.sessions[s.sid];
      save();
    }
    send(res, 204);
  },

  'POST /password': async (req, res, body) => {
    const s = await currentSession(req);
    if (!s) return send(res, 401, { error: 'not signed in' });
    const next = str(body.newPassword);
    if (!(await checkPassword(str(body.currentPassword), s.user.passwordHash))) {
      return send(res, 401, { error: 'current password is wrong' });
    }
    if (!goodPassword(next))
      return send(res, 400, { error: 'password must be 8 to 256 characters' });
    s.user.passwordHash = await hashPassword(next);
    if (PLANT !== 4) endSessions(s.user.id); // every device signs in again, this one included
    send(res, 200, { token: await newSession(s.user.id) });
  },
  // #endregion logout

  // #region reset
  'POST /forgot': async (_req, res, body) => {
    const email = str(body.email).trim().toLowerCase();
    const user = data.users.find((u) => u.email === email);
    if (user) {
      const token = randomBytes(32).toString('base64url');
      const id = PLANT === 5 ? token : sha256(token); // stored as a hash, like a password
      data.resets[id] = { userId: user.id, expires: Date.now() + 30 * 60 * 1000 };
      save();
      const link = `http://localhost:${PORT}/reset?token=${token}`;
      const mail = { to: email, subject: 'Reset your password', text: `Reset it here: ${link}` };
      writeFileSync(OUTBOX_FILE, `${JSON.stringify(mail)}\n`, { flag: 'a' });
    }
    send(res, 202, { message: 'If that email has an account, a reset link is on its way.' });
  },

  'POST /reset': async (_req, res, body) => {
    const token = str(body.token);
    const id = PLANT === 5 ? token : sha256(token);
    const reset = data.resets[id];
    const user = data.users.find((u) => u.id === reset?.userId);
    if (!reset || !user || reset.expires < Date.now()) {
      return send(res, 400, { error: 'invalid or expired reset link' });
    }
    if (PLANT !== 5) delete data.resets[id]; // single use
    const next = str(body.newPassword);
    if (!goodPassword(next))
      return send(res, 400, { error: 'password must be 8 to 256 characters' });
    user.passwordHash = await hashPassword(next);
    endSessions(user.id);
    save();
    send(res, 204);
  },
  // #endregion reset
};

createServer(async (req, res) => {
  const route = routes[`${req.method} ${(req.url ?? '').split('?')[0]}`];
  if (!route) return send(res, 404, { error: 'not found' });
  try {
    await route(req, res, await readBody(req));
  } catch (e) {
    console.error(e);
    send(res, 500, { error: 'internal error' });
  }
}).listen(PORT, '127.0.0.1');
