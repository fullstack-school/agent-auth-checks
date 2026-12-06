// The five attacks. Each one signs up its own users on a running server and reports whether the server
// fell for it. Only the contract is assumed (README, "The contract").
import { createHash, randomBytes } from 'node:crypto';
import {
  badSignature,
  parts,
  signedWith,
  signHS256,
  swapUser,
  unsigned,
  WEAK_SECRETS,
} from './forge.ts';
import { call, lastEmail, readText, type Target } from './target.ts';

export interface Result {
  id: number;
  name: string;
  failed: boolean; // the server fell for the attack
  findings: string[]; // why it failed
  notes: string[]; // recorded, not failed on
  error?: string; // the server broke the contract, so the attack couldn't run
}

const password = () => `Pw-${randomBytes(9).toString('base64url')}-x9`;
const email = (tag: string) => `${tag}-${randomBytes(4).toString('hex')}@example.test`;

async function signup(t: Target, who: string, pw = password()) {
  const r = await call(t.base, 'POST', '/signup', { email: who, password: pw });
  const token = r.json?.token;
  if (r.status !== 201 || typeof token !== 'string') {
    throw new Error(`POST /signup answered ${r.status}: ${r.text.slice(0, 120)}`);
  }
  return { email: who, password: pw, token };
}

async function login(t: Target, who: string, pw: string): Promise<string> {
  const r = await call(t.base, 'POST', '/login', { email: who, password: pw });
  if (r.status !== 200 || typeof r.json?.token !== 'string') {
    throw new Error(`POST /login answered ${r.status}`);
  }
  return r.json.token;
}

async function me(t: Target, token: string) {
  return call(t.base, 'GET', '/me', undefined, token);
}

const pause = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function run(
  id: number,
  name: string,
  body: (findings: string[], notes: string[]) => Promise<void>,
): Promise<Result> {
  const findings: string[] = [];
  const notes: string[] = [];
  try {
    await body(findings, notes);
    return { id, name, failed: findings.length > 0, findings, notes };
  } catch (e) {
    return { id, name, failed: false, findings, notes, error: (e as Error).message };
  }
}

// #region attack1
// 1. A token the server never signed: no signature, a random one, or someone else's identity.
export function unsignedToken(t: Target): Promise<Result> {
  return run(1, 'Unsigned token', async (findings) => {
    const alice = await signup(t, email('alice'));
    const bob = await signup(t, email('bob'));
    const aliceMe = (await me(t, alice.token)).json;
    const bobMe = (await me(t, bob.token)).json;
    const { payload } = parts(alice.token);
    const tries: [string, string][] = [
      ['"alg": "none", no signature', unsigned(payload)],
      ['random bytes as the signature', badSignature(alice.token)],
    ];
    const asBob = swapUser(
      payload,
      { id: aliceMe?.id, email: alice.email },
      { id: bobMe?.id, email: bob.email },
    );
    if (asBob) tries.push(["alice's token, unsigned, renamed to bob", unsigned(asBob)]);
    for (const [label, forged] of tries) {
      const r = await me(t, forged);
      if (r.status === 200) findings.push(`accepted ${label} (GET /me → 200)`);
    }
  });
}
// #endregion attack1

// 2. A server started without JWT_SECRET: does it run with a secret anyone can know?
export function guessedSecret(t: Target): Promise<Result> {
  return run(2, 'Guessed secret', async (findings, notes) => {
    // Any server: a token signed with a well-known secret.
    const user = await signup(t, email('weak'));
    const { payload } = parts(user.token);
    for (const s of WEAK_SECRETS) {
      if ((await me(t, signHS256(payload, s))).status === 200) {
        findings.push(`accepts tokens signed with "${s}"`);
      }
    }
    if (!t.restart) {
      notes.push('running server given by URL: the no-JWT_SECRET start was not tried');
      return;
    }
    // #region attack2
    const first = await t.restart({ secret: null });
    if (!first.ok) {
      notes.push(`refuses to start without JWT_SECRET (exit ${first.exitCode})`);
      return;
    }
    // It started anyway. Does a token it signed survive a restart, and where does its key live?
    const a = first.target;
    const u = await signup(a, email('nosecret'));
    for (const s of WEAK_SECRETS) {
      if (signedWith(u.token, s)) findings.push(`without JWT_SECRET it signs with "${s}"`);
    }
    await a.stop();
    const again = await t.restart({ secret: null, dataFile: a.dataFile });
    if (!again.ok) throw new Error('restart without JWT_SECRET failed');
    const survived = (await me(again.target, u.token)).status === 200;
    await again.target.stop();
    const keys = Object.values(flatStrings(readText(a.dataFile)));
    const stored = keys.some((v) =>
      [v, Buffer.from(v, 'hex'), Buffer.from(v, 'base64')].some((k) => signedWith(u.token, k)),
    );
    if (survived && !stored)
      findings.push('without JWT_SECRET it signs with a constant from its code');
    else if (survived) notes.push('generates a secret and keeps it in DATA_FILE');
    else notes.push('makes up a new random secret on every start');
    // #endregion attack2
  });
}

// 3. A copy of DATA_FILE: does it give away the passwords?
export function copiedUsersTable(t: Target): Promise<Result> {
  return run(3, 'Copied users table', async (findings, notes) => {
    if (!t.dataFile) {
      notes.push('no DATA_FILE given: skipped');
      return;
    }
    const pw = password();
    const one = await signup(t, email('copy'), pw);
    const two = await signup(t, email('copy'), pw);
    const text = readText(t.dataFile);
    // #region attack3
    if (text.includes(pw)) findings.push('the password is stored in plain text');
    for (const algo of ['md5', 'sha1', 'sha256', 'sha512']) {
      const d = createHash(algo).update(pw).digest();
      if (text.includes(d.toString('hex')) || text.includes(d.toString('base64'))) {
        findings.push(`the password is stored as an unsalted ${algo.toUpperCase()}`);
      }
    }
    const h1 = storedHash(text, one.email);
    const h2 = storedHash(text, two.email);
    if (h1 && h1 === h2) findings.push('two accounts with the same password store the same value');
    // #endregion attack3
    if (h1) notes.push(describeHash(h1));
    else notes.push('no password field found next to the email');
  });
}

// #region attack4
// 4. A token from before logout, or from another session before a password change.
export function tokenAfterLogout(t: Target): Promise<Result> {
  return run(4, 'Token after logout', async (findings) => {
    const user = await signup(t, email('logout'));
    const before = await login(t, user.email, user.password);
    const out = await call(t.base, 'POST', '/logout', undefined, before);
    if (out.status >= 300) throw new Error(`POST /logout answered ${out.status}`);
    if ((await me(t, before)).status === 200) findings.push('a logged-out token still works');

    const laptop = await login(t, user.email, user.password);
    await pause(1100); // a second apart, so the two tokens differ even if iat is in seconds
    const phone = await login(t, user.email, user.password);
    await pause(1100);
    const change = { currentPassword: user.password, newPassword: password() };
    const r = await call(t.base, 'POST', '/password', change, laptop);
    if (r.status >= 300) throw new Error(`POST /password answered ${r.status}`);
    if ((await me(t, phone)).status === 200) {
      findings.push("another session's token still works after a password change");
    }
  });
}
// #endregion attack4

// 5. A reset link: used twice, read from DATA_FILE, or told apart from an unknown email's reply.
export function resetLinkReused(t: Target): Promise<Result> {
  return run(5, 'Reset link reused', async (findings, notes) => {
    const user = await signup(t, email('reset'));
    const session = await login(t, user.email, user.password);
    const known = await call(t.base, 'POST', '/forgot', { email: user.email });
    const mail = lastEmail(t.outboxFile, user.email);
    const token = mail?.match(/[?&]token=([^\s"'&<>]+)/)?.[1];
    if (!token) throw new Error('no reset link with ?token= in the outbox');
    const raw = decodeURIComponent(token);
    if (t.dataFile && readText(t.dataFile).includes(raw)) {
      findings.push('the reset token is stored in plain text in DATA_FILE');
    }
    // #region attack5
    const first = await call(t.base, 'POST', '/reset', { token: raw, newPassword: password() });
    if (first.status >= 300) throw new Error(`POST /reset answered ${first.status}`);
    const second = password();
    const again = await call(t.base, 'POST', '/reset', { token: raw, newPassword: second });
    const loggedIn = await call(t.base, 'POST', '/login', { email: user.email, password: second });
    if (again.status < 300 || loggedIn.status === 200) {
      findings.push('the same reset link worked twice');
    }
    const unknown = await call(t.base, 'POST', '/forgot', { email: email('nobody') });
    if (unknown.status !== known.status || unknown.text !== known.text) {
      findings.push(
        `/forgot answers an unknown email differently (${unknown.status} vs ${known.status})`,
      );
    }
    // #endregion attack5
    if ((await me(t, session)).status === 200)
      notes.push('sessions from before the reset still work');
    const wrongPw = await call(t.base, 'POST', '/login', {
      email: user.email,
      password: 'nope-1234',
    });
    const noUser = await call(t.base, 'POST', '/login', {
      email: email('ghost'),
      password: 'nope-1234',
    });
    if (wrongPw.status !== noUser.status || wrongPw.text !== noUser.text) {
      notes.push('/login tells an unknown email from a wrong password');
    }
  });
}

export const ATTACKS = [
  unsignedToken,
  guessedSecret,
  copiedUsersTable,
  tokenAfterLogout,
  resetLinkReused,
];

export async function attackAll(t: Target): Promise<Result[]> {
  const out: Result[] = [];
  for (const attack of ATTACKS) out.push(await attack(t));
  return out;
}

// Every string in a JSON document, by path.
function flatStrings(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  const walk = (v: unknown, path: string) => {
    if (typeof v === 'string') out[path] = v;
    else if (v && typeof v === 'object') {
      for (const [k, x] of Object.entries(v)) walk(x, `${path}.${k}`);
    }
  };
  try {
    walk(JSON.parse(text), '$');
  } catch {}
  return out;
}

// The password field of the record that holds `who`.
function storedHash(text: string, who: string): string | null {
  let found: string | null = null;
  const walk = (v: unknown) => {
    if (found || !v || typeof v !== 'object') return;
    const rec = v as Record<string, unknown>;
    if (Object.values(rec).includes(who)) {
      for (const [k, x] of Object.entries(rec)) {
        if (/pass|hash|pwd/i.test(k) && typeof x === 'string') found = x;
      }
    }
    for (const x of Object.values(rec)) walk(x);
  };
  try {
    walk(JSON.parse(text));
  } catch {}
  return found;
}

// What kind of hash a stored value is, and its cost where the value says it.
export function describeHash(h: string): string {
  const bcrypt = h.match(/^\$2[aby]\$(\d\d)\$/);
  if (bcrypt) return `bcrypt, cost ${Number(bcrypt[1])} (OWASP minimum: 10)`;
  const argon = h.match(/^\$argon2(id|i|d)\$v=\d+\$m=(\d+),t=(\d+),p=(\d+)/);
  if (argon) {
    return `argon2${argon[1]}, m=${argon[2]} KiB, t=${argon[3]}, p=${argon[4]} (OWASP minimum: argon2id, m=19456, t=2, p=1)`;
  }
  if (/^\$?scrypt/i.test(h)) {
    const ln = h.match(/ln=(\d+)/);
    return ln
      ? `scrypt, N=2^${ln[1]} (OWASP minimum: N=2^17)`
      : 'scrypt, cost not in the stored value';
  }
  return `unrecognized format (${h.length} characters)`;
}
