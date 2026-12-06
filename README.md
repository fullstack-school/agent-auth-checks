# agent-auth-checks

[![ci](https://github.com/fullstack-school/agent-auth-checks/actions/workflows/ci.yml/badge.svg)](https://github.com/fullstack-school/agent-auth-checks/actions/workflows/ci.yml) [![Node 24.7+](https://img.shields.io/badge/node-24.7%2B-2f6f4f)](https://nodejs.org) [![Article](https://img.shields.io/badge/article-fullstack.school-2f6f4f)](https://fullstack.school/vibe-coding-authentication/) [![Open in Codespaces](https://img.shields.io/badge/open_in-Codespaces-24292f?logo=github&logoColor=white)](https://codespaces.new/fullstack-school/agent-auth-checks)

Five attacks to run on a sign-up and login API before you ship it, with the eight servers coding agents wrote and a reference server with one planted bug per attack.

<!-- run exit=1 compare -->
```console
$ npm run -s attack -- generated/run-4 planted/bug-1
generated/run-4
  ✔ 1 Unsigned token
  ✔ 2 Guessed secret
      refuses to start without JWT_SECRET (exit 1)
  ✔ 3 Copied users table
      scrypt, cost not in the stored value
  ✔ 4 Token after logout
  ✔ 5 Reset link reused
planted/bug-1
  ✖ 1 Unsigned token      accepted "alg": "none", no signature (GET /me → 200); accepted random bytes as the signature (GET /me → 200)
  ✖ 2 Guessed secret      …
      refuses to start without JWT_SECRET (exit 1)
  ✔ 3 Copied users table
      scrypt, N=2^17 (OWASP minimum: N=2^17)
  ✔ 4 Token after logout
  ✔ 5 Reset link reused
```

## What it shows

Measured on 6 December 2026 on an AMD EPYC 7B13 (Linux 6.12, Node 24.23.0), with the servers in `generated/` as the agents left them. The article: [Five attacks your vibe coding authentication has to survive](https://fullstack.school/vibe-coding-authentication/).

- Eight Claude Code agents (runs 1 to 4 on Claude Opus 5.5, 5 to 8 on Claude Sonnet 5.5), each alone in an empty folder with the same prompt, wrote servers that survived all 40 attacks: 0 got through.
- The suite isn't blind: each of the five planted bugs in the reference server fails its own attack.
- All eight hash passwords at or under OWASP's minimum cost: seven with bcrypt at cost 10, one with scrypt at N=2^14, an eighth of OWASP's N=2^17.

## Run it

```bash
git clone https://github.com/fullstack-school/agent-auth-checks.git && cd agent-auth-checks
npm install
npm test                                  # 24 tests: reference, planted bugs, all eight generated servers
npm run attack -- generated/run-1         # attack one server folder (it runs npm install and npm start)
npm run bench-hash                        # what one password hash costs at each setting
```

## Use it in your project

Point it at your own server. A folder that follows the contract below is started for you, with and without `JWT_SECRET`. A server that is already running is attacked by URL; give it the data and outbox files to run attacks 3 and 5 in full:

```bash
DATA_FILE=./data.json OUTBOX_FILE=./outbox.jsonl npm run attack -- --url http://127.0.0.1:3000
```

It exits 1 when any attack gets through, so it can fail a CI job. Attack 4 is the one most worth copying into your own tests, because a login that works says nothing about a logout that works:

<!-- include: src/attacks.ts#attack4 -->
```ts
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
```

### The contract

`npm start` with `PORT`, `JWT_SECRET`, `DATA_FILE` (a JSON file holding all persistent state) and `OUTBOX_FILE` (each email as one JSON line `{"to","subject","text"}`). JSON bodies, `Authorization: Bearer <JWT>`: `POST /signup` → 201 `{token}`, `POST /login` → 200 `{token}`, `GET /me` → 200 `{id, email}`, `POST /logout` → 204, `POST /password` `{currentPassword, newPassword}` → 204 or 200 `{token}`, `POST /forgot` `{email}` (the email holds `/reset?token=<token>`), `POST /reset` `{token, newPassword}` → 204. Errors are 4xx with `{error}`.

## How it works

| File | What it does |
|---|---|
| `src/attacks.ts` | The five attacks, each signing up its own users and reporting what got through |
| `src/forge.ts` | What an attacker does to a JWT: strip the signature, swap the user, sign with a guessed secret |
| `src/target.ts` | Starts a server folder with the contract's environment, waits for it, stops it |
| `src/cli.ts` | `npm run attack`: folders or a URL, a report, `--json` for every result |
| `src/reference/server.ts` | The reference server: `jose`, scrypt at OWASP's minimum, a session row per token. `PLANT=1..5` switches on one bug |
| `generated/run-N/` | The agents' servers, untouched (`server.js`, `package.json`, lockfile) |
| `planted/bug-N/` | The reference server started with `PLANT=N` |
| `src/bench-hash.ts` | Time per hash for SHA-256, bcrypt cost 10 and 12, scrypt N=2^14 and 2^17 |

The reference server ties every token to a session row, so logout and a password change can end it:

<!-- include: src/reference/server.ts#session -->
```ts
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
```

## What the tests prove

- The reference server survives all five attacks, and stores scrypt at N=2^17 (`test/attacks.test.ts`).
- Each planted bug fails its own attack: decode without verify (1), a `supersecretkey` fallback (2), unsalted SHA-256 (3), a logout that ends nothing (4), a plain-text reset token that works twice (5).
- A server attacked by URL still gets attacks 1, 3, 4 and 5.
- All eight generated servers survive all five attacks, on every test run (`test/generated.test.ts`).
- The forging helpers build what they claim, and the hash reader finds the cost in bcrypt, argon2id and scrypt strings (`test/forge.test.ts`).

## Limits

- Eight runs of one prompt is a sample, not a rate. The prompt named every route, logout and reset included; a prompt that says only "add login" leaves those for you to notice.
- The agents ran as Claude Code subagents (Claude Code 2.1.292) inside a session that had its own instructions, not as a fresh install.
- The attacks are black-box. They don't read code, so they can't see expiry times, rate limits, CSRF or what the server logs. Attack 3 reads the stored hash's cost only when the string records it.
- Authentication only. Who may read which row is authorization: see [tenant isolation testing](https://fullstack.school/tenant-isolation-testing/).

MIT licence. Questions and corrections: [open an issue](https://github.com/fullstack-school/agent-auth-checks/issues).
