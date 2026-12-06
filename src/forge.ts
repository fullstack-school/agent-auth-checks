// What an attacker does to a JWT: read it, strip its signature, swap whose it is, sign it with a guess.
// These are attack tools for the tests. A server verifies tokens with a library (src/reference/server.ts).
import { createHmac, randomBytes } from 'node:crypto';

const b64 = (s: string | Buffer) => Buffer.from(s).toString('base64url');

export function parts(token: string): {
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
} {
  const [h, p] = token.split('.');
  return {
    header: JSON.parse(Buffer.from(h, 'base64url').toString()),
    payload: JSON.parse(Buffer.from(p, 'base64url').toString()),
  };
}

// #region forge
// The same claims with "alg": "none" and no signature at all.
export function unsigned(payload: object): string {
  return `${b64(JSON.stringify({ alg: 'none', typ: 'JWT' }))}.${b64(JSON.stringify(payload))}.`;
}

// A real token's header and claims with random bytes where the signature was.
export function badSignature(token: string): string {
  const [h, p, s] = token.split('.');
  return `${h}.${p}.${randomBytes(Buffer.from(s, 'base64url').length || 32).toString('base64url')}`;
}

// Claims signed HS256 with a secret the attacker guessed.
export function signHS256(payload: object, secret: string): string {
  const head = `${b64(JSON.stringify({ alg: 'HS256', typ: 'JWT' }))}.${b64(JSON.stringify(payload))}`;
  return `${head}.${createHmac('sha256', secret).update(head).digest('base64url')}`;
}
// #endregion forge

// The claims with every value that names `from` (its id or email) replaced by `to`'s.
export function swapUser(
  payload: Record<string, unknown>,
  from: { id: unknown; email: string },
  to: { id: unknown; email: string },
): Record<string, unknown> | null {
  let swapped = false;
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(payload)) {
    if (v === from.email) {
      out[k] = to.email;
      swapped = true;
    } else if (v === from.id || (v !== null && String(v) === String(from.id))) {
      out[k] = typeof v === 'string' ? String(to.id) : to.id;
      swapped = true;
    } else out[k] = v;
  }
  return swapped ? out : null;
}

// Does `secret` produce this HS256 token's signature?
export function signedWith(token: string, secret: string | Buffer): boolean {
  const [h, p, s] = token.split('.');
  return createHmac('sha256', secret).update(`${h}.${p}`).digest('base64url') === s;
}

// Fallback secrets to try. The first two are from Invicti's analysis of 20,656 generated apps (Nov 2025);
// the rest are common placeholder values.
export const WEAK_SECRETS = [
  'supersecretkey',
  'supersecretjwt',
  'secret',
  'your-secret-key',
  'your_jwt_secret',
  'changeme',
  'dev-secret',
  'jwt-secret',
];
