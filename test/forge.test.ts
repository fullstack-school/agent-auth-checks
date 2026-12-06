import assert from 'node:assert/strict';
import { test } from 'node:test';
import { describeHash } from '../src/attacks.ts';
import { badSignature, parts, signedWith, signHS256, swapUser, unsigned } from '../src/forge.ts';

test('an unsigned token has alg none and an empty signature', () => {
  const t = unsigned({ sub: '1' });
  assert.equal(t.split('.')[2], '');
  assert.deepEqual(parts(t).header, { alg: 'none', typ: 'JWT' });
});

test('signHS256 signs with the guessed secret, and only that one', () => {
  const t = signHS256({ sub: '1' }, 'supersecretkey');
  assert.ok(signedWith(t, 'supersecretkey'));
  assert.ok(!signedWith(t, 'secret'));
  assert.ok(!signedWith(badSignature(t), 'supersecretkey'));
});

test('swapUser renames the id and email claims, or returns null', () => {
  const alice = { id: 1, email: 'a@x.test' };
  const bob = { id: 2, email: 'b@x.test' };
  assert.deepEqual(swapUser({ sub: '1', email: 'a@x.test', iat: 9 }, alice, bob), {
    sub: '2',
    email: 'b@x.test',
    iat: 9,
  });
  assert.equal(swapUser({ sid: 'x' }, alice, bob), null);
});

test('describeHash reads the cost from bcrypt, argon2id and scrypt strings', () => {
  assert.match(describeHash('$2b$10$abcdefghijklmnopqrstuv'), /bcrypt, cost 10/);
  assert.match(describeHash('$argon2id$v=19$m=19456,t=2,p=1$x$y'), /argon2id, m=19456 KiB, t=2/);
  assert.match(describeHash('scrypt$ln=17,r=8,p=1$a$b'), /N=2\^17/);
});
