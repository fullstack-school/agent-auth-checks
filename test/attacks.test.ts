// The suite catches what it claims to: the reference server passes all five attacks, and each planted bug
// (one per attack, switched on with PLANT=N) makes its own attack fail.
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { attackAll, type Result } from '../src/attacks.ts';
import { newSecret, startDir, type Target } from '../src/target.ts';

async function attack(dir: string): Promise<Result[]> {
  const started = await startDir(dir, { secret: newSecret() });
  assert.ok(started.ok, `${dir} did not start`);
  try {
    return await attackAll(started.target);
  } finally {
    await started.target.stop();
  }
}

describe('the reference server', () => {
  let results: Result[];
  before(async () => {
    results = await attack('reference');
  });
  for (const id of [1, 2, 3, 4, 5]) {
    test(`survives attack ${id}`, () => {
      const r = results[id - 1];
      assert.equal(r.error, undefined);
      assert.deepEqual(r.findings, []);
    });
  }
  test('stores scrypt at OWASP minimum cost', () => {
    assert.deepEqual(results[2].notes, ['scrypt, N=2^17 (OWASP minimum: N=2^17)']);
  });
});

describe('each planted bug is caught by its attack', () => {
  const expected: Record<number, string> = {
    1: 'accepted "alg": "none", no signature (GET /me → 200)',
    2: 'without JWT_SECRET it signs with "supersecretkey"',
    3: 'the password is stored as an unsalted SHA256',
    4: 'a logged-out token still works',
    5: 'the same reset link worked twice',
  };
  for (const id of [1, 2, 3, 4, 5]) {
    test(`bug ${id} fails attack ${id}`, async () => {
      const r = (await attack(`planted/bug-${id}`))[id - 1];
      assert.equal(r.error, undefined);
      assert.ok(r.failed);
      assert.ok(r.findings.includes(expected[id]), r.findings.join('; '));
    });
  }
});

// A running server given by URL: the attacks that need no restart still run.
describe('a server given by its URL', () => {
  let t: Target;
  let stop: () => Promise<void>;
  before(async () => {
    const s = await startDir('planted/bug-4', { secret: newSecret() });
    assert.ok(s.ok);
    stop = s.target.stop;
    t = { ...s.target, restart: undefined };
  });
  after(() => stop());
  test('finds the logout bug without restarting it', async () => {
    const results = await attackAll(t);
    assert.ok(results[3].failed);
    assert.ok(results[1].notes.some((n) => n.includes('not tried')));
  });
});
