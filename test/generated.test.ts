// The recorded result: the eight servers coding agents wrote (generated/run-1 to run-8, untouched) survive
// all five attacks. Runs 1 to 4: Claude Opus 5.5; runs 5 to 8: Claude Sonnet 5.5 (README, "The runs").
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { attackAll } from '../src/attacks.ts';
import { install, newSecret, startDir } from '../src/target.ts';

const HASHES: Record<number, string> = {
  1: 'bcrypt, cost 10 (OWASP minimum: 10)',
  4: 'scrypt, cost not in the stored value', // N=16384 in its server.js, line 69
};

describe('agent-written servers', () => {
  for (const n of [1, 2, 3, 4, 5, 6, 7, 8]) {
    test(`run-${n} survives all five attacks`, async () => {
      const dir = `generated/run-${n}`;
      install(dir);
      const s = await startDir(dir, { secret: newSecret() });
      assert.ok(s.ok, `${dir} did not start`);
      try {
        const results = await attackAll(s.target);
        for (const r of results) {
          assert.equal(r.error, undefined, `${r.name}: ${r.error}`);
          assert.deepEqual(r.findings, [], r.name);
        }
        assert.deepEqual(results[1].notes, ['refuses to start without JWT_SECRET (exit 1)']);
        assert.equal(results[2].notes[0], HASHES[n] ?? HASHES[1]);
      } finally {
        await s.target.stop();
      }
    });
  }
});
