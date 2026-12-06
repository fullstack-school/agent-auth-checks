// How long one password hash takes at each setting the servers used, against OWASP's minimums: what each
// login costs your server on one core. An attacker's hardware is faster. npm run bench-hash
import { createHash, randomBytes, scryptSync } from 'node:crypto';
import { cpus } from 'node:os';
import bcrypt from 'bcryptjs';

function time(label: string, hash: () => unknown, runs: number) {
  hash(); // warm up
  const start = process.hrtime.bigint();
  for (let i = 0; i < runs; i++) hash();
  const ms = Number(process.hrtime.bigint() - start) / 1e6 / runs;
  const perSec = Math.round(1000 / ms);
  console.log(
    `${label.padEnd(36)} ${ms.toFixed(ms < 1 ? 4 : 1).padStart(9)} ms   ${perSec.toLocaleString('en-US').padStart(10)} hashes/s`,
  );
}

const pw = 'correct horse battery';
const salt = randomBytes(16);
console.log(`${cpus()[0].model.trim()}, Node ${process.versions.node}, one core\n`);
// #region bench
time('SHA-256, unsalted', () => createHash('sha256').update(pw).digest(), 100_000);
time('bcryptjs, cost 10 (7 of 8 servers)', () => bcrypt.hashSync(pw, 10), 20);
time('bcryptjs, cost 12', () => bcrypt.hashSync(pw, 12), 5);
time('scrypt, N=2^14 (run-4)', () => scryptSync(pw, salt, 64, { N: 2 ** 14, r: 8, p: 1 }), 20);
time(
  'scrypt, N=2^17 (OWASP minimum)',
  () => scryptSync(pw, salt, 32, { N: 2 ** 17, r: 8, p: 1, maxmem: 256 * 1024 * 1024 }),
  5,
);
// #endregion bench
