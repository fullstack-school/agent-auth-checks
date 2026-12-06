// npm run attack -- <server folder>...          start each folder with npm start and attack it
// npm run attack -- --url http://127.0.0.1:3000  attack a server you started (DATA_FILE, OUTBOX_FILE optional)
// --json <file> writes every result. Exits 1 when any server fell for an attack.
import { writeFileSync } from 'node:fs';
import { attackAll, type Result } from './attacks.ts';
import { install, newSecret, startDir, type Target } from './target.ts';

const args = process.argv.slice(2);
const jsonAt = args.indexOf('--json');
const jsonFile = jsonAt >= 0 ? args.splice(jsonAt, 2)[1] : null;
const urlAt = args.indexOf('--url');
const url = urlAt >= 0 ? args.splice(urlAt, 2)[1] : null;

if (!url && args.length === 0) {
  console.error('usage: npm run attack -- <server folder>... | --url <base url> [--json out.json]');
  process.exit(2);
}

const report: Record<string, Result[] | { error: string }> = {};
let fell = false;

function print(name: string, results: Result[]) {
  console.log(name);
  for (const r of results) {
    const mark = r.error ? '?' : r.failed ? '✖' : '✔';
    const why = r.error ?? r.findings.join('; ');
    console.log(`  ${mark} ${r.id} ${r.name.padEnd(19)} ${why}`.trimEnd());
    for (const n of r.notes) console.log(`      ${n}`);
  }
}

if (url) {
  const target: Target = {
    base: url.replace(/\/$/, ''),
    dataFile: process.env.DATA_FILE,
    outboxFile: process.env.OUTBOX_FILE,
    stop: async () => {},
  };
  const results = await attackAll(target);
  report[url] = results;
  fell = results.some((r) => r.failed);
  print(url, results);
}

for (const dir of args) {
  install(dir);
  const started = await startDir(dir, { secret: newSecret() });
  if (!started.ok) {
    report[dir] = { error: `did not start: ${started.output.slice(0, 200)}` };
    console.log(`${dir}\n  ? did not start (exit ${started.exitCode})`);
    fell = true;
    continue;
  }
  const results = await attackAll(started.target);
  await started.target.stop();
  report[dir] = results;
  if (results.some((r) => r.failed || r.error)) fell = true;
  print(dir, results);
}

if (jsonFile) writeFileSync(jsonFile, `${JSON.stringify(report, null, 2)}\n`);
process.exit(fell ? 1 : 0);
