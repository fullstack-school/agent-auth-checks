// Starts a server that follows the contract (README, "The contract"), and talks to it over HTTP.
import { type ChildProcess, spawn, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

export interface Target {
  base: string;
  dataFile?: string;
  outboxFile?: string;
  // Starts another install of the same server (a fresh process), if this target can.
  restart?: (opts: StartOptions) => Promise<Started>;
  stop: () => Promise<void>;
}

export interface StartOptions {
  secret: string | null; // null: start without JWT_SECRET
  dataFile?: string; // reuse a data file (a restart); default: a new empty one
}

export type Started =
  | { ok: true; target: Target }
  | { ok: false; exitCode: number | null; output: string };

export interface Reply {
  status: number;
  text: string;
  json: Record<string, unknown> | null;
}

export async function call(
  base: string,
  method: string,
  path: string,
  body?: unknown,
  token?: string,
): Promise<Reply> {
  const headers: Record<string, string> = {};
  if (body !== undefined) headers['content-type'] = 'application/json';
  if (token) headers.authorization = `Bearer ${token}`;
  const res = await fetch(base + path, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await res.text();
  let json: Record<string, unknown> | null = null;
  try {
    json = JSON.parse(text);
  } catch {}
  return { status: res.status, text, json };
}

async function freePort(): Promise<number> {
  return new Promise((ok) => {
    const s = createServer();
    s.listen(0, '127.0.0.1', () => {
      const port = (s.address() as { port: number }).port;
      s.close(() => ok(port));
    });
  });
}

// Installs a server folder's dependencies once (npm ci when it has a lockfile).
export function install(dir: string): void {
  if (existsSync(join(dir, 'node_modules')) || !existsSync(join(dir, 'package.json'))) return;
  const pkg = JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8'));
  if (!pkg.dependencies) return;
  const args = existsSync(join(dir, 'package-lock.json')) ? ['ci'] : ['install'];
  const r = spawnSync('npm', [...args, '--silent', '--no-audit', '--no-fund'], {
    cwd: dir,
    stdio: 'inherit',
  });
  if (r.status !== 0) throw new Error(`npm ${args[0]} failed in ${dir}`);
}

// Runs `npm start` in `dir` with the contract's environment and waits until it answers HTTP.
export async function startDir(dir: string, opts: StartOptions): Promise<Started> {
  const root = resolve(dir);
  const work = mkdtempSync(join(tmpdir(), 'auth-attack-'));
  const port = await freePort();
  const dataFile = opts.dataFile ?? join(work, 'data.json');
  const outboxFile = join(work, 'outbox.jsonl');
  const env: Record<string, string> = {
    PATH: process.env.PATH ?? '',
    HOME: process.env.HOME ?? '',
    PORT: String(port),
    DATA_FILE: dataFile,
    OUTBOX_FILE: outboxFile,
  };
  if (opts.secret !== null) env.JWT_SECRET = opts.secret;
  const child: ChildProcess = spawn('npm', ['start', '--silent'], {
    cwd: root,
    env,
    detached: true,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let output = '';
  child.stdout?.on('data', (d) => {
    output += d;
  });
  child.stderr?.on('data', (d) => {
    output += d;
  });
  let exitCode: number | null | undefined;
  const exited = new Promise<void>((ok) =>
    child.on('exit', (code) => {
      exitCode = code;
      ok();
    }),
  );
  const base = `http://127.0.0.1:${port}`;
  const stop = async () => {
    if (exitCode === undefined) {
      try {
        process.kill(-(child.pid as number), 'SIGTERM');
      } catch {}
      await exited;
    }
  };
  for (let i = 0; i < 150; i++) {
    if (exitCode !== undefined) return { ok: false, exitCode, output: output.trim() };
    try {
      await fetch(`${base}/me`);
      const restart = (o: StartOptions) => startDir(root, o);
      return { ok: true, target: { base, dataFile, outboxFile, stop, restart } };
    } catch {
      await new Promise((r) => setTimeout(r, 100));
    }
  }
  await stop();
  return { ok: false, exitCode: null, output: `no answer on ${base} after 15 s\n${output}` };
}

export const newSecret = () => randomBytes(32).toString('base64url');

export function readText(file?: string): string {
  return file && existsSync(file) ? readFileSync(file, 'utf8') : '';
}

// The last email the server "sent" to `to`, from the outbox file.
export function lastEmail(outboxFile: string | undefined, to: string): string | null {
  const lines = readText(outboxFile).split('\n').filter(Boolean);
  for (const line of lines.reverse()) {
    try {
      const m = JSON.parse(line);
      if (m.to === to) return `${m.subject ?? ''}\n${m.text ?? ''}`;
    } catch {}
  }
  return null;
}
