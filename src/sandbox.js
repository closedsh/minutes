// Runs a test driver against a copy of the project with bubblewrap: no network, no home folder,
// nothing writable but a throwaway /tmp. Without bubblewrap nothing is run at all.
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const PROBE = path.join(path.dirname(fileURLToPath(import.meta.url)), 'probe');
const TESTABLE = /\.(py|c?js|mjs)$|(^|\/)package\.json$/i;

export const findBwrap = (env = process.env) => (env.PATH ?? '').split(path.delimiter).filter(path.isAbsolute).map((d) => path.join(d, 'bwrap'))
  .find((p) => { try { fs.accessSync(p, fs.constants.X_OK); return true; } catch { return false; } }) ?? null;

// Returns { probe(spec), close() }, or null when there is no sandbox to run in.
export function openSandbox(files, readLines, { bwrap = findBwrap() } = {}) {
  if (!bwrap) return null;
  const stage = fs.mkdtempSync(path.join(os.tmpdir(), 'minutes-test-'));
  for (const file of files.filter((f) => TESTABLE.test(f)).slice(0, 2000)) {
    const to = path.resolve(stage, file);
    if (!to.startsWith(stage + path.sep)) continue;
    try {
      const text = readLines(file).join('\n');
      fs.mkdirSync(path.dirname(to), { recursive: true });
      fs.writeFileSync(to, text);
    } catch { /* not readable, so not part of the test */ }
  }
  const node = fs.realpathSync(process.execPath);
  const probe = (spec, signal) => new Promise((resolve) => {
    const nonce = randomBytes(12).toString('hex');
    const python = spec.file.endsWith('.py');
    const args = ['--unshare-all', '--die-with-parent', '--new-session', '--clearenv', '--setenv', 'PATH', '/usr/bin',
      '--ro-bind', '/usr', '/usr', '--symlink', 'usr/bin', '/bin', '--symlink', 'usr/lib', '/lib', '--symlink', 'usr/lib64', '/lib64',
      // Only the folder Node is installed in, wherever that is.
      ...(python || node.startsWith('/usr/') ? [] : ['--ro-bind', path.dirname(path.dirname(node)), path.dirname(path.dirname(node))]),
      '--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp', '--ro-bind', PROBE, '/probe', '--ro-bind', stage, '/work', '--chdir', '/work',
      ...(python ? ['python3', '-I', '-B', '/probe/driver.py'] : [node, '--max-old-space-size=256', '/probe/driver.js'])];
    const child = spawn(bwrap, args, { stdio: ['pipe', 'pipe', 'ignore'], timeout: 15_000, killSignal: 'SIGKILL', signal });
    let out = '';
    const failed = (detail) => resolve({ verdict: 'unreached', detail });
    child.stdout.on('data', (d) => { out = (out + d).slice(-20_000); });
    child.stdin.on('error', () => {});
    child.on('error', () => failed('the sandbox could not be started'));
    child.on('close', () => {
      const line = out.split('\n').find((l) => l.startsWith(nonce));
      try { resolve(JSON.parse(line.slice(nonce.length))); } catch { failed('the test stopped without an answer'); }
    });
    child.stdin.end(JSON.stringify({ ...spec, nonce }));
  });
  return { probe, close: () => fs.rmSync(stage, { recursive: true, force: true }) };
}
