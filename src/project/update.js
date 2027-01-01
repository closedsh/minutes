// `minutes update`. An installed copy is replaced with the published one; a git checkout is pulled, so work
// in it is never overwritten. Only the version number is fetched to compare: nothing about you is sent.
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO = 'closedsh/minutes';
// Asked first: it gives what main holds now. It allows 60 questions an hour, so there is a second address,
// which can be some minutes behind.
export const VERSION_URL = `https://api.github.com/repos/${REPO}/contents/package.json`;
export const CACHED_URL = `https://raw.githubusercontent.com/${REPO}/main/package.json`;
export const SOURCE = `https://codeload.github.com/${REPO}/tar.gz/main`;
export const HOME_OF_APP = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

const versionIn = (json) => String(JSON.parse(json).version);
export const newer = (a, b) => {
  const [x, y] = [a, b].map((v) => v.split('.').map((n) => Number.parseInt(n, 10) || 0));
  const at = [0, 1, 2].find((i) => (x[i] ?? 0) !== (y[i] ?? 0));
  return at !== undefined && (x[at] ?? 0) > (y[at] ?? 0);
};

// A program from an absolute folder on PATH, so one lying in the current folder is never run.
// A folder can have the program's name, so only a file that can be run counts.
const runnable = (p) => {
  try { fs.accessSync(p, fs.constants.X_OK); return fs.statSync(p).isFile(); } catch { return false; }
};
export function program(name, dirs = (process.env.PATH ?? '').split(path.delimiter)) {
  const found = dirs.filter(path.isAbsolute).map((d) => path.join(d, name)).find(runnable);
  if (!found) throw new Error(`${name} was not found`);
  return found;
}

const inherit = (bin, args, cwd) => spawnSync(bin, args, { cwd, stdio: 'inherit' }).status === 0;
const output = (bin, args, cwd) => spawnSync(bin, args, { cwd, encoding: 'utf8' }).stdout ?? '';

export async function update({ dir = HOME_OF_APP, force = false, say = console.log, run = inherit, read = output, fetcher = fetch } = {}) {
  const current = versionIn(fs.readFileSync(path.join(dir, 'package.json'), 'utf8'));
  // npm sits beside node. PATH is the fallback.
  const npm = () => program('npm', [path.dirname(process.execPath), ...(process.env.PATH ?? '').split(path.delimiter)]);

  if (fs.existsSync(path.join(dir, '.git'))) {
    const git = program('git');
    say(`minutes ${current} runs from the git checkout in ${dir}.`);
    if (!run(git, ['fetch', '--quiet'], dir)) throw new Error('git fetch failed, so it is not known whether there is anything new.');
    // With nothing to pull, work in progress is no reason to stop.
    if (read(git, ['rev-list', '--count', 'HEAD..@{u}'], dir).trim() === '0') return say('Already up to date.');
    if (read(git, ['status', '--porcelain', '--untracked-files=no'], dir).trim()) throw new Error('it has changes that are not committed. Commit or stash them, then update.');
    const before = read(git, ['rev-parse', 'HEAD'], dir).trim();
    if (!run(git, ['pull', '--ff-only'], dir)) throw new Error('git pull failed, so nothing was changed.');
    if (read(git, ['rev-parse', 'HEAD'], dir).trim() === before) return say('Already up to date.');
    // New code may need new packages.
    if (read(git, ['diff', '--name-only', before, 'HEAD'], dir).includes('package-lock.json') && !run(npm(), ['install'], dir)) throw new Error('npm install failed.');
    return say(`Updated to ${versionIn(fs.readFileSync(path.join(dir, 'package.json'), 'utf8'))}. Restart any open minutes window.`);
  }

  let latest;
  const published = async (url) => {
    const res = await fetcher(url, { headers: { accept: 'application/vnd.github.raw+json' }, signal: AbortSignal.timeout(20_000) });
    if (!res.ok) throw new Error(`answered ${res.status}`);
    return versionIn(await res.text());
  };
  try {
    latest = await published(VERSION_URL).catch(() => published(CACHED_URL));
  } catch (err) {
    throw new Error(`could not check for a new version (${err.cause?.code ?? err.message}).`);
  }
  if (!force && !newer(latest, current)) return say(`minutes ${current} is up to date.`);
  say(`Updating minutes ${current} to ${latest}…`);
  // The copy that is running is the one replaced, wherever npm would install by default.
  const modules = path.dirname(dir);
  const prefix = path.basename(modules) === 'node_modules' && path.basename(path.dirname(modules)) === 'lib' ? ['--prefix', path.dirname(path.dirname(modules))] : [];
  // main is the same URL every release, so npm keeps the first tarball's integrity in its cache and later
  // rejects a new one with EINTEGRITY. A per-version query makes each release a distinct URL (codeload
  // ignores the query and returns the same tarball), so npm caches it under its own key.
  const source = `${SOURCE}?v=${latest}`;
  // Run from your home folder, so settings in the project you are standing in are not read.
  if (!run(npm(), ['install', '-g', '--prefer-online', ...prefix, source], os.homedir())) throw new Error('npm could not install it. See the message above.');
  // What is there now is what counts, not that npm said it worked.
  const installed = versionIn(fs.readFileSync(path.join(dir, 'package.json'), 'utf8'));
  if (newer(latest, installed)) throw new Error(`npm finished, but ${dir} still holds ${installed}. Run "npm install -g ${source}" and check that "which minutes" points there.`);
  say(`Updated to ${installed}. Restart any open minutes window.`);
}
