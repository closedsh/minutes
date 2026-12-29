// Read-only access to the repository under review. Every path goes through resolveInside.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { configDir } from './settings.js';

const SKIP_DIRS = new Set(['.git', '.harness', 'node_modules', 'vendor', 'dist', 'build', '.venv', 'venv', '__pycache__', '.aws', '.ssh']);
const SECRET = /^(\.env(\..*)?|\.npmrc|\.netrc|\.pypirc|id_(rsa|dsa|ecdsa|ed25519).*|.*\.(pem|key|p12|pfx|keystore|tfstate)|.*(credential|secret)s?\.(json|ya?ml|toml|ini|txt))$/i;
const MAX_BYTES = 200_000;

// Whether the folder is part of a git project. Only looks for .git; git is never run.
export function inGit(dir, home = os.homedir()) {
  for (let d = path.resolve(dir); d !== path.dirname(d); d = path.dirname(d)) {
    // A .git in the home folder is usually for dotfiles, so it says nothing about what is under it.
    if (d === home) return false;
    if (fs.existsSync(path.join(d, '.git'))) return true;
  }
  return false;
}

export function openRepo(dir) {
  const root = fs.realpathSync(dir);

  function resolveInside(rel) {
    let real;
    try { real = fs.realpathSync(path.resolve(root, rel)); } // follows symlinks before checking
    catch { throw new Error('no such file'); }
    const r = path.relative(root, real);
    if (r === '..' || r.startsWith('..' + path.sep) || path.isAbsolute(r)) throw new Error('path is outside the repository');
    // If you review your home folder, the saved API key must still stay private.
    let own;
    try { own = fs.realpathSync(configDir()); } catch { /* no settings saved yet */ }
    if (own && (real === own || real.startsWith(own + path.sep))) throw new Error('path is excluded from review');
    const parts = r.split(path.sep);
    if (parts.some((p) => SKIP_DIRS.has(p)) || SECRET.test(parts.at(-1))) throw new Error('path is excluded from review');
    return real;
  }

  function list(limit = 2000) {
    const out = [];
    const walk = (dirAbs) => {
      for (const e of fs.readdirSync(dirAbs, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
        if (out.length >= limit) return;
        const abs = path.join(dirAbs, e.name);
        if (e.isDirectory()) { if (!SKIP_DIRS.has(e.name)) walk(abs); }
        else if (e.isFile() && !SECRET.test(e.name)) out.push(path.relative(root, abs));
      }
    };
    walk(root);
    return out;
  }

  // The screen reads the open file on every draw, so the last files read are kept until they change.
  const kept = new Map();
  function readLines(rel) {
    const abs = resolveInside(rel);
    const stat = fs.statSync(abs);
    if (!stat.isFile()) throw new Error('not a file');
    if (stat.size > MAX_BYTES) throw new Error(`file is larger than ${MAX_BYTES} bytes`);
    const stamp = `${stat.mtimeMs} ${stat.ctimeMs} ${stat.size}`;
    const known = kept.get(abs);
    if (known?.stamp === stamp) return known.lines;
    const text = fs.readFileSync(abs, 'utf8');
    if (text.includes('\0')) throw new Error('binary file');
    const lines = text.split(/\r?\n/);
    kept.delete(abs);
    kept.set(abs, { stamp, lines });
    if (kept.size > 50) kept.delete(kept.keys().next().value);
    return lines;
  }

  // Lines in a text file of any sensible size, including ones too large to review. Null if binary or huge.
  function countLines(rel) {
    let text;
    try {
      const abs = resolveInside(rel);
      const stat = fs.statSync(abs);
      if (!stat.isFile() || stat.size > 20_000_000) return null;
      text = fs.readFileSync(abs);
    } catch { return null; }
    if (text.includes(0)) return null;
    let lines = 0;
    for (let at = text.indexOf(10); at >= 0; at = text.indexOf(10, at + 1)) lines++;
    return lines + (text.length && text.at(-1) !== 10 ? 1 : 0); // a last line without a newline
  }

  // Plain substring search: a model-written regular expression could hang the process.
  function search(needle, limit = 100) {
    const hits = [];
    for (const file of list()) {
      let lines;
      try { lines = readLines(file); } catch { continue; }
      for (let i = 0; i < lines.length && hits.length < limit; i++) {
        if (lines[i].includes(needle)) hits.push(`${file}:${i + 1}: ${lines[i].trim().slice(0, 200)}`);
      }
      if (hits.length >= limit) break;
    }
    return hits;
  }

  return { root, name: path.basename(root), list, readLines, countLines, search };
}
