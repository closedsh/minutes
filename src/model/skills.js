// Skills: folders with a SKILL.md that tells chat how to do one kind of task. Only yours are used, kept in
// your home folder; a project cannot bring its own. Nothing in a skill is run: the files are only read.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { configDir } from '../project/settings.js';
import { redact } from '../shared/redact.js';

const NAME = /^[a-zA-Z0-9_-]{1,64}$/;
const MAX_FILE = 100_000;
const MAX_FILES = 200;
export const skillsDir = () => path.join(configDir(), 'skills');

// The "name" and "description" at the top of a SKILL.md.
function front(text) {
  const block = text.match(/^---\r?\n([\s\S]*?)\r?\n---/)?.[1] ?? '';
  const value = (key) => {
    const lines = block.split(/\r?\n/);
    const at = lines.findIndex((l) => l.startsWith(`${key}:`));
    if (at < 0) return '';
    let said = lines[at].slice(key.length + 1).trim();
    // A long value goes on in the indented lines under it.
    if (/^[>|][-+]?$/.test(said) || !said) said = '';
    for (const l of lines.slice(at + 1)) {
      if (!/^\s+/.test(l)) break;
      said += ` ${l.trim()}`;
    }
    return said.trim().replace(/^["']|["']$/g, '');
  };
  return { name: value('name'), description: value('description') };
}

export function listSkills() {
  let names;
  try { names = fs.readdirSync(skillsDir()).sort(); } catch { return []; }
  return names.filter((n) => NAME.test(n)).flatMap((name) => {
    try { return [{ name, description: front(readSkill(name)).description.slice(0, 300) }]; } catch { return []; }
  });
}

function filesIn(dir, under = '') {
  return fs.readdirSync(path.join(dir, under), { withFileTypes: true }).flatMap((entry) => {
    const rel = under ? `${under}/${entry.name}` : entry.name;
    if (entry.name.startsWith('.') || entry.name === 'node_modules') return [];
    if (entry.isDirectory()) return filesIn(dir, rel);
    return entry.isFile() ? [rel] : []; // links are left behind
  });
}

export const skillFiles = (name) => filesIn(path.join(skillsDir(), name)).filter((f) => f !== 'SKILL.md');

export function readSkill(name, file = 'SKILL.md') {
  if (!NAME.test(name)) throw new Error('there is no such skill');
  let root;
  try { root = fs.realpathSync(path.join(skillsDir(), name)); } catch { throw new Error(`there is no skill called ${name}`); }
  const full = fs.realpathSync(path.join(root, file));
  if (!full.startsWith(root + path.sep)) throw new Error('that file is outside the skill');
  if (fs.statSync(full).size > MAX_FILE) throw new Error(`${file} is too large`);
  return fs.readFileSync(full, 'utf8').split('\n').map(redact).join('\n');
}

// Copies a skill folder in. `from` is the folder, or its SKILL.md.
export function addSkill(from) {
  let dir = path.resolve(String(from).replace(/^~(?=$|\/)/, os.homedir()));
  if (path.basename(dir) === 'SKILL.md') dir = path.dirname(dir);
  let text;
  try { text = fs.readFileSync(path.join(dir, 'SKILL.md'), 'utf8'); } catch { throw new Error(`${dir} has no SKILL.md`); }
  const name = [front(text).name, path.basename(dir)].find((n) => NAME.test(n));
  if (!name) throw new Error('the skill needs a name of letters, digits, - or _');
  const to = path.join(skillsDir(), name);
  if (fs.existsSync(to)) throw new Error(`there is already a skill called ${name}. Remove it first.`);
  const files = filesIn(dir);
  if (files.length > MAX_FILES || files.some((f) => fs.statSync(path.join(dir, f)).size > 1_000_000)) throw new Error('that folder is too large for a skill');
  for (const f of files) {
    fs.mkdirSync(path.dirname(path.join(to, f)), { recursive: true, mode: 0o700 });
    fs.copyFileSync(path.join(dir, f), path.join(to, f));
  }
  return name;
}

export function removeSkill(name) {
  if (!NAME.test(name) || !fs.existsSync(path.join(skillsDir(), name))) throw new Error(`there is no skill called ${name}`);
  fs.rmSync(path.join(skillsDir(), name), { recursive: true });
}
