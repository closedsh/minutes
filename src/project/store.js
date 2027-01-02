import fs from 'node:fs';
import path from 'node:path';

// A reviewed repository could ship .harness as a symlink to redirect our writes.
function refuseSymlink(p) {
  if (fs.lstatSync(p, { throwIfNoEntry: false })?.isSymbolicLink()) throw new Error(`${p} is a symlink; refusing to use it`);
}

function fileFor(root, name) {
  const dir = path.join(root, '.harness');
  refuseSymlink(dir);
  const file = path.join(dir, name);
  refuseSymlink(file);
  return { dir, file };
}

export function load(root, name) {
  const { file } = fileFor(root, name);
  if (!fs.existsSync(file)) return null;
  return JSON.parse(fs.readFileSync(file, 'utf8'));
}

export function save(root, name, data) {
  const { dir, file } = fileFor(root, name);
  fs.mkdirSync(dir, { recursive: true });
  const tmp = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2) + '\n', { flag: 'wx' });
  fs.renameSync(tmp, file);
}

// Reports and graphs live in .harness/artifacts.
export function artifactStore(root, nameFor) {
  const dir = () => {
    const at = path.join(root, '.harness', 'artifacts');
    refuseSymlink(path.join(root, '.harness'));
    refuseSymlink(at);
    return at;
  };
  return {
    // The newest first. The screen asks for this on every drawing, so each file is looked at once.
    list: () => {
      const at = dir();
      if (!fs.existsSync(at)) return [];
      return fs.readdirSync(at).map((name) => ({ name, when: fs.statSync(path.join(at, name)).mtimeMs })).sort((a, b) => b.when - a.when).map(({ name }) => name);
    },
    path: (name) => path.join('.harness', 'artifacts', name),
    read: (name) => {
      const file = path.join(dir(), path.basename(name));
      refuseSymlink(file);
      if (fs.statSync(file).size > 1_000_000) throw new Error('too large to preview');
      return fs.readFileSync(file, 'utf8');
    },
    write: (kind, ext, text) => {
      fs.mkdirSync(dir(), { recursive: true });
      for (let n = 1; ; n++) {
        const name = nameFor(kind, ext, n);
        try {
          fs.writeFileSync(path.join(dir(), name), text, { flag: 'wx' }); // never overwrites, never follows a link
          return name;
        } catch (err) {
          if (err.code !== 'EEXIST') throw err;
        }
      }
    },
  };
}
