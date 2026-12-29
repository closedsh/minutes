// Builds a CodeQL database of the project. Only languages that need no build are covered,
// so nothing from the project is ever run.
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { clean } from '../ui/text.js';
import { redact } from '../shared/redact.js';

const LANGUAGES = { javascript: /\.(m?[jt]sx?|c[jt]s)$/i, python: /\.py$/i };
const MAX_FILES = 5000;
const MAX_ALERTS = 100;
export const languageOf = (file) => Object.keys(LANGUAGES).find((l) => LANGUAGES[l].test(file)) ?? null;

const runnable = (p) => {
  try { fs.accessSync(p, fs.constants.X_OK); return fs.statSync(p).isFile(); } catch { return false; }
};

// The full CLI on PATH, or a per-language bundle under ~/.local/share/codeql.
export function findCodeql(language, env = process.env, home = os.homedir()) {
  // Relative entries are skipped, so a program in the project under review is never picked up.
  const onPath = (env.PATH ?? '').split(path.delimiter).filter(path.isAbsolute).map((d) => path.join(d, 'codeql'));
  const own = path.join(home, '.local', 'share', 'codeql');
  return [...onPath, path.join(own, language, 'codeql', 'codeql'), path.join(own, 'codeql', 'codeql')].find(runnable) ?? null;
}

export const databaseDir = (root) => path.join(os.homedir(), '.cache', 'minutes', 'codeql', `${path.basename(root)}-${createHash('sha256').update(root).digest('hex').slice(0, 12)}`);

// CodeQL starts further processes, so the whole group is stopped on abort.
const run = (bin, args, { signal, onAbort, timeout = 600_000 }) => new Promise((resolve, reject) => {
  signal?.throwIfAborted();
  const child = spawn(bin, args, { detached: true, stdio: ['ignore', 'ignore', 'pipe'], env: { PATH: process.env.PATH, HOME: process.env.HOME } });
  let tail = '';
  child.stderr.on('data', (d) => { tail = (tail + d).slice(-2000); });
  const kill = () => { try { process.kill(-child.pid, 'SIGKILL'); } catch { /* already gone */ } };
  const stop = () => { kill(); onAbort?.(); };
  const timer = setTimeout(kill, timeout);
  signal?.addEventListener('abort', stop, { once: true });
  const done = (err) => {
    clearTimeout(timer);
    signal?.removeEventListener('abort', stop);
    err ? reject(err) : resolve();
  };
  child.on('error', done);
  child.on('close', (code) => done(code === 0 ? null : signal?.aborted ? signal.reason : new Error(`CodeQL failed: ${clean(tail).trim().split('\n').at(-1)?.slice(0, 200) || `exit ${code}`}`)));
});

// One build at a time: the start-up build and a scan would otherwise write the same database.
let queue = Promise.resolve();
const inTurn = (work) => {
  const next = queue.then(work, work);
  queue = next.catch(() => {});
  return next;
};
export const buildCodeql = (root, files, readLines, options) => inTurn(() => build(root, files, readLines, options));

// Returns { dir, built, reused, missing }: the languages made now, already current, and without a CLI.
async function build(root, files, readLines, { signal, find = findCodeql, dir = databaseDir(root) } = {}) {
  const result = { dir, built: [], reused: [], missing: [] };
  for (const [language, extension] of Object.entries(LANGUAGES)) {
    const wanted = files.filter((f) => extension.test(f)).slice(0, MAX_FILES);
    if (!wanted.length) continue;
    const bin = find(language);
    if (!bin) { result.missing.push(language); continue; }
    signal?.throwIfAborted();

    const stage = fs.mkdtempSync(path.join(os.tmpdir(), 'minutes-codeql-'));
    const building = path.join(dir, `${language}.building-${process.pid}`);
    const tidy = () => { for (const p of [stage, building]) fs.rmSync(p, { recursive: true, force: true }); };
    try {
      // A copy of what the app may read, so secret files never enter the database.
      const hash = createHash('sha256').update(bin);
      let copied = 0;
      for (const file of wanted) {
        const to = path.resolve(stage, file);
        if (!to.startsWith(stage + path.sep)) continue;
        let text;
        try { text = readLines(file).join('\n'); } catch { continue; }
        fs.mkdirSync(path.dirname(to), { recursive: true });
        fs.writeFileSync(to, text);
        hash.update(`\0${file}\0${text}`);
        copied++;
      }
      if (!copied) continue;
      const database = path.join(dir, language);
      const stampFile = `${database}.stamp`;
      const stamp = hash.digest('hex');
      if (fs.existsSync(path.join(database, 'codeql-database.yml')) && fs.existsSync(stampFile) && fs.readFileSync(stampFile, 'utf8') === stamp) {
        result.reused.push(language);
        continue;
      }
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
      await run(bin, ['database', 'create', building, `--language=${language}`, `--source-root=${stage}`, '--build-mode=none', '--threads=2'], { signal, onAbort: tidy });
      fs.rmSync(database, { recursive: true, force: true });
      fs.renameSync(building, database);
      fs.writeFileSync(stampFile, stamp);
      fs.rmSync(`${database}.sarif`, { force: true });
      result.built.push(language);
    } finally {
      tidy();
    }
  }
  return result;
}

export function codeqlSummary({ dir, built, reused, missing }) {
  const ready = [...built, ...reused];
  const where = dir.startsWith(os.homedir()) ? `~${dir.slice(os.homedir().length)}` : dir;
  if (!ready.length) return missing.length ? `CodeQL is not installed for ${missing.join(' and ')}, so there is no database.` : 'No JavaScript, TypeScript or Python here, so no CodeQL database.';
  return `CodeQL database ${built.length ? 'ready' : 'up to date'} (${ready.join(', ')}) in ${where}${missing.length ? `. Not installed for ${missing.join(' and ')}.` : ''}`;
}

// Turns SARIF into alerts, keeping only places in files the app may read.
export function readSarif(sarif, files, readLines) {
  const known = new Set(files);
  const line = (file, n) => {
    try { return redact(readLines(file)[n - 1] ?? '').trim().slice(0, 100); } catch { return ''; }
  };
  const place = (location) => {
    const at = location?.physicalLocation;
    let file = at?.artifactLocation?.uri ?? '';
    try { file = decodeURIComponent(file); } catch { /* keep it as written */ }
    return known.has(file) ? { file, line: at.region?.startLine ?? 1 } : null;
  };
  return (sarif.runs ?? []).flatMap((run) => {
    const rules = new Map([run.tool?.driver, ...(run.tool?.extensions ?? [])].flatMap((t) => t?.rules ?? []).map((r) => [r.id, r]));
    return (run.results ?? []).flatMap((result) => {
      const at = place(result.locations?.[0]);
      if (!at) return [];
      const rule = rules.get(result.ruleId);
      const score = Number(rule?.properties?.['security-severity'] ?? 5);
      const flow = (result.codeFlows?.[0]?.threadFlows?.[0]?.locations ?? []).map((l) => place(l.location)).filter(Boolean)
        .map((s) => `${s.file}:${s.line}  ${line(s.file, s.line)}`)
        .filter((s, i, all) => s !== all[i - 1]); // several steps on one line read as one
      return [{
        ...at, rule: clean(String(result.ruleId)), title: clean(String(rule?.shortDescription?.text ?? result.ruleId)).slice(0, 80),
        message: clean(String(result.message?.text ?? '').replace(/\[([^\]]*)\]\(\d+\)/g, '$1')).slice(0, 500),
        severity: score >= 9 ? 'critical' : score >= 7 ? 'high' : score >= 4 ? 'medium' : 'low',
        cwes: (rule?.properties?.tags ?? []).map((t) => Number(/cwe-0*(\d+)/.exec(t)?.[1])).filter(Boolean),
        flow: flow.length > 8 ? [...flow.slice(0, 4), ...flow.slice(-4)] : flow,
      }];
    });
  });
}

const ORDER = ['critical', 'high', 'medium', 'low'];

// Builds what is missing, then runs the security queries. Results are kept until the database is rebuilt.
export async function analyzeCodeql(root, files, readLines, { signal, find = findCodeql, dir = databaseDir(root) } = {}) {
  const made = await buildCodeql(root, files, readLines, { signal, find, dir });
  const found = { alerts: [], languages: [], missing: made.missing, failed: [] };
  for (const language of [...made.built, ...made.reused]) {
    const database = path.join(dir, language);
    const sarif = `${database}.sarif`;
    try {
      if (!fs.existsSync(sarif)) {
        const partial = `${sarif}.${process.pid}`;
        // "local" also treats command line arguments, files and the environment as outside input.
        await inTurn(() => run(find(language), ['database', 'analyze', database, `codeql/${language}-queries:codeql-suites/${language}-security-extended.qls`,
          '--format=sarif-latest', `--output=${partial}`, '--threads=2', '--no-download', '--threat-model=local'], { signal, timeout: 1_200_000, onAbort: () => fs.rmSync(partial, { force: true }) }));
        fs.renameSync(partial, sarif);
      }
      found.alerts.push(...readSarif(JSON.parse(fs.readFileSync(sarif, 'utf8')), files, readLines));
      found.languages.push(language);
    } catch (err) {
      signal?.throwIfAborted();
      found.failed.push(`${language}: ${err.message}`);
    }
  }
  found.alerts = found.alerts.sort((a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity)).slice(0, MAX_ALERTS);
  return found;
}
