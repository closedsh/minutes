// Builds a CodeQL database of the project. Only languages that need no build are covered,
// so nothing from the project is ever run.
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { clean } from '../ui/text.js';
import { redact } from '../shared/redact.js';
import { limited } from '../shared/pool.js';

const LANGUAGES = { javascript: /\.(m?[jt]sx?|c[jt]s)$/i, python: /\.py$/i };
const MAX_FILES = 5000;
const MAX_ALERTS = 500;
const MAX_STEPS = 12; // of one data flow path, half from each end

// Every security query in the pack that is filed under a CWE, experimental ones included. That is far
// more than CodeQL's usual suites, and noisier: each alert is judged afterwards.
export const allCwe = (language) => `- queries: .
  from: codeql/${language}-queries
- include:
    kind: [problem, path-problem]
    tags contain all: [security, /external\\/cwe\\/.*/]
`;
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
  child.stderr.on('data', (d) => { tail = (tail + d).slice(-6000); });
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
  child.on('close', (code) => done(code === 0 ? null : signal?.aborted ? signal.reason : Object.assign(new Error(`CodeQL failed: ${clean(tail).trim().split('\n').at(-1)?.slice(0, 200) || `exit ${code}`}`), { output: tail.split('\n').map(clean).join('\n') })));
});

// One thing at a time on each database: the start-up build and a scan would otherwise write the same one.
// Different databases are worked on side by side.
const queues = new Map();
const inTurn = (database, work) => {
  const next = (queues.get(database) ?? Promise.resolve()).then(work, work);
  queues.set(database, next.catch(() => {}));
  return next;
};
// Compiling touches no database, so two queries compile at once.
const compiling = limited((work) => work(), 2);
// Evaluation is the slow part, and two languages may be evaluating together.
const threads = () => `--threads=${Math.max(2, Math.floor(os.availableParallelism() / 2))}`;

// Returns { dir, built, reused, missing }: the languages made now, already current, and without a CLI.
export async function buildCodeql(root, files, readLines, { signal, find = findCodeql, dir = databaseDir(root) } = {}) {
  const result = { dir, built: [], reused: [], missing: [] };
  for (const [language, extension] of Object.entries(LANGUAGES)) {
    const wanted = files.filter((f) => extension.test(f)).slice(0, MAX_FILES);
    if (!wanted.length) continue;
    const bin = find(language);
    if (!bin) { result.missing.push(language); continue; }
    await inTurn(path.join(dir, language), () => buildOne({ language, wanted, bin, readLines, signal, dir, result }));
  }
  return result;
}

async function buildOne({ language, wanted, bin, readLines, signal, dir, result }) {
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
      if (!copied) return;
      const database = path.join(dir, language);
      const stampFile = `${database}.stamp`;
      const stamp = hash.digest('hex');
      if (fs.existsSync(path.join(database, 'codeql-database.yml')) && fs.existsSync(stampFile) && fs.readFileSync(stampFile, 'utf8') === stamp) {
        result.reused.push(language);
        return;
      }
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
      await run(bin, ['database', 'create', building, `--language=${language}`, `--source-root=${stage}`, '--build-mode=none', '--threads=2'], { signal, onAbort: tidy });
      fs.rmSync(database, { recursive: true, force: true });
      fs.renameSync(building, database);
      fs.writeFileSync(stampFile, stamp);
      fs.rmSync(`${database}.all-cwe.sarif`, { force: true });
      result.built.push(language);
    } finally {
      tidy();
    }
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
      // The way the tainted value travels, from where it comes in to where it is used.
      const steps = (result.codeFlows?.[0]?.threadFlows?.[0]?.locations ?? []).map((l) => place(l.location)).filter(Boolean)
        .filter((s, i, all) => !i || s.file !== all[i - 1].file || s.line !== all[i - 1].line); // several steps on one line read as one
      const path = steps.length > MAX_STEPS ? [...steps.slice(0, MAX_STEPS / 2), ...steps.slice(-MAX_STEPS / 2)] : steps;
      return [{
        ...at, rule: clean(String(result.ruleId)), title: clean(String(rule?.shortDescription?.text ?? result.ruleId)).slice(0, 80),
        message: clean(String(result.message?.text ?? '').replace(/\[([^\]]*)\]\(\d+\)/g, '$1')).slice(0, 500),
        severity: score >= 9 ? 'critical' : score >= 7 ? 'high' : score >= 4 ? 'medium' : 'low',
        cwes: (rule?.properties?.tags ?? []).map((t) => Number(/cwe-0*(\d+)/.exec(t)?.[1])).filter(Boolean),
        path, flow: path.map((s) => `${s.file}:${s.line}  ${line(s.file, s.line)}`),
      }];
    });
  });
}

const ORDER = ['critical', 'high', 'medium', 'low'];

// Builds what is missing, then runs the security queries. Results are kept until the database is rebuilt.
export async function analyzeCodeql(root, files, readLines, { signal, find = findCodeql, dir = databaseDir(root), onStep = () => {} } = {}) {
  const made = await buildCodeql(root, files, readLines, { signal, find, dir });
  const found = { alerts: [], languages: [], missing: made.missing, failed: [] };
  const languages = [...made.built, ...made.reused];
  let finished = 0;
  // An agent for each language: one database cannot take two evaluations at once.
  await Promise.all(languages.map(async (language, i) => {
    onStep({ agent: i + 1, file: language, doing: 'running the published queries', n: finished, total: languages.length });
    const database = path.join(dir, language);
    const sarif = `${database}.all-cwe.sarif`;
    try {
      if (!fs.existsSync(sarif)) {
        const partial = `${sarif}.${process.pid}`;
        const suite = path.join(dir, `${language}-all-cwe.qls`);
        fs.writeFileSync(suite, allCwe(language));
        // "local" also treats command line arguments, files and the environment as outside input.
        await inTurn(database, () => run(find(language), ['database', 'analyze', database, suite,
          '--format=sarif-latest', `--output=${partial}`, threads(), '--no-download', '--threat-model=local'], { signal, timeout: 1_200_000, onAbort: () => fs.rmSync(partial, { force: true }) }));
        fs.renameSync(partial, sarif);
      }
      found.alerts.push(...readSarif(JSON.parse(fs.readFileSync(sarif, 'utf8')), files, readLines));
      found.languages.push(language);
    } catch (err) {
      signal?.throwIfAborted();
      found.failed.push(`${language}: ${err.message}`);
    }
    onStep({ agent: i + 1, done: true, n: ++finished, total: languages.length });
  }));
  // The catch-all "data reaches an outside library" says nothing where a query has already said what is wrong.
  const vague = (a) => a.rule.endsWith('/untrusted-data-to-external-api');
  const named = new Set(found.alerts.filter((a) => !vague(a)).map((a) => `${a.file}:${a.line}`));
  const seen = new Set();
  found.alerts = found.alerts.filter((a) => !vague(a) || (!named.has(`${a.file}:${a.line}`) && !seen.has(`${a.file}:${a.line}`) && seen.add(`${a.file}:${a.line}`)));
  found.dropped = Math.max(0, found.alerts.length - MAX_ALERTS);
  found.alerts = found.alerts.sort((a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity)).slice(0, MAX_ALERTS);
  return found;
}

// Compiles and runs one query that is not from the published set, against a database already built.
// An error in the query is thrown with `compile` set to what the compiler said.
export function runQuery(root, language, ql, files, readLines, { signal, find = findCodeql, dir = databaseDir(root) } = {}) {
  return (async () => {
    const bin = find(language);
    const pack = path.join(dir, 'written', language);
    fs.mkdirSync(pack, { recursive: true, mode: 0o700 });
    fs.writeFileSync(path.join(pack, 'qlpack.yml'), `name: minutes/written-${language}\nversion: 0.0.0\ndependencies:\n  codeql/${language}-all: "*"\n`);
    // Named after its text, so results of an earlier query are never taken for this one's.
    const file = path.join(pack, `q-${createHash('sha256').update(ql).digest('hex').slice(0, 12)}.ql`);
    fs.writeFileSync(file, ql);
    // The libraries come with CodeQL itself; nothing is downloaded.
    const libraries = `--additional-packs=${path.join(path.dirname(fs.realpathSync(bin)), 'qlpacks')}`;
    try {
      await compiling(() => run(bin, ['query', 'compile', file, libraries, '--threads=2'], { signal, timeout: 300_000 }));
    } catch (err) {
      signal?.throwIfAborted();
      const said = (err.output ?? '').split('\n').filter((l) => /^(ERROR|WARNING: .*cannot)/.test(l)).join('\n').replaceAll(pack + path.sep, '').slice(0, 1500);
      throw Object.assign(err, { compile: said || err.message });
    }
    const sarif = `${file}.sarif`;
    const database = path.join(dir, language);
    await inTurn(database, () => run(bin, ['database', 'analyze', database, file, libraries, '--format=sarif-latest', `--output=${sarif}`, threads(), '--no-download', '--threat-model=local'], { signal, timeout: 600_000 }));
    return readSarif(JSON.parse(fs.readFileSync(sarif, 'utf8')), files, readLines);
  })();
}

// Runs a query on one program of its own, in a database made for it and thrown away, and returns how many
// alerts it has. The program is only read by CodeQL, never run.
export async function probeQuery(language, ql, code, { signal, find = findCodeql } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'minutes-probe-'));
  const file = language === 'python' ? 'probe.py' : 'probe.js';
  const read = () => String(code).split('\n');
  try {
    await buildCodeql(dir, [file], read, { signal, find, dir });
    return (await runQuery(dir, language, ql, [file], read, { signal, find, dir })).length;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}
