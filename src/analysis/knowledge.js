// The knowledge graph: functions and classes, and who calls whom, built by Graphify (github.com/Graphify-Labs/graphify).
// Graphify parses code on this computer. It is run in code-only mode, so it calls no model.
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { clean } from '../ui/text.js';

const CODE = /\.(m?[jt]sx?|c[jt]s|py|go|rs|java|rb|php|c|h|cc|cpp|hpp|cs|kt|swift|scala|sh)$/i;
const MAX_FILES = 500;
export const INSTALL = 'uv tool install graphifyy';

export function findGraphify(env = process.env) {
  const dirs = [...(env.PATH ?? '').split(path.delimiter), path.join(os.homedir(), '.local', 'bin')];
  // Relative entries are skipped, so a program in the project under review is never picked up.
  return dirs.filter(path.isAbsolute).map((d) => path.join(d, 'graphify')).find((p) => {
    try { fs.accessSync(p, fs.constants.X_OK); return fs.statSync(p).isFile(); } catch { return false; }
  }) ?? null;
}

const run = (bin, args, options) => new Promise((resolve, reject) => {
  execFile(bin, args, options, (err, stdout, stderr) => (err ? reject(new Error(`Graphify failed: ${clean(String(stderr || err.message)).trim().split('\n').at(-1).slice(0, 200)}`)) : resolve(stdout)));
});

// Turns Graphify's graph.json into what the app shows. Only names and lines in files we gave it survive.
export function readGraph(json, files) {
  const known = new Set(files);
  const name = (s) => clean(String(s ?? '')).slice(0, 80);
  const links = json.links ?? json.edges ?? [];
  const contained = new Set(links.filter((l) => l.relation === 'contains' || l.relation === 'method').map((l) => l.target));
  const symbols = new Map();
  for (const node of json.nodes ?? []) {
    if (!contained.has(node.id) || !known.has(node.source_file)) continue;
    const line = Number(String(node.source_location ?? '').slice(1)) || 1;
    symbols.set(node.id, { id: node.id, name: name(node.label), file: node.source_file, line, calls: [], calledBy: [] });
  }
  let calls = 0;
  for (const link of links) {
    if (link.relation !== 'calls' && link.relation !== 'indirect_call') continue;
    const [from, to] = [symbols.get(link.source), symbols.get(link.target)];
    if (!from || !to || from === to || from.calls.includes(to.id)) continue;
    from.calls.push(to.id);
    to.calledBy.push(from.id);
    calls++;
  }
  const byFile = new Map();
  for (const symbol of [...symbols.values()].sort((a, b) => a.line - b.line)) {
    if (!byFile.has(symbol.file)) byFile.set(symbol.file, []);
    byFile.get(symbol.file).push(symbol);
  }
  return { symbols, byFile, calls };
}

// Returns null when Graphify is not installed.
export async function buildKnowledge(files, readLines, { signal, bin = findGraphify() } = {}) {
  if (!bin) return null;
  const stage = fs.mkdtempSync(path.join(os.tmpdir(), 'minutes-graph-'));
  try {
    const source = path.join(stage, 'source');
    const out = path.join(stage, 'out');
    fs.mkdirSync(source);
    // A copy of what the app may read, so secret files are left out and nothing is written to the project.
    const copied = [];
    for (const file of files.filter((f) => CODE.test(f)).slice(0, MAX_FILES)) {
      const to = path.resolve(source, file);
      if (!to.startsWith(source + path.sep)) continue;
      let lines;
      try { lines = readLines(file); } catch { continue; }
      fs.mkdirSync(path.dirname(to), { recursive: true });
      fs.writeFileSync(to, lines.join('\n'));
      copied.push(file.split(path.sep).join('/'));
    }
    if (!copied.length) return readGraph({}, []);
    // Nothing else from the environment is passed on, API keys least of all.
    const env = { PATH: process.env.PATH, HOME: process.env.HOME, GRAPHIFY_BACKEND: 'none', GRAPHIFY_OUT: out, GRAPHIFY_QUERY_LOG_DISABLE: '1', GRAPHIFY_NO_TIPS: '1' };
    await run(bin, ['extract', '.', '--code-only'], { cwd: source, env, signal, timeout: 120_000, maxBuffer: 4_000_000 });
    return readGraph(JSON.parse(fs.readFileSync(path.join(out, 'graph.json'), 'utf8')), copied);
  } finally {
    fs.rmSync(stage, { recursive: true, force: true });
  }
}

const label = (knowledge, id, from) => {
  const s = knowledge.symbols.get(id);
  return s.file === from ? s.name : `${s.name} in ${s.file}`;
};

// What the model is told about how a file is wired to the rest.
export function callsOf(knowledge, file, limit = 12) {
  const out = [];
  for (const symbol of knowledge?.byFile.get(file) ?? []) {
    const outside = (ids) => ids.filter((id) => knowledge.symbols.get(id).file !== file).slice(0, 4).map((id) => label(knowledge, id, file));
    const [by, to] = [outside(symbol.calledBy), outside(symbol.calls)];
    if (by.length) out.push(`${symbol.name} (line ${symbol.line}) is called by ${by.join(', ')}`);
    if (to.length) out.push(`${symbol.name} (line ${symbol.line}) calls ${to.join(', ')}`);
  }
  return out.slice(0, limit).join('. ');
}

export const knowledgeJson = (knowledge) => JSON.stringify([...knowledge.symbols.values()].map(({ id, name, file, line, calls }) => ({ id, name, file, line, calls })), null, 1) + '\n';
