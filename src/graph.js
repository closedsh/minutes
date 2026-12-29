// Builds an import graph from source text. Nothing is executed and no model is used.
import path from 'node:path';

const JS = /\.(m?[jt]sx?|c[jt]s)$/i;
const PY = /\.py$/i;
export const isSource = (file) => JS.test(file) || PY.test(file);

// Bounded repeats: the input is untrusted and must not stall the matcher.
const JS_IMPORTS = [
  /\b(?:import|export)\b[^'";]{0,500}?\bfrom\s{0,20}['"]([^'"\n]{1,300})['"]/g,
  /\bimport\s{0,20}['"]([^'"\n]{1,300})['"]/g,
  /\b(?:require|import)\s{0,20}\(\s{0,20}['"]([^'"\n]{1,300})['"]/g,
];

function resolveJs(from, spec, files) {
  if (!spec.startsWith('.')) return { external: spec.startsWith('@') ? spec.split('/').slice(0, 2).join('/') : spec.split('/')[0] };
  const base = path.posix.join(path.posix.dirname(from), spec);
  const exts = ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'];
  const tries = [base, ...exts.map((e) => base + e), ...exts.map((e) => `${base}/index${e}`), base.replace(/\.js$/, '.ts')];
  return { file: tries.find((t) => files.has(t)) };
}

function pythonImports(from, lines, files) {
  const out = [];
  const find = (base) => [`${base}.py`, `${base}/__init__.py`].map((t) => t.replace(/^\.\//, '')).find((t) => files.has(t));
  const module = (dots, name, names) => {
    const here = path.posix.dirname(from);
    const parts = name.replaceAll('.', '/');
    const roots = dots ? [path.posix.join(here, '../'.repeat(dots - 1))] : ['.', here, 'src'];
    for (const root of roots) {
      const base = path.posix.join(root, parts);
      // "from pkg import thing" may name a submodule.
      const subs = names.map((n) => find(path.posix.join(base, n))).filter(Boolean);
      const hit = find(base);
      if (subs.length || hit) return out.push(...(subs.length ? subs.map((file) => ({ file })) : [{ file: hit }]));
    }
    if (!dots && name) out.push({ external: name.split('.')[0] });
  };
  for (const raw of lines) {
    const line = raw.slice(0, 500).split('#')[0].trim();
    let m;
    if ((m = line.match(/^from (\.*)([\w.]*) import (.+)$/))) {
      module(m[1].length, m[2], m[3].replace(/[()\\]/g, '').split(',').map((n) => n.trim().split(' ')[0]).filter(Boolean));
    } else if ((m = line.match(/^import (.+)$/))) {
      for (const name of m[1].split(',')) module(0, name.trim().split(' ')[0], []);
    }
  }
  return out;
}

function cycles(nodes) {
  const found = [];
  const index = new Map();
  const low = new Map();
  const stack = [];
  const on = new Set();
  const visit = (file) => {
    index.set(file, index.size);
    low.set(file, index.get(file));
    stack.push(file);
    on.add(file);
    for (const next of nodes.get(file).imports) {
      if (!index.has(next)) {
        visit(next);
        low.set(file, Math.min(low.get(file), low.get(next)));
      } else if (on.has(next)) low.set(file, Math.min(low.get(file), index.get(next)));
    }
    if (low.get(file) !== index.get(file)) return;
    const group = stack.splice(stack.indexOf(file));
    for (const f of group) on.delete(f);
    if (group.length > 1) found.push(group.sort());
  };
  for (const file of nodes.keys()) if (!index.has(file)) visit(file);
  return found;
}

export function buildGraph(allFiles, readLines) {
  const files = new Set(allFiles.filter(isSource).map((f) => f.split(path.sep).join('/')));
  const nodes = new Map([...files].map((f) => [f, { imports: [], importedBy: [], external: [] }]));
  for (const file of files) {
    let lines;
    try { lines = readLines(file); } catch { continue; }
    let found;
    if (PY.test(file)) found = pythonImports(file, lines, files);
    else {
      const text = lines.filter((l) => l.length < 2000 && !/^\s*(\/\/|\*|\/\*)/.test(l)).join('\n');
      found = JS_IMPORTS.flatMap((re) => [...text.matchAll(re)].map((m) => resolveJs(file, m[1], files)));
    }
    const node = nodes.get(file);
    for (const hit of found) {
      if (hit.external && !node.external.includes(hit.external)) node.external.push(hit.external);
      if (hit.file && hit.file !== file && !node.imports.includes(hit.file)) {
        node.imports.push(hit.file);
        nodes.get(hit.file).importedBy.push(file);
      }
    }
  }
  return { nodes, cycles: cycles(nodes) };
}

// A Mermaid diagram of the whole graph, or of what surrounds one file.
export function mermaid(graph, file, depth = 2) {
  const keep = new Set(file ? [file] : graph.nodes.keys());
  for (const side of file ? ['imports', 'importedBy'] : []) {
    let edge = [file];
    for (let d = 0; d < depth; d++) {
      edge = edge.flatMap((f) => graph.nodes.get(f)[side]).filter((f) => !keep.has(f));
      for (const f of edge) keep.add(f);
    }
  }
  const ids = new Map([...keep].map((f, i) => [f, `n${i}`]));
  const out = ['flowchart LR', ...[...ids].map(([f, id]) => `  ${id}["${f.replace(/["\\`\u0000-\u001f]/g, '_')}"]`)];
  for (const [f, id] of ids) {
    for (const next of graph.nodes.get(f).imports) if (ids.has(next)) out.push(`  ${id} --> ${ids.get(next)}`);
  }
  return out.join('\n') + '\n';
}
