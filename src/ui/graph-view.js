// The GRAPHS tab. No terminal access here.
import { wrap, inView } from './text.js';
import { mermaid } from '../analysis/graph.js';
import { INSTALL } from '../analysis/knowledge.js';

export const newGraphs = () => ({ file: 0, column: 0, scroll: 0, depth: 2, graph: null, note: '', view: 0 });

// Built on first use and kept, because it reads every source file.
function load(data, graphs) {
  if (!graphs.graph) {
    graphs.graph = data.buildGraph();
    // Most connected first.
    const size = (f) => graphs.graph.nodes.get(f).imports.length + graphs.graph.nodes.get(f).importedBy.length;
    graphs.files = [...graphs.graph.nodes.keys()].sort((a, b) => size(b) - size(a) || a.localeCompare(b));
  }
  return graphs;
}

export const selectNode = (graphs, n) => ({ ...graphs, file: Math.max(0, Math.min((graphs.files?.length ?? 0) - 1, n)), scroll: 0, note: '' });

export function graphKey(data, graphs, key) {
  load(data, graphs);
  const delta = key === 'up' || key === 'k' ? -1 : key === 'down' || key === 'j' ? 1 : 0;
  if (key === 'tab' || key === 'right') return { ...graphs, column: (graphs.column + 1) % 3 };
  if (key === 'left') return { ...graphs, column: (graphs.column + 2) % 3 };
  if (delta && graphs.column === 0) return selectNode(graphs, graphs.file + delta);
  if (delta) return { ...graphs, scroll: Math.max(0, graphs.scroll + delta) };
  if (key === 'v') return { ...graphs, view: (graphs.view + 1) % viewsOf(data).length, scroll: 0, note: '' };
  if (key === 'd') return { ...graphs, depth: (graphs.depth % 3) + 1, scroll: 0 };
  if (key === 'r') return { ...newGraphs(), depth: graphs.depth, note: 'Rebuilt.' };
  if (key === 'e' || key === 'w') {
    const file = key === 'e' ? graphs.files[graphs.file] : null;
    if (!graphs.files.length) return graphs;
    try {
      const name = data.artifacts.write(file ? 'graph-file' : 'graph-repo', 'mmd', mermaid(graphs.graph, file, graphs.depth));
      return { ...graphs, note: `Saved ${name} (see ARTIFACTS).` };
    } catch (err) {
      return { ...graphs, note: err.message };
    }
  }
  return graphs;
}

const viewsOf = (data) => [data.knowledge && 'calls', 'imports', data.dfd && 'flows'].filter(Boolean);

// The data flow diagram as text, the chosen file's process marked.
function diagram(dfd, file, width) {
  const para = (s, style, indent) => wrap(s, Math.max(10, width - indent.length)).map((t) => [[indent, ''], [t, style]]);
  const out = [];
  for (const p of dfd.processes) {
    const mine = p.files.includes(file);
    out.push(...para(`(${p.id}) ${p.name}`, mine ? 'bar' : 'bold', ' '));
    for (const f of dfd.flows) {
      if (f.to === p.name) out.push(...para(`${f.crosses ? '⇐' : '←'} ${f.from} · ${f.data}  ${f.id}`, f.crosses ? 'amber' : 'dim', '   '));
      if (f.from === p.name) out.push(...para(`${f.crosses ? '⇒' : '→'} ${f.to} · ${f.data}  ${f.id}`, f.crosses ? 'amber' : 'teal', '   '));
    }
    out.push([]);
  }
  out.push([[' ⇐ ⇒ cross a trust boundary', 'dim']]);
  return out;
}

// Draws one side of the tree. A file already drawn is not expanded again, so cycles end.
function tree(graph, start, side, depth, style) {
  const out = [];
  const seen = new Set([start]);
  const walk = (file, prefix, level) => {
    const next = graph.nodes.get(file)[side];
    next.forEach((child, i) => {
      if (out.length >= 300) return;
      const last = i === next.length - 1;
      const repeat = seen.has(child);
      const [mark, color] = style(child);
      const target = { node: child };
      out.push([[` ${prefix}${last ? '└─ ' : '├─ '}`, 'frame'], [mark, color, target], [child, color, target], [repeat ? '  ↺' : '', 'dim']]);
      if (!repeat && level < depth) {
        seen.add(child);
        walk(child, prefix + (last ? '   ' : '│  '), level + 1);
      }
    });
  };
  walk(start, '', 1);
  return out.length ? out : [[['   none', 'dim']]];
}

// The functions and classes in one file, each with who calls it and what it calls.
function symbols(knowledge, file) {
  const out = [];
  for (const symbol of knowledge.byFile.get(file) ?? []) {
    out.push([[` ${symbol.name}`, 'bold'], [`  L${symbol.line}`, 'dim']]);
    for (const [arrow, color, ids] of [['←', 'amber', symbol.calledBy], ['→', 'teal', symbol.calls]]) {
      for (const id of ids) {
        const other = knowledge.symbols.get(id);
        const target = other.file === file ? undefined : { node: other.file };
        out.push([[`   ${arrow} `, color, target], [other.name, color, target], [other.file === file ? '' : `  ${other.file}`, 'dim', target]]);
      }
    }
    out.push([]);
  }
  return out.length ? out : [[[' No functions or classes found here.', 'dim']]];
}

export function graphColumns(data, graphs, widths, height) {
  load(data, graphs);
  const { graph, files } = graphs;
  const file = files[graphs.file];
  const { knowledge } = data;
  const views = viewsOf(data);
  const view = views[graphs.view % views.length];
  const next = views[(graphs.view + 1) % views.length];
  const calls = view === 'calls';
  const titles = ['FILES', `${{ calls: 'KNOWLEDGE', imports: `IMPORTS  depth ${graphs.depth}`, flows: 'DATA FLOW' }[view]}${next === view ? '' : `  v ${{ calls: 'calls', imports: 'imports', flows: 'data flow' }[next]}`}`, 'DETAILS'];
  if (!file) return { titles, blocks: [[[['No source files.', 'dim']]], [[['Graphs read JavaScript, TypeScript and Python.', 'dim']]], []] };

  const flagged = data.flaggedFiles?.() ?? new Map();
  const style = (f) => (flagged.has(f) ? ['▲ ', flagged.get(f)] : ['', 'teal']);

  const top = (graphs.top = inView(graphs.top, graphs.file, graphs.file + 1, height, files.length));
  const left = files.slice(top, top + height).map((name, n) => {
    const i = top + n;
    const node = graph.nodes.get(name);
    const counts = `${String(node.importedBy.length).padStart(2)}←${String(node.imports.length).padEnd(2)}→ `;
    const room = widths[0] - 11;
    const shown = name.length > room ? `…${name.slice(-(room - 1))}` : name;
    const target = { node: name };
    return [[i === graphs.file ? '▌' : ' ', 'teal', target], [counts, 'dim', target], [shown, flagged.get(name) ?? (i === graphs.file ? 'bold' : ''), target]];
  });

  const label = ` ${file} `;
  const bar = '─'.repeat(Math.min(label.length, widths[1] - 6));
  const middle = view === 'flows' ? diagram(data.dfd, file, widths[1] - 2) : calls ? symbols(knowledge, file) : [
    [['IMPORTED BY', 'brand']], ...tree(graph, file, 'importedBy', graphs.depth, style), [['      ▼', 'dim']],
    [[`  ╭${bar}╮`, 'brand']], [['  │', 'brand'], [label, flagged.get(file) ?? 'bold'], ['│', 'brand']], [[`  ╰${bar}╯`, 'brand']],
    [['      ▼', 'dim']], [['IMPORTS', 'brand']], ...tree(graph, file, 'imports', graphs.depth, style),
  ];
  // Clamped here because only the layout knows how long the drawing is.
  graphs.scroll = Math.min(graphs.scroll, Math.max(0, middle.length - height));

  const w = widths[2] - 2;
  const node = graph.nodes.get(file);
  const para = (text, color = '') => wrap(text, w).map((t) => [[t, color]]);
  const right = [
    ...(graphs.note ? [...para(graphs.note, 'green'), []] : []),
    ...para(file, 'bold'),
    ...para(`imported by ${node.importedBy.length} · imports ${node.imports.length}`, 'dim'), [],
    [['PACKAGES', 'brand']], ...para(node.external.join(', ') || 'none', 'blue'), [],
    [[`CYCLES (${graph.cycles.length})`, graph.cycles.length ? 'high' : 'brand']],
    ...(graph.cycles.length ? graph.cycles.slice(0, 5).flatMap((c) => para(`↺ ${c.join(' ⇄ ')}`, c.includes(file) ? 'critical' : 'amber')) : para('none', 'green')),
    [], ...para(flagged.has(file) ? '▲ This file has an open finding.' : '▲ marks files with open findings.', flagged.get(file) ?? 'dim'),
    [], ...(knowledge ? [
      [['MOST CALLED', 'brand']],
      ...[...knowledge.symbols.values()].filter((s) => s.calledBy.length).sort((a, b) => b.calledBy.length - a.calledBy.length).slice(0, 5)
        .map((s) => [[`${String(s.calledBy.length).padStart(2)}  `, 'dim', { node: s.file }], [s.name, 'teal', { node: s.file }]]),
      [], ...para(`Graphify: ${knowledge.symbols.size} symbols, ${knowledge.calls} calls. Calls are matched by name, so some can be wrong.`, 'dim'),
    ] : para(data.knowledgeNote || `For a knowledge graph, install Graphify (${INSTALL}) and run /scan.`, 'dim')),
  ];
  return { titles, blocks: [left, middle.slice(graphs.scroll), right] };
}
