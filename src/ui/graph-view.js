// The GRAPHS tab. No terminal access here.
import { wrap, inView, width } from './text.js';
import { step, stepIn, remember, passes, bySeverity, severe, waits, counted, tail, button, part } from './parts.js';
import { mermaid } from '../analysis/graph.js';
import { INSTALL } from '../analysis/knowledge.js';

export const newGraphs = () => ({ file: 0, column: 0, scroll: 0, depth: 2, graph: null, view: 0, find: '' });
const NAMES = { calls: 'CALLS', imports: 'IMPORTS', flows: 'DATA FLOW' };

// The worst open finding of each file that has one.
export const flaggedFiles = remember(['findings', 'codeResults'], (data) => {
  const open = [...data.findings, ...Object.entries(data.codeResults ?? {}).flatMap(([file, r]) => r.findings.map((f) => ({ ...f, file })))].filter(waits);
  return new Map(open.sort((a, b) => bySeverity(b, a)).map((f) => [f.file, severe(f.severity)]));
});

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

export const selectNode = (graphs, n) => ({ ...graphs, file: Math.max(0, Math.min((graphs.files?.length ?? 0) - 1, n)), scroll: 0 });
export const setView = (graphs, view) => ({ ...graphs, view, scroll: 0 });

// The places of the files that pass the filter.
const shownNodes = ({ files, find }) => files.flatMap((name, i) => (!find || passes(find, name) ? [i] : []));
export function findGraph(data, before, find) {
  const graphs = { ...load(data, before), find };
  const list = shownNodes(graphs);
  return !find || !list.length || list.includes(graphs.file) ? graphs : selectNode(graphs, list[0]);
}

export function graphKey(data, graphs, key) {
  load(data, graphs);
  const delta = step(key);
  if (key === 'tab' || key === 'right') return { ...graphs, column: (graphs.column + 1) % 3 };
  if (key === 'left') return { ...graphs, column: (graphs.column + 2) % 3 };
  if (delta && graphs.column === 0) return selectNode(graphs, stepIn(shownNodes(graphs), graphs.file, delta));
  if (delta) return { ...graphs, scroll: Math.max(0, graphs.scroll + delta) };
  if (key === 'pageup' || key === 'pagedown') return { ...graphs, scroll: Math.max(0, graphs.scroll + (key === 'pageup' ? -10 : 10)) };
  if (key === 'v') return setView(graphs, (graphs.view + 1) % viewsOf(data).length);
  if (key === 'd') return { ...graphs, depth: (graphs.depth % 3) + 1, scroll: 0 };
  if (key === 'r') return { ...newGraphs(), depth: graphs.depth, find: graphs.find, note: 'Built again.' };
  if (key === 'e' || key === 'w') {
    const file = key === 'e' ? graphs.files[graphs.file] : null;
    if (!graphs.files.length) return graphs;
    try {
      const name = data.artifacts.write(file ? 'graph-file' : 'graph-repo', 'mmd', mermaid(graphs.graph, file, graphs.depth));
      return { ...graphs, note: `Saved ${name} (see ARTIFACTS).` };
    } catch (err) {
      return { ...graphs, note: `✗ ${err.message}` };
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

// The keys that do something now, for the line at the bottom.
export function graphHints(data, graphs) {
  const views = viewsOf(data);
  if (graphs.files && !graphs.files.length) return [['r', 'rebuild']];
  return [['j/k', 'move'], ...(views.length > 1 ? [['v', 'view']] : []), ...(views[graphs.view % views.length] === 'imports' ? [['d', 'depth']] : []),
    ['/', 'filter'], ['e', 'save file'], ['w', 'save all'], ['r', 'rebuild'], ['Tab', 'column']];
}

export function graphColumns(data, graphs, widths, height) {
  load(data, graphs);
  const { graph, files } = graphs;
  const file = files[graphs.file];
  const { knowledge } = data;
  const views = viewsOf(data);
  const view = views[graphs.view % views.length];
  const calls = view === 'calls';
  const list = shownNodes(graphs);
  const at = list.indexOf(graphs.file);
  const titles = [{ name: 'FILES', more: at < 0 ? '' : `${at + 1} of ${list.length}` }, { name: 'GRAPH', more: NAMES[view].toLowerCase() }, { name: 'DETAILS' }];
  if (!file) return { titles, blocks: [[[['No source files.', 'dim']]], wrap('Graphs are drawn from JavaScript, TypeScript and Python files, and this project has none.', widths[1] - 2).map((t) => [[t, 'dim']]), []] };

  const flagged = data.flaggedFiles?.() ?? new Map();
  const style = (f) => (flagged.has(f) ? ['▲ ', flagged.get(f)] : ['', 'teal']);

  // Above the files, what their two numbers mean: how many files use this one, and how many it uses.
  const rows = Math.max(1, height - 1);
  const top = (graphs.top = at < 0 ? 0 : inView(graphs.top, at, at + 1, rows, list.length));
  const names = list.slice(top, top + rows).map((i) => {
    const name = files[i];
    const node = graph.nodes.get(name);
    const target = { node: name };
    const on = i === graphs.file;
    return [[on ? '▌' : ' ', 'teal', target], [`${String(node.importedBy.length).padStart(3)} ${String(node.imports.length).padStart(3)} `, 'dim', target],
      [`${flagged.has(name) ? '▲' : ' '} ${tail(name, widths[0] - 12)}`, flagged.get(name) ?? (on ? 'bold' : ''), target]];
  });
  const left = Object.assign([[['  in out   file', 'dim']], ...(names.length ? names : [[[' Nothing matches the filter.', 'dim']]])], { above: top, below: Math.max(0, list.length - top - rows), found: [list.length, files.length] });

  const label = ` ${tail(file, widths[1] - 9)} `;
  const bar = '─'.repeat(width(label));
  const middle = view === 'flows' ? diagram(data.dfd, file, widths[1] - 2) : calls ? symbols(knowledge, file) : [
    [['IMPORTED BY', 'brand']], ...tree(graph, file, 'importedBy', graphs.depth, style), [['      ▼', 'dim']],
    [[`  ╭${bar}╮`, 'brand']], [['  │', 'brand'], [label, flagged.get(file) ?? 'bold'], ['│', 'brand']], [[`  ╰${bar}╯`, 'brand']],
    [['      ▼', 'dim']], [['IMPORTS', 'brand']], ...tree(graph, file, 'imports', graphs.depth, style),
  ];
  // Clamped here because only the layout knows how long the drawing is.
  const room = Math.max(1, height - 2);
  graphs.scroll = Math.min(graphs.scroll, Math.max(0, middle.length - room));
  const drawn = part(middle, graphs.scroll, room);
  // The ways to look at the files, which stay on the screen.
  const switches = [...views.flatMap((name, i) => [[` ${NAMES[name]} `, name === view ? 'bar' : 'pill', { view: i }], [' ', '']]), ...(view === 'imports' ? [[' ', ''], ...button('d', `depth ${graphs.depth}`)] : [])];

  const w = widths[2] - 2;
  const node = graph.nodes.get(file);
  const para = (text, color = '') => wrap(text, w).map((t) => [[t, color]]);
  const right = [
    ...para(file, 'bold'),
    ...para(`in ${node.importedBy.length}: files that import it`, 'dim'), ...para(`out ${node.imports.length}: files it imports`, 'dim'), [],
    [['PACKAGES', 'brand']], ...para(node.external.join(', ') || 'none', 'blue'), [],
    [[`CYCLES (${graph.cycles.length})`, graph.cycles.length ? 'high' : 'brand']],
    ...(graph.cycles.length ? graph.cycles.slice(0, 5).flatMap((c) => para(`↺ ${c.join(' ⇄ ')}`, c.includes(file) ? 'critical' : 'amber')) : para('none', 'green')),
    [], ...para(flagged.has(file) ? '▲ This file has an open finding.' : '▲ marks files with open findings.', flagged.get(file) ?? 'dim'),
    [], ...(knowledge ? [
      [['MOST CALLED', 'brand']],
      ...[...knowledge.symbols.values()].filter((s) => s.calledBy.length).sort((a, b) => b.calledBy.length - a.calledBy.length).slice(0, 5)
        .map((s) => [[`${String(s.calledBy.length).padStart(2)}  `, 'dim', { node: s.file }], [s.name, 'teal', { node: s.file }]]),
      [], ...para(`Graphify: ${counted(knowledge.symbols.size, 'symbol')}, ${counted(knowledge.calls, 'call')}. Calls are matched by name, so some can be wrong.`, 'dim'),
    ] : para(data.knowledgeNote || `For a knowledge graph, install Graphify (${INSTALL}) and run /scan.`, 'dim')),
  ];
  return { titles, blocks: [left, Object.assign([switches, [], ...drawn], { above: drawn.above, below: drawn.below }), part(right, 0, height)] };
}
