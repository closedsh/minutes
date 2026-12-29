// The GRAPHS tab. No terminal access here.
import { wrap } from './text.js';
import { mermaid } from './graph.js';

export const newGraphs = () => ({ file: 0, column: 0, scroll: 0, depth: 2, graph: null, note: '' });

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

export function graphColumns(data, graphs, widths, height) {
  load(data, graphs);
  const { graph, files } = graphs;
  const file = files[graphs.file];
  const titles = ['FILES', `GRAPH  depth ${graphs.depth}`, 'DETAILS'];
  if (!file) return { titles, blocks: [[[['No source files.', 'dim']]], [[['Graphs read JavaScript, TypeScript and Python.', 'dim']]], []] };

  const flagged = data.flaggedFiles?.() ?? new Map();
  const style = (f) => (flagged.has(f) ? ['▲ ', flagged.get(f)] : ['', 'teal']);

  const top = Math.max(0, Math.min(graphs.file - Math.floor(height / 2), files.length - height));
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
  const middle = [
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
    [], ...para('Read from import statements, so dynamic loading is missed.', 'dim'),
  ];
  return { titles, blocks: [left, middle.slice(graphs.scroll), right] };
}
