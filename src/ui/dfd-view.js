// The data flow diagram drawn with box characters. No terminal access here.
import { wrap, width, clean, cut } from './text.js';

const HEAD = { external: '□', process: '○', store: '≡' };
// Which line character joins the given sides of a cell: up 1, down 2, left 4, right 8.
const JOIN = ['', '│', '│', '│', '─', '┘', '┐', '┤', '─', '└', '┌', '├', '─', '┴', '┬', '┼'];
const CORNERS = { external: '┌┐└┘', process: '╭╮╰╯', store: '╒╕╘╛' };

// Everything on the diagram, with the id the list and clicks use.
export function elements(dfd) {
  if (!dfd) return [];
  return [
    ...dfd.externals.map((name, i) => ({ id: `E${i + 1}`, kind: 'external', name, files: [] })),
    ...dfd.processes.map((p) => ({ id: p.id, kind: 'process', name: p.name, files: p.files })),
    ...dfd.stores.map((name, i) => ({ id: `S${i + 1}`, kind: 'store', name, files: [] })),
  ];
}

export const flowsOf = (dfd, name) => dfd.flows.filter((f) => f.from === name || f.to === name);
export const mark = (kind) => HEAD[kind];

// A name cut to fit a box, as one cell per character.
const plain = (name) => [...clean(name)].map((c) => (width(c) === 1 && c.length === 1 ? c : '?')).join('');
const short = (name, room) => cut(plain(name), room);

// A name that is too long goes on two lines, parted where a word ends, also in "auth_service" and "AuthService".
function parted(name, room) {
  const text = plain(name);
  if (text.length <= room) return [text];
  const ends = (at) => text[at] === ' ' || /[\s_/.:,-]/.test(text[at - 1]) || /^[a-z\d][A-Z]$/.test(text.slice(at - 1, at + 1));
  let at = room;
  while (at > 1 && !ends(at)) at--;
  if (at < 2) at = room;
  return [text.slice(0, at).trimEnd(), cut(text.slice(at).trimStart(), room)];
}

// Zoomed out, a box is one line. Zoomed in, the boxes have a set size, so the diagram may be wider than the
// screen and is moved sideways.
export const ZOOMS = [{ name: 'small', tall: 1, step: 2 }, { name: 'fit', tall: 3, step: 4 }, { name: 'large', tall: 3, step: 4, box: 30 }, { name: 'larger', tall: 3, step: 4, box: 48 }];
export const zoomLevel = (zoom) => ZOOMS[Math.max(0, Math.min(ZOOMS.length - 1, (zoom ?? 0) + 1))];

// The part of a line of spans from column `from`, `w` wide. Every character of a drawing is one cell.
const crop = (spans, from, w) => {
  let at = 0;
  return spans.flatMap(([t, style, hit]) => {
    const chars = [...t];
    const start = at;
    at += chars.length;
    const part = chars.slice(Math.max(0, from - start), Math.max(0, from + w - start)).join('');
    return part ? [[part, style, hit]] : [];
  });
};

// The whole diagram: external entities, processes and data stores in three columns, joined by their flows.
// `target` gives what clicking a box does. Null if it cannot be drawn clearly in this width.
function drawing(dfd, w, target, { tall: high, step: apart, box: fixed }) {
  const columns = ['external', 'process', 'store'].map((kind) => elements(dfd).filter((e) => e.kind === kind));
  const column = new Map(columns.flatMap((list, c) => list.map((e) => [e.name, c])));
  const drawn = dfd.flows.filter((f) => column.has(f.from) && column.has(f.to) && f.from !== f.to && Math.abs(column.get(f.from) - column.get(f.to)) <= 1);
  // Which gap a flow runs in, and whose upright it takes there: the external entity's or the store's, so the
  // lines that share one all belong to that box. Calls between processes go by the caller.
  const route = (f) => {
    const g = column.get(f.from) === 0 || column.get(f.to) === 0 ? 0 : 1;
    return { g, key: [f.from, f.to].find((n) => column.get(n) === (g ? 2 : 0)) ?? f.from };
  };
  const keys = [0, 1].map((g) => [...new Set(drawn.map(route).filter((r) => r.g === g).map((r) => r.key))]);
  // Every box with lines in a gap has an upright of its own, so the gap is as wide as that takes.
  const gaps = keys.map((list) => Math.max(7, Math.min(12, Math.floor(w * 0.12)), list.length + 4));
  const box = fixed ?? Math.min(high === 1 ? 20 : 24, Math.floor((w - gaps[0] - gaps[1]) / 3));
  if (box < (high === 1 ? 8 : 10)) return null;
  const names = new Map(columns.flat().map((e) => [e, high === 1 ? [short(e.name, box - 4)] : parted(e.name, box - 4)]));
  const step = apart + ([...names.values()].some((lines) => lines.length > 1) ? 1 : 0);
  const mid = high === 1 ? 0 : 1; // the line of a box that flows leave from
  const left = [0, box + gaps[0], 2 * box + gaps[0] + gaps[1]];
  const tall = Math.max(...columns.map((c) => c.length));
  const lower = high === 1 ? 1 : 2;
  const at = new Map();
  // The outer columns sit two lines lower, so a line leaving one box never runs on into the box facing it.
  columns.forEach((list, c) => list.forEach((e, i) => at.set(e.name, { c, x: left[c], y: 2 + (c === 1 ? 0 : lower) + Math.floor((tall - list.length) / 2) * step + i * step, e })));

  const rows = tall * step + lower + 1;
  const grid = Array.from({ length: rows }, () => Array.from({ length: left[2] + box }, () => ({ ch: ' ', style: '', bits: 0 })));
  const put = (x, y, text, style, hit) => [...text].forEach((ch, i) => { if (grid[y]?.[x + i]) grid[y][x + i] = { ch, style, target: hit, bits: 0 }; });
  const line = (x, y, bits, style) => {
    const cell = grid[y][x];
    cell.bits |= bits;
    cell.ch = JOIN[cell.bits];
    cell.style = style;
  };
  const across = (y, from, to, style) => {
    const [a, b] = [Math.min(from, to), Math.max(from, to)];
    for (let x = a; x <= b; x++) line(x, y, (x > a ? 4 : 0) | (x < b ? 8 : 0), style);
  };
  const down = (x, from, to, style) => {
    const [a, b] = [Math.min(from, to), Math.max(from, to)];
    for (let y = a; y <= b; y++) line(x, y, (y > a ? 1 : 0) | (y < b ? 2 : 0), style);
  };

  // Flows that cross a trust boundary are drawn last, so their colour wins where lines meet.
  const heads = [];
  for (const flow of [...drawn].sort((a, b) => a.crosses - b.crosses)) {
    const [from, to] = [at.get(flow.from), at.get(flow.to)];
    const { g, key } = route(flow);
    const start = left[g] + box; // first cell of the gap
    const side = (node) => (node.c === g ? start : start + gaps[g] - 1);
    const x = start + 1 + keys[g].indexOf(key);
    const style = flow.crosses ? 'amber' : 'teal';
    across(from.y + mid, side(from), x, style);
    down(x, from.y + mid, to.y + mid, style);
    across(to.y + mid, x, side(to), style);
    heads.push([side(to), to.y + mid, to.c === g ? '◀' : '▶', style]);
  }
  for (const [x, y, ch, style] of heads) put(x, y, ch, style);

  for (const { x, y, e } of at.values()) {
    const [tl, tr, bl, br] = CORNERS[e.kind];
    const hit = target(e);
    const style = { external: 'blue', process: 'bold', store: 'purple' }[e.kind];
    const lines = names.get(e).map((text) => text.padEnd(box - 4));
    if (high === 1) { put(x, y, `[ ${lines[0]} ]`, style, hit); continue; }
    put(x, y, `${tl}${'─'.repeat(box - 2)}${tr}`, style, hit);
    lines.forEach((text, i) => put(x, y + 1 + i, `│ ${text} │`, style, hit));
    put(x, y + 1 + lines.length, `${bl}${'─'.repeat(box - 2)}${br}`, style, hit);
  }
  ['EXTERNAL', 'PROCESSES', 'STORES'].forEach((name, c) => put(left[c], 0, short(name, box), 'brand'));
  if (dfd.flows.some((f) => f.crosses)) {
    const x = left[1] - 2;
    for (let y = 1; y < rows; y++) if (grid[y][x].ch === ' ') grid[y][x] = { ch: '┊', style: 'amber', bits: 0 };
  }

  // Cells of one look are joined back into spans.
  return grid.map((cells) => cells.reduce((spans, cell) => {
    const last = spans.at(-1);
    if (last && last[1] === cell.style && last[2] === cell.target) last[0] += cell.ch;
    else spans.push([cell.ch, cell.style, cell.target]);
    return spans;
  }, []));
}

const flowText = (flow, w) => wrap(`${flow.id} ${flow.from} → ${flow.to}: ${flow.data}`, w).map((t) => [[t, flow.crosses ? 'amber' : 'dim']]);

// `view` holds the zoom and how far the diagram is moved sideways; the move is kept within the drawing.
export function wholeDiagram(dfd, w, target, view = {}) {
  const level = zoomLevel(view.zoom);
  const picture = drawing(dfd, w, target, level);
  const wide = picture ? picture[0].reduce((n, [t]) => n + [...t].length, 0) : 0;
  view.pan = Math.max(0, Math.min(view.pan ?? 0, wide - w));
  const button = (text, hit) => [text, 'bar', hit];
  const tools = [button(' − ', { zoom: -1 }), [` zoom: ${level.name} `, 'dim'], button(' + ', { zoom: 1 }), ['  ', ''], button(view.wide ? ' z  close ' : ' z  full screen ', { wide: true })];
  const sideways = [button(' ◀ h ', { pan: -1 }), [` move sideways ${view.pan + w}/${wide} `, 'dim'], button(' l ▶ ', { pan: 1 })];
  return [
    tools,
    ...(wide > w ? [sideways] : []),
    ...(picture ? [...picture.map((line) => (wide > w ? crop(line, view.pan, w) : line)), [['┊ ', 'amber'], ['trust boundary   ', 'dim'], ['──▶ ', 'amber'], ['crosses it   ', 'dim'], ['──▶ ', 'teal'], ['inside', 'dim']]]
      : wrap('Too narrow to draw this clearly. Press - to zoom out or z for the full screen.', w).map((t) => [[t, 'amber']])),
    [], [['FLOWS', 'brand']], ...dfd.flows.flatMap((f) => flowText(f, w)),
  ];
}

// One element in the middle, what sends to it above and what it sends to below.
export function aroundElement(dfd, element, w, target) {
  const byName = new Map(elements(dfd).map((e) => [e.name, e]));
  const box = (name, heavy) => {
    const e = byName.get(name);
    const size = Math.max(10, Math.min(w, width(name) + 4));
    const [tl, tr, bl, br] = heavy ? '┏┓┗┛' : CORNERS[e?.kind ?? 'process'];
    const [h, v] = heavy ? ['━', '┃'] : ['─', '│'];
    const style = heavy ? 'tealBold' : { external: 'blue', store: 'purple' }[e?.kind] ?? 'bold';
    const hit = e && target(e);
    return [`${tl}${h.repeat(size - 2)}${tr}`, `${v} ${short(name, size - 4).padEnd(size - 4)} ${v}`, `${bl}${h.repeat(size - 2)}${br}`].map((t) => [[t, style, hit]]);
  };
  const arrow = (flows) => {
    const style = flows.some((f) => f.crosses) ? 'amber' : 'teal';
    return [
      ...flows.flatMap((f) => wrap(`${f.id} ${f.data}${f.crosses ? '  (crosses a trust boundary)' : ''}`, Math.max(8, w - 6)).map((t) => [['    │ ', style], [t, f.crosses ? 'amber' : '']])),
      [['    ▼', style]],
    ];
  };
  // One box for each neighbour, however many flows it has.
  const grouped = (list, end) => [...list.reduce((by, f) => by.set(f[end], [...(by.get(f[end]) ?? []), f]), new Map())];
  const into = grouped(dfd.flows.filter((f) => f.to === element.name), 'from');
  const out = grouped(dfd.flows.filter((f) => f.from === element.name), 'to');
  return [
    ...(into.length ? [[['COMES IN', 'brand']], ...into.flatMap(([name, flows]) => [...box(name), ...arrow(flows)])] : []),
    ...box(element.name, true),
    ...(out.length ? [[], [['GOES OUT', 'brand']], ...out.flatMap(([name, flows]) => [...arrow(flows), ...box(name)])] : []),
    ...(into.length || out.length ? [] : [[], [['No flows recorded.', 'dim']]]),
  ];
}
