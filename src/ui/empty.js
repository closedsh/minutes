// The page a tab shows while it has nothing yet: a drawing, what will be here, and what to do about it.
// No files or terminal here.
import { fit, wrap, width } from './text.js';
import { SPIN, whole } from './parts.js';
import { centred, SHIELD, CHART } from './logo.js';

// A box for each part of the page, side by side. As steps they are numbered and joined by arrows. A box is
// { name, status: [text, look], notes: [spans, spans] }, and `now` is the one that waits for you.
function boxesOf(boxes, steps, now, size) {
  const row = (draw, join = '     ') => boxes.flatMap((box, i) => [...(i ? [[join, 'dim']] : []), ...draw(box, i === now ? 'amber' : 'frame', i)]);
  return [
    row(({ name, status }, _, i) => fit([[steps ? `${i + 1}  ${name}` : name, status?.[1] === 'dim' ? 'dim' : 'tealBold']], size)),
    row((_, edge) => [[`┌${'─'.repeat(size - 2)}┐`, edge]]),
    ...(steps ? [0, 1, 2] : [1, 2]).map((n) => row(({ status, notes }, edge) => [['│ ', edge], ...fit([[status], ...notes][n] ?? [], size - 4), [' │', edge]], steps && n === 1 ? ' ──▶ ' : undefined)),
    row((_, edge) => [[`└${'─'.repeat(size - 2)}┘`, edge]]),
  ];
}

// The same on one line each, with the notes if they fit. Those of a step you have not come to yet are left out.
function rowsOf(boxes, steps, room) {
  const label = Math.max(...boxes.map((box) => width(box.name))) + 2;
  return boxes.map(({ name, status, notes }, i) => {
    const line = [[`${steps ? `${i + 1} ` : ''}${name.padEnd(steps ? 8 : label)}`, status?.[1] === 'dim' ? 'dim' : 'bold'], ...(status ? [status] : [])];
    const full = [...line, ...notes.flatMap((note, n) => [[status ? '   ' : n ? ' ' : '', ''], ...note])];
    return status?.[1] !== 'dim' && width(full.map(([t]) => t).join('')) <= room ? full : line;
  });
}

// `actions` are lines under the page, a button first. `list` takes their place when there is something to choose
// from: { count, draw(free, few, room, wide) }, where `free` is how many lines are left for it.
export function emptyPage({ art = {}, title, about, boxes = [], steps = false, now = -1, actions = [], list = null }, w, height) {
  const wide = w >= 94; // room for the boxes side by side
  const size = Math.max(28, Math.min(36, Math.floor((w * 0.85 - 10) / 3)));
  const room = wide ? 3 * size + 10 : Math.min(w, 76);
  const middle = (lines) => lines.map((line) => centred(line, w));
  const column = (lines) => lines.map((line) => [[' '.repeat(Math.floor((w - room) / 2)), ''], ...line]);
  const join = (...blocks) => blocks.filter((b) => b.length).flatMap((b, i) => [...(i ? [[]] : []), ...b]);

  const text = middle([[[title, 'bold']], ...wrap(about, room).map((t) => [[t, 'dim']])]);
  const short = column(rowsOf(boxes, steps, room));
  const full = wide && boxes.length ? column(boxesOf(boxes, steps, now, size)) : short;
  const [big, small] = [art.big ?? [], art.small ?? []].map(middle);

  // Each page with how much of the list it must leave room for. The first that fits is used: on a short screen
  // the drawing shrinks first, then the boxes, and the title is the last to go.
  const pages = [[5, big, text, full], [3, small, text, full], [3, small, text, short], [3, text, short], [3, text]];
  const below = (few) => (list ? 2 + Math.min(list.count, few) : actions.length && actions.length + 1);
  const [few, head] = pages.map(([n, ...blocks]) => [n, join(...blocks)]).find(([n, lines]) => lines.length + below(n) <= height) ?? [3, text.slice(0, 1)];
  const page = join(head, list ? column(list.draw(height - head.length - 2, few, room, wide)) : middle(actions.map((line) => whole(line.map((span) => [span]), w))));
  return [...Array(Math.max(0, Math.ceil((height - page.length) / 2))).fill([]), ...page];
}

// A page that the first scan fills. `scan` says whether one is running: { on, tick }.
export const beforeScan = (page, scan, more = []) => ({ ...page,
  about: scan.on ? `The scan is running. ${page.soon}` : page.about,
  actions: scan.on ? [[[`${SPIN[scan.tick % SPIN.length]} scanning now`, 'amber'], ['   Esc stops it', 'dim']]] : [[[' r  Scan this project ', 'bar', { scan: true }]], ...more],
});
export const note = (...texts) => texts.map((text) => [[text, 'dim']]);

// THREAT MODEL and OVERVIEW before that scan.
export const MODEL = { art: SHIELD, title: 'No threat model yet', about: 'A scan reads this project and writes down how it could be attacked.', soon: 'The threat model shows up here as it is written.', boxes: [
  { name: 'DIAGRAM', notes: note('how data moves through', 'the app, and who sends it') },
  { name: 'THREATS', notes: note('who could attack, how,', 'and what they would gain') },
  { name: 'FIXES', notes: note('what to change, and how', 'to check that it worked') },
] };
export const RISK = { art: CHART, title: 'Not assessed yet', about: 'A scan rates the risk of this project and shows where it is.', soon: 'The numbers fill in as issues are found.', boxes: [
  { name: 'RISK', notes: note('how bad it is, set by the', 'worst finding not fixed') },
  { name: 'HEAT MAP', notes: note('how likely each threat is,', 'and how much it would hurt') },
  { name: 'NEXT STEPS', notes: note('what to decide, what to fix', 'and how far you are') },
] };
