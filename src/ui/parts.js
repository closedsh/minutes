// What the tabs share: severities, what you decided, filters, lists, buttons and what is out of sight.
// No files or terminal here.
import { clean, cut, size, width } from './text.js';

export const SPIN = '⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏';
export const SEVERITIES = ['critical', 'high', 'medium', 'low'];
const SHORT = ['CRIT', 'HIGH', 'MED', 'LOW'];
// Any other severity, such as one from an edited file of results, counts as low.
export const rank = (severity) => (SEVERITIES.indexOf(severity) + 4) % 4;
export const severe = (severity) => SEVERITIES[rank(severity)];
export const short = (severity) => SHORT[rank(severity)];
export const bySeverity = (a, b) => rank(a.severity) - rank(b.severity);

// How far you are with an issue, and its mark. Only an open one waits for your decision: once it is fixed, or
// its risk is kept, there is nothing left to decide.
export function stage(x) {
  if (x.decision === 'false_positive') return ['false alarm', '✗', 'dim'];
  if (x.fixStatus === 'done') return ['fixed', '✓', 'green'];
  if (x.fixStatus === 'accepted') return ['risk kept', '–', 'dim'];
  return x.decision ? ['real', '✓', 'green'] : ['open', '●', 'amber'];
}
export const waits = (x) => stage(x)[0] === 'open';
// The look of a note in the page. "✗" in front of it says that something failed.
export const noteLook = (text) => (text.startsWith('✗') ? 'critical' : 'green');
// How far the fix of an issue is: the words, their look and their sign.
export const STATUS = { todo: ['to do', 'amber', '○'], doing: ['in progress', 'blue', '◐'], done: ['done', 'green', '✓'], accepted: ['risk kept', 'dim', '–'] };
// A moment in your own time zone, "29 Dec 09:45". Empty if it is not a moment.
const WHEN = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' });
export function dated(at) {
  const date = new Date(at ?? NaN);
  return isNaN(date) ? '' : WHEN.format(date).replace(',', '');
}
// Where in its file an issue is: "line 44", or "lines 44-46".
export const linesOf = ({ startLine, endLine }) => (endLine > startLine ? `lines ${startLine}-${endLine}` : `line ${startLine}`);
// The keys that decide on an issue, for the line at the bottom. What you have decided can be undone.
export const decisions = (x) => (!x ? [] : x.decision ? [['u', 'undo']] : [['a', 'real'], ['f', 'false alarm']]);

export { counted } from '../shared/words.js';

// How far a key moves in a list. Home and End go all the way.
export const step = (key) => ({ up: -1, k: -1, down: 1, j: 1, home: -Infinity, end: Infinity })[key] ?? 0;

// Moves from `at` along the places a filter has left, which are in order. `at` itself may not be one of them.
export function stepIn(places, at, by) {
  if (!places.length) return at;
  let i = places.indexOf(at);
  if (i < 0) {
    const after = places.findIndex((place) => place > at);
    i = (after < 0 ? places.length : after) - (by > 0 ? 1 : 0);
  }
  return places[Math.max(0, Math.min(places.length - 1, i + by))];
}

// Keeps the last answer while these parts of the data, and anything else it is asked with, stay the same. The
// data is never changed in place, so a part that is still the same object holds the same things.
export function remember(keys, make) {
  let last = null;
  return (data, ...more) => {
    const from = [...keys.map((key) => data[key]), ...more];
    if (!last || from.some((part, i) => part !== last.from[i])) last = { from, value: make(data, ...more) };
    return last.value;
  };
}

// Whether an item passes what was typed after "/". Each word must be somewhere in its text, and "is:open" or
// "is:high" must be one of the things it is.
export function passes(typed, text, is = []) {
  const all = text.toLowerCase();
  return typed.toLowerCase().split(/\s+/).filter(Boolean).every((word) => (word.startsWith('is:') ? is.some((x) => x?.startsWith(word.slice(3))) : all.includes(word)));
}

// What a list is filtered by, with a × that shows all of it again.
export const filterMark = (find) => (find ? [[' ', ''], [' × ', 'amber', { filter: '' }], [`/${find}`, 'amber', { typing: true }]] : []);

// A key pressed while you type into one line. Returns the new text, or null if the key does something else.
export function typeInto(text, ch, key) {
  if (key.name === 'backspace') return [...text].slice(0, -1).join('');
  if (key.ctrl && key.name === 'u') return '';
  if (key.ctrl && key.name === 'w') return text.replace(/\S+\s*$/, '');
  if (key.ctrl || key.meta || !ch || ['tab', 'escape', 'return', 'enter'].includes(key.name)) return null;
  return text + clean(ch.replace(/[\r\n]+/g, ''));
}

// A button: its key, and beside it what that does.
export const button = (key, text, target = { press: key }) => [[` ${key} `, 'bar', target], [` ${text} `, 'pill', target]];
// As many of these parts of a line as fit in `w` cells, the most useful first. None is cut off in the middle.
export function whole(parts, w = Infinity) {
  let room = w;
  return parts.filter((spans) => {
    room = size(spans) <= room ? room - size(spans) : -1;
    return room >= 0;
  }).flat();
}
// Buttons side by side, each [key, text, target?].
export const buttons = (list, w) => whole(list.map((one, i) => [...(i ? [[' ', '']] : []), ...button(...one)]), w);

// The key press that the name of a key on the screen stands for, or null if it names more than one.
const NAMED = { Enter: 'return', Esc: 'escape', Tab: 'tab', Space: 'space', End: 'end', '⌫': 'backspace' };
export const keyOf = (name) => (NAMED[name] ? ['', { name: NAMED[name] }] : name === '⇧Tab' ? ['', { name: 'tab', shift: true }]
  : name.startsWith('Ctrl+') ? ['', { name: name.slice(5).toLowerCase(), ctrl: true }] : [...name].length === 1 ? [name, { name }] : null);

// A path that is too long keeps its end, which holds the name of the file. So does a line you are typing, where
// the cursor is.
export function tail(text, w) {
  if (width(text) <= w) return text;
  const chars = [...text];
  let from = chars.length;
  for (let used = 1; from > 0 && (used += width(chars[from - 1])) <= w;) from--;
  return `…${chars.slice(from).join('')}`;
}

// The lines of a column from `top` on. They keep how many are out of sight, for the frame to say.
export const part = (lines, top, rows) => Object.assign(lines.slice(top, top + rows), { above: top, below: Math.max(0, lines.length - top - rows) });

// The first line of a long title shares its line with the number and severity; the rest goes under it.
function splitTitle(title, room, under) {
  if (width(title) <= room) return [title, ''];
  const words = title.split(' ');
  let n = words.length;
  while (n > 1 && width(words.slice(0, n).join(' ')) > room) n--;
  return width(words.slice(0, n).join(' ')) <= room ? [words.slice(0, n).join(' '), cut(words.slice(n).join(' '), under)] : [cut(title, room), ''];
}

// inView for items of different heights: scrolls only when the choice would leave the screen, so a
// clicked line stays under the pointer. `gap` is the blank line the last item can do without.
export function topFor(top, choice, total, rows, heightOf, gap) {
  const fits = (from, to) => {
    let used = -gap;
    for (let i = from; i <= to; i++) if ((used += heightOf(i)) > rows) return false;
    return true;
  };
  let next = Math.max(0, Math.min(top ?? 0, choice, total - 1));
  next = Math.max(next, choice - rows);
  while (next < choice && !fits(next, choice)) next++;
  while (next > 0 && fits(next - 1, total - 1)) next--;
  return next;
}

// A numbered list. An item has a title of up to two lines, and a line below it with its mark:
//
//   ▌3. HIGH Search text is
//   ▌   formatted into SQL
//   ▌●  orders.py:21 · confirmed
//
// `row(i, room)` gives { tag: [text, look], title, look, mark: [sign, look], sub: spans, target }, where `room` is how
// wide the line below can be: what does not fit there is left out from its end. It is asked only for the items that
// may show, as it can be slow. The first `skip` items have no number. Returns the lines and the new top.
export function numbered({ count, at, top, w, rows, compact = false, long = true, skip = 0, row }) {
  const digits = String(Math.max(1, count - skip)).length;
  const indent = ' '.repeat(digits + 2);
  const made = new Map();
  const item = (i) => {
    if (!made.has(i)) {
      const under = w - 3 - indent.length;
      const { tag = ['', ''], ...rest } = row(i, under);
      const room = under - 1 - (tag[0] ? width(tag[0]) + 1 : 0);
      made.set(i, { ...rest, tag, words: long && !compact ? splitTitle(clean(rest.title), room, under) : [cut(clean(rest.title), room), ''] });
    }
    return made.get(i);
  };
  const gap = compact ? 0 : 1;
  const first = topFor(top, at, count, rows, (i) => 2 + gap + (item(i).words[1] ? 1 : 0), gap);
  const lines = [];
  let shown = 0; // items with every line on the screen
  for (let i = first; i < count && lines.length < rows; i++) {
    const { tag, words: [title, under], look = '', mark = [' ', ''], sub = [], target } = item(i);
    const on = i === at;
    const name = on ? 'bold' : look;
    const line = (...spans) => lines.push([[on ? '▌' : ' ', 'teal', target], ...spans.map(([text, style]) => [text, style, target])]);
    line([i < skip ? indent : `${String(i + 1 - skip).padStart(digits)}. `, on ? 'bold' : 'dim'], [tag[0] ? `${tag[0]} ` : '', tag[1]], [title, name]);
    if (under) line([indent + under, name]);
    line([`${' '.repeat(digits - 1)}${mark[0]}  `, mark[1]], ...sub.slice(0, 1), ...whole(sub.slice(1).map((span) => [span]), w - 3 - indent.length - size(sub.slice(0, 1))));
    if (lines.length <= rows) shown++;
    if (gap) lines.push([]);
  }
  return { top: first, lines: Object.assign(lines.slice(0, rows), { above: first, below: count - first - shown }) };
}
