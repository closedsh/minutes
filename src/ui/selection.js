// Selecting text with the mouse. A selection stays inside the pane it starts in, so copying from
// the middle column does not bring the columns beside it.
import { width } from './text.js';

// One entry per screen cell. The second cell of a wide character is empty.
const cellsOf = (text) => [...text].flatMap((ch) => (width(ch) === 2 ? [ch, ''] : width(ch) === 0 ? [] : [ch]));
const EDGE = /[│┃╭╮╰╯├┤┬┴┼]/;

// `from` and `to` are 1-based cells, `lines` the screen as plain text. Returns, for each row of the
// selection, the first and last cell taken (0-based, both included).
export function rangesOf(lines, from, to) {
  const [start, end] = from.y < to.y || (from.y === to.y && from.x <= to.x) ? [from, to] : [to, from];
  const anchor = cellsOf(lines[from.y - 1] ?? '');
  let left = from.x - 1;
  while (left > 0 && !EDGE.test(anchor[left - 1] ?? '')) left--;
  let right = from.x - 1;
  while (right < anchor.length - 1 && !EDGE.test(anchor[right + 1] ?? '')) right++;
  const clamp = (x) => Math.max(left, Math.min(right, x - 1));
  const rows = [];
  for (let y = Math.max(1, start.y); y <= Math.min(lines.length, end.y); y++) {
    rows.push({ y, first: y === start.y ? clamp(start.x) : left, last: y === end.y ? clamp(end.x) : right });
  }
  return rows;
}

export const textOf = (lines, from, to) => rangesOf(lines, from, to)
  .map(({ y, first, last }) => cellsOf(lines[y - 1]).slice(first, last + 1).join('').trimEnd()).join('\n').replace(/^\n+|\n+$/g, '');

// Splits a line's spans so the selected cells can be drawn inverted.
export function mark(spans, first, last) {
  const out = [];
  let at = 0;
  for (const [text, style, target] of spans) {
    let piece = '';
    let inside = false;
    for (const ch of text) {
      const selected = at >= first && at <= last;
      if (piece && selected !== inside) {
        out.push([piece, inside ? 'selected' : style, target]);
        piece = '';
      }
      inside = selected;
      piece += ch;
      at += width(ch);
    }
    if (piece) out.push([piece, inside ? 'selected' : style, target]);
  }
  return out;
}
