// A line is a list of spans: [text, style, target?]. `target` makes it clickable. Widths are in terminal cells.
import { paintPixels } from './pixels.js';

// Repository and model text is untrusted: strip control and direction-override characters
// so it cannot move the cursor, rewrite the screen or visually reorder code.
export function clean(s) {
  return String(s ?? '').replace(/\t/g, '  ').replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2066-\u2069]/g, '�');
}

// A few signs, such as ⚡ and ✅, take two cells although those around them take one.
const SIGNS = new Set(Array.from({ length: 0x2b56 - 0x231a }, (_, i) => i + 0x231a).filter((c) => /\p{Emoji_Presentation}/u.test(String.fromCodePoint(c))));

function charWidth(ch) {
  const c = ch.codePointAt(0);
  if (c < 0x300) return 1;
  if (c <= 0x36f || (c >= 0xfe00 && c <= 0xfe0f)) return 0;
  const wide = (c >= 0x1100 && c <= 0x115f) || (c >= 0x2e80 && c <= 0xa4cf) || (c >= 0xac00 && c <= 0xd7a3)
    || (c >= 0xf900 && c <= 0xfaff) || (c >= 0xfe30 && c <= 0xfe6f) || (c >= 0xff00 && c <= 0xff60)
    || (c >= 0x1f300 && c <= 0x1faff) || (c >= 0x20000 && c <= 0x3fffd) || SIGNS.has(c);
  return wide ? 2 : 1;
}

export const width = (s) => [...s].reduce((n, ch) => n + charWidth(ch), 0);
// The cells that a line of spans takes.
export const size = (spans) => spans.reduce((n, [text]) => n + width(text), 0);

// The start of a text in at most `max` cells, with "…" if some of it is left out.
export function cut(s, max) {
  let used = 0;
  let at = 0;
  let kept = 0; // where the text ends if "…" has to follow it
  for (const ch of s) {
    used += charWidth(ch);
    if (used > max) return max > 0 ? `${s.slice(0, kept)}…` : '';
    at += ch.length;
    if (used < max) kept = at;
  }
  return s;
}

// Clean, clip and pad a list of spans to exactly `w` cells.
export function fit(spans, w) {
  const out = [];
  let left = w;
  for (const [text, style = '', target] of spans) {
    if (left <= 0) break;
    const t = cut(clean(text), left);
    out.push([t, style, target]);
    left -= width(t);
  }
  if (left > 0) out.push([' '.repeat(left), out.at(-1)?.[1].startsWith('hot') ? 'hot' : '']);
  return out;
}

// Left and right aligned parts on one line.
export function spread(left, right, w) {
  const rw = size(right.map(([t]) => [clean(t)]));
  return fit([...fit(left, Math.max(0, w - rw)), ...right], w);
}

// The cells from `from` up to `to` of a line of spans. Half of a wide character is a space.
export function crop(spans, from, to) {
  let at = 0;
  return spans.flatMap(([text, style, target]) => {
    let part = '';
    for (const ch of text) {
      const n = charWidth(ch);
      if (at >= from && at + n <= to) part += ch;
      else if (at < to && at + n > from) part += ' ';
      at += n;
    }
    return part ? [[part, style, target]] : [];
  });
}

// Where a list starts: where it was, moved only as far as it takes to show lines `from` to `to`.
// A list that re-centres on the choice moves the line you clicked away from the pointer.
export function inView(top, from, to, rows, total) {
  const next = Math.max(Math.min(top ?? 0, from), Math.min(to - rows, from));
  return Math.max(0, Math.min(next, total - rows));
}

export function wrap(s, w) {
  const out = [];
  for (const para of String(s ?? '').split('\n')) {
    let line = '';
    for (let word of clean(para).split(' ')) {
      while (width(word) > w) {
        let head = '';
        for (const ch of word) {
          if (width(head + ch) > w) break;
          head += ch;
        }
        if (!head) break;
        if (line) out.push(line);
        out.push(head);
        line = '';
        word = word.slice(head.length);
      }
      if (!line) line = word;
      else if (width(line) + 1 + width(word) <= w) line += ' ' + word;
      else {
        out.push(line);
        line = word;
      }
    }
    out.push(line);
  }
  return out;
}

const fg = (n) => `38;5;${n}`;
const CODES = {
  cursor: '7', selected: '7', italic: '3', dim: fg(245), bold: '1', frame: fg(61), brand: `1;${fg(213)}`, teal: fg(44), tealBold: `1;${fg(44)}`,
  bar: `1;${fg(16)};48;5;44`, green: fg(114), greenBold: `1;${fg(114)}`, blue: fg(75), purple: fg(177), amber: fg(214), orange: fg(208),
  critical: `1;${fg(203)}`, high: `1;${fg(208)}`, medium: `1;${fg(221)}`, low: `1;${fg(75)}`,
  heatCritical: `${fg(203)};48;5;52`, heatHigh: `${fg(208)};48;5;94`, heatMedium: `${fg(221)};48;5;58`, heatLow: `${fg(245)};48;5;236`,
  pill: `${fg(252)};48;5;238`,
  criticalBar: `1;${fg(231)};48;5;160`, highBar: `1;${fg(16)};48;5;208`, mediumBar: `1;${fg(16)};48;5;221`, lowBar: `1;${fg(16)};48;5;75`,
  kw: fg(177), str: fg(114), num: fg(215), com: fg(245),
  hot: '48;5;52', hotkw: `${fg(183)};48;5;52`, hotstr: `${fg(157)};48;5;52`, hotnum: `${fg(222)};48;5;52`, hotcom: `${fg(181)};48;5;52`, hotmark: `1;${fg(210)};48;5;52`,
};

const ACCENTS = { teal: 44, blue: 75, purple: 177, green: 114, orange: 208 };

// The codes as you have chosen them in SETTINGS.
const themes = new Map();
function codesFor({ bold = true, highlight = 'filled', accent = 'teal' } = {}) {
  const key = `${bold} ${highlight} ${accent}`;
  if (!themes.has(key)) {
    const n = ACCENTS[accent] ?? ACCENTS.teal;
    const bar = { filled: `1;${fg(16)};48;5;${n}`, underline: `1;4;${fg(n)}`, reverse: '1;7' }[highlight];
    const codes = { ...CODES, teal: fg(n), tealBold: `1;${fg(n)}`, ...(bar && { bar }) };
    themes.set(key, bold ? codes : Object.fromEntries(Object.entries(codes).map(([name, code]) => [name, code.replace(/^1(;|$)/, '')])));
  }
  return themes.get(key);
}

// `exact` says that the terminal can show any colour. Only the drawings need to know.
export function paint(spans, color = true, theme, exact = false) {
  const codes = codesFor(theme);
  return spans.map(([text, style]) => (style?.startsWith('px ') ? paintPixels(text, style, color, exact)
    : color && codes[style] && text ? `\x1b[${codes[style]}m${text}\x1b[0m` : text)).join('');
}
