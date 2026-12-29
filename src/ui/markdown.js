// Markdown drawn as formatted text. The input is untrusted, so every pattern has a bounded repeat.
// Lines inside tables and quotes use dashed bars, which mouse selection does not take for column edges.
import { clean, width } from './text.js';
import { highlight } from './highlight.js';

export const isMarkdown = (file) => /\.(md|markdown|mdx)$/i.test(file ?? '');

// **bold**, `code`, [links](url), ![images](url), *italics* and ~~struck~~ text, as [text, style] spans.
const INLINE = /(`+)([^`]{1,500})\1|!\[([^\]]{0,200})\]\([^)\s]{0,500}(?:\s"[^"]{0,200}")?\)|\[([^\]]{1,300})\]\(([^)\s]{0,500})(?:\s"[^"]{0,200}")?\)|(\*\*|__)(?=\S)(.{1,500}?\S)\6|~~(.{1,300}?)~~|(?<![\w*])\*(?=[^\s*])([^*]{1,300}?)\*(?![\w*])|(?<![\w_])_(?=[^\s_])([^_]{1,300}?)_(?![\w_])/g;

export function inline(text, base = '') {
  const out = [];
  let at = 0;
  for (const m of text.matchAll(INLINE)) {
    if (m.index > at) out.push([text.slice(at, m.index), base]);
    if (m[2] !== undefined) out.push([m[2], 'amber']);
    else if (m[3] !== undefined) out.push([`[image${m[3] ? `: ${m[3]}` : ''}]`, 'dim']);
    else if (m[4] !== undefined) out.push(...inline(m[4], 'blue'), ...(/^https?:/.test(m[5]) && m[5] !== m[4] ? [[` (${m[5]})`, 'dim']] : []));
    else if (m[7] !== undefined) out.push(...inline(m[7], base || 'bold'));
    else if (m[8] !== undefined) out.push([m[8], 'dim']);
    else out.push(...inline(m[9] ?? m[10], base || 'italic'));
    at = m.index + m[0].length;
  }
  if (at < text.length) out.push([text.slice(at), base]);
  return out;
}

// Wraps spans at spaces, each word keeping its look. `first` and `rest` are what each line starts with.
function flow(spans, w, first = [], rest = first) {
  const lead = (start) => start.reduce((n, [t]) => n + width(t), 0);
  const out = [];
  let line = [...first];
  let used = lead(first);
  let empty = true;
  const next = () => {
    out.push(line);
    line = [...rest];
    used = lead(rest);
    empty = true;
  };
  for (const [text, style] of spans) {
    for (const piece of clean(text).split(/( )/)) {
      if (!piece || (piece === ' ' && empty)) continue;
      if (used + width(piece) > w && !empty) {
        next();
        if (piece === ' ') continue;
      }
      // A word longer than the line is cut.
      let word = piece;
      while (used + width(word) > w && w - used > 0) {
        let head = '';
        for (const ch of word) {
          if (used + width(head + ch) > w) break;
          head += ch;
        }
        if (!head) break;
        line.push([head, style]);
        next();
        word = word.slice(head.length);
      }
      if (word) {
        line.push([word, style]);
        used += width(word);
        empty = false;
      }
    }
  }
  if (!empty || !out.length) out.push(line);
  return out;
}

// Code keeps its spaces, so a long line is cut where the room ends and carried on below.
function hardWrap(spans, w, lead) {
  const out = [[lead]];
  let used = 0;
  for (const [text, style] of spans) {
    let piece = '';
    for (const ch of clean(text)) {
      if (used && used + width(ch) > w) {
        out.at(-1).push([piece, style]);
        out.push([lead]);
        piece = '';
        used = 0;
      }
      piece += ch;
      used += width(ch);
    }
    if (piece) out.at(-1).push([piece, style]);
  }
  return out;
}

const cellsOf = (row) => row.trim().replace(/^\|/, '').replace(/\|$/, '').split(/(?<!\\)\|/).map((c) => c.trim().replace(/\\\|/g, '|'));
const isRule = (row) => row.includes('-') && /^[\s|:-]{1,500}$/.test(row);

function table(rows, w) {
  const cells = rows.map((row) => cellsOf(row).map((c) => inline(c)));
  const count = Math.max(...cells.map((r) => r.length));
  const size = (spans) => spans.reduce((n, [t]) => n + width(clean(t)), 0);
  const widths = Array.from({ length: count }, (_, i) => Math.max(1, ...cells.map((r) => size(r[i] ?? []))));
  // Too wide: take from the widest column until it fits, and wrap the text inside.
  while (widths.reduce((a, b) => a + b, 0) + 3 * (count - 1) > w && Math.max(...widths) > 4) widths[widths.indexOf(Math.max(...widths))]--;
  const out = [];
  cells.forEach((row, r) => {
    const columns = widths.map((n, i) => flow((row[i] ?? []).map(([t, s]) => [t, r ? s : 'brand']), n));
    for (let k = 0; k < Math.max(...columns.map((c) => c.length)); k++) {
      out.push(columns.flatMap((column, i) => {
        const spans = column[k] ?? [];
        return [...(i ? [[' ┆ ', 'frame']] : []), ...spans, [' '.repeat(Math.max(0, widths[i] - size(spans))), '']];
      }));
    }
    if (!r) out.push([[widths.map((n) => '╌'.repeat(n)).join('╌┿╌'), 'frame']]);
  });
  return out;
}

const done = new Map(); // the screen is drawn often, so the last few documents are kept

export function markdown(text, w) {
  const key = `${w}\0${text}`;
  let out = done.get(key);
  if (!out) {
    out = render(String(text).split('\n').slice(0, 2000), Math.max(8, w));
    done.set(key, out);
    if (done.size > 8) done.delete(done.keys().next().value);
  }
  return out;
}

function render(lines, w) {
  const out = [];
  let fence = null; // the marks that opened the code block
  let language = '';
  const gap = () => { if (out.length && out.at(-1).length) out.push([]); };
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].replace(/\r$/, '');
    const mark = line.match(/^\s{0,8}(```+|~~~+)\s*([\w+-]{0,20})/);
    if (fence) {
      if (mark && mark[1].startsWith(fence)) fence = null;
      else out.push(...hardWrap(highlight(clean(line), language), w - 4, ['  ▏ ', 'frame']));
      continue;
    }
    if (mark) {
      fence = mark[1];
      language = /^(py|python|sh|bash|ya?ml|toml|ruby|rb)$/i.test(mark[2]) ? 'x.py' : 'x.js';
      continue;
    }
    // HTML that only arranges the page is left out; its text stays.
    const plain = line.replace(/<!--.{0,500}?-->/g, '').replace(/<\/?(details|summary|br|p|div|sub|sup|img|kbd)\b[^>]{0,200}>/gi, '');
    if (!plain.trim()) {
      if (!line.trim()) gap();
      continue;
    }
    let m;
    if ((m = plain.match(/^(#{1,6})\s+(.*)$/))) {
      gap();
      out.push(...flow(inline(m[2].replace(/\s+#+\s*$/, ''), m[1].length < 3 ? 'brand' : 'tealBold'), w));
      if (m[1].length === 1) out.push([['━'.repeat(Math.min(w, width(clean(m[2])))), 'frame']]);
    } else if (/^\s{0,3}([-*_])(\s*\1){2,}\s*$/.test(plain)) {
      out.push([['─'.repeat(w), 'frame']]);
    } else if (plain.includes('|') && isRule(lines[i + 1] ?? '') && (lines[i + 1] ?? '').includes('|')) {
      const rows = [plain];
      for (i += 2; i < lines.length && lines[i].includes('|'); i++) rows.push(lines[i]);
      i--;
      out.push(...table(rows, w));
    } else if ((m = plain.match(/^\s{0,3}>\s?(.*)$/))) {
      out.push(...flow(inline(m[1], 'dim'), w, [['▏ ', 'frame']]));
    } else if ((m = plain.match(/^(\s{0,12})([-*+]|\d{1,9}[.)])\s+(.*)$/))) {
      const task = m[3].match(/^\[([ xX])\]\s+(.*)$/);
      const bullet = task ? (task[1] === ' ' ? '☐ ' : '☑ ') : /\d/.test(m[2]) ? `${m[2]} ` : '• ';
      const indent = ' '.repeat(Math.min(m[1].length, Math.floor(w / 3)));
      out.push(...flow(inline(task ? task[2] : m[3]), w, [[indent, ''], [bullet, 'teal']], [[indent + ' '.repeat(width(bullet)), '']]));
    } else {
      out.push(...flow(inline(plain.trim()), w, [[plain.match(/^ {0,8}/)[0], '']]));
    }
  }
  while (out.length && !out.at(-1).length) out.pop();
  return out;
}

