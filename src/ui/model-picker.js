// Choosing a model from the list the proxy gives. No terminal access here.
import { wrap, clean } from './text.js';

// A letter counts for more at the start of a part of a name, such as after a dot or a dash.
const startsPart = (name, i) => i === 0 || /[^a-z0-9]/.test(name[i - 1]) || (/\d/.test(name[i]) && !/\d/.test(name[i - 1]));

// Where the typed letters sit in a name, in order but not necessarily side by side, and how good that is.
// Null if they are not all there.
export function fuzzy(typed, name) {
  const [q, s] = [typed.toLowerCase(), name.toLowerCase()];
  if (!q) return { score: 0, at: [] };
  let best = null;
  // Tried from each place the first letter occurs, because the first such place is often not the best one.
  for (let start = s.indexOf(q[0]); start >= 0; start = s.indexOf(q[0], start + 1)) {
    const at = [start];
    for (let i = 1; i < q.length && at.length === i; i++) {
      const next = s.indexOf(q[i], at[i - 1] + 1);
      if (next >= 0) at.push(next);
    }
    if (at.length < q.length) break;
    const score = at.reduce((sum, x, i) => sum + (startsPart(s, x) ? 8 : 0) + (i && x === at[i - 1] + 1 ? 10 : 0) - (i ? Math.min(5, x - at[i - 1] - 1) : 0), 0);
    if (!best || score > best.score) best = { score, at };
  }
  // The letters side by side beat any scattering of them.
  const whole = s.indexOf(q);
  if (whole >= 0) return { score: 1000 + (startsPart(s, whole) ? 100 : 0) - whole, at: [...q].map((_, i) => whole + i) };
  return best;
}

// What the typed letters leave of the list, best first. Equals keep the list's order, shorter names ahead.
export function matches(picker) {
  if (!picker.filter) return picker.ids ?? [];
  return (picker.ids ?? []).map((id) => ({ id, found: fuzzy(picker.filter, id) })).filter((m) => m.found)
    .sort((a, b) => b.found.score - a.found.score || a.id.length - b.id.length).map((m) => m.id);
}

// A name with the matched letters picked out.
export function marked(name, typed, style, target) {
  const hit = new Set(typed ? fuzzy(typed, name)?.at : []);
  return [...name].reduce((spans, ch, i) => {
    const look = hit.has(i) ? 'tealBold' : style;
    if (spans.at(-1)?.[1] === look) spans.at(-1)[0] += ch;
    else spans.push([ch, look, target]);
    return spans;
  }, []);
}

export const openList = (ids, current) => ({ ids, filter: '', at: Math.max(0, ids.indexOf(current)) });

// Returns { picker } while choosing, { choose } with a name, or { close }.
export function pickerKey(picker, ch, key) {
  if (key.name === 'escape') return { close: true };
  if (picker.loading) return { picker };
  const found = matches(picker);
  const move = (by) => ({ picker: { ...picker, at: Math.max(0, Math.min(found.length - 1, picker.at + by)) } });
  if (key.name === 'up') return move(-1);
  if (key.name === 'down') return move(1);
  if (key.name === 'pageup') return move(-10);
  if (key.name === 'pagedown') return move(10);
  if (key.name === 'return' || key.name === 'enter') {
    // A name that matches nothing in the list is used as typed.
    const name = found[picker.at] ?? picker.filter.trim();
    return name ? { choose: name } : { picker };
  }
  if (key.name === 'backspace') return { picker: { ...picker, filter: picker.filter.slice(0, -1), at: 0 } };
  if (key.ctrl && key.name === 'u') return { picker: { ...picker, filter: '', at: 0 } };
  if (!key.ctrl && !key.meta && ch && /^[\x21-\x7e]+$/.test(ch)) return { picker: { ...picker, filter: picker.filter + ch, at: 0 } };
  return { picker };
}

export function pickerLines(picker, current, w, height) {
  const lines = [[['CHOOSE A MODEL', 'brand']], []];
  if (picker.loading) return [...lines, [['Asking for the list of models… ', 'amber'], ['Esc cancels', 'dim']]];
  const found = matches(picker);
  const para = (text, style) => lines.push(...wrap(text, w).map((t) => [[t, style]]));
  if (picker.error) para(picker.error, 'critical');
  lines.push([['Fuzzy search: ', 'dim'], [clean(picker.filter), 'bold'], [' ', 'cursor'], [`   ${found.length} of ${picker.ids.length}`, 'dim']], []);
  if (!found.length) para(picker.filter ? 'Nothing matches. Press Enter to use the name as typed.' : 'No list. Type the name of the model and press Enter.', 'amber');
  const rows = Math.max(1, height - lines.length - 2);
  const top = Math.max(0, Math.min(picker.at - Math.floor(rows / 2), found.length - rows));
  for (const [n, id] of found.slice(top, top + rows).entries()) {
    const i = top + n;
    const target = { pick: id };
    lines.push([[i === picker.at ? '▌ ' : '  ', 'teal', target], ...(i === picker.at ? [[clean(id), 'bar', target]] : marked(clean(id), picker.filter, '', target)), [id === current ? '  ✓ in use' : '', 'green', target]]);
  }
  return lines;
}
