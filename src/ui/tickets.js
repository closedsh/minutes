// The TICKETS tab: every issue you have marked as real, from the threat model and the code review. While there
// are none, waiting.js draws it. No files or terminal here.
import { fit, wrap, clean, size, spread } from './text.js';
import { SEVERITIES, STATUS, rank, severe, short, step, counted, remember, passes, button, buttons, whole, filterMark, numbered } from './parts.js';
import { highlight } from './highlight.js';
import { hashOf } from '../shared/hash.js';

const meter = (n) => '●'.repeat(Math.max(0, Math.min(4, n ?? 0))) + '○'.repeat(4 - Math.max(0, Math.min(4, n ?? 0)));
// `find` is the filter, `first` the top of the list and `at` the place of the chosen ticket in it. `waiting` shows the issues you have not judged yet: `pick` is
// the one you are on there, and `top` the first one shown.
export const newTickets = () => ({ ticket: null, at: 0, scroll: 0, form: null, find: '', first: 0, waiting: false, pick: null, top: 0 });
// What you can change on a ticket. A field with `choices` is picked, the others are typed.
const FIELDS = [
  { key: 'title', label: 'Title' },
  { key: 'severity', label: 'Severity', choices: SEVERITIES },
  { key: 'status', label: 'Status', choices: ['todo', 'doing', 'done', 'accepted'] },
  { key: 'owner', label: 'Owner' },
  { key: 'description', label: 'Description' },
  { key: 'fix', label: 'Fix' },
  { key: 'done', label: 'Done when' },
  { key: 'notes', label: 'Notes' },
];
const DONE = 'The fix is in place and a new scan no longer reports this.';
// The words of a ticket as the scan wrote them, which yours stand over.
const scanned = (c) => ({ title: c.threat?.title ?? c.proof[0].title, description: c.threat?.description ?? c.proof[0].why ?? '', fix: c.proof[0]?.fix || c.threat?.mitigation || '', done: c.proof[0]?.remediation?.test || DONE });
const after = (status) => Object.keys(STATUS)[(Object.keys(STATUS).indexOf(status) + 1) % 4];
export const TAGS = { threat: ['THREAT MODEL', 'bar'], code: ['CODE REVIEW', 'bar'] };

export const everyFinding = remember(['findings', 'codeResults'], (data) => [
  ...(data.findings ?? []).map((f) => ({ ...f, source: f })),
  ...Object.entries(data.codeResults ?? {}).flatMap(([file, r]) => r.findings.map((f) => ({ ...f, file, source: f }))),
]);

// Every issue marked as real, wherever it was marked. Findings made for one threat, or sharing a title,
// are one ticket; a real threat on the same file joins it.
export const buildTickets = remember(['findings', 'codeResults', 'threats'], (data) => {
  const threats = data.threats ?? [];
  const groups = new Map();
  for (const f of everyFinding(data).filter((x) => x.decision === 'accepted')) {
    const own = threats.find((t) => t.id === f.threatId);
    const key = own ? own.id : `f:${f.title}`;
    if (!groups.has(key)) groups.set(key, { key, threat: own ?? null, proof: [] });
    groups.get(key).proof.push(f);
  }
  for (const t of threats.filter((x) => x.decision === 'accepted' && !groups.has(x.id))) {
    const same = [...groups.values()].find((c) => !c.threat && c.proof.some((f) => t.files?.includes(f.file)));
    if (same) same.threat = t;
    else groups.set(t.id, { key: t.id, threat: t, proof: [] });
  }
  const order = Object.keys(STATUS);
  return [...groups.values()].map((c) => {
    c.proof.sort((a, b) => rank(a.severity) - rank(b.severity));
    // Your edits, kept on each part of the ticket.
    const edits = [c.threat, ...c.proof].find((x) => x?.ticket)?.ticket ?? {};
    const worst = [c.threat?.severity, ...c.proof.map((f) => f.severity)].filter(Boolean).sort((a, b) => rank(a) - rank(b))[0];
    const severity = severe(SEVERITIES.includes(edits.severity) ? edits.severity : worst);
    const status = (c.proof[0] ?? c.threat).fixStatus ?? 'todo';
    return { ...c, id: `TK-${hashOf([c.key]).slice(0, 5)}`, ...scanned(c), owner: '', notes: '', ...edits, edits, severity, status: STATUS[status] ? status : 'todo',
      tags: [...(c.threat ? ['threat'] : []), ...(c.proof.length ? ['code'] : [])] };
  }).sort((a, b) => order.indexOf(a.status) - order.indexOf(b.status) || rank(a.severity) - rank(b.severity));
});

// The tickets that pass the filter, which are the ones you move through.
export const shownTickets = (data, view) => (view.find ? buildTickets(data).filter((c) => passes(view.find,
  `${c.id} ${c.severity} ${c.title} ${c.owner} ${STATUS[c.status][0]} ${c.tags.map((t) => TAGS[t][0]).join(' ')} ${c.proof.map((f) => `${f.file}:${f.startLine}`).join(' ')}`,
  [c.severity, c.status, STATUS[c.status][0], ...c.tags])) : buildTickets(data));

// The chosen ticket. One that the filter now hides, or that is gone, gives way to the one that took its place.
const placeOf = (list, view) => {
  const at = list.findIndex((c) => c.key === view.ticket);
  return at < 0 ? Math.max(0, Math.min(view.at ?? 0, list.length - 1)) : at;
};
export function chosenTicket(data, view) {
  const list = shownTickets(data, view);
  return list[placeOf(list, view)] ?? null;
}

// Writes a change on the findings and threat of one ticket.
function change(data, c, fields) {
  const mine = new Set(c.proof.map((f) => f.source));
  const set = (list) => list.map((f) => (mine.has(f) ? { ...f, ...fields } : f));
  const next = { ...data };
  if (c.proof.some((f) => data.findings?.includes(f.source))) next.findings = set(data.findings);
  if (c.proof.some((f) => !data.findings?.includes(f.source))) next.codeResults = Object.fromEntries(Object.entries(data.codeResults).map(([file, r]) => [file, r.findings.some((f) => mine.has(f)) ? { ...r, findings: set(r.findings) } : r]));
  if (c.threat) next.threats = data.threats.map((t) => (t.id === c.threat.id ? { ...t, ...fields } : t));
  return next;
}
export const decide = (data, c, decision) => change(data, c, { decision });

// Typing into the ticket. Enter goes to the next field and saves on the last; Ctrl+S saves from any.
export function ticketFormKey(data, view, ch, key) {
  const form = { ...view.form, values: { ...view.form.values } };
  const field = FIELDS[form.at];
  const value = form.values[field.key];
  const typed = (next) => ({ data, view: { ...view, form: { ...form, values: { ...form.values, [field.key]: next } } } });
  const move = (at) => ({ data, view: { ...view, form: { ...form, at: Math.max(0, Math.min(FIELDS.length - 1, at)) } } });
  if (key.name === 'escape') return { data, view: { ...view, form: null } };
  if (key.name === 'paste-start' || key.name === 'paste-end') return { data, view: { ...view, form: { ...form, pasting: key.name === 'paste-start' } } };
  const enter = key.name === 'return' || key.name === 'enter';
  if ((key.ctrl && key.name === 's') || (enter && !form.pasting && form.at === FIELDS.length - 1)) return save(data, view);
  if (enter) return form.pasting ? typed(`${value} `) : move(form.at + 1);
  if (key.name === 'up') return move(form.at - 1);
  if (key.name === 'down' || key.name === 'tab') return move(form.at + 1);
  if (field.choices) {
    const by = key.name === 'left' ? -1 : key.name === 'right' || key.name === 'space' ? 1 : 0;
    return by ? typed(field.choices[(field.choices.indexOf(value) + by + field.choices.length) % field.choices.length]) : { data, view: { ...view, form } };
  }
  if (key.name === 'backspace') return typed([...value].slice(0, -1).join(''));
  if (key.ctrl && key.name === 'u') return typed('');
  if (!key.ctrl && !key.meta && ch) return typed(value + clean(ch.replace(/[\r\n]+/g, ' ')));
  return { data, view: { ...view, form } };
}

// Only what you changed is kept, so the rest still follows the scan. An emptied field goes back to it.
function save(data, view) {
  const ticket = buildTickets(data).find((c) => c.key === view.form.key);
  if (!ticket) return { data, view: { ...view, form: null } };
  const { values, was } = view.form;
  const edits = { ...ticket.edits };
  for (const { key } of FIELDS) {
    if (key === 'status' || values[key] === was[key]) continue;
    if (values[key].trim()) edits[key] = values[key].trim();
    else delete edits[key];
  }
  return { data: change(data, ticket, { ticket: edits, fixStatus: values.status }), view: { ...view, form: null, ticket: ticket.key, scroll: 0, note: 'Saved the ticket.' } };
}

// Returns { data, view }, and { open } to show the code.
export function ticketKey(data, view, key) {
  const list = shownTickets(data, view);
  const at = placeOf(list, view);
  const current = list[at];
  const same = (more) => ({ data, view: { ...view, ticket: current?.key ?? null, ...more } });
  if (key === 'w') return same({ waiting: true });
  if (!current) return same({});
  const delta = step(key);
  if (delta) return same({ ticket: list[Math.max(0, Math.min(list.length - 1, at + delta))].key, scroll: 0 });
  if (key === 'e') {
    const values = Object.fromEntries(FIELDS.map((f) => [f.key, String(current[f.key] ?? '')]));
    return same({ form: { key: current.key, at: 0, values, was: values, pasting: false } });
  }
  if (key === 'space' || key === 'pagedown' || key === 'pageup') return same({ scroll: Math.max(0, view.scroll + (key === 'pageup' ? -8 : 8)) });
  if (key === 'o' || key === 'return') return current.proof.length ? { ...same({}), open: { file: current.proof[0].file, title: current.proof[0].title } } : same({});
  if (key === 's') return { ...same({}), data: change(data, current, { fixStatus: after(current.status) }) };
  // "u" takes the mark off; "f" says it was not real after all.
  if (key === 'u' || key === 'f') return { data: decide(data, current, key === 'f' ? 'false_positive' : null), view: { ...view, ticket: list[at + 1]?.key ?? list[at - 1]?.key ?? null, scroll: 0 } };
  return same({});
}

const names = (data, list, ids) => (ids ?? []).map((id) => (data[list] ?? []).find((x) => x.id === id)?.name).filter(Boolean).join(', ');

// Where to look for a threat that no finding proves: the line its data flow or an entry point names.
function hint(data, c) {
  const files = c.threat?.files ?? [];
  const flow = (data.dfd?.flows ?? []).find((f) => c.threat.flow?.startsWith(`${f.id}:`) && f.line && files.includes(f.file));
  const spots = [flow, ...(data.findings ?? []).filter((f) => files.includes(f.file) && f.decision !== 'false_positive'), ...(data.entries ?? []).filter((e) => files.includes(e.file))].filter(Boolean);
  for (const spot of spots) {
    let lines;
    try { lines = data.readFile(spot.file); } catch { continue; }
    // A blank line or a lone bracket shows nothing, so the next line that does is taken.
    const from = spot.line ?? spot.startLine;
    const step = lines.slice(from - 1, from + 4).findIndex((l) => /\w{3}/.test(l));
    if (step >= 0) return { file: spot.file, startLine: from + step };
  }
  return null;
}

// The attack path, top to bottom. A step nothing is known about says so: a gap is worth seeing.
function path(data, c, w) {
  const about = c.threat;
  const f = c.proof[0];
  const spot = f ?? hint(data, c);
  const files = spot ? [spot.file] : c.threat.files;
  const at = (items) => (items ?? []).filter((x) => files.includes(x.file));
  const out = [];
  const step = (label, text, style = '', under = [], last = false) => {
    wrap(text || 'not known', Math.max(10, w - 13)).forEach((t, i) => out.push([[i ? '         ' : label.padEnd(9), 'dim'], [i ? (last ? '    ' : '│   ') : '●   ', 'purple'], [t, text ? style : 'dim']]));
    out.push(...under);
    if (!last) out.push([['         ', ''], ['│', 'purple']]);
  };
  let code = [];
  if (spot) {
    let lines = [];
    try { lines = data.readFile(spot.file); } catch { /* gone since the scan */ }
    const from = Math.max(1, spot.startLine - 2);
    code = lines.slice(from - 1, spot.startLine + 2).map((l, i) => {
      const hot = from + i === spot.startLine;
      return [['         ', ''], ['│ ', 'purple'], [`${String(from + i).padStart(4)} ${hot ? '▶' : ' '} `, hot ? 'hotmark' : 'dim'], ...highlight(clean(l), spot.file, hot)];
    });
  }
  step('WHO', names(data, 'actors', about?.actors), 'bold');
  step('WAY IN', at(data.entries).map((e) => `${e.name}: ${e.data || e.code}`).slice(0, 3).join('; '));
  step('CODE', spot ? `${spot.file}:${spot.startLine}${f ? '' : '  (where to look, not proven)'}` : files.join(', '), 'blue', code);
  step('HARM', [names(data, 'assets', about?.assets), at(data.exits).map((e) => e.name).slice(0, 3).join(', ')].filter(Boolean).join(' · '), 'high', [], true);
  return out;
}

// The fields being typed, and where the chosen one starts.
function formLines(form, w) {
  const out = [[['EDIT TICKET', 'brand']], []];
  let at = 0;
  FIELDS.forEach((field, i) => {
    const on = i === form.at;
    const target = { field: i };
    const value = form.values[field.key];
    if (on) at = out.length;
    out.push([[on ? '▌ ' : '  ', 'teal', target], [field.label, on ? 'tealBold' : 'dim', target]]);
    if (field.choices) out.push([['    ', '', target], [` ‹ ${field.key === 'status' ? STATUS[value][0] : value} › `, on ? 'bar' : 'teal', target]]);
    else {
      const lines = wrap(value, Math.max(10, w - 6));
      lines.forEach((t, n) => out.push([['    ', '', target], [t, on ? 'bold' : '', target], ...(on && n === lines.length - 1 ? [[' ', 'cursor']] : [])]));
    }
    out.push([]);
  });
  return { out, at };
}

function story(data, c, w) {
  const para = (text, style = '') => wrap(text, w).map((t) => [[t, style]]);
  const f = c.proof[0];
  const fix = c.fix;
  const places = c.proof.slice(1, 6).map((p) => [[`  ${p.file}:${p.startLine}  `, 'blue'], [p.title, 'dim']]);
  return [
    [[` ${c.severity.toUpperCase()} `, `${c.severity}Bar`], ['  ', ''], [f ? (f.verdict === 'confirmed' ? 'found in code, validated' : 'found in code, not proven') : 'no proof in code yet', f ? 'amber' : 'dim']],
    ...para(c.title, 'bold'), ...(c.owner ? [[['Owner  ', 'dim'], [c.owner, 'blue']]] : []), [],
    ...para(c.description), [],
    ...path(data, c, w), [],
    ...(c.threat?.why || (c.threat && f) ? [[['WHY IT IS POSSIBLE', 'brand']], ...para(c.threat.why || f.why), []] : []),
    ...(c.threat?.likelihood ? [[['LIKELIHOOD ', 'dim'], [meter(c.threat.likelihood), 'amber'], ['   IMPACT ', 'dim'], [meter(c.threat.impact), 'critical']], ...(c.threat.rating ? para(c.threat.rating, 'dim') : []), []] : []),
    ...(c.threat?.tree?.length ? [[['ATTACK PATHS', 'brand']], ...c.threat.tree.flatMap((steps, i) => [[[`Way ${i + 1}`, 'teal']], ...steps.flatMap((s, n) => para(`  ${n + 1}. ${s}`))]), []] : []),
    [['FIX', 'brand']], ...para(fix || 'No fix written.', fix ? 'green' : 'dim'),
    ...(f?.remediation?.after ? [[['  - ', 'critical'], [f.remediation.before, 'dim']], [['  + ', 'green'], [f.remediation.after, 'green']]] : []),
    [], [['DONE WHEN', 'brand']], ...para(c.done),
    ...(c.notes ? [[], [['NOTES', 'brand']], ...para(c.notes)] : []),
    ...(places.length ? [[], [[`ALSO HERE (this ticket covers all ${c.proof.length})`, 'brand']], ...places, ...(c.proof.length > 6 ? [[[`  and ${c.proof.length - 6} more`, 'dim']]] : [])] : []),
  ];
}

// The width of the list: yours if you have dragged it, within what leaves room for both sides.
const listWidth = (w, usual, chosen) => (w < 76 ? 0 : Math.max(20, Math.min(w - 45, chosen ?? usual)));
const divider = [[' ', ''], ['│', 'frame', { divider: 0 }], [' ', '']];

// The list of tickets beside the chosen one. `waiting` is how many issues you have not judged yet.
export function ticketLines(data, view, w, height, width, { compact = false, waiting = 0 } = {}) {
  const every = buildTickets(data);
  const list = shownTickets(data, view);
  const at = (view.at = placeOf(list, view));
  const current = list[at];
  // Each number shows only the tickets it counts.
  const counts = Object.entries(STATUS).flatMap(([key, [label, style]]) => {
    const n = every.filter((c) => c.status === key).length;
    return n ? [['   ', ''], [`${n} ${label}`, style, { filter: `is:${key}` }]] : [];
  });
  const left0 = [[counted(every.length, 'ticket'), 'bold', { filter: '' }], ...counts, ...filterMark(view.find)];
  const more = waiting ? button('w', `${counted(waiting, 'issue')} wait${waiting === 1 ? 's' : ''} for you`) : [];
  const head = size(left0) + size(more) + 2 <= w ? spread(left0, more, w) : left0;
  const rows = height - 2;
  const found = [list.length, every.length];
  if (!current) return Object.assign([head, [], [['No ticket matches the filter.', 'dim']]], { found });

  const left = listWidth(w, Math.max(28, Math.floor(w * 0.34)), width);
  const room = w - left - (left ? 3 : 0);
  const { top, lines: queue } = numbered({ count: list.length, at, top: view.first, w: left + 1, rows, compact, row: (i) => {
    const c = list[i];
    const [label, look, sign] = STATUS[c.status];
    return { target: { ticket: c.key }, tag: [short(c.severity), c.severity], title: c.title, look: ['done', 'accepted'].includes(c.status) ? 'dim' : '',
      mark: [sign, look], sub: [[label, look], [`  ${c.id}`, 'dim'], [`  ${c.tags.map((t) => TAGS[t][0].split(' ')[0].toLowerCase()).join(' + ')}`, 'purple']] };
  } });
  view.first = top;
  const editing = view.form?.key === current.key ? formLines(view.form, room) : null;
  const tale = editing ? editing.out : [
    whole([[[`TICKET ${at + 1} of ${list.length}`, 'bold'], ['  ', '']], ...current.tags.map((t) => [[' ', ''], [` ${TAGS[t][0]} `, TAGS[t][1]]]), [[`  ${current.id}`, 'dim']], [['  ·  ', 'dim'], [STATUS[current.status][0], STATUS[current.status][1]]]], room),
    buttons([['e', 'edit', { edit: true }], ['s', `→ ${STATUS[after(current.status)][0]}`], ...(current.proof.length ? [['o', 'code']] : []), ['f', 'false alarm']], room), [],
    ...story(data, current, room),
  ];
  // While typing, the field being typed stays on the screen, with its end.
  const from = editing ? Math.max(0, Math.min(tale.length - rows, editing.at - Math.floor(rows / 3))) : (view.scroll = Math.min(view.scroll, Math.max(0, tale.length - rows)));
  return Object.assign([head, [], ...Array.from({ length: rows }, (_, i) => [...(left ? [...fit(queue[i] ?? [], left), ...divider] : []), ...(tale[from + i] ?? [])])],
    { above: from, below: Math.max(0, tale.length - from - rows), found });
}
