// The THREAT MODEL tab: six linked sections over one set of data. No terminal access here.
import { fit, wrap, clean, width } from './text.js';
import { STRIDE } from '../project/schema.js';
import { elements, flowsOf, mark, wholeDiagram, aroundElement, ZOOMS } from './dfd-view.js';

export const SECTIONS = ['DFD', 'COMPONENTS', 'THREATS', 'ENTRY POINTS', 'EXIT POINTS', 'ACTORS', 'ASSETS', 'REMEDIATIONS'];
const TYPES = ['dfd', 'component', 'threat', 'entry', 'exit', 'actor', 'asset', 'fix'];
const [COMPONENT_SECTION, THREAT_SECTION, FIX_SECTION] = [1, 2, 7];
// The sub-tabs of COMPONENTS.
export const KINDS = ['all', 'stateless', 'stateful'];
// The first line of the DFD section is the whole picture, the rest are its elements.
const WHOLE = { id: 'all', kind: 'all', name: 'Whole diagram', files: [] };
const diagramItems = (data) => (data.dfd ? [WHOLE, ...elements(data.dfd)] : []);
const flowsFor = (data, item) => (item.kind === 'all' ? data.dfd.flows : flowsOf(data.dfd, item.name));
const POINTS = { entry: 'entries', exit: 'exits' };
const SEVERITIES = ['critical', 'high', 'medium', 'low'];
const SHORT = { critical: 'CRIT', high: 'HIGH', medium: 'MED', low: 'LOW' };
const FIX = { todo: ['to do', 'amber'], doing: ['doing', 'blue'], done: ['done', 'green'], accepted: ['risk kept', 'dim'] };
const SPIN = '⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏';

export const newModel = () => ({ section: 0, pos: [0, 0, 0, 0, 0, 0, 0, 0], kind: 0, column: 0, finding: 0, link: 0, scroll: 0, history: [], note: '', busy: null, form: null, zoom: 0, pan: 0, wide: false });

const bySeverity = (a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity);

// Screens ask for the findings many times in one draw, so the list is made once. The data is never
// changed in place: a new list or result object means it has to be made again.
const made = new WeakMap();
function listed(data) {
  const last = made.get(data.threats);
  if (last && last.findings === data.findings && last.codeResults === data.codeResults) return last;
  const all = collect(data);
  const next = { findings: data.findings, codeResults: data.codeResults, all, byId: new Map() };
  for (const f of all) if (!next.byId.has(idOf(f))) next.byId.set(idOf(f), f);
  made.set(data.threats, next);
  return next;
}
const everyFinding = (data) => listed(data).all;

// Code findings live on SECURE CODE REVIEW. A threat only points to those in the files it names.
function collect(data) {
  const own = data.findings.map((f) => ({ ...f, source: f }));
  const fromFiles = Object.entries(data.codeResults ?? {}).flatMap(([file, result]) => result.findings.map((f) => ({ ...f, file, source: f, fromReview: true })));
  return [...own, ...fromFiles].map((f) => ({ ...f, threats: data.threats.filter((t) => t.id === f.threatId || t.files.includes(f.file)).map((t) => t.id) })).sort(bySeverity);
}

// Findings have no id of their own, and their order changes on re-review.
const idOf = (f) => `${f.fromReview ? 'file' : f.threatId}|${f.file}|${f.title}`;
const live = (data) => everyFinding(data).filter((f) => f.decision !== 'false_positive');
const fixStatus = (f) => f.fixStatus ?? 'todo';
export const patchOf = (f) => f.remediation ?? { title: f.fix, before: '', after: '', effort: '', test: '' };

const findingsIn = (data, id) => everyFinding(data).filter((f) => f.threats.includes(id));

// The ids listed in a section, in display order.
export function items(data, section, kind = 0) {
  // Stateless first, then stateful, unless only one of them is asked for.
  if (section === COMPONENT_SECTION) return KINDS.slice(1).filter((k) => !kind || k === KINDS[kind]).flatMap((k) => (data.components ?? []).filter((c) => c.state === k).map((c) => c.id));
  if (section === THREAT_SECTION) return [...data.threats].sort(bySeverity).map((t) => t.id);
  const type = TYPES[section];
  if (POINTS[type]) return (data[POINTS[type]] ?? []).map((p) => p.id);
  if (type === 'actor') return (data.actors ?? []).map((a) => a.id);
  if (type === 'asset') return (data.assets ?? []).map((a) => a.id);
  if (type === 'dfd') return diagramItems(data).map((e) => e.id);
  const order = Object.keys(FIX);
  return live(data).sort((a, b) => order.indexOf(fixStatus(a)) - order.indexOf(fixStatus(b)) || bySeverity(a, b)).map(idOf);
}

export function selected(data, m) {
  const ids = items(data, m.section, m.kind);
  const id = ids[Math.min(m.pos[m.section], ids.length - 1)];
  return id === undefined ? null : { type: TYPES[m.section], id };
}

const find = (data, { type, id }) => (type === 'threat' ? data.threats.find((t) => t.id === id)
  : POINTS[type] ? data[POINTS[type]]?.find((p) => p.id === id)
  : type === 'component' ? data.components?.find((c) => c.id === id)
  : type === 'actor' ? data.actors?.find((a) => a.id === id)
  : type === 'asset' ? data.assets?.find((a) => a.id === id)
  : type === 'dfd' ? diagramItems(data).find((e) => e.id === id)
  : listed(data).byId.get(id));

// The finding that a key press acts on, and that Chat's /finding sends.
export function findingFor(data, m) {
  const ref = selected(data, m);
  if (!ref) return null;
  if (ref.type === 'fix') return find(data, ref) ?? null;
  if (ref.type === 'threat') return null;
  const fix = related(data, ref).finding[0];
  return fix ? find(data, fix) : null;
}

// The threat a re-review would cover.
export function threatFor(data, m) {
  const ref = selected(data, m);
  const id = ref?.type === 'threat' ? ref.id : findingFor(data, m)?.threats[0];
  return data.threats.find((t) => t.id === id) ?? null;
}

// Everything connected to an item, through the threats that touch it.
export function related(data, ref) {
  const item = find(data, ref);
  const isFinding = ref.type === 'finding' || ref.type === 'fix';
  const threats = !item ? [] : data.threats.filter((t) => (ref.type === 'threat' ? t.id === ref.id
    : ref.type === 'actor' ? t.actors?.includes(ref.id)
    : ref.type === 'asset' ? t.assets?.includes(ref.id)
    : POINTS[ref.type] ? t.files.includes(item.file)
    : ref.type === 'component' ? t.files.some((f) => item.files.includes(f))
    // A threat names the flow it uses, and a process also owns the threats to its files.
    : ref.type === 'dfd' ? flowsFor(data, item).some((f) => t.flow?.startsWith(`${f.id}:`)) || t.files.some((f) => item.files.includes(f))
    : item.threats.includes(t.id)));
  const findings = !item ? [] : isFinding ? [item]
    : ref.type === 'threat' ? findingsIn(data, ref.id)
    : POINTS[ref.type] ? everyFinding(data).filter((f) => f.file === item.file)
    : ref.type === 'component' ? everyFinding(data).filter((f) => item.files.includes(f.file))
    : everyFinding(data).filter((f) => threats.some((t) => f.threats.includes(t.id)));
  const ids = (type, list) => [...new Set(list)].map((id) => ({ type, id })).filter((r) => find(data, r));
  // Entry and exit points belong to the threats that name their file.
  const files = new Set(threats.flatMap((t) => t.files));
  const points = (key) => (data[key] ?? []).filter((p) => files.has(p.file)).map((p) => p.id);
  return {
    entry: ids('entry', points('entries')),
    exit: ids('exit', points('exits')),
    actor: ids('actor', threats.flatMap((t) => t.actors ?? [])),
    threat: ids('threat', threats.map((t) => t.id)),
    asset: ids('asset', threats.flatMap((t) => t.assets ?? [])),
    finding: ids('finding', findings.map(idOf)),
    fix: ids('fix', findings.filter((f) => f.decision !== 'false_positive').map(idOf)),
  };
}

function label(data, ref) {
  if (ref.type === 'code') return [ref.id, 'blue'];
  const item = find(data, ref);
  if (ref.type === 'threat') return [item.title, item.severity];
  if (ref.type === 'dfd') return [item.name, 'teal'];
  if (ref.type === 'component' || ref.type === 'actor' || ref.type === 'asset' || POINTS[ref.type]) return [item.name, 'teal'];
  if (ref.type === 'finding') return [item.title, item.decision ? 'dim' : item.severity];
  return [patchOf(item).title, FIX[fixStatus(item)][1]];
}

// The links shown on the right: every other kind of thing connected to the selection.
export function links(data, m) {
  const ref = selected(data, m);
  if (!ref) return [];
  const all = related(data, ref);
  const groups = [['entry', 'ENTRY'], ['exit', 'EXIT'], ['actor', 'ACTOR'], ['threat', 'THREAT'], ['asset', 'ASSET'], ['code', 'CODE']];
  // Code lives on the SECURE CODE REVIEW tab, so those links lead out of this one.
  const finding = all.finding.map((r) => find(data, r));
  const named = ref.type === 'finding' || ref.type === 'fix' ? [] : all.threat.flatMap((r) => find(data, r).files);
  const own = POINTS[ref.type] ? [find(data, ref).file] : ref.type === 'dfd' || ref.type === 'component' ? find(data, ref).files : [];
  all.code = [...new Set([...own, ...finding.map((f) => f.file), ...named])]
    .map((id) => ({ type: 'code', id, title: finding.find((f) => f.file === id)?.title }));
  return groups.filter(([type]) => type !== ref.type).flatMap(([type, heading]) => all[type].map((r) => ({ ...r, heading })));
}

// Jumps to an item, remembering where you were.
export function follow(data, m, target) {
  const section = TYPES.indexOf(target.type);
  const at = items(data, section).indexOf(target.id);
  if (at < 0) return m;
  const pos = [...m.pos];
  pos[section] = at;
  return { ...m, section, pos, kind: 0, column: 0, link: 0, scroll: 0, note: '', history: [...m.history, { section: m.section, pos: m.pos, finding: m.finding }].slice(-50) };
}

export const zoomBy = (m, by) => ({ ...m, zoom: Math.max(-1, Math.min(ZOOMS.length - 2, m.zoom + by)), pan: 0, scroll: 0 });
export const panBy = (m, by) => ({ ...m, pan: Math.max(0, m.pan + by * 12) });
// The diagram with the whole screen to itself, or back among the columns.
export const toggleWide = (m) => ({ ...m, wide: !m.wide, column: m.wide ? 0 : 1 });
export const isWide = (m) => m.wide && m.section === TYPES.indexOf('dfd') && !m.form;

export const setSection = (m, n) => ({ ...m, wide: false, section: (n + SECTIONS.length) % SECTIONS.length, column: 0, finding: 0, link: 0, scroll: 0, note: '' });

export const setKind = (m, kind) => {
  const pos = [...m.pos];
  pos[COMPONENT_SECTION] = 0;
  return { ...m, kind: (kind + KINDS.length) % KINDS.length, pos, column: 0, finding: 0, link: 0, scroll: 0 };
};

export function setPos(data, m, n) {
  const pos = [...m.pos];
  pos[m.section] = Math.max(0, Math.min(items(data, m.section, m.kind).length - 1, n));
  return { ...m, pos, finding: 0, link: 0, scroll: 0, note: '' };
}

// Writes a change back to whichever review produced the finding.
function update(data, f, change) {
  const set = (list) => list.map((x) => (x === f.source ? { ...x, ...change } : x));
  if (!f.fromReview) return { ...data, findings: set(data.findings) };
  const result = data.codeResults[f.file];
  return { ...data, codeResults: { ...data.codeResults, [f.file]: { ...result, findings: set(result.findings) } } };
}

// The fields you can type for each kind of thing.
const FORMS = {
  threat: ['threats', 'T', ['title', 'severity', 'stride', 'description', 'actors', 'assets', 'files', 'likelihood', 'impact']],
  actor: ['actors', 'A', ['name', 'goal', 'access', 'skill']],
  asset: ['assets', 'D', ['name', 'sensitivity', 'location']],
};
const LISTS = ['actors', 'assets', 'files'];

function openForm(data, m, isNew) {
  const type = TYPES[m.section];
  const ref = selected(data, m);
  if (!FORMS[type] || (!isNew && (!ref))) return { ...m, note: 'Only threats, actors and assets can be typed in.' };
  const item = isNew ? { severity: 'medium', stride: 'Tampering', likelihood: 2, impact: 2 } : find(data, ref);
  const fields = FORMS[type][2].map((key) => ({ key, value: LISTS.includes(key) ? (item[key] ?? []).join(', ') : String(item[key] ?? '') }));
  return { ...m, column: 1, note: '', form: { type, id: isNew ? null : ref.id, fields, at: 0, error: '', pasting: false } };
}

function parseForm(data, form) {
  const out = {};
  for (const { key, value } of form.fields) {
    const text = value.trim();
    const fail = (message) => { throw Object.assign(new Error(`${key}: ${message}`), { key }); };
    if ((key === 'title' || key === 'name') && !text) fail('is required');
    if (LISTS.includes(key)) {
      out[key] = text.split(',').map((s) => s.trim()).filter(Boolean);
      const unknown = key !== 'files' && out[key].find((id) => !data[key].some((x) => x.id === id));
      if (unknown) fail(`no such id "${unknown}"`);
    } else if (key === 'severity') {
      out[key] = SEVERITIES.find((s) => s === text.toLowerCase()) ?? fail(SEVERITIES.join(', '));
    } else if (key === 'stride') {
      out[key] = STRIDE.find((s) => text && s.toLowerCase().startsWith(text.toLowerCase())) ?? fail(STRIDE.join(', '));
    } else if (key === 'likelihood' || key === 'impact') {
      out[key] = [1, 2, 3, 4].find((n) => String(n) === text) ?? fail('a number from 1 to 4');
    } else out[key] = text;
  }
  return out;
}

function saveForm(data, m) {
  const { form } = m;
  const [list, prefix] = FORMS[form.type];
  let values;
  try {
    values = parseForm(data, form);
  } catch (err) {
    return { data, model: { ...m, form: { ...form, error: err.message, at: Math.max(0, form.fields.findIndex((f) => f.key === err.key)) } } };
  }
  const all = data[list] ?? [];
  let id = form.id;
  if (!id) {
    let n = 1;
    while (all.some((x) => x.id === `${prefix}${n}`)) n++;
    id = `${prefix}${n}`;
  }
  const blank = form.type === 'threat' ? { preconditions: [] } : {};
  const next = { ...data, [list]: form.id ? all.map((x) => (x.id === id ? { ...x, ...values } : x)) : [...all, { id, ...blank, ...values }] };
  const pos = [...m.pos];
  pos[m.section] = items(next, m.section).indexOf(id);
  return { data: next, model: { ...m, form: null, pos, column: 0, note: `Saved ${id}.` } };
}

export function formKey(data, m, ch, key) {
  const form = { ...m.form, fields: m.form.fields.map((f) => ({ ...f })) };
  const field = form.fields[form.at];
  const keep = () => ({ data, model: { ...m, form } });
  if (key.name === 'escape') return { data, model: { ...m, form: null, column: 0 } };
  if (key.name === 'paste-start') form.pasting = true;
  else if (key.name === 'paste-end') form.pasting = false;
  else if (key.name === 'up') form.at = Math.max(0, form.at - 1);
  else if (key.name === 'down') form.at = Math.min(form.fields.length - 1, form.at + 1);
  else if (key.name === 'return' || key.name === 'enter') {
    if (form.pasting) field.value += ' ';
    else if (form.at < form.fields.length - 1) form.at++;
    else return saveForm(data, { ...m, form });
  } else if (key.name === 'backspace') field.value = [...field.value].slice(0, -1).join('');
  else if (key.ctrl && key.name === 'u') field.value = '';
  else if (key.ctrl && key.name === 's') return saveForm(data, { ...m, form });
  else if (!key.ctrl && !key.meta && ch) Object.assign(field, { value: field.value + clean(ch.replace(/[\r\n]+/g, ' ')) });
  form.error = '';
  return keep();
}

// Returns { data, model } and, when the app must do something, an action.
export function modelKey(data, m, key) {
  const delta = key === 'up' || key === 'k' ? -1 : key === 'down' || key === 'j' ? 1 : 0;
  const to = (model) => ({ data, model });
  const ref = selected(data, m);
  const item = ref && find(data, ref);
  if (key === ']' || key === '[') return to(setSection(m, m.section + (key === ']' ? 1 : -1)));
  if (m.section === COMPONENT_SECTION && key === 'v') return to(setKind(m, m.kind + 1));
  if (m.section === TYPES.indexOf('dfd')) {
    if (key === '+' || key === '-') return to(zoomBy(m, key === '+' ? 1 : -1));
    if (key === 'h' || key === 'l') return to(panBy(m, key === 'l' ? 1 : -1));
    if (key === 'z' || (key === 'escape' && m.wide)) return to(toggleWide(m));
    // With the list hidden there is no other column to go to.
    if (m.wide && ['tab', 'left', 'right'].includes(key)) return to(m);
  }
  if (key === 'tab' || key === 'right') return to({ ...m, column: (m.column + 1) % 3 });
  if (key === 'left') return to({ ...m, column: (m.column + 2) % 3 });
  if (delta && m.column === 0) return to(setPos(data, m, m.pos[m.section] + delta));
  if (delta && m.column === 1) return to({ ...m, scroll: Math.max(0, m.scroll + delta) });
  if (key === 'pageup' || key === 'pagedown') return to({ ...m, scroll: m.scroll + (key === 'pageup' ? -8 : 8) });
  if (delta) return to({ ...m, link: Math.max(0, Math.min(links(data, m).length - 1, m.link + delta)) });
  if (key === 'return') {
    const target = links(data, m)[m.link];
    if (m.column === 2 && target?.type === 'code') return { data, model: m, action: { type: 'open', file: target.id, title: target.title } };
    return to(m.column === 2 && target ? follow(data, m, target) : { ...m, column: 2 });
  }
  if (key === 'backspace') {
    const last = m.history.at(-1);
    return to(last ? { ...m, ...last, history: m.history.slice(0, -1), column: 0, link: 0, scroll: 0 } : m);
  }
  if (key === 'e' || key === 'n') return to(openForm(data, m, key === 'n'));
  if (key === 'o') {
    const chosen = findingFor(data, m);
    const code = links(data, m).find((l) => l.type === 'code' && (!chosen || l.id === chosen.file));
    if (!code) return to({ ...m, note: 'No code is linked to this.' });
    return { data, model: m, action: { type: 'open', file: code.id, title: chosen?.title ?? code.title } };
  }
  if (key === 'x') return { data, model: m, action: { type: 'export' } };
  // A threat marked as real becomes a ticket.
  if (ref?.type === 'threat' && ['a', 'f', 'u'].includes(key)) {
    const decision = { a: 'accepted', f: 'false_positive', u: null }[key];
    return { data: { ...data, threats: data.threats.map((t) => (t.id === ref.id ? { ...t, decision } : t)) }, model: m };
  }
  const finding = findingFor(data, m);
  if (!finding) return to(m);
  if (['a', 'f', 'u'].includes(key) && (m.section === THREAT_SECTION || m.section === FIX_SECTION)) {
    return { data: update(data, finding, { decision: { a: 'accepted', f: 'false_positive', u: null }[key] }), model: m };
  }
  if (key === 's' && ref.type === 'fix') {
    const order = Object.keys(FIX);
    const next = update(data, item, { fixStatus: order[(order.indexOf(fixStatus(item)) + 1) % order.length], confirmed: false, reopened: false });
    // The list is sorted by status, so keep the same fix selected.
    const pos = [...m.pos];
    pos[FIX_SECTION] = items(next, FIX_SECTION).indexOf(ref.id);
    return { data: next, model: { ...m, pos } };
  }
  if (key === 'p' && ref.type === 'fix') {
    const text = patchOf(item).after || item.fix;
    return { data, model: { ...m, note: 'Sent the new code to your clipboard, if your terminal allows it.' }, action: { type: 'copy', text: text.split('\n').map(clean).join('\n') } };
  }
  return to(m);
}

// Short enough for the list; the detail names them in full.
const SHORT_STRIDE = { 'Information disclosure': 'Disclosure', 'Elevation of privilege': 'Privilege', 'Denial of service': 'Denial' };
const meter = (n) => (n ? '●'.repeat(Math.max(0, Math.min(4, n))) + '○'.repeat(Math.max(0, 4 - n)) : '?');

function rowOf(data, ref) {
  if (ref.type === 'component') {
    const c = find(data, ref);
    return ['', '', c.name, `${c.category} · ${c.state}`];
  }
  const item = find(data, ref);
  const all = related(data, ref);
  const count = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;
  if (ref.type === 'threat') {
    const kind = SHORT_STRIDE[item.stride] ?? item.stride;
    return [SHORT[item.severity], item.severity, item.title, all.finding.length ? `${kind} · ${count(all.finding.length, 'finding')}` : kind];
  }
  if (POINTS[ref.type]) return ['', '', item.name, `${item.kind === 'endpoint' ? 'endpoint · ' : ''}${item.file.split('/').at(-1)}:${item.line}${item.checked === false ? ' · unconfirmed' : ''}`];
  if (ref.type === 'actor') return ['', '', item.name, count(all.threat.length, 'threat')];
  if (ref.type === 'dfd') return [item.kind === 'all' ? '◈' : mark(item.kind), 'teal', item.name, `${count(flowsFor(data, item).length, 'flow')} · ${count(all.threat.length, 'threat')}`];
  if (ref.type === 'asset') return ['', '', item.name, `${item.sensitivity} · ${count(all.threat.length, 'threat')}`];
  const [status, color] = FIX[fixStatus(item)];
  return [status, color, patchOf(item).title, `closes 1 · ${SHORT[item.severity]}${item.confirmed ? ' · confirmed' : item.reopened ? ' · came back' : ''}`];
}

// A threat statement, broken where its grammar turns, with the turning words picked out. The words are
// unchanged; a statement not in the grammar, such as one you typed, is shown as it is.
export function statementLines(text, w, out = []) {
  const parts = /^(.*) (can .*?), (which leads to .*?), ((?:resulting in|negatively impacting) .*)$/s.exec(String(text ?? ''));
  if (!parts) {
    out.push(...wrap(text, w).map((t) => [[t, '']]));
    return out;
  }
  const [, who, action, impact, goal] = parts;
  for (const [turn, part] of [['', who], ['can', `${action.slice(4)},`], ['which leads to', `${impact.slice(15)},`], [/^\S+ (in|impacting)/.exec(goal)[0], goal.replace(/^\S+ (in|impacting) /, '')]]) {
    wrap(turn ? `${turn} ${part}` : part, w - 2).forEach((t, n) => out.push(turn && !n && t.startsWith(turn)
      ? [[turn, 'tealBold'], [t.slice(turn.length), '']]
      : [[turn && n ? '  ' : '', ''], [t, turn ? '' : 'bold']]));
  }
  return out;
}

const cut = (s, n) => (width(s) <= n ? s : `${[...s].slice(0, n - 1).join('')}…`);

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

const CHECKED = { supported: ['The code leaves this open, by the AI (it may be wrong).', 'high'], unsupported: ['The code seems to stop this. Check, then press f if so.', 'green'], unsure: ['The code shown does not settle it.', 'amber'] };
// Returns the lines, and where the chosen finding starts.
function detail(data, ref, w, view) {
  const item = find(data, ref);
  const out = [];
  const para = (text, style = '', indent = '') => out.push(...wrap(text, w - indent.length).map((t) => [[indent, ''], [t, style]]));
  const head = (text, style = 'brand') => out.push([], [[text, style]]);
  const field = (name, value) => { head(name); para(value || 'not set', value ? '' : 'dim'); };
  const badge = (severity, text) => out.push([[` ${SHORT[severity]} `, `${severity}Bar`], [` ${text}`, 'purple']]);

  if (ref.type === 'threat') {
    badge(item.severity, `${item.stride} · ${item.id}${item.id.startsWith('M-') ? ' · by model' : item.id.startsWith('D-') ? ' · from data flow' : item.id.startsWith('C-') ? ' · added from chat' : ''}${item.decision === 'false_positive' ? ' · false alarm' : item.decision === 'accepted' ? ' · real, in TICKETS' : ''}`);
    // The threat is its statement; the short title only names it in the list.
    out.push([]);
    statementLines(item.description, w, out);
    if (item.why) {
      head('WHY THIS THREAT');
      para(item.why);
    }
    if (item.check) {
      const [label, style] = CHECKED[item.check.verdict];
      head('CHECKED AGAINST THE CODE', style);
      para(label, style);
      if (item.check.evidence) para(item.check.evidence, 'dim');
    }
    if (item.tree?.length) {
      head('ATTACK PATHS');
      // Any one path is enough; the steps within it are all needed.
      item.tree.forEach((steps, i) => {
        para(`Way ${i + 1}`, 'teal');
        steps.forEach((step, n) => para(`${n + 1}. ${step}`, '', '  '));
      });
    }
    if (item.flow) {
      head('DATA FLOW');
      para(item.flow, 'blue');
    }
    if (item.mitigation) {
      head('MITIGATION');
      para(item.mitigation, 'green');
    }
    const found = findingsIn(data, ref.id);
    const open = found.filter((f) => !f.decision).length;
    if (item.preconditions?.length) head('PRECONDITIONS');
    for (const p of item.preconditions ?? []) para(`· ${p}`);
    head('CODE REVIEW');
    para(found.length ? `${found.length} finding${found.length === 1 ? '' : 's'} in this threat's files, ${open} open. Press o to see ${found.length === 1 ? 'it' : 'them'} in SECURE CODE REVIEW.` : 'No code findings in the files this threat names.', found.length ? '' : 'dim');
    // The ratings close the section.
    out.push([], [['LIKELIHOOD ', 'dim'], [meter(item.likelihood), 'amber'], ['   IMPACT ', 'dim'], [meter(item.impact), 'critical']]);
    if (item.rating) para(item.rating, 'dim');
  } else if (POINTS[ref.type]) {
    para(item.name, 'bold');
    para(`${item.file}:${item.line}`, 'blue');
    out.push([], [[clean(item.code), 'amber']]);
    field(ref.type === 'entry' ? 'DATA COMING IN' : 'DATA GOING OUT', item.data);
    if (item.route) field('ROUTE', item.route);
    if (ref.type === 'entry' && item.auth) field('AUTH CHECK', item.auth);
    if (item.checked !== undefined) field('CHECKED', item.checked ? 'The AI read the code and agrees (it may be wrong).' : 'Unconfirmed: check this one yourself.');
    if (item.reason) field('WHY', item.reason);
    const near = related(data, ref).threat.length;
    head('THREATS IN THIS FILE');
    para(near ? `${near}, listed on the right.` : 'None recorded.', 'dim');
  } else if (ref.type === 'dfd') {
    // Clicking a box in the picture chooses it in the list.
    const ids = items(data, TYPES.indexOf('dfd'));
    const target = (element) => ({ item: ids.indexOf(element.id) });
    if (item.kind === 'all') out.push(...wholeDiagram(data.dfd, w, target, view));
    else {
      if (view.wide) out.push([[' ‹ whole diagram ', 'bar', { item: 0 }], ['  ', ''], [' z  close ', 'bar', { wide: true }]], []);
      out.push(...aroundElement(data.dfd, item, w, target));
    }
    if (item.files.length) field('FILES', item.files.join(', '));
  } else if (ref.type === 'component') {
    para(item.name, 'bold');
    out.push([[` ${item.state.toUpperCase()} `, item.state === 'stateful' ? 'highBar' : 'bar'], [`  ${item.category}`, 'purple']]);
    para(item.id, 'dim');
    if (item.description) field('DESCRIPTION', item.description);
    if (item.technology) field('TECHNOLOGY', item.technology);
    if (item.data) field(item.state === 'stateful' ? 'WHAT IT KEEPS' : 'DATA IT HANDLES', item.data);
    if (item.exposure) field('WHO CAN REACH IT', item.exposure);
    if (item.interfaces.length) field('INTERFACES', item.interfaces.join(', '));
    if (item.connects.length) field('TALKS TO', item.connects.join(', '));
    if (item.files.length) field('FILES', item.files.join(', '));
    if (item.why) field('HOW WE KNOW', item.why);
  } else if (ref.type === 'actor') {
    para(item.name, 'bold');
    para(item.id, 'dim');
    field('GOAL', item.goal);
    field('ACCESS', item.access);
    field('SKILL', item.skill);
    if (item.why) field('WHY THIS ACTOR', item.why);
  } else if (ref.type === 'asset') {
    para(item.name, 'bold');
    para(item.id, 'dim');
    field('SENSITIVITY', item.sensitivity);
    field('WHERE IT LIVES', item.location);
    if (item.why) field('WHY IT IS AN ASSET', item.why);
  } else {
    const patch = patchOf(item);
    para(patch.title, 'bold');
    para(`${item.file} lines ${item.startLine}-${item.endLine}`, 'blue');
    out.push([]);
    for (const [sign, text, style] of [['-', patch.before, 'critical'], ['+', patch.after, 'green']]) {
      if (text) out.push(...text.split('\n').map((l) => [[`${sign} ${clean(l)}`, style]]));
    }
    if (!patch.after) para(item.fix, 'green');
    out.push([], [['EFFORT ', 'dim'], [patch.effort || '?', ''], ['   STATUS ', 'dim'], [` ‹ ${FIX[fixStatus(item)][0]} › `, 'bar']]);
    if (item.confirmed) para('✓ A later review no longer reports this.', 'green');
    else if (item.reopened) para('A later review still reports this, so it is to do again.', 'critical');
    else if (fixStatus(item) === 'done' && !item.fromReview) para('Not confirmed yet. Press r to review again.', 'amber');
    field('WHY IT MATTERS', item.why);
    if (patch.test) field('TEST', patch.test);
  }
  return out;
}

function formLines(form, data, w) {
  const hint = { severity: SEVERITIES.join(' '), stride: 'e.g. tamp, spoof', likelihood: '1 to 4', impact: '1 to 4', files: 'comma separated',
    actors: `ids: ${data.actors?.map((a) => a.id).join(' ') || 'none yet'}`, assets: `ids: ${data.assets?.map((a) => a.id).join(' ') || 'none yet'}` };
  const out = [[[form.id ? `EDIT ${form.id}` : `NEW ${form.type.toUpperCase()}`, 'brand']], []];
  form.fields.forEach(({ key, value }, i) => {
    const on = i === form.at;
    let shown = value;
    while (width(shown) > Math.max(4, w - 16)) shown = [...shown].slice(1).join('');
    out.push([[on ? '▌ ' : '  ', 'teal'], [key.padEnd(12), on ? 'bold' : 'dim'], [shown, ''], on ? [' ', 'cursor'] : ['', '']]);
    if (on && hint[key]) out.push(...wrap(hint[key], w - 14).map((t) => [['              ', ''], [t, 'dim']]));
  });
  if (form.error) out.push([], ...wrap(form.error, w).map((t) => [[t, 'critical']]));
  return out;
}

// The section bar, the attack path, and the three columns.
export function modelColumns(data, m, widths, height, fullWidth, tick, compact = false) {
  const ids = items(data, m.section, m.kind);
  const ref = selected(data, m);

  const counts = SECTIONS.map((_, i) => items(data, i).length);
  const names = [SECTIONS, ['DFD', 'COMPS', 'THREATS', 'ENTRY', 'EXIT', 'ACTORS', 'ASSETS', 'FIXES'], ['DFD', 'CMP', 'THR', 'IN', 'OUT', 'ACT', 'AST', 'FIX']];
  // The whole-diagram line is not an element.
  counts[TYPES.indexOf('dfd')] = Math.max(0, counts[TYPES.indexOf('dfd')] - 1);
  // One tab per section: its name and how many it holds. The chosen one is marked and underlined.
  const make = (set, gap) => set.map((name, i) => [`${i === m.section ? '▸' : ' '}${name}`, ` ${counts[i]} `, gap]);
  const length = (cells) => cells.reduce((n, [name, badge, gap]) => n + width(name) + 1 + width(badge) + gap.length, 1);
  const choices = [make(names[0], '   '), make(names[1], '   '), make(names[1], ' '), make(names[2], ' ')];
  // On a very narrow screen the counts go, so every section can still be clicked.
  const tabs = choices.find((cells) => length(cells) < fullWidth) ?? names[2].map((name, i) => [`${i === m.section ? '▸' : ' '}${name}`, '', '']);
  const bar = [[' ', '']];
  let under = [0, 0];
  let at = 1;
  tabs.forEach(([name, badge, gap], i) => {
    const on = i === m.section;
    const target = { section: i };
    const long = width(name) + (badge ? 1 + width(badge) : 0);
    if (on) under = [at, at + long];
    bar.push([name, on ? 'tealBold' : 'dim', target], ...(badge ? [[' ', '', target], [badge, on ? 'bar' : 'pill', target]] : []), [gap, '']);
    at += long + gap.length;
  });

  let path = [[' PATH  ', 'dim'], ['nothing selected', 'dim']];
  if (ref) {
    const all = related(data, ref);
    const chosen = ref.type === 'fix' ? findingFor(data, m) : null;
    const step = (type) => (type === ref.type ? ref : all[type][0]);
    const steps = [...(POINTS[ref.type] || ref.type === 'dfd' ? [ref.type] : []), 'actor', 'threat', 'asset', ...(chosen ? ['fix'] : [])].map(step).filter(Boolean);
    path = [[' PATH  ', 'dim'], ...steps.flatMap((r, i) => {
      const [text, style] = label(data, r);
      const short = width(text) > 26 ? `${[...text].slice(0, 25).join('')}…` : text;
      return [...(i ? [[' ▸ ', 'frame']] : []), [short, r.type === ref.type ? 'bold' : style, { link: r }]];
    })];
  }

  const choice = Math.max(0, Math.min(m.pos[m.section], ids.length - 1));
  // Everything is numbered as listed, but for the line that stands for the whole diagram. Only threats may
  // take two lines for their title.
  const skip = m.section === TYPES.indexOf('dfd') ? 1 : 0;
  const long = m.section === THREAT_SECTION && !compact;
  const digits = String(Math.max(1, ids.length - skip)).length;
  const indent = digits + 2;
  const roomFor = (tag) => widths[0] - 4 - indent - (tag ? width(tag) + 1 : 0);
  const titleOf = (id) => {
    const item = find(data, { type: TYPES[m.section], id });
    return splitTitle(item.title, roomFor(SHORT[item.severity]), widths[0] - 3 - indent);
  };
  const perItem = compact ? 2 : 3;
  const heightOf = (i) => perItem + (long && titleOf(ids[i])[1] ? 1 : 0);
  // The sub-tabs, wrapped if the column is narrow. They take lines from the list.
  const subtabs = [];
  if (m.section === COMPONENT_SECTION) {
    let line = [[' ', '']];
    let used = 1;
    KINDS.forEach((name, i) => {
      const count = items(data, COMPONENT_SECTION, i).length;
      const text = `${name[0].toUpperCase()}${name.slice(1)} ${count}`;
      if (used + width(text) + 3 > widths[0] && used > 1) { subtabs.push(line); line = [[' ', '']]; used = 1; }
      line.push([` ${text} `, i === m.kind ? 'bar' : 'dim', { kind: i }], [' ', '']);
      used += width(text) + 3;
    });
    subtabs.push(line, []);
  }
  const room0 = Math.max(1, height - subtabs.length);
  m.tops ??= {};
  const top = (m.tops[m.section] = topFor(m.tops[m.section], choice, ids.length, room0, heightOf, compact ? 0 : 1));
  // Only the items that fit: working out a row searches the threats and findings.
  const left = ids.slice(top, top + Math.ceil(height / (long ? 3 : perItem)) + 1).flatMap((id, n) => {
    const i = top + n;
    const on = i === Math.min(m.pos[m.section], ids.length - 1);
    const [tag, color, title, sub] = rowOf(data, { type: TYPES[m.section], id });
    const target = { item: i };
    const mark = [on ? '▌' : ' ', 'teal', target];
    const number = i < skip ? ' '.repeat(indent) : `${String(i + 1 - skip).padStart(digits)}. `;
    const room = roomFor(tag);
    // Paths keep their end; other names keep their start.
    const [name, rest] = long ? titleOf(id) : [cut(title, room), ''];
    const under = ' '.repeat(indent);
    const look = on ? 'bold' : '';
    return [[mark, [number, on ? 'bold' : 'dim', target], [tag ? `${tag} ` : '', color, target], [name, look, target]], ...(rest ? [[mark, [`${under}${rest}`, look, target]]] : []), [mark, [`${under}${sub}`, 'dim', target]], ...(compact ? [] : [[]])];
  });
  if (!ids.length) left.push([['Nothing here yet.', 'dim']]);
  left.unshift(...subtabs);

  const w = widths[1] - 2;
  const status = [];
  if (m.busy) status.push([[`${SPIN[tick % SPIN.length]} reviewing… Esc stops`, 'amber']], []);
  if (m.note) status.push(...wrap(m.note, w).map((t) => [[t, 'green']]), []);
  const shape = { zoom: m.zoom, pan: m.pan, wide: isWide(m) };
  const view = !m.form && ref ? detail(data, ref, w, shape) : null;
  m.pan = shape.pan ?? m.pan;
  const body = m.form ? formLines(m.form, data, w) : view ?? [[['Nothing here. Press r to scan, or n to add one.', 'dim']]];
  const max = Math.max(0, body.length + status.length - height);
  const base = m.form ? Math.max(0, m.form.at + 6 - height) : 0;
  const scroll = m.form ? base : Math.max(0, Math.min(max, base + m.scroll));
  if (!m.form) m.scroll = scroll - base;
  const middle = [...status, ...body].slice(scroll);

  const list = links(data, m);
  const right = [];
  let chosen = 0;
  list.forEach((link, i) => {
    if (link.heading !== list[i - 1]?.heading) right.push(...(i ? [[]] : []), [[link.heading, 'brand']]);
    const on = m.column === 2 && i === m.link;
    if (i === m.link) chosen = right.length;
    const [text, style] = label(data, link);
    right.push([[on ? '▌' : ' ', 'teal'], ['▸ ', 'dim', { link }], [text, on ? 'bar' : style, { link }]]);
  });
  if (!list.length) right.push([['Nothing linked.', 'dim']]);
  if (m.section === FIX_SECTION) {
    const all = live(data);
    const done = all.filter((f) => fixStatus(f) === 'done');
    right.push([], [['PROGRESS', 'brand']], [[`${done.length} of ${all.length} done`, 'green']], [[`${done.filter((f) => f.confirmed).length} confirmed`, 'dim']]);
  }

  const position = ids.length > skip ? Math.min(m.pos[m.section], ids.length - 1) + 1 - skip : 0;
  const heads = [`${SECTIONS[m.section]}${position ? `  ${position} of ${ids.length - skip}` : ''}`, m.form ? 'EDIT' : ref?.type === 'dfd' ? 'DIAGRAM' : `DETAIL${ref && ['component', 'threat', 'actor', 'asset'].includes(ref.type) ? `  ${ref.id}` : ''}`, 'LINKED'];
  return { bar, under, path: fit(path, fullWidth), titles: heads, blocks: [left, middle, right.slice(Math.max(0, chosen - height + 2))] };
}
