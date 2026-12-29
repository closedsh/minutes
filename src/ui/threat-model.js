// The THREAT MODEL tab: six linked sections over one set of data. No terminal access here.
import { fit, wrap, clean, width, inView } from './text.js';
import { STRIDE } from '../project/schema.js';
import { elements, flowsOf, mark, wholeDiagram, aroundElement } from './dfd-view.js';

export const SECTIONS = ['THREATS', 'ENTRY POINTS', 'EXIT POINTS', 'ACTORS', 'ASSETS', 'DFD', 'REMEDIATIONS'];
const TYPES = ['threat', 'entry', 'exit', 'actor', 'asset', 'dfd', 'fix'];
const [THREAT_SECTION, FIX_SECTION] = [0, 6];
// The first line of the DFD section is the whole picture, the rest are its elements.
const WHOLE = { id: 'all', kind: 'all', name: 'Whole diagram', files: [] };
const diagramItems = (data) => (data.dfd ? [WHOLE, ...elements(data.dfd)] : []);
const flowsFor = (data, item) => (item.kind === 'all' ? data.dfd.flows : flowsOf(data.dfd, item.name));
const POINTS = { entry: 'entries', exit: 'exits' };
const SEVERITIES = ['critical', 'high', 'medium', 'low'];
const SHORT = { critical: 'CRIT', high: 'HIGH', medium: 'MED', low: 'LOW' };
const FIX = { todo: ['to do', 'amber'], doing: ['doing', 'blue'], done: ['done', 'green'], accepted: ['risk kept', 'dim'] };
const SPIN = '⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏';

export const newModel = () => ({ section: 0, pos: [0, 0, 0, 0, 0, 0, 0], column: 0, finding: 0, link: 0, scroll: 0, history: [], note: '', busy: null, form: null });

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
export function items(data, section) {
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
  const ids = items(data, m.section);
  const id = ids[Math.min(m.pos[m.section], ids.length - 1)];
  return id === undefined ? null : { type: TYPES[m.section], id };
}

const find = (data, { type, id }) => (type === 'threat' ? data.threats.find((t) => t.id === id)
  : POINTS[type] ? data[POINTS[type]]?.find((p) => p.id === id)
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
    // A threat names the flow it uses, and a process also owns the threats to its files.
    : ref.type === 'dfd' ? flowsFor(data, item).some((f) => t.flow?.startsWith(`${f.id}:`)) || t.files.some((f) => item.files.includes(f))
    : item.threats.includes(t.id)));
  const findings = !item ? [] : isFinding ? [item]
    : ref.type === 'threat' ? findingsIn(data, ref.id)
    : POINTS[ref.type] ? everyFinding(data).filter((f) => f.file === item.file)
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
  if (ref.type === 'actor' || ref.type === 'asset' || POINTS[ref.type]) return [item.name, 'teal'];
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
  const own = POINTS[ref.type] ? [find(data, ref).file] : ref.type === 'dfd' ? find(data, ref).files : [];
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
  return { ...m, section, pos, column: 0, link: 0, scroll: 0, note: '', history: [...m.history, { section: m.section, pos: m.pos, finding: m.finding }].slice(-50) };
}

export const setSection = (m, n) => ({ ...m, section: (n + SECTIONS.length) % SECTIONS.length, column: 0, finding: 0, link: 0, scroll: 0, note: '' });

export function setPos(data, m, n) {
  const pos = [...m.pos];
  pos[m.section] = Math.max(0, Math.min(items(data, m.section).length - 1, n));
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

const meter = (n) => (n ? '●'.repeat(Math.max(0, Math.min(4, n))) + '○'.repeat(Math.max(0, 4 - n)) : '?');

function rowOf(data, ref) {
  const item = find(data, ref);
  const all = related(data, ref);
  const count = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;
  if (ref.type === 'threat') return [SHORT[item.severity], item.severity, item.title, all.finding.length ? `${item.stride} · ${count(all.finding.length, 'code finding')}` : item.stride];
  if (POINTS[ref.type]) return ['', '', item.name, `${item.file.split('/').at(-1)}:${item.line}`];
  if (ref.type === 'actor') return ['', '', item.name, count(all.threat.length, 'threat')];
  if (ref.type === 'dfd') return [item.kind === 'all' ? '◈' : mark(item.kind), 'teal', item.name, `${count(flowsFor(data, item).length, 'flow')} · ${count(all.threat.length, 'threat')}`];
  if (ref.type === 'asset') return ['', '', item.name, `${item.sensitivity} · ${count(all.threat.length, 'threat')}`];
  const [status, color] = FIX[fixStatus(item)];
  return [status, color, patchOf(item).title, `closes 1 · ${SHORT[item.severity]}${item.confirmed ? ' · confirmed' : item.reopened ? ' · came back' : ''}`];
}

// Returns the lines, and where the chosen finding starts.
function detail(data, ref, w) {
  const item = find(data, ref);
  const out = [];
  const para = (text, style = '', indent = '') => out.push(...wrap(text, w - indent.length).map((t) => [[indent, ''], [t, style]]));
  const head = (text, style = 'brand') => out.push([], [[text, style]]);
  const field = (name, value) => { head(name); para(value || 'not set', value ? '' : 'dim'); };
  const badge = (severity, text) => out.push([[` ${SHORT[severity]} `, `${severity}Bar`], [` ${text}`, 'purple']]);

  if (ref.type === 'threat') {
    // The threat is its statement; the short title only names it in the list.
    para(item.description, 'bold');
    out.push([]);
    badge(item.severity, `${item.stride} · ${item.id}${item.id.startsWith('M-') ? ' · by model' : item.id.startsWith('D-') ? ' · from data flow' : ''}`);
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
  } else if (POINTS[ref.type]) {
    para(item.name, 'bold');
    para(`${item.file}:${item.line}`, 'blue');
    out.push([], [[clean(item.code), 'amber']]);
    field(ref.type === 'entry' ? 'DATA COMING IN' : 'DATA GOING OUT', item.data);
    const near = related(data, ref).threat.length;
    head('THREATS IN THIS FILE');
    para(near ? `${near}, listed on the right.` : 'None recorded.', 'dim');
  } else if (ref.type === 'dfd') {
    // Clicking a box in the picture chooses it in the list.
    const ids = items(data, TYPES.indexOf('dfd'));
    const target = (element) => ({ item: ids.indexOf(element.id) });
    out.push(...(item.kind === 'all' ? wholeDiagram(data.dfd, w, target) : aroundElement(data.dfd, item, w, target)));
    if (item.files.length) field('FILES', item.files.join(', '));
  } else if (ref.type === 'actor') {
    para(item.name, 'bold');
    para(item.id, 'dim');
    field('GOAL', item.goal);
    field('ACCESS', item.access);
    field('SKILL', item.skill);
  } else if (ref.type === 'asset') {
    para(item.name, 'bold');
    para(item.id, 'dim');
    field('SENSITIVITY', item.sensitivity);
    field('WHERE IT LIVES', item.location);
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
  const ids = items(data, m.section);
  const ref = selected(data, m);

  const counts = SECTIONS.map((_, i) => items(data, i).length);
  const names = [SECTIONS, ['THREATS', 'ENTRY', 'EXIT', 'ACTORS', 'ASSETS', 'DFD', 'FIXES'], ['THR', 'IN', 'OUT', 'ACT', 'AST', 'DFD', 'FIX']];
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

  const perItem = compact ? 2 : 3;
  const choice = Math.max(0, Math.min(m.pos[m.section], ids.length - 1));
  m.tops ??= {};
  const top = (m.tops[m.section] = inView(m.tops[m.section], choice, choice + 1, Math.max(1, Math.floor((height + perItem - 2) / perItem)), ids.length)); // the last one needs no gap under it
  // Only the items that fit: working out a row searches the threats and findings.
  const left = ids.slice(top, top + Math.ceil(height / perItem) + 1).flatMap((id, n) => {
    const i = top + n;
    const on = i === Math.min(m.pos[m.section], ids.length - 1);
    const [tag, color, title, sub] = rowOf(data, { type: TYPES[m.section], id });
    const target = { item: i };
    const mark = [on ? '▌' : ' ', 'teal', target];
    // Threats are numbered as listed, worst first.
    const number = m.section === THREAT_SECTION ? `${String(i + 1).padStart(String(ids.length).length)}. ` : '';
    const room = widths[0] - 4 - number.length - (tag ? width(tag) + 1 : 0);
    // Paths keep their end; other names keep their start.
    const name = width(title) <= room ? title : `${[...title].slice(0, room - 1).join('')}…`;
    return [[mark, [number, on ? 'bold' : 'dim', target], [tag ? `${tag} ` : '', color, target], [name, on ? 'bold' : '', target]], [mark, [`${' '.repeat(number.length || 2)}${sub}`, 'dim', target]], ...(compact ? [] : [[]])];
  });
  if (!ids.length) left.push([['Nothing here yet.', 'dim']]);

  const w = widths[1] - 2;
  const status = [];
  if (m.busy) status.push([[`${SPIN[tick % SPIN.length]} reviewing… Esc stops`, 'amber']], []);
  if (m.note) status.push(...wrap(m.note, w).map((t) => [[t, 'green']]), []);
  const view = !m.form && ref ? detail(data, ref, w) : null;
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
    if (link.heading !== list[i - 1]?.heading) right.push([[link.heading, 'brand']]);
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

  // The line that stands for the whole diagram is not counted.
  const skip = m.section === TYPES.indexOf('dfd') ? 1 : 0;
  const position = ids.length > skip ? Math.min(m.pos[m.section], ids.length - 1) + 1 - skip : 0;
  const heads = [`${SECTIONS[m.section]}${position ? `  ${position} of ${ids.length - skip}` : ''}`, m.form ? 'EDIT' : ref?.type === 'dfd' ? 'DIAGRAM' : `DETAIL${ref && ['threat', 'actor', 'asset'].includes(ref.type) ? `  ${ref.id}` : ''}`, 'LINKED'];
  return { bar, under, path: fit(path, fullWidth), titles: heads, blocks: [left, middle, right.slice(Math.max(0, chosen - height + 2))] };
}
