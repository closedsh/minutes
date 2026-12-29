// The THREAT MODEL tab: six linked sections over one set of data. No terminal access here.
import { fit, wrap, clean, width } from './text.js';
import { STRIDE } from './schema.js';

export const SECTIONS = ['THREATS', 'ENTRY POINTS', 'EXIT POINTS', 'ACTORS', 'ASSETS', 'REMEDIATIONS'];
const TYPES = ['threat', 'entry', 'exit', 'actor', 'asset', 'fix'];
const [THREAT_SECTION, FIX_SECTION] = [0, 5];
const POINTS = { entry: 'entries', exit: 'exits' };
const UNMAPPED = '_unmapped';
const SEVERITIES = ['critical', 'high', 'medium', 'low'];
const TEST = { confirmed: ['✗ confirmed by test', 'critical'], blocked: ['✓ blocked in test', 'green'], unproven: ['? not proven', 'amber'], untested: ['not tested yet', 'dim'] };
const SHORT = { critical: 'CRIT', high: 'HIGH', medium: 'MED', low: 'LOW' };
const FIX = { todo: ['to do', 'amber'], doing: ['doing', 'blue'], done: ['done', 'green'], accepted: ['risk kept', 'dim'] };
const SPIN = '⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏';

export const newModel = () => ({ section: 0, pos: [0, 0, 0, 0, 0, 0], column: 0, finding: 0, link: 0, scroll: 0, history: [], note: '', busy: null, form: null });

const bySeverity = (a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity);

// Threat review findings belong to their threat. A file review finding is matched by file:
// it goes under every threat that names that file or already has a finding in it.
function everyFinding(data) {
  const own = data.findings.map((f) => ({ ...f, source: f, threats: [f.threatId] }));
  const fromFiles = Object.entries(data.codeResults ?? {}).flatMap(([file, result]) => {
    const threats = data.threats.filter((t) => t.files.includes(file) || data.findings.some((f) => f.threatId === t.id && f.file === file)).map((t) => t.id);
    return result.findings.map((f) => ({ ...f, file, source: f, threats, fromReview: true }));
  });
  return [...own, ...fromFiles].sort(bySeverity);
}

// Findings have no id of their own, and their order changes on re-review.
const idOf = (f) => `${f.fromReview ? 'file' : f.threatId}|${f.file}|${f.title}`;
const live = (data) => everyFinding(data).filter((f) => f.decision !== 'false_positive');
const fixStatus = (f) => f.fixStatus ?? 'todo';
export const patchOf = (f) => f.remediation ?? { title: f.fix, before: '', after: '', effort: '', test: '' };

// Stands in for a threat, so a finding that matches none is still visible.
function unmapped(data) {
  const loose = everyFinding(data).filter((f) => !f.threats.length);
  return loose.length ? { id: UNMAPPED, title: 'Findings with no threat', severity: loose[0].severity, stride: 'not in the threat model', files: [], description: 'File review found these in files no threat mentions. Press n to add a threat that names the file.' } : null;
}

const findingsIn = (data, id) => everyFinding(data).filter((f) => (id === UNMAPPED ? !f.threats.length : f.threats.includes(id)));

// The ids listed in a section, in display order.
export function items(data, section) {
  if (section === THREAT_SECTION) return [...[...data.threats].sort(bySeverity).map((t) => t.id), ...(unmapped(data) ? [UNMAPPED] : [])];
  const type = TYPES[section];
  if (POINTS[type]) return (data[POINTS[type]] ?? []).map((p) => p.id);
  if (type === 'actor') return (data.actors ?? []).map((a) => a.id);
  if (type === 'asset') return (data.assets ?? []).map((a) => a.id);
  const order = Object.keys(FIX);
  return live(data).sort((a, b) => order.indexOf(fixStatus(a)) - order.indexOf(fixStatus(b)) || bySeverity(a, b)).map(idOf);
}

export function selected(data, m) {
  const ids = items(data, m.section);
  const id = ids[Math.min(m.pos[m.section], ids.length - 1)];
  return id === undefined ? null : { type: TYPES[m.section], id };
}

const find = (data, { type, id }) => (type === 'threat' ? (id === UNMAPPED ? unmapped(data) : data.threats.find((t) => t.id === id))
  : POINTS[type] ? data[POINTS[type]]?.find((p) => p.id === id)
  : type === 'actor' ? data.actors?.find((a) => a.id === id)
  : type === 'asset' ? data.assets?.find((a) => a.id === id)
  : everyFinding(data).find((f) => idOf(f) === id));

// The finding that a key press acts on, and that Chat's /finding sends.
export function findingFor(data, m) {
  const ref = selected(data, m);
  if (!ref) return null;
  if (ref.type === 'fix') return find(data, ref) ?? null;
  if (ref.type === 'threat') return findingsIn(data, ref.id)[m.finding] ?? null;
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
    threat: ids('threat', isFinding && item && !item.threats.length ? [UNMAPPED] : threats.map((t) => t.id)),
    asset: ids('asset', threats.flatMap((t) => t.assets ?? [])),
    finding: ids('finding', findings.map(idOf)),
    fix: ids('fix', findings.filter((f) => f.decision !== 'false_positive').map(idOf)),
  };
}

function label(data, ref) {
  if (ref.type === 'code') return [ref.id, 'blue'];
  const item = find(data, ref);
  if (ref.type === 'threat') return [item.title, item.severity];
  if (ref.type === 'actor' || ref.type === 'asset' || POINTS[ref.type]) return [item.name, 'teal'];
  if (ref.type === 'finding') return [item.title, item.decision ? 'dim' : item.severity];
  return [patchOf(item).title, FIX[fixStatus(item)][1]];
}

// The links shown on the right: every other kind of thing connected to the selection.
export function links(data, m) {
  const ref = selected(data, m);
  if (!ref) return [];
  const all = related(data, ref);
  const groups = [['entry', 'ENTRY'], ['exit', 'EXIT'], ['actor', 'ACTOR'], ['threat', 'THREAT'], ['asset', 'ASSET'], ['code', 'CODE'], ['fix', 'REMEDIATION']];
  // Code lives on the SECURE CODE REVIEW tab, so those links lead out of this one.
  const finding = all.finding.map((r) => find(data, r));
  const named = ref.type === 'finding' || ref.type === 'fix' ? [] : all.threat.flatMap((r) => find(data, r).files);
  const own = POINTS[ref.type] ? [find(data, ref).file] : [];
  all.code = [...new Set([...own, ...finding.map((f) => f.file), ...named])]
    .map((id) => ({ type: 'code', id, title: finding.find((f) => f.file === id)?.title }));
  return groups.filter(([type]) => type !== ref.type).flatMap(([type, heading]) => all[type].map((r) => ({ ...r, heading })));
}

// Jumps to an item, remembering where you were. A finding opens inside its threat.
export function follow(data, m, ref) {
  let target = ref;
  let finding = 0;
  if (ref.type === 'finding') {
    const id = find(data, ref)?.threats[0] ?? UNMAPPED;
    target = { type: 'threat', id };
    finding = Math.max(0, findingsIn(data, id).map(idOf).indexOf(ref.id));
  }
  const section = TYPES.indexOf(target.type);
  const at = items(data, section).indexOf(target.id);
  if (at < 0) return m;
  const pos = [...m.pos];
  pos[section] = at;
  return { ...m, section, pos, column: 0, finding, link: 0, scroll: 0, note: '', history: [...m.history, { section: m.section, pos: m.pos, finding: m.finding }].slice(-50) };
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
  if (!FORMS[type] || (!isNew && (!ref || ref.id === UNMAPPED))) return { ...m, note: 'Only threats, actors and assets can be typed in.' };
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
  if (delta && m.column === 1) {
    // In a threat, up and down step through its findings; elsewhere they scroll.
    const count = ref?.type === 'threat' ? findingsIn(data, ref.id).length : 0;
    if (count > 1) return to({ ...m, finding: Math.max(0, Math.min(count - 1, m.finding + delta)), scroll: 0 });
    return to({ ...m, scroll: Math.max(0, m.scroll + delta) });
  }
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

function rowOf(data, ref, reviewed) {
  const item = find(data, ref);
  const all = related(data, ref);
  const open = all.finding.filter((r) => !find(data, r).decision).length;
  const count = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;
  if (ref.type === 'threat') return [SHORT[item.severity], item.severity, item.title, item.test ? TEST[item.test.status]?.[0] ?? item.test.status : all.finding.length ? `${count(all.finding.length, 'finding')} · ${open} open` : item.id in reviewed ? 'no findings' : 'not reviewed'];
  if (POINTS[ref.type]) return ['', '', item.name, `${item.file.split('/').at(-1)}:${item.line}`];
  if (ref.type === 'actor') return ['', '', item.name, count(all.threat.length, 'threat')];
  if (ref.type === 'asset') return ['', '', item.name, `${item.sensitivity} · ${count(all.threat.length, 'threat')}`];
  const [status, color] = FIX[fixStatus(item)];
  return [status, color, patchOf(item).title, `closes 1 · ${SHORT[item.severity]}${item.confirmed ? ' · confirmed' : item.reopened ? ' · came back' : ''}`];
}

// Returns the lines, and where the chosen finding starts.
function detail(data, ref, w, chosen) {
  const item = find(data, ref);
  const out = [];
  let at = 0;
  const para = (text, style = '', indent = '') => out.push(...wrap(text, w - indent.length).map((t) => [[indent, ''], [t, style]]));
  const head = (text, style = 'brand') => out.push([], [[text, style]]);
  const field = (name, value) => { head(name); para(value || 'not set', value ? '' : 'dim'); };
  const badge = (severity, text) => out.push([[` ${SHORT[severity]} `, `${severity}Bar`], [` ${text}`, 'purple']]);

  if (ref.type === 'threat') {
    para(item.title, 'bold');
    badge(item.severity, item.id === UNMAPPED ? item.stride : `${item.stride} · ${item.id}${item.id.startsWith('M-') ? ' · by model' : item.id.startsWith('D-') ? ' · from design' : ''}`);
    out.push([]);
    para(item.description);
    if (item.test) {
      const [label, color] = TEST[item.test.status] ?? TEST.untested;
      head('TEST');
      para(label, color);
      if (item.test.detail) para(item.test.detail, 'dim');
    }
    const found = findingsIn(data, ref.id);
    head(`FINDINGS (${found.length})`);
    if (!found.length) para(data.reviewed[item.id] ? `None. ${data.reviewed[item.id]}` : 'Not reviewed yet. Press r.', 'dim');
    found.forEach((f, i) => {
      const on = i === chosen;
      const target = { found: i };
      if (on) at = i ? out.length : 0;
      const status = f.decision === 'false_positive' ? ['✗ false positive', 'dim'] : f.decision ? ['✓ accepted', 'green'] : ['● open', 'amber'];
      wrap(`${SHORT[f.severity]}  ${f.title}`, w - 2).forEach((t, n) => out.push([[on ? '▌ ' : '  ', 'teal', target], [t, n ? 'bold' : f.severity, target]]));
      out.push([[on ? '▌ ' : '  ', 'teal', target], [`${f.file}:${f.startLine}`, 'blue', target], [`  ${status[0]}`, status[1]], [f.fromReview ? '  · file review' : '', 'dim']]);
      // Only the chosen finding is opened up, to keep the list readable.
      if (on) {
        para(f.why, '', '  ');
        para(`Evidence: ${f.evidence}`, 'dim', '  ');
        if (f.note) para(f.by === 'codeql' || f.by === 'test' ? f.note : `Why the model kept it (may be wrong): ${f.note}`, 'purple', '  ');
        para(`Fix: ${f.fix}`, 'green', '  ');
      }
      out.push([]);
    });
    if (item.id !== UNMAPPED) {
      out.push([['LIKELIHOOD ', 'dim'], [meter(item.likelihood), 'amber'], ['   IMPACT ', 'dim'], [meter(item.impact), 'critical']]);
      if (item.preconditions?.length) head('PRECONDITIONS');
      for (const p of item.preconditions ?? []) para(`· ${p}`);
    }
  } else if (POINTS[ref.type]) {
    para(item.name, 'bold');
    para(`${item.file}:${item.line}`, 'blue');
    out.push([], [[clean(item.code), 'amber']]);
    field(ref.type === 'entry' ? 'DATA COMING IN' : 'DATA GOING OUT', item.data);
    const near = related(data, ref).threat.length;
    head('THREATS IN THIS FILE');
    para(near ? `${near}, listed on the right.` : 'None recorded.', 'dim');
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
  return { out, at };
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
export function modelColumns(data, m, widths, height, fullWidth, tick) {
  const ids = items(data, m.section);
  const ref = selected(data, m);

  const counts = SECTIONS.map((_, i) => items(data, i).length);
  const names = [SECTIONS, ['THREATS', 'ENTRY', 'EXIT', 'ACTORS', 'ASSETS', 'FIXES'], ['THR', 'IN', 'OUT', 'ACT', 'AST', 'FIX']];
  // One cell per section, divided by lines. `seps` marks where the dividers fall.
  const make = (set) => set.map((name, i) => (i === m.section ? `▸ ${name} ${counts[i]} ` : `  ${name} ${counts[i]} `));
  // On a very narrow screen the counts go, so every section can still be clicked.
  const bare = names.at(-1).map((name, i) => `${i === m.section ? '▸' : ' '}${name}`);
  const fitting = names.find((set) => make(set).join('│').length < fullWidth);
  const tabs = fitting ? make(fitting) : bare;
  const seps = [];
  let at = 0;
  const bar = tabs.flatMap((text, i) => {
    const cell = [text, i === m.section ? 'bar' : 'bold', { section: i }];
    at += width(text);
    seps.push(at++);
    return [cell, ['│', 'frame']];
  });

  let path = [[' PATH  ', 'dim'], ['nothing selected', 'dim']];
  if (ref) {
    const all = related(data, ref);
    const chosen = ref.type === 'threat' || ref.type === 'fix' ? findingFor(data, m) : null;
    const step = (type) => (type === ref.type ? ref : type === 'finding' && chosen ? { type, id: idOf(chosen) } : type === 'fix' && chosen && chosen.decision !== 'false_positive' ? { type, id: idOf(chosen) } : all[type][0]);
    const steps = [...(POINTS[ref.type] ? [ref.type] : []), 'actor', 'threat', 'asset', 'finding', 'fix'].map(step).filter(Boolean);
    path = [[' PATH  ', 'dim'], ...steps.flatMap((r, i) => {
      const [text, style] = label(data, r);
      const short = width(text) > 26 ? `${[...text].slice(0, 25).join('')}…` : text;
      return [...(i ? [[' ▸ ', 'frame']] : []), [short, r.type === ref.type ? 'bold' : style, { link: r }]];
    })];
  }

  const perItem = 3;
  const top = Math.max(0, Math.min(m.pos[m.section] - Math.floor(height / perItem / 2), ids.length - Math.floor(height / perItem)));
  const left = ids.slice(top).flatMap((id, n) => {
    const i = top + n;
    const on = i === Math.min(m.pos[m.section], ids.length - 1);
    const [tag, color, title, sub] = rowOf(data, { type: TYPES[m.section], id }, data.reviewed);
    const target = { item: i };
    const mark = [on ? '▌' : ' ', 'teal', target];
    const room = widths[0] - 4 - (tag ? width(tag) + 1 : 0);
    // Paths keep their end; other names keep their start.
    const name = width(title) <= room ? title : `${[...title].slice(0, room - 1).join('')}…`;
    return [[mark, [tag ? `${tag} ` : '', color, target], [name, on ? 'bold' : '', target]], [mark, [`  ${sub}`, 'dim', target]], []];
  });
  if (!ids.length) left.push([['Nothing here yet.', 'dim']]);

  const w = widths[1] - 2;
  const status = [];
  if (m.busy) status.push([[`${SPIN[tick % SPIN.length]} reviewing… Esc stops`, 'amber']], []);
  if (m.note) status.push(...wrap(m.note, w).map((t) => [[t, 'green']]), []);
  const view = !m.form && ref ? detail(data, ref, w, m.finding) : null;
  const body = m.form ? formLines(m.form, data, w) : view ? view.out : [[['Nothing here. Press r to scan, or n to add one.', 'dim']]];
  const max = Math.max(0, body.length + status.length - height);
  // Follow the chosen finding; PgUp and PgDn move from there.
  const base = m.form ? Math.max(0, m.form.at + 6 - height) : Math.min(view?.at ?? 0, max);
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

  const heads = [SECTIONS[m.section], m.form ? 'EDIT' : `DETAIL${ref && ['threat', 'actor', 'asset'].includes(ref.type) ? `  ${ref.id}` : ''}`, 'LINKED'];
  return { bar, seps: seps.filter((x) => x < fullWidth), path: fit(path, fullWidth), titles: heads, blocks: [left, middle, right.slice(Math.max(0, chosen - height + 2))] };
}
