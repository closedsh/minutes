// The SECURE CODE REVIEW tab: findings, then files and code, then details. No terminal access here.
import { redact } from '../shared/redact.js';
import { hashOf } from '../shared/hash.js';
import { wrap, inView, clean, size, spread, width } from './text.js';
import { SPIN, severe, short, bySeverity, stage, waits, noteLook, linesOf, step, stepIn, remember, passes, tail, buttons, counted, whole, part, numbered } from './parts.js';
import { highlight } from './highlight.js';
import { markdown, isMarkdown } from './markdown.js';
import { CALL } from '../scan/alerts.js';

// `column` is the focus: 0 findings, 1 files, 2 code, 3 details. `open` shows one finding on the whole
// screen: `page` is its tab, and `view` its scroll, null until it has been moved. `find` is the filter, and `stay` a
// finding you have just decided on, which stays in the list until you move on.
export const newCodeReview = () => ({ file: null, pick: 0, column: 0, scroll: 0, detail: 0, busy: null, note: '', open: false, page: 0, view: null, find: '', stay: null });
export const PAGES = ['CODE', 'DETAILS', 'DATA FLOW', 'FIX', 'VALIDATION'];
export const openFinding = (code, open = true) => ({ ...code, open, page: 0, view: null });
export const visualColumn = (focus) => [0, 1, 1, 2][focus];
export const focusFor = (column) => [0, 1, 3][column];

const PARTS = ['files', 'findings', 'codeResults', 'threats'];
// Findings from reviewing each file, plus those the threat review found in it, by file and from the top down.
// `source` is the saved object, so a decision is written back where it came from.
const byFile = remember(PARTS, (data) => {
  const out = new Map();
  const add = (f) => (out.has(f.file) ? out.get(f.file).push(f) : out.set(f.file, [f]));
  for (const [file, result] of Object.entries(data.codeResults ?? {})) for (const f of result.findings) add({ ...f, file, source: f });
  const known = new Set((data.threats ?? []).map((t) => t.id));
  for (const f of data.findings ?? []) add({ ...f, source: f, threat: f.threatId, tag: known.has(f.threatId) ? f.threatId : f.by === 'codeql' ? 'CodeQL' : '' });
  for (const list of out.values()) list.sort((a, b) => a.startLine - b.startLine);
  return out;
});
const findingsOf = (data, file) => byFile(data).get(file) ?? [];

// Every finding, worst first, with where it sits: its file, its place in there, and its number in this list.
export const codeFindings = remember(PARTS, (data) => (data.files ?? [])
  .flatMap((name, file) => findingsOf(data, name).map((f, pick) => ({ ...f, at: { file, pick } })))
  // Likely false positives go to the end.
  .sort((a, b) => (a.verdict === 'rejected') - (b.verdict === 'rejected') || bySeverity(a, b))
  .map((f, n) => ({ ...f, at: { ...f.at, n } })));
const numberOf = (data, code) => codeFindings(data).findIndex((f) => f.at.file === code.file && f.at.pick === code.pick);

// What the AI thinks of a finding, in the words of whoever found it.
const said = (f) => (f.by === 'codeql' ? CALL[f.verdict] : f.verdict) ?? '';
const isA = (f) => [severe(f.severity), stage(f)[0], f.verdict, said(f), f.by, f.tag?.toLowerCase()];
// What the filter leaves of the findings, and of the files: those that hold one of them, or whose path matches.
const shownFindings = remember(PARTS, (data, find, stay) => (find ? codeFindings(data).filter((f) => f.at.n === stay || passes(find, `${f.severity} ${f.title} ${f.file}:${f.startLine} ${f.tag ?? ''}`, isA(f))) : codeFindings(data)));
const shownFiles = remember(PARTS, (data, find, stay) => {
  const holding = new Set(find ? shownFindings(data, find, stay).map((f) => f.at.file) : []);
  return (data.files ?? []).flatMap((name, i) => (!find || holding.has(i) || passes(find, name) ? [i] : []));
});

// What "@" can tag in Chat, numbered as the findings are listed here.
export const taggable = (data) => codeFindings(data).map(({ source, at, code, path, tag, threat, ...facts }, i) => ({ id: `F${i + 1}`, facts }));

const current = (data, code) => data.files?.[code.file];
export const codeFinding = (data, code) => findingsOf(data, current(data, code))[code.pick] ?? null;

// Has the file moved on since the threat review copied this code?
const changed = (f, lines) => !!f.code && f.code.lines.some((l, i) => redact(lines[f.code.start - 1 + i] ?? '') !== redact(l));

// Scrolls so the chosen finding is near the top of the code.
const jump = (data, code) => ({ ...code, detail: 0, scroll: Math.max(0, (codeFinding(data, code)?.startLine ?? 1) - 4) });

// Start on the worst finding, not on whichever file sorts first.
function resolve(data, code) {
  if (code.file !== null) return code;
  const { file, pick } = codeFindings(data)[0]?.at ?? { file: 0, pick: 0 };
  return jump(data, { ...code, file, pick });
}

// The filter. What you are on stays chosen if it is still in the list.
export function findCode(data, before, find) {
  const code = { ...resolve(data, before), find, stay: null };
  const list = shownFindings(data, find, null);
  const n = numberOf(data, code);
  return !find || !list.length || list.some((f) => f.at.n === n) ? code : selectFinding(data, code, list[0].at.n);
}

export const selectFile = (data, code, n) => {
  const file = Math.max(0, Math.min((data.files?.length ?? 0) - 1, n));
  return file === code.file ? code : jump(data, { ...code, file, pick: 0, note: '', stay: null });
};

export const selectFinding = (data, code, n) => {
  const list = codeFindings(data);
  const found = list[Math.max(0, Math.min(list.length - 1, n))];
  return found ? jump(data, { ...code, file: found.at.file, pick: found.at.pick, column: 0, note: '', stay: null }) : code;
};

// Opens a file, on one of its findings if a title is given, and the line if the title is not enough.
export function openFile(data, code, file, title, line) {
  const at = (data.files ?? []).indexOf(file);
  if (at < 0) return { ...resolve(data, code), column: 0, note: `${file} is no longer in the repository.` };
  const pick = Math.max(0, findingsOf(data, file).findIndex((f) => f.title === title && (!line || f.startLine === line)));
  return jump(data, { ...code, file: at, pick, column: 2, note: '', open: false });
}

// Returns the new { data, code }.
export function codeKey(data, before, key) {
  const code = resolve(data, before);
  const delta = step(key);
  const same = (next) => ({ data, code: next });
  const nextFinding = (by) => selectFinding(data, code, stepIn(shownFindings(data, code.find, code.stay).map((f) => f.at.n), numberOf(data, code), by));
  if (code.open) {
    const turn = key === ']' || key === 'tab' || key === 'right' ? 1 : key === '[' || key === 'left' ? -1 : 0;
    if (turn) return same({ ...code, page: (code.page + turn + PAGES.length) % PAGES.length, view: null });
    if (key === 'escape' || key === 'backspace') return same({ ...code, open: false });
    const by = delta || (key === 'pageup' ? -10 : key === 'pagedown' || key === 'space' ? 10 : 0);
    if (by) return same({ ...code, view: Math.max(0, (code.view ?? 0) + by) });
    if (key === 'n' || key === 'p') return same({ ...nextFinding(key === 'n' ? 1 : -1), view: null });
  } else if (key === 'return' && codeFinding(data, code)) return same(openFinding(code));
  if (key === 'tab' || key === 'right') return same({ ...code, column: (code.column + 1) % 4 });
  if (key === 'left') return same({ ...code, column: (code.column + 3) % 4 });
  if (key === 'pageup' || key === 'pagedown') return same({ ...code, scroll: Math.max(0, code.scroll + (key === 'pageup' ? -10 : 10)) });
  // From a file without findings, the first press goes to the worst one.
  if (delta && code.column === 0) return same(nextFinding(delta));
  if (delta && code.column === 1) return same(selectFile(data, code, stepIn(shownFiles(data, code.find, code.stay), code.file, delta)));
  if (delta && code.column === 2) return same({ ...code, scroll: Math.max(0, code.scroll + delta) });
  if (delta) return same({ ...code, detail: Math.max(0, code.detail + delta) });
  const finding = codeFinding(data, code);
  if (!['a', 'f', 'u'].includes(key) || !finding) return same(code);
  const decision = { a: 'accepted', f: 'false_positive', u: null }[key];
  const set = (list) => list.map((x) => (x === finding.source ? { ...x, decision } : x));
  const next = { ...code, stay: numberOf(data, code) };
  if (finding.threat) return { data: { ...data, findings: set(data.findings) }, code: next };
  const file = current(data, code);
  const result = data.codeResults[file];
  return { data: { ...data, codeResults: { ...data.codeResults, [file]: { ...result, findings: set(result.findings) } } }, code: next };
}

// How far a file is: a sign, its look, and the words for it.
function fileState(data, code, name, tick) {
  const mine = findingsOf(data, name);
  const open = mine.filter(waits).sort(bySeverity);
  if (code.busy === name) return [SPIN[tick % SPIN.length], 'amber', 'reviewing'];
  if (open.length) return [String(Math.min(open.length, 9)), severe(open[0].severity), `${open.length} open`];
  if (mine.length) return ['✓', 'green', 'all decided'];
  return data.codeResults?.[name] ? ['✓', 'green', 'no findings'] : ['·', 'dim', 'not reviewed'];
}

// The three columns: findings, files and code, details. `scan` says whether one is running, and `local` whether
// this is a real project, where "r" scans all of it.
export function codeColumns(data, code, widths, height, tick, { compact = false, scan = {}, local = false } = {}) {
  Object.assign(code, resolve(data, code));
  const files = data.files ?? [];
  const file = current(data, code);
  const reviewed = files.filter((name) => data.codeResults?.[name]).length;
  const titles = [{ name: 'FINDINGS' }, { name: 'FILES', more: files.length ? `${reviewed} of ${files.length} reviewed` : '' }, { name: 'DETAILS' }];
  if (!file) return { titles, blocks: [[[['No findings.', 'dim']]], [[['No files to review.', 'dim']]], []] };
  const again = local ? 'Press r to scan again.' : 'Press r to review it again.';

  let lines = [];
  let problem = '';
  try {
    lines = data.readFile(file);
    if (!Array.isArray(lines)) throw new Error('no code to show');
  } catch (err) {
    lines = [];
    problem = err.message;
  }
  const result = data.codeResults?.[file];
  const findings = findingsOf(data, file);
  const staleFile = result && !problem && result.hash !== hashOf(lines);
  const stale = (f) => !problem && (f.threat ? changed(f, lines) : staleFile);

  // Column 1: the findings.
  const all = codeFindings(data);
  const list = shownFindings(data, code.find, code.stay);
  const at = list.findIndex((f) => f.at.file === code.file && f.at.pick === code.pick);
  const rows0 = numbered({ count: list.length, at, top: code.findTop, w: widths[0], rows: height, compact, row: (i, room) => {
    const f = list[i];
    const [word, sign, look] = stage(f);
    const verdict = word === 'open' && said(f) ? ` · ${said(f)}` : '';
    // The verdict is shown whole, so a long place gives way to it.
    return { target: { finding: f.at.n }, tag: [short(f.severity), severe(f.severity)], title: `${f.tag ? `[${f.tag}] ` : ''}${f.title}`, look: word === 'open' ? '' : 'dim', mark: [sign, look],
      sub: [[tail(`${f.file.split('/').at(-1)}:${f.startLine}`, room - width(verdict)), 'dim'], [verdict, { confirmed: 'green', rejected: 'dim' }[f.verdict] ?? 'amber']] };
  } });
  code.findTop = rows0.top;
  const scanned = Object.keys(data.codeResults ?? {}).length;
  const left = rows0.lines;
  const say = (text, look = 'dim') => left.push(...wrap(text, widths[0] - 2).map((t) => [[t, look]]));
  if (!all.length) {
    say(scanned && !scan.on ? '✓ No findings so far.' : 'No findings yet.', scanned && !scan.on ? 'green' : '');
    say(scan.on ? 'The scan is running. What it finds shows up here.' : scanned ? 'That does not mean the code is safe.' : 'A scan reads the code and lists what could be wrong with it.');
    left.push([], scan.on ? [[`${SPIN[tick % SPIN.length]} scanning now`, 'amber']] : [[` r  ${scanned ? 'Scan again' : 'Scan this project'} `, 'bar', { scan: true }]]);
  } else if (!list.length) say('Nothing matches the filter.');
  if (at >= 0) titles[0].more = `${at + 1} of ${list.length}`;
  Object.assign(left, { found: [list.length, all.length] });

  // Column 2: the files, then the chosen file's code.
  const some = shownFiles(data, code.find, code.stay);
  const rows = Math.min(some.length, Math.max(3, Math.floor(height * 0.25)));
  const place = some.indexOf(code.file);
  const top = (code.fileTop = place < 0 ? Math.max(0, Math.min(code.fileTop ?? 0, some.length - rows)) : inView(code.fileTop, place, place + 1, rows, some.length));
  const wide = widths[1] >= 44; // room for the words beside the sign
  const names = some.slice(top, top + rows).map((i) => {
    const on = i === code.file;
    const [sign, look, words] = fileState(data, code, files[i], tick);
    const right = wide ? `  ${words}` : '';
    return spread([[on ? '▌' : ' ', 'teal'], [sign, look], [` ${tail(files[i], widths[1] - 5 - width(right))}`, on ? 'bold' : '']], [[right, look === 'dim' ? 'dim' : look]], widths[1] - 2).map(([t, style]) => [t, style, { file: i }]);
  });
  const room = Math.max(1, height - names.length - 1);
  // Clamped here because only the layout knows how long a column is.
  // A markdown file is shown formatted. One with findings is shown as source, so their lines can be seen.
  const formatted = !problem && isMarkdown(file) && !findings.length ? markdown(lines.join('\n'), widths[1] - 2) : null;
  const long = (formatted ?? lines).length;
  code.scroll = Math.min(code.scroll, Math.max(0, long - room));
  const source = problem ? [[[problem, 'critical']]] : formatted ? formatted.slice(code.scroll, code.scroll + room) : lines.slice(code.scroll, code.scroll + room).map((l, n) => {
    const number = code.scroll + n + 1;
    const hot = findings.some((f) => number >= f.startLine && number <= f.endLine && !stale(f));
    return [[hot ? '▶' : ' ', hot ? 'hotmark' : ''], [`${String(number).padStart(4)} │ `, hot ? 'hotmark' : 'dim'], ...highlight(l.replace(/\t/g, '  '), file, hot)];
  });
  // Two parts of this column scroll. The frame above it counts the files out of sight there, and the frame below it
  // the lines of code. The line between the two says what is out of sight on either side of it.
  const line = code.column === 2 ? 'tealBold' : 'frame';
  const mark = (arrow, n, word, turn, focus) => (n > 0 ? [[[` ${arrow} ${counted(n, word)} `, 'teal', { turn, at: 1, focus }], ['─', line]]] : []);
  const marks = whole([...mark('↓', some.length - top - names.length, 'file', 1, 1), ...mark('↑', code.scroll, 'line', -1, 2)], widths[1] - 18);
  const rule = `── ${tail(file, widths[1] - 7 - size(marks))} `;
  const between = [[rule + '─'.repeat(Math.max(0, widths[1] - 2 - width(rule) - size(marks))), line], ...marks];
  const middle = Object.assign([...names, between, ...source], { above: top, below: Math.max(0, long - code.scroll - room) });

  // Column 3: everything about the chosen finding.
  const w = widths[2] - 2;
  const right = [];
  const para = (text, style = '') => right.push(...wrap(text, w).map((t) => [[t, style]]));
  const head = (text, style = 'brand') => right.push([], [[text, style]]);
  if (code.busy) para(`${SPIN[tick % SPIN.length]} reviewing ${code.busy}… Esc stops`, 'amber');
  if (code.note) para(code.note, noteLook(code.note));
  if (findings.some(stale) || staleFile) para(`The file changed since this review. ${again}`, 'amber');
  const f = findings[code.pick];
  if (f) {
    const [word, sign, look] = stage(f);
    para(f.title, 'bold');
    right.push([[` ${severe(f.severity).toUpperCase()} `, `${severe(f.severity)}Bar`], [`  ${sign} ${word}`, look]]);
    para(`${file} ${linesOf(f)}`, 'blue');
    para(f.by === 'codeql' ? (f.query?.startsWith('ai/') ? 'CodeQL · query written by AI' : 'CodeQL') : f.by === 'hunt' ? `/code @${f.tag}` : f.threat ? `threat ${f.threat}${f.by === 'model' ? ' · by model' : f.by === 'chat' ? ' · added from chat' : ''}` : 'file review', 'purple');
    para('from reading code, not tested', 'dim');
    right.push([], buttons(f.decision ? [['u', 'undo this decision']] : [['a', 'real'], ['f', 'false alarm'], ['Enter', 'open']], w));
    head('WHY IT MATTERS');
    para(f.why);
    if (f.reach) {
      head('KNOWLEDGE GRAPH', 'teal');
      para(f.reach);
    }
    if (f.flow?.length) {
      head('DATA FLOW');
      f.flow.forEach((step, i) => para(`${i ? '↓ ' : '● '}${step}`, i === f.flow.length - 1 ? 'critical' : 'amber'));
    }
    if (f.verdict || f.also) {
      head('VALIDATION', f.verdict === 'confirmed' ? 'greenBold' : 'high');
      if (f.taint) {
        para(`${{ confirmed: 'TRUE POSITIVE', rejected: 'FALSE POSITIVE', unproven: 'NEEDS REVIEW' }[f.verdict]}, by the AI (it may be wrong).${f.verdict === 'rejected' ? ' Press f to dismiss it.' : ''}`);
        para(`Source: ${f.taint.source} (${f.taint.control})`);
        para(`Check on the path: ${f.taint.sanitizer || 'none'}`);
        if (f.taint.proof) para(`Safe because of: ${f.taint.proof}`);
      } else if (f.verdict) para(f.verdict === 'confirmed' ? 'Confirmed by the AI (it may be wrong).' : 'Unproven: check this one yourself.');
      if (f.also) para(`Found independently by ${f.also} too.`, 'green');
    }
    if (f.note) {
      head(f.by === 'codeql' ? 'CODEQL AND THE MODEL' : 'REASON', 'purple');
      para(f.note);
    }
    head('EVIDENCE', 'high');
    para(f.evidence);
    head('SUGGESTED FIX', 'greenBold');
    para(f.fix, 'green');
    for (const [sign, text, color] of [['-', f.remediation?.before, 'critical'], ['+', f.remediation?.after, 'green']]) {
      if (text) for (const line of text.split('\n')) para(`${sign} ${line}`, color);
    }
    if (!result) right.push([], ...wrap(`From the threat model. Press r to ${local ? 'scan again' : 'review the whole file'}.`, w).map((t) => [[t, 'dim']]));
  } else if (result) {
    right.push([['✓ no findings', 'green']]);
    para(result.summary, 'dim');
  } else if (!code.busy) para(`Not reviewed yet. ${scan.on ? 'The scan may still come to it.' : `Press r to ${!local ? 'review this file' : scanned ? 'scan again' : 'scan this project'}.`}`, 'dim');
  code.detail = Math.min(code.detail, Math.max(0, right.length - height));
  return { titles, blocks: [left, middle, part(right, code.detail, height)] };
}

// The tabs of the open finding, and which one is underlined.
export function pageBar(code) {
  const spans = [[' ', ''], ['‹ back', 'teal', { back: true }], ['    ', '']];
  let at = width(spans.map(([t]) => t).join(''));
  let under = [0, 0];
  PAGES.forEach((name, i) => {
    const on = i === code.page;
    const label = `${on ? '▸' : ' '}${name} `;
    if (on) under = [at, at + width(label)];
    spans.push([label, on ? 'tealBold' : 'dim', { page: i }], ['   ', '']);
    at += width(label) + 3;
  });
  return { bar: spans, under };
}

// Source lines, the long ones wrapped so that nothing is cut off.
function source(lines, file, from, to, hot, w) {
  const room = Math.max(10, w - 9);
  const out = [];
  for (let n = from; n <= Math.min(to, lines.length); n++) {
    const text = [...clean(redact(lines[n - 1]).replace(/\t/g, '  '))];
    const on = hot(n);
    for (let i = 0; i === 0 || i < text.length; i += room) {
      out.push([[i ? ' ' : on ? '▶' : ' ', on ? 'hotmark' : ''], [`${i ? '    ' : String(n).padStart(4)} │ `, on ? 'hotmark' : 'dim'], ...highlight(text.slice(i, i + room).join(''), file, on)]);
    }
  }
  return out;
}

// One finding on the whole screen: what it is at the top, then the chosen tab.
export function findingLines(data, code, w, height) {
  Object.assign(code, resolve(data, code));
  const file = current(data, code);
  const f = file && codeFinding(data, code);
  if (!f) return [[['No finding is chosen. Press Esc.', 'dim']]];
  const read = (name) => {
    try { return data.readFile(name); } catch { return null; }
  };
  const lines = read(file);
  const list = shownFindings(data, code.find, code.stay);
  const at = list.findIndex((x) => x.at.file === code.file && x.at.pick === code.pick);
  const [word, sign, look] = stage(f);
  const place = [[tail(`${file}:${f.startLine}`, Math.max(12, w - 40)), 'blue'], ['  ·  ', 'dim'], [`${sign} ${word}`, look], [`  ·  finding ${at + 1} of ${list.length}`, 'dim']];
  const choices = buttons(f.decision ? [['u', 'undo this decision']] : [['a', 'real'], ['f', 'false alarm']], w - size(place) - 2);
  const top = [
    [[` ${severe(f.severity).toUpperCase()} `, `${severe(f.severity)}Bar`], ['  ', ''], [f.title, 'bold']],
    spread(place, choices, w),
    [],
  ];

  const body = [];
  const para = (text, color = '') => body.push(...wrap(text, w).map((t) => [[t, color]]));
  const head = (text, color = 'brand') => body.push(...(body.length ? [[]] : []), [[text, color]]);
  const change = () => {
    for (const [sign, text, color] of [['-', f.remediation?.before, 'critical'], ['+', f.remediation?.after, 'green']]) {
      if (text) for (const line of text.split('\n')) para(`${sign} ${line}`, color);
    }
  };
  // Where the CODE tab starts: a few lines above the finding.
  let start = 0;
  const page = PAGES[code.page];
  if (page === 'CODE') {
    if (lines) {
      body.push(...source(lines, file, 1, lines.length, (n) => n >= f.startLine && n <= f.endLine, w));
      const first = body.findIndex((row) => row[1][0].trim() === `${f.startLine} │`);
      start = Math.max(0, first - 5);
    } else para('The file cannot be read now.', 'critical');
  } else if (page === 'DETAILS') {
    head('WHY IT MATTERS');
    para(f.why);
    head('EVIDENCE', 'high');
    para(f.evidence);
    if (f.reach) { head('KNOWLEDGE GRAPH', 'teal'); para(f.reach); }
    if (f.note) { head(f.by === 'codeql' ? 'CODEQL AND THE MODEL' : 'REASON', 'purple'); para(f.note); }
  } else if (page === 'DATA FLOW') {
    if (f.flow?.length) {
      head('PATH OF THE DATA');
      f.flow.forEach((step, i) => para(`${i ? '↓ ' : '● '}${step}`, i === f.flow.length - 1 ? 'critical' : 'amber'));
    }
    (f.path ?? []).forEach((step, i) => {
      const name = i === 0 ? 'SOURCE' : i === f.path.length - 1 ? 'SINK' : `STEP ${i}`;
      head(`${name}  ${step.file}:${step.line}`, name === 'SINK' ? 'critical' : 'teal');
      const code_ = read(step.file);
      if (code_) body.push(...source(code_, step.file, Math.max(1, step.line - 2), step.line + 2, (n) => n === step.line, w));
    });
    if (!body.length) para('No data flow was recorded for this finding.', 'dim');
  } else if (page === 'FIX') {
    head('SUGGESTED FIX', 'greenBold');
    para(f.fix || 'No fix written.', f.fix ? 'green' : 'dim');
    if (f.remediation?.before || f.remediation?.after) { head('CHANGE'); change(); }
    if (f.remediation?.test) { head('HOW TO CHECK IT'); para(f.remediation.test); }
  } else {
    head('VALIDATION', f.verdict === 'confirmed' ? 'greenBold' : 'high');
    if (f.taint) {
      para(`${{ confirmed: 'TRUE POSITIVE', rejected: 'FALSE POSITIVE', unproven: 'NEEDS REVIEW' }[f.verdict]}, by the AI (it may be wrong).`);
      para(`Source: ${f.taint.source} (${f.taint.control})`);
      para(`Check on the path: ${f.taint.sanitizer || 'none'}`);
      if (f.taint.proof) para(`Safe because of: ${f.taint.proof}`);
    } else para(f.verdict === 'confirmed' ? 'Confirmed by the AI (it may be wrong).' : f.verdict ? 'Unproven: check this one yourself.' : 'Not validated. It comes from reading code, not from a test.');
    if (f.also) para(`Found independently by ${f.also} too.`, 'green');
  }

  const rows = Math.max(1, height - top.length);
  code.view = Math.min(code.view ?? start, Math.max(0, body.length - rows));
  const shown = part(body, code.view, rows);
  return Object.assign([...top, ...shown], { above: shown.above, below: shown.below });
}

export const demoCode = {
  files: ['api/invoices.py', 'api/orders.py', 'webhooks/verify.py'],
  contents: {
    'api/invoices.py': ['@router.get("/invoices/{invoice_id}")', 'def get_invoice(invoice_id: int, user=Depends(current_user)):', '    inv = db.get(Invoice, invoice_id)', '    return inv'],
    'api/orders.py': ['@router.get("/orders/search")', 'def search(q: str, user=Depends(current_user)):', '    sql = f"SELECT * FROM orders WHERE note LIKE \'%{q}%\'"', '    return db.execute(text(sql)).all()'],
    'webhooks/verify.py': ['def verify(body: bytes, header: str):', '    mac = hmac.new(SECRET, body, sha256).hexdigest()', '    return mac == header'],
  },
  graphSources: {
    'app.py': ['from api import invoices, orders', 'from webhooks import verify'],
    'api/invoices.py': ['from db import session', 'from fastapi import APIRouter'],
    'api/orders.py': ['from db import session', 'from sqlalchemy import text'],
    'webhooks/verify.py': ['import hmac', 'from db import session'],
    'db/session.py': ['from db import models'],
    'db/models.py': ['from db import session'],
  },
  results: {
    'api/orders.py': [{ title: 'Search text is formatted into SQL', severity: 'high', startLine: 3, endLine: 3, why: 'User text becomes part of the SQL statement.', flow: [], evidence: 'Line 3 builds SQL with an f-string.', fix: 'Use bound parameters.', decision: null }],
  },
};
