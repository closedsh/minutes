// The SECURE CODE REVIEW tab: findings, then files and code, then details. No terminal access here.
import { redact } from '../shared/redact.js';
import { hashOf } from '../shared/hash.js';
import { fit, wrap, inView, clean, width } from './text.js';
import { highlight } from './highlight.js';
import { markdown, isMarkdown } from './markdown.js';
import { CALL } from '../scan/alerts.js';

const STATUS = { accepted: ['✓ accepted', 'green'], false_positive: ['✗ false positive', 'dim'], open: ['● open', 'amber'] };
const SPIN = '⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏';

// `column` is the focus: 0 findings, 1 files, 2 code, 3 details. `open` shows one finding on the whole
// screen: `page` is its tab, and `view` its scroll, null until it has been moved.
export const newCodeReview = () => ({ file: null, pick: 0, column: 0, scroll: 0, detail: 0, busy: null, note: '', open: false, page: 0, view: null });
export const PAGES = ['CODE', 'DETAILS', 'DATA FLOW', 'FIX', 'VALIDATION'];
export const openFinding = (code, open = true) => ({ ...code, open, page: 0, view: null });
export const visualColumn = (focus) => [0, 1, 1, 2][focus];
export const focusFor = (column) => [0, 1, 3][column];

// Findings from reviewing the file, plus those the threat review found in it.
// `source` is the saved object, so a decision is written back where it came from.
const findingsOf = (data, file) => [
  ...(data.codeResults?.[file]?.findings ?? []).map((f) => ({ ...f, file, source: f })),
  ...(data.findings ?? []).filter((f) => f.file === file).map((f) => ({ ...f, source: f, threat: f.threatId, tag: (data.threats ?? []).some((t) => t.id === f.threatId) ? f.threatId : f.by === 'codeql' ? 'CodeQL' : '' })),
].sort((a, b) => a.startLine - b.startLine);

const SEVERITIES = ['critical', 'high', 'medium', 'low'];
// Every finding, worst first, with where it sits. Made once for each set of results: the data is
// never changed in place.
const made = new WeakMap();
function everyFinding(data) {
  const from = [data.findings, data.codeResults, data.threats];
  const last = data.files && made.get(data.files);
  if (last && last.from.every((x, i) => x === from[i])) return last.all;
  const all = (data.files ?? [])
    .flatMap((name, file) => findingsOf(data, name).map((f, pick) => ({ ...f, at: { file, pick } })))
    // Likely false positives go to the end.
    .sort((a, b) => (a.verdict === 'rejected') - (b.verdict === 'rejected') || SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity));
  if (data.files) made.set(data.files, { from, all });
  return all;
}

// What "@" can tag in Chat, numbered as the findings are listed here.
export const taggable = (data) => everyFinding(data).map(({ source, at, code, path, tag, threat, ...facts }, i) => ({ id: `F${i + 1}`, facts }));

const current = (data, code) => data.files?.[code.file];
export const codeFinding = (data, code) => findingsOf(data, current(data, code))[code.pick] ?? null;

// Has the file moved on since the threat review copied this code?
const changed = (f, lines) => !!f.code && f.code.lines.some((l, i) => redact(lines[f.code.start - 1 + i] ?? '') !== redact(l));

// Scrolls so the chosen finding is near the top of the code.
const jump = (data, code) => ({ ...code, detail: 0, scroll: Math.max(0, (codeFinding(data, code)?.startLine ?? 1) - 4) });

// Start on the worst finding, not on whichever file sorts first.
function resolve(data, code) {
  if (code.file !== null) return code;
  return jump(data, { ...code, ...(everyFinding(data)[0]?.at ?? { file: 0, pick: 0 }) });
}

export const selectFile = (data, code, n) => {
  const file = Math.max(0, Math.min((data.files?.length ?? 0) - 1, n));
  return file === code.file ? code : jump(data, { ...code, file, pick: 0, note: '' });
};

export const selectFinding = (data, code, n) => {
  const list = everyFinding(data);
  const found = list[Math.max(0, Math.min(list.length - 1, n))];
  return found ? jump(data, { ...code, ...found.at, column: 0, note: '' }) : code;
};

// Opens a file, on one of its findings if a title is given.
export function openFile(data, code, file, title) {
  const at = (data.files ?? []).indexOf(file);
  if (at < 0) return { ...resolve(data, code), column: 0, note: `${file} is no longer in the repository.` };
  const pick = Math.max(0, findingsOf(data, file).findIndex((f) => f.title === title));
  return jump(data, { ...code, file: at, pick, column: 2, note: '', open: false });
}

// Returns the new { data, code }.
export function codeKey(data, before, key) {
  const code = resolve(data, before);
  const delta = key === 'up' || key === 'k' ? -1 : key === 'down' || key === 'j' ? 1 : 0;
  const same = (next) => ({ data, code: next });
  if (code.open) {
    const turn = key === ']' || key === 'tab' || key === 'right' ? 1 : key === '[' || key === 'left' ? -1 : 0;
    if (turn) return same({ ...code, page: (code.page + turn + PAGES.length) % PAGES.length, view: null });
    if (key === 'escape' || key === 'backspace') return same({ ...code, open: false });
    const by = delta || (key === 'pageup' ? -10 : key === 'pagedown' || key === 'space' ? 10 : 0);
    if (by) return same({ ...code, view: Math.max(0, (code.view ?? 0) + by) });
    if (key === 'n' || key === 'p') {
      const at = everyFinding(data).findIndex((f) => f.at.file === code.file && f.at.pick === code.pick);
      return same({ ...selectFinding(data, code, at + (key === 'n' ? 1 : -1)), view: null });
    }
  } else if (key === 'return' && codeFinding(data, code)) return same(openFinding(code));
  if (key === 'tab' || key === 'right') return same({ ...code, column: (code.column + 1) % 4 });
  if (key === 'left') return same({ ...code, column: (code.column + 3) % 4 });
  if (key === 'pageup' || key === 'pagedown') return same({ ...code, scroll: Math.max(0, code.scroll + (key === 'pageup' ? -10 : 10)) });
  if (delta && code.column === 0) {
    const at = everyFinding(data).findIndex((f) => f.at.file === code.file && f.at.pick === code.pick);
    // From a file without findings, the first press goes to the worst one.
    return same(selectFinding(data, code, at < 0 ? 0 : at + delta));
  }
  if (delta && code.column === 1) return same(selectFile(data, code, code.file + delta));
  if (delta && code.column === 2) return same({ ...code, scroll: Math.max(0, code.scroll + delta) });
  if (delta) return same({ ...code, detail: Math.max(0, code.detail + delta) });
  const finding = codeFinding(data, code);
  if (!['a', 'f', 'u'].includes(key) || !finding) return same(code);
  const decision = { a: 'accepted', f: 'false_positive', u: null }[key];
  const set = (list) => list.map((x) => (x === finding.source ? { ...x, decision } : x));
  if (finding.threat) return { data: { ...data, findings: set(data.findings) }, code };
  const file = current(data, code);
  const result = data.codeResults[file];
  return { data: { ...data, codeResults: { ...data.codeResults, [file]: { ...result, findings: set(result.findings) } } }, code };
}

// The three columns: findings, files and code, details.
export function codeColumns(data, code, widths, height, tick, compact = false) {
  Object.assign(code, resolve(data, code));
  const files = data.files ?? [];
  const file = current(data, code);
  const titles = ['FINDINGS', 'FILES', 'DETAILS'];
  if (!file) return { titles, blocks: [[[['No findings.', 'dim']]], [[['No files to review.', 'dim']]], []] };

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

  // Column 1: every finding.
  const all = everyFinding(data);
  const left = [];
  let from = 0;
  let to = 0;
  // Numbered as listed, with the lines under a title set in to match.
  const digits = String(Math.max(1, all.length)).length;
  const under = ' '.repeat(digits + 2);
  let chosen = 0;
  all.forEach((f, i) => {
    const on = f.at.file === code.file && f.at.pick === code.pick;
    const target = { finding: i };
    const mark = [on ? '▌' : ' ', 'teal', target];
    if (on) { from = left.length; chosen = i + 1; }
    wrap(`${f.severity.toUpperCase()}  ${f.tag ? `[${f.tag}] ` : ''}${f.title}`, widths[0] - 3 - under.length)
      .forEach((t, n) => left.push([mark, [n ? ` ${under}` : ` ${String(i + 1).padStart(digits)}. `, on ? 'bold' : 'dim', target], [t, n ? (on ? 'bold' : '') : f.severity, target]]));
    const [label, style] = STATUS[f.decision ?? 'open'];
    // An open finding that has been validated shows the verdict in place of "open".
    const said = f.by === 'codeql' ? CALL[f.verdict] : f.verdict;
    const state = !f.decision && f.verdict ? [`● ${said}`, { confirmed: 'green', rejected: 'dim' }[f.verdict] ?? 'amber'] : [label, style];
    // The verdict is shown whole: beside the place if both fit, or else on a line of its own.
    const place = `${f.file.split('/').at(-1)}:${f.startLine}`;
    const beside = 3 + under.length + [...place].length + 2 + [...state[0]].length < widths[0];
    if (beside) left.push([mark, [` ${under}${place}  `, 'dim', target], [...state, target]]);
    else left.push([mark, [` ${under}${place}`, 'dim', target]], [mark, [` ${under}`, '', target], [...state, target]]);
    if (on) to = left.length;
    if (!compact) left.push([]);
  });
  if (!all.length) left.push([['No findings yet.', 'dim']], [['Pick a file and press r.', 'dim']]);

  // Column 2: the files, then the chosen file's code.
  const rows = Math.min(files.length, Math.max(3, Math.floor(height * 0.25)));
  const top = (code.fileTop = inView(code.fileTop, code.file, code.file + 1, rows, files.length));
  const list = files.slice(top, top + rows).map((name, n) => {
    const i = top + n;
    const mine = findingsOf(data, name);
    const open = mine.filter((f) => !f.decision).length;
    const badge = code.busy === name ? [SPIN[tick % SPIN.length], 'amber'] : !data.codeResults?.[name] && !mine.length ? ['·', 'dim'] : open ? [String(Math.min(open, 9)), 'critical'] : ['✓', 'green'];
    // Long paths keep their end, which holds the file name.
    const room = widths[1] - 5;
    const shown = name.length > room ? `…${name.slice(-(room - 1))}` : name;
    const target = { file: i };
    return [[i === code.file ? '▌' : ' ', 'teal', target], [badge[0], badge[1], target], [` ${shown}`, i === code.file ? 'bold' : '', target]];
  });
  const room = Math.max(1, height - rows - 1);
  // Clamped here because only the layout knows how long a column is.
  // A markdown file is shown formatted. One with findings is shown as source, so their lines can be seen.
  const formatted = !problem && isMarkdown(file) && !findings.length ? markdown(lines.join('\n'), widths[1] - 2) : null;
  code.scroll = Math.min(code.scroll, Math.max(0, (formatted ?? lines).length - room));
  const source = problem ? [[[problem, 'critical']]] : formatted ? formatted.slice(code.scroll, code.scroll + room) : lines.slice(code.scroll, code.scroll + room).map((l, n) => {
    const number = code.scroll + n + 1;
    const hot = findings.some((f) => number >= f.startLine && number <= f.endLine && !stale(f));
    return [[hot ? '▶' : ' ', hot ? 'hotmark' : ''], [`${String(number).padStart(4)} │ `, hot ? 'hotmark' : 'dim'], ...highlight(l.replace(/\t/g, '  '), file, hot)];
  });
  const rule = `── ${file} `;
  const middle = [...list, [[rule + '─'.repeat(Math.max(0, widths[1] - [...rule].length - 2)), code.column === 2 ? 'tealBold' : 'frame']], ...source];

  // Column 3: everything about the chosen finding.
  const w = widths[2] - 2;
  const right = [];
  const para = (text, style = '') => right.push(...wrap(text, w).map((t) => [[t, style]]));
  const head = (text, style = 'brand') => right.push([], [[text, style]]);
  if (code.busy) para(`${SPIN[tick % SPIN.length]} reviewing ${code.busy}… Esc stops`, 'amber');
  if (code.note) para(code.note, 'critical');
  if (findings.some(stale) || staleFile) para('The file changed since this review. Press r to review it again.', 'amber');
  const f = findings[code.pick];
  if (f) {
    const [label, style] = STATUS[f.decision ?? 'open'];
    para(f.title, 'bold');
    right.push([[` ${f.severity.toUpperCase()} `, `${f.severity}Bar`], [f.by === 'codeql' ? (f.query?.startsWith('ai/') ? ' CodeQL · query written by AI' : ' CodeQL') : f.by === 'hunt' ? ` /code @${f.tag}` : f.threat ? ` threat ${f.threat}${f.by === 'model' ? ' · by model' : f.by === 'chat' ? ' · added from chat' : ''}` : ' file review', 'purple']]);
    para(`${file} lines ${f.startLine}-${f.endLine}`, 'blue');
    right.push([[label, style], ['  ·  from reading code, not tested', 'dim']]);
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
    if (!result) right.push([], ...wrap('From the threat model. Press r to review the whole file.', w).map((t) => [[t, 'dim']]));
  } else if (result) {
    right.push([['✓ no findings', 'green']]);
    para(result.summary, 'dim');
  } else if (!code.busy) para('Not reviewed yet. Press r to review this file.', 'dim');
  code.detail = Math.min(code.detail, Math.max(0, right.length - height));

  if (chosen) titles[0] += `  ${chosen} of ${all.length}`;
  return {
    titles,
    blocks: [left.slice((code.findTop = inView(code.findTop, from, to, height, left.length))), middle, right.slice(code.detail).map((spans) => fit(spans, w + 1))],
  };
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
  const all = everyFinding(data);
  const at = all.findIndex((x) => x.at.file === code.file && x.at.pick === code.pick);
  const [label, style] = STATUS[f.decision ?? 'open'];
  const top = [
    [[` ${f.severity.toUpperCase()} `, `${f.severity}Bar`], ['  ', ''], [f.title, 'bold']],
    [[`${file}:${f.startLine}`, 'blue'], ['  ·  ', 'dim'], [label, style], [`  ·  finding ${at + 1} of ${all.length}`, 'dim']],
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
  return [...top, ...body.slice(code.view, code.view + rows)];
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
