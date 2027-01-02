// The PENTEST tab: attack scenarios beside the chosen one, drawn as a chain, with the fixes that break it
// and the tester's own results. No model or files here, and nothing is sent anywhere.
import { cut, fit, size, spread, wrap, clean, width } from './text.js';
import { SPIN, SEVERITIES, rank, severe, short, step, counted, dated, noteLook, buttons, numbered } from './parts.js';
import { emptyPage, note } from './empty.js';
import { LOCK } from './logo.js';
import { took } from './chat-view.js';
import { evidence } from '../scan/redteam.js';
import { hashOf } from '../shared/hash.js';

// `fixes` shows the best fixes in place of the scenario, and `top` is the first scenario in the list.
export const newRedteam = () => ({ pick: 0, top: 0, scroll: 0, busy: null, note: '', fixes: false });
const RESULT = { todo: ['to test', 'amber', '○'], yes: ['reproduced', 'green', '✔'], no: ['not reproduced', 'dim', '✘'] };
const after = (result) => Object.keys(RESULT)[(Object.keys(RESULT).indexOf(result) + 1) % 3];
const NUMBERS = '①②③④⑤⑥⑦⑧⑨';

const resultOf = (s) => (RESULT[s.status] ? s.status : 'todo');
const testSteps = (s) => (s.testSteps?.length ? s.testSteps : s.safeTest ? [s.safeTest] : []);
const place = (r) => `${r.file}:${r.line}`;
// The findings a chain cites, once each.
const findingsIn = (s) => [...new Map(s.steps.flatMap((x) => x.refs).filter((r) => r.kind === 'finding').map((r) => [place(r), r])).values()];
const cited = (s) => s.steps.filter((x) => x.proven).length;

// What a scenario is about, whatever it is called this time.
const about = (s) => hashOf([...new Set(s.steps.flatMap((x) => x.refs).filter((r) => r.file).map(place))].sort());

// Keeps what you tested when the scenarios are built again. A result moves to the new scenario about the
// same places; one that has no clear match stays, so nothing you tested is lost.
export function carry(old = [], fresh) {
  const tested = old.filter((s) => resultOf(s) !== 'todo' || s.done?.length);
  const counts = (list) => list.reduce((map, s) => map.set(about(s), (map.get(about(s)) ?? 0) + 1), new Map());
  const [before, after] = [counts(tested), counts(fresh)];
  const moved = new Set();
  const out = fresh.map((s) => {
    const same = before.get(about(s)) === 1 && after.get(about(s)) === 1 && tested.find((o) => about(o) === about(s));
    if (!same) return s;
    moved.add(same);
    return { ...s, status: same.status, done: same.done, testSteps: same.testSteps };
  });
  return [...out, ...tested.filter((s) => !moved.has(s))];
}

// Every finding the chains rest on, the one that breaks most of them first.
export function fixes(scenarios) {
  const found = new Map();
  for (const s of scenarios) {
    for (const r of findingsIn(s)) {
      const fix = found.get(place(r)) ?? { ...r, stops: [], worst: SEVERITIES.length };
      fix.stops.push(s.title);
      fix.worst = Math.min(fix.worst, rank(s.severity));
      found.set(place(r), fix);
    }
  }
  return [...found.values()].sort((a, b) => b.stops.length - a.stops.length || a.worst - b.worst);
}

const change = (data, at, fields) => ({ ...data, redteam: { ...data.redteam, scenarios: data.redteam.scenarios.map((s, i) => (i === at ? { ...s, ...fields } : s)) } });

// Ticks or unticks one step of the test plan.
export function tick(data, at, step) {
  const s = data.redteam?.scenarios[at];
  const text = s && testSteps(s)[step];
  if (!text) return data;
  const done = s.done ?? [];
  return change(data, at, { done: done.includes(text) ? done.filter((x) => x !== text) : [...done, text] });
}

// A scenario starts from a finding or an entry point, so without either there is nothing to build from.
const ready = (data) => evidence(data).some((x) => x.kind !== 'threat');

// Returns { data, view }, with { run } to build the scenarios, { scan } if that has to come first, { report } to
// save one, or { open } to show code.
export function redteamKey(data, view, key) {
  const list = data.redteam?.scenarios ?? [];
  const at = Math.max(0, Math.min(view.pick, list.length - 1));
  const same = (more, next = data) => ({ data: next, view: { ...view, pick: at, ...more } });
  if (key === 'r') return list.length || ready(data) ? { ...same({}), run: !view.busy } : { ...same({}), scan: true };
  if (!list.length) return same({});
  const delta = step(key);
  if (delta) return same({ pick: Math.max(0, Math.min(list.length - 1, at + delta)), scroll: 0 });
  if (key === 'space' || key === 'pagedown' || key === 'pageup') return same({ scroll: Math.max(0, view.scroll + (key === 'pageup' ? -8 : 8)) });
  if (key === 'f') return same({ fixes: !view.fixes, scroll: 0 });
  if (key === 'x') return { ...same({}), report: true };
  if (key === 'v') return same({}, change(data, at, { status: after(resultOf(list[at])) }));
  if (key === 't') {
    const steps = testSteps(list[at]);
    const next = steps.findIndex((x) => !list[at].done?.includes(x));
    // The next step not yet done; once all are, the plan starts over.
    return same({}, next < 0 ? change(data, at, { done: [] }) : tick(data, at, next));
  }
  if (key === 'o' || key === 'return') {
    const spot = findingsIn(list[at])[0];
    return spot ? { ...same({}), open: { file: spot.file, title: spot.label } } : same({});
  }
  return same({});
}

// The keys that do something now, for the line at the bottom. `leave` is what Esc does.
export function redteamHints(data, view, scanning, leave) {
  if (view.busy) return [['Esc', 'stop building']];
  if (!data.redteam?.scenarios?.length) return [...(ready(data) ? [['r', 'build']] : scanning ? [] : [['r', 'scan']]), leave];
  return [['j/k', 'pick'], ['t', 'tick step'], ['v', 'result'], ['f', view.fixes ? 'scenario' : 'best fixes'], ['o', 'code'], ['x', 'report'], ['r', 'build again'], leave];
}

// Who, through what, to what: a box each, joined by arrows. A double arrow leads to a weakness the review
// found, and ✂ marks a fix listed below.
function diagram(s, w) {
  const seen = new Map(s.steps.flatMap((x) => x.refs).filter((r) => r.kind !== 'threat').map((r) => [place(r), r]));
  const weak = findingsIn(s).map(place);
  const middle = [...seen.values()].slice(0, 3).map((r) => ({
    head: r.kind === 'entry' ? 'ENTRY' : 'WEAKNESS', text: clean(r.label), style: r.kind === 'entry' ? 'blue' : 'high', proven: r.kind === 'finding', fix: weak.indexOf(place(r)),
  }));
  const nodes = [{ head: 'ATTACKER', text: clean(s.attacker), style: 'purple', fix: -1 }, ...middle, { head: 'IMPACT', text: clean(s.impact), style: 'critical', fix: -1 }];
  const gap = 5;
  const box = Math.min(24, Math.floor((w - gap * (nodes.length - 1)) / nodes.length));
  const pad = (value, size) => `${value}${' '.repeat(Math.max(0, size - width(value)))}`;
  const snip = (n) => (n.fix >= 0 ? `✂ ${NUMBERS[n.fix] ?? ''}` : '');
  if (box < 13) {
    // Too narrow to stand side by side, so they go one below the other.
    return nodes.flatMap((n, i) => [
      ...(i ? [[['   ', ''], [n.proven ? '║' : '│', 'dim']], [['   ', ''], ['▼', 'dim']]] : []),
      [[' ', ''], [`${n.head}  `, 'dim'], [cut(n.text, Math.max(10, w - 18)), n.style], [snip(n) ? `  ${snip(n)}` : '', 'green']],
    ]);
  }
  const text = box - 4;
  const row = (draw, join = () => ' '.repeat(gap)) => nodes.flatMap((n, i) => [...(i ? [[join(n), 'dim']] : []), ...draw(n)]);
  const content = nodes.map((n) => wrap(n.text, text));
  const tall = Math.min(3, Math.max(...content.map((lines) => lines.length)));
  const inside = (n, line) => {
    const lines = content[nodes.indexOf(n)];
    return line === tall - 1 && lines.length > tall ? cut(`${lines[line]}…`, text) : lines[line] ?? '';
  };
  return [
    row((n) => [[pad(n.head, box), 'dim']]),
    row(() => [[`┌${'─'.repeat(box - 2)}┐`, 'frame']]),
    ...Array.from({ length: tall }, (_, line) => row((n) => [['│ ', 'frame'], [pad(inside(n, line), text), n.style], [' │', 'frame']], (n) => (line !== (tall - 1) >> 1 ? ' '.repeat(gap) : n.proven ? ' ══▶ ' : ' ──▶ '))),
    row(() => [[`└${'─'.repeat(box - 2)}┘`, 'frame']]),
    row((n) => [[pad(snip(n) ? `   ${snip(n)}` : '', box), 'green']]),
  ];
}

const para = (value, w, style = '', indent = '') => wrap(clean(value), Math.max(10, w - width(indent))).map((t, i) => [[i ? ' '.repeat(width(indent)) : indent, 'dim'], [t, style]]);
const head = (value) => [[value, 'brand']];

function story(s, list, w) {
  const found = findingsIn(s);
  const others = (r) => list.filter((o) => o !== s && findingsIn(o).some((x) => place(x) === place(r))).length;
  const done = new Set(s.done ?? []);
  const [word, look, sign] = RESULT[resultOf(s)];
  const top = [[` ${severe(s.severity).toUpperCase()} `, `${severe(s.severity)}Bar`], [`  ${sign} ${word}`, look]];
  const proof = [`${cited(s)} of ${counted(s.steps.length, 'step')} cite${cited(s) === 1 ? 's' : ''} a finding`, cited(s) === s.steps.length ? 'green' : 'amber'];
  return [
    ...(size(top) + width(proof[0]) + 3 <= w ? [[...top, ['   ', ''], proof]] : [top, [proof]]),
    ...para(s.title, w, 'bold'),
    buttons([['v', `→ ${RESULT[after(resultOf(s))][0]}`], ['t', 'tick next step'], ...(found.length ? [['o', 'code']] : [])], w), [],
    ...diagram(s, w), [],
    head('GOAL'), ...para(s.goal, w), [],
    head('STEPS'),
    ...s.steps.flatMap((step, i) => [
      ...para(step.action, w, step.proven ? '' : 'dim', ` ${i + 1}. `),
      ...step.refs.map((r) => [['      ', ''], [`${r.kind} `, 'purple'], [r.file ? `${clean(r.file)}:${r.line}  ` : '', 'blue'], [clean(r.label), 'dim']]),
      ...(step.proven ? [] : [[['      ', ''], [step.refs.length ? 'no finding shows this step' : 'assumed: nothing in the review shows this', 'amber']]]),
    ]),
    [], head('✂ BREAK THE CHAIN'),
    ...found.flatMap((r, i) => [
      ...para(`fix ${r.label} (${place(r)})`, w, 'green', ` ${NUMBERS[i] ?? '-'} `),
      ...(others(r) ? [[[`     also cited by ${others(r)} other scenario${others(r) === 1 ? '' : 's'}`, 'dim']]] : []),
    ]),
    ...para(s.stoppedBy, w, found.length ? 'dim' : 'green'),
    [], head('TEST PLAN  (your own test copy only)'),
    ...testSteps(s).flatMap((step, i) => para(step, w, done.has(step) ? 'dim' : '', ` ${done.has(step) ? '☑' : '☐'} `).map((line) => line.map(([t, style]) => [t, style, { check: i }]))),
  ];
}

function ranked(list, w) {
  const all = fixes(list);
  return [
    head('BEST FIXES FIRST'), [['Each finding, by how many of the chains rest on it.', 'dim']], [],
    ...(all.length ? all.flatMap((f, i) => [
      ...para(f.label, w, 'bold', `${String(i + 1).padStart(2)}. `),
      [['    ', ''], [`${clean(f.file)}:${f.line}  `, 'blue'], [`in ${f.stops.length} of ${list.length} scenario${list.length === 1 ? '' : 's'}`, 'green']],
      ...f.stops.slice(0, 4).flatMap((t) => para(t, w, 'dim', '      ')), [],
    ]) : [[['No chain cites a finding.', 'dim']]]),
  ];
}

// The tab before there are scenarios: a scan, then building them, then your own tests.
function startPage(data, view, scan, busy) {
  const can = ready(data);
  const items = evidence(data);
  const n = (kind) => items.filter((x) => x.kind === kind).length;
  return { art: LOCK, steps: true, title: 'No attack scenarios yet',
    about: 'PENTEST shows how the findings could be chained into an attack, and keeps what you find when you test it. Nothing is run or sent to any system.',
    now: busy ? -1 : can ? 1 : scan.on ? -1 : 0,
    boxes: [
      { name: 'SCAN', ...(can ? { status: [`✓ ${counted(n('finding'), 'finding')} to use`, 'green'], notes: note(counted(n('entry'), 'entry point'), counted(n('threat'), 'threat')) }
        : scan.on ? { status: [`${SPIN[scan.tick % SPIN.length]} scanning now`, 'amber'], notes: note('finds what an attacker', 'could start from') }
        : { status: ['● start here', 'amber'], notes: note('finds what an attacker', 'could start from') }) },
      { name: 'BUILD', status: busy ? [`${SPIN[scan.tick % SPIN.length]} building now`, 'amber'] : can ? ['● your turn', 'amber'] : ['○ after the scan', 'dim'], notes: note('the model chains them', 'into attack scenarios') },
      { name: 'TEST', status: ['○ after that', 'dim'], notes: note('you try each one on your', 'own copy, and note it') },
    ],
    actions: [...(busy ? [busy] : can ? [[[' r  Build the scenarios ', 'bar', { press: 'r' }]]] : scan.on ? [] : [[[' r  Scan this project ', 'bar', { scan: true }]]]), ...(view.note ? [[[clean(view.note), noteLook(view.note)]]] : [])],
  };
}

// `scan` says whether one is running: { on, tick }, and how close the list is drawn.
export function redteamLines(data, view, w, height, tickCount = 0, { on = false, compact = false } = {}) {
  const list = data.redteam?.scenarios ?? [];
  const busy = view.busy && [[`${SPIN[tickCount % SPIN.length]} ${view.busy.doing} · ${took(Date.now() - view.busy.since)} · Esc stops`, 'amber']];
  if (!list.length) return emptyPage(startPage(data, view, { on, tick: tickCount }, busy), w, height);
  const at = Math.max(0, Math.min(view.pick, list.length - 1));
  const rows = height - 3;
  const left = w < 76 ? 0 : Math.max(26, Math.min(36, Math.floor(w * 0.28)));
  const room = w - left - (left ? 3 : 0);
  const { top, lines: queue } = numbered({ count: list.length, at, top: view.top, w: left + 1, rows, compact, row: (i) => {
    const s = list[i];
    const [word, look, sign] = RESULT[resultOf(s)];
    const plan = testSteps(s);
    const done = plan.filter((x) => s.done?.includes(x)).length;
    return { target: { attack: i }, tag: [short(s.severity), severe(s.severity)], title: s.title, mark: [sign, look], sub: [[word, look], [done ? ` · ${done} of ${plan.length} steps` : '', 'dim']] };
  } });
  view.top = top;
  const tale = view.fixes ? ranked(list, room) : story(list[at], list, room);
  view.scroll = Math.min(view.scroll, Math.max(0, tale.length - rows));

  const tested = list.filter((s) => resultOf(s) !== 'todo').length;
  const counts = SEVERITIES.flatMap((level) => {
    const n = list.filter((s) => severe(s.severity) === level).length;
    return n ? [[`  ${'■'.repeat(Math.min(n, 6))} ${n} ${level}`, level]] : [];
  });
  const bar = Math.min(12, list.length);
  const filled = Math.round((tested / list.length) * bar);
  const head = [[`${list.length} SCENARIO${list.length === 1 ? '' : 'S'}`, 'bold']];
  const far = [['   TESTED ', 'dim'], ['▰'.repeat(filled), 'teal'], ['▱'.repeat(bar - filled), 'dim'], [` ${tested}/${list.length}`, 'bold']];
  const right = [[`   REPRODUCED ${list.filter((s) => s.status === 'yes').length}`, 'green']];
  // How many of each severity is the first to go, as the list shows it too.
  const title = [[...head, ...counts, ...far, ...right], [...head, ...counts, ...far], [...head, ...far, ...right], [...head, ...far]].find((spans) => size(spans) <= w) ?? head;
  const under = busy || [view.note ? [clean(view.note), noteLook(view.note)] : [dated(data.redteam.at) && `built ${dated(data.redteam.at)}`, 'dim']];
  return Object.assign([title, spread(under, buttons([['f', view.fixes ? 'the scenario' : 'best fixes'], ['x', 'save report']], w - size(under) - 2), w), [],
    ...Array.from({ length: rows }, (_, i) => [...(left ? [...fit(queue[i] ?? [], left), [' │ ', 'frame', { split: true }]] : []), ...(tale[view.scroll + i] ?? [])])],
  { above: view.scroll, below: Math.max(0, tale.length - view.scroll - rows) });
}

// The pentest report. The results in it are what the tester recorded.
export function pentestReport(data) {
  const list = data.redteam?.scenarios ?? [];
  if (!list.length) throw new Error('There are no scenarios to report yet. Press r first.');
  const line = (value) => clean(String(value ?? '')).replace(/\s+/g, ' ').trim();
  const table = fixes(list).map((f, i) => `| ${i + 1} | ${line(f.label).replaceAll('|', '/')} | \`${line(place(f))}\` | ${f.stops.length} |`);
  return [
    `# Pentest report: ${line(data.repo)}`,
    `Scenarios built ${line(data.redteam.at).slice(0, 10)} from a review of the code. ${counted(list.length, 'scenario')}, ${list.filter((s) => resultOf(s) !== 'todo').length} tested, ${list.filter((s) => s.status === 'yes').length} reproduced.`,
    '`minutes` ran nothing and sent nothing to any system. The results below are what the tester recorded. A step that cites no finding is assumed.',
    ...(table.length ? ['## Fixes, most useful first', ['| # | Fix | Where | Scenarios |', '|---|---|---|---|', ...table].join('\n')] : []),
    ...list.flatMap((s, n) => [
      `## ${n + 1}. ${line(s.title)}`,
      `**Severity:** ${s.severity}  \n**Result:** ${RESULT[resultOf(s)][0]}  \n**Attacker:** ${line(s.attacker)}  \n**Goal:** ${line(s.goal)}  \n**Impact:** ${line(s.impact)}`,
      '### Steps',
      s.steps.map((x, i) => `${i + 1}. ${line(x.action)} ${x.refs.length ? `(${x.refs.map((r) => (r.file ? `${r.kind} \`${line(place(r))}\`` : r.kind)).join(', ')})` : ''}${x.proven ? '' : ' *no finding shows this*'}`).join('\n'),
      '### Break the chain', line(s.stoppedBy),
      '### Test plan',
      testSteps(s).map((x) => `- [${s.done?.includes(x) ? 'x' : ' '}] ${line(x)}`).join('\n'),
    ]),
  ].join('\n\n') + '\n';
}
