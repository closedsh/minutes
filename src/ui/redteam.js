// The PENTEST tab: attack scenarios beside the chosen one, drawn as a chain, with the fixes that break it
// and the tester's own results. No model or files here, and nothing is sent anywhere.
import { fit, wrap, clean, width } from './text.js';
import { took } from './chat-view.js';
import { hashOf } from '../shared/hash.js';

export const newRedteam = () => ({ pick: 0, scroll: 0, busy: null, note: '', fixes: false });
const SPIN = '⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏';
const SEVERITY = ['critical', 'high', 'medium', 'low'];
const RESULT = { todo: ['○ to test', 'amber'], yes: ['✔ reproduced', 'green'], no: ['✘ not reproduced', 'dim'] };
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
      const fix = found.get(place(r)) ?? { ...r, stops: [], worst: SEVERITY.length };
      fix.stops.push(s.title);
      fix.worst = Math.min(fix.worst, SEVERITY.indexOf(s.severity));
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

// Returns { data, view }, with { run } to build the scenarios, { report } to save one, or { open } to show code.
export function redteamKey(data, view, key) {
  const list = data.redteam?.scenarios ?? [];
  const at = Math.max(0, Math.min(view.pick, list.length - 1));
  const same = (more, next = data) => ({ data: next, view: { ...view, pick: at, ...more } });
  if (key === 'r') return { ...same({}), run: !view.busy };
  if (!list.length) return same({});
  const delta = key === 'up' || key === 'k' ? -1 : key === 'down' || key === 'j' ? 1 : 0;
  if (delta) return same({ pick: Math.max(0, Math.min(list.length - 1, at + delta)), scroll: 0 });
  if (key === 'space' || key === 'pagedown' || key === 'pageup') return same({ scroll: Math.max(0, view.scroll + (key === 'pageup' ? -8 : 8)) });
  if (key === 'f') return same({ fixes: !view.fixes, scroll: 0 });
  if (key === 'x') return { ...same({}), report: true };
  if (key === 'v') {
    const order = Object.keys(RESULT);
    return same({}, change(data, at, { status: order[(order.indexOf(resultOf(list[at])) + 1) % order.length] }));
  }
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

// Who, through what, to what: a box each, joined by arrows. A double arrow leads to a weakness the review
// found, and ✂ marks a fix listed below.
function diagram(s, w) {
  const seen = new Map(s.steps.flatMap((x) => x.refs).filter((r) => r.kind !== 'threat').map((r) => [place(r), r]));
  const weak = findingsIn(s).map(place);
  const middle = [...seen.values()].slice(0, 3).map((r) => ({
    head: r.kind === 'entry' ? 'ENTRY' : 'WEAKNESS', text: clean(r.label), style: r.kind === 'entry' ? 'blue' : 'high', proven: r.kind === 'finding', cut: weak.indexOf(place(r)),
  }));
  const nodes = [{ head: 'ATTACKER', text: clean(s.attacker), style: 'purple', cut: -1 }, ...middle, { head: 'IMPACT', text: clean(s.impact), style: 'critical', cut: -1 }];
  const gap = 5;
  const box = Math.min(24, Math.floor((w - gap * (nodes.length - 1)) / nodes.length));
  // Words that do not fit two lines of a box are cut off with "…".
  const inside = (value, size) => {
    const lines = wrap(value, size);
    const two = [lines[0] ?? '', lines[1] ?? ''];
    if (lines.length > 2) two[1] = `${[...two[1]].slice(0, size - 1).join('')}…`;
    return two;
  };
  const pad = (value, size) => `${value}${' '.repeat(Math.max(0, size - width(value)))}`;
  const cut = (n) => (n.cut >= 0 ? `✂ ${NUMBERS[n.cut] ?? ''}` : '');
  if (box < 13) {
    // Too narrow to stand side by side, so they go one below the other.
    return nodes.flatMap((n, i) => [
      ...(i ? [[['   ', ''], [n.proven ? '║' : '│', 'dim']], [['   ', ''], ['▼', 'dim']]] : []),
      [[' ', ''], [`${n.head}  `, 'dim'], [wrap(n.text, Math.max(10, w - 18))[0] ?? '', n.style], [cut(n) ? `  ${cut(n)}` : '', 'green']],
    ]);
  }
  const text = box - 4;
  const row = (draw, join = () => ' '.repeat(gap)) => nodes.flatMap((n, i) => [...(i ? [[join(n), 'dim']] : []), ...draw(n)]);
  const content = nodes.map((n) => inside(n.text, text));
  return [
    row((n) => [[pad(n.head, box), 'dim']]),
    row(() => [[`┌${'─'.repeat(box - 2)}┐`, 'frame']]),
    ...[0, 1].map((line) => row((n) => [['│ ', 'frame'], [pad(content[nodes.indexOf(n)][line], text), n.style], [' │', 'frame']], (n) => (line ? ' '.repeat(gap) : n.proven ? ' ══▶ ' : ' ──▶ '))),
    row(() => [[`└${'─'.repeat(box - 2)}┘`, 'frame']]),
    row((n) => [[pad(cut(n) ? `   ${cut(n)}` : '', box), 'green']]),
  ];
}

const para = (value, w, style = '', indent = '') => wrap(clean(value), Math.max(10, w - width(indent))).map((t, i) => [[i ? ' '.repeat(width(indent)) : indent, 'dim'], [t, style]]);
const head = (value) => [[value, 'brand']];

function story(s, list, w) {
  const found = findingsIn(s);
  const others = (r) => list.filter((o) => o !== s && findingsIn(o).some((x) => place(x) === place(r))).length;
  const done = new Set(s.done ?? []);
  return [
    [[` ${s.severity.toUpperCase()} `, `${s.severity}Bar`], [`  ${cited(s)} of ${s.steps.length} steps cite a finding`, cited(s) === s.steps.length ? 'green' : 'amber'], ['   ', ''], [RESULT[resultOf(s)][0], RESULT[resultOf(s)][1]]],
    ...para(s.title, w, 'bold'), [],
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

export function redteamLines(data, view, w, height, tickCount = 0) {
  const list = data.redteam?.scenarios ?? [];
  const note = view.busy
    ? [[`${SPIN[tickCount % SPIN.length]} `, 'amber'], [`${view.busy.doing} · ${took(Date.now() - view.busy.since)} · Esc stops`, 'amber']]
    : view.note ? [[clean(view.note), 'dim']] : [];
  if (!list.length) {
    return [note, [], ...wrap('PENTEST shows how the findings could be chained into an attack, and records what you find when you test it. Run /scan first, then press r. It reads the saved results and asks the model; nothing is run or sent to any system.', w).map((t) => [[t, 'dim']])];
  }
  const at = Math.max(0, Math.min(view.pick, list.length - 1));
  const rows = height - 3;
  const left = w < 76 ? 0 : Math.max(26, Math.min(36, Math.floor(w * 0.28)));
  const room = w - left - (left ? 3 : 0);
  const queue = [];
  let chosen = 0;
  list.forEach((s, i) => {
    const on = i === at;
    const target = { attack: i };
    const bar = [on ? '▌ ' : '  ', 'teal', target];
    if (on) chosen = queue.length;
    wrap(clean(s.title), Math.max(8, left - 7)).forEach((t, n) => queue.push([bar, [n ? '   ' : `${i + 1}. `, on ? 'bold' : 'dim', target], [t, on ? 'bold' : '', target]]));
    const [label, style] = RESULT[resultOf(s)];
    queue.push([bar, ['   ', '', target], [`${s.severity}  `, s.severity, target], [label, style, target]], []);
  });
  const shown = queue.slice(Math.max(0, Math.min(chosen - 2, queue.length - rows)));
  const tale = view.fixes ? ranked(list, room) : story(list[at], list, room);
  view.scroll = Math.min(view.scroll, Math.max(0, tale.length - rows));

  const tested = list.filter((s) => resultOf(s) !== 'todo').length;
  const counts = SEVERITY.flatMap((level) => {
    const n = list.filter((s) => s.severity === level).length;
    return n ? [[`  ${'■'.repeat(Math.min(n, 6))} ${n} ${level}`, level]] : [];
  });
  const bar = Math.min(12, list.length);
  const filled = Math.round((tested / list.length) * bar);
  const title = [[`${list.length} SCENARIO${list.length === 1 ? '' : 'S'}`, 'bold'], ...counts, ['     TESTED ', 'dim'], ['▰'.repeat(filled), 'teal'], ['▱'.repeat(bar - filled), 'dim'], [` ${tested}/${list.length}`, 'bold'], [`   REPRODUCED ${list.filter((s) => s.status === 'yes').length}`, 'green']];
  const under = note.length ? note : [[data.redteam.at ? `built ${String(data.redteam.at).slice(0, 16).replace('T', ' ')} UTC` : '', 'dim']];
  return [title, under, [], ...Array.from({ length: rows }, (_, i) => [...(left ? [...fit(shown[i] ?? [], left), [' │ ', 'frame']] : []), ...(tale[view.scroll + i] ?? [])])];
}

// The pentest report. The results in it are what the tester recorded.
export function pentestReport(data) {
  const list = data.redteam?.scenarios ?? [];
  if (!list.length) throw new Error('There are no scenarios to report yet. Press r first.');
  const line = (value) => clean(String(value ?? '')).replace(/\s+/g, ' ').trim();
  const table = fixes(list).map((f, i) => `| ${i + 1} | ${line(f.label).replaceAll('|', '/')} | \`${line(place(f))}\` | ${f.stops.length} |`);
  return [
    `# Pentest report: ${line(data.repo)}`,
    `Scenarios built ${line(data.redteam.at).slice(0, 10)} from a review of the code. ${list.length} scenario(s), ${list.filter((s) => resultOf(s) !== 'todo').length} tested, ${list.filter((s) => s.status === 'yes').length} reproduced.`,
    '`minutes` ran nothing and sent nothing to any system. The results below are what the tester recorded. A step that cites no finding is assumed.',
    ...(table.length ? ['## Fixes, most useful first', ['| # | Fix | Where | Scenarios |', '|---|---|---|---|', ...table].join('\n')] : []),
    ...list.flatMap((s, n) => [
      `## ${n + 1}. ${line(s.title)}`,
      `**Severity:** ${s.severity}  \n**Result:** ${RESULT[resultOf(s)][0].slice(2)}  \n**Attacker:** ${line(s.attacker)}  \n**Goal:** ${line(s.goal)}  \n**Impact:** ${line(s.impact)}`,
      '### Steps',
      s.steps.map((x, i) => `${i + 1}. ${line(x.action)} ${x.refs.length ? `(${x.refs.map((r) => (r.file ? `${r.kind} \`${line(place(r))}\`` : r.kind)).join(', ')})` : ''}${x.proven ? '' : ' *no finding shows this*'}`).join('\n'),
      '### Break the chain', line(s.stoppedBy),
      '### Test plan',
      testSteps(s).map((x) => `- [${s.done?.includes(x) ? 'x' : ' '}] ${line(x)}`).join('\n'),
    ]),
  ].join('\n\n') + '\n';
}
