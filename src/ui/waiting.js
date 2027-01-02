// The issues that wait for your decision. They are the TICKETS tab while there are no tickets, with how an issue
// becomes one, and "w" shows them when there are. No files or terminal here.
import { fit, width, inView, spread } from './text.js';
import { rank, severe, short, stage, waits, step, counted, remember, passes, tail, button, filterMark, SPIN } from './parts.js';
import { emptyPage, note } from './empty.js';
import { TICKET } from './logo.js';
import { everyFinding, decide, TAGS } from './tickets.js';

const MOST = 10; // issues shown at once below the drawing

// Worst first: each finding and threat you have not judged, in the shape of a ticket. What the AI doubts
// comes last. What is fixed, or has its risk kept, needs no ticket.
export const waiting = remember(['findings', 'codeResults', 'threats'], (data) => {
  const doubted = (x) => x.verdict === 'rejected' || x.check?.verdict === 'unsupported';
  return [
    ...everyFinding(data).filter(waits).map((f) => ({ id: `${f.file}:${f.startLine}:${f.title}`, issue: f, threat: null, proof: [f] })),
    ...(data.threats ?? []).filter(waits).map((t) => ({ id: t.id, issue: t, threat: t, proof: [] })),
  ].sort((a, b) => doubted(a.issue) - doubted(b.issue) || rank(a.issue.severity) - rank(b.issue.severity));
});

const place = ({ issue, threat }) => (threat ? issue.stride ?? '' : `${issue.file}:${issue.startLine}`);
const tab = ({ threat }) => TAGS[threat ? 'threat' : 'code'][0];
const shown = (data, view) => (view.find ? waiting(data).filter((x) => passes(view.find, `${x.issue.severity} ${x.issue.title} ${place(x)} ${tab(x)}`, [severe(x.issue.severity), 'open', x.issue.verdict, x.threat ? 'threat' : 'code'])) : waiting(data));

// Where the chosen issue is now: a scan can add others above it while you read. If it no longer waits, the one
// that took its place.
function chosenIn(list, pick) {
  if (!pick || list[pick.at]?.id === pick.id) return pick?.at ?? 0;
  const at = list.findIndex((x) => x.id === pick.id);
  return at < 0 ? Math.max(0, Math.min(pick.at, list.length - 1)) : at;
}

// Returns { data, view }, with { open } to show an issue where it was found, or { scan } to start a scan.
export function waitingKey(data, view, key) {
  const same = (more) => ({ data, view, ...more });
  if (key === 'r') return same({ scan: true });
  if (view.waiting && (key === 'w' || key === 'escape')) return same({ view: { ...view, waiting: false } });
  const list = shown(data, view);
  const at = chosenIn(list, view.pick);
  const chosen = list[at];
  if (!chosen) return same();
  const by = { pageup: -8, pagedown: 8, space: 8 }[key] ?? step(key);
  if (by) {
    const to = Math.max(0, Math.min(list.length - 1, at + by));
    return same({ view: { ...view, pick: { at: to, id: list[to].id, moved: true } } });
  }
  // It is a ticket at once. The pick is kept, so undoing that brings you back to the same issue.
  if (key === 'a') return { data: decide(data, chosen, 'accepted'), view: { ...view, scroll: 0 } };
  // Only in the list you asked for: pressed once too often on the last ticket, "f" would also dismiss an issue
  // that you have not read.
  if (key === 'f' && view.waiting) return { data: decide(data, chosen, 'false_positive'), view };
  const { file, title, startLine: line } = chosen.issue;
  if (key === 'o' || key === 'return') return same({ open: chosen.threat ? { threat: chosen.id } : { file, title, line } });
  return same();
}

// The keys, for the line at the bottom. Esc stops a scan from any tab but CHAT.
export const waitingHints = (data, view, scanning) => [
  ...(waiting(data).length ? [['j/k', 'move'], ['a', 'make ticket'], ...(view.waiting ? [['f', 'false alarm']] : []), ['Enter', 'details'], ['/', 'filter']] : []),
  ...(view.waiting ? [['w', 'back to tickets']] : scanning ? [['Esc', 'stop the scan']] : [['r', 'scan'], ['Esc', 'chat']])];

// The words for how far along you are.
function wording(data, list, scan) {
  const found = everyFinding(data);
  const threats = data.threats ?? [];
  const all = [...found, ...threats];
  // A scan you stopped leaves its results too, so these say what was found and not that it is done. A file the
  // model failed on has a result with an empty mark.
  const files = Object.values(data.codeResults ?? {}).filter((r) => r.modelHash !== '').length;
  const scanned = all.length + files > 0;
  const count = (n, word) => `${n || 'no'} ${word}${n === 1 ? '' : 's'}${!n && scan.on ? ' yet' : ''}`;
  const press = (key, what) => [[key, 'tealBold'], [` ${what}`, 'dim']];
  const amount = note(count(found.length, 'finding'), count(threats.length, 'threat'));
  const alarms = all.filter((x) => stage(x)[0] === 'false alarm').length;
  return {
    title: list.length || scan.on || !scanned ? 'No tickets yet' : 'No tickets',
    about: list.length ? 'Every issue that you mark as real becomes a ticket here.'
      : scan.on ? 'The scan is running. The issues it finds show up here.'
      : !scanned ? 'Scan this project first. Issues that you mark as real become tickets here.'
      : all.length ? 'No issue waits for your decision, and none is marked as real.'
      : 'No issues found so far. That does not mean the code is safe.',
    boxes: [
      { name: 'SCAN', ...(scan.on ? { status: [`${SPIN[scan.tick % SPIN.length]} scanning now`, 'amber'], notes: amount }
        : scanned ? { status: [`✓ ${count(all.length, 'issue')} found`, 'green'], notes: all.length ? amount : note(`${count(files, 'file')} reviewed`) }
        : { status: ['● start here', 'amber'], notes: note('finds bugs in the code', 'and threats to the app') }) },
      { name: 'DECIDE', ...(list.length ? { status: [`● ${list.length} wait${list.length === 1 ? 's' : ''} for you`, 'amber'], notes: [press('a', 'mark as real'), press('Enter', 'see the details')] }
        : all.length && !scan.on ? { status: ['✓ nothing waits', 'green'], notes: note(...[alarms && count(alarms, 'false alarm'), all.length - alarms && `${all.length - alarms} fixed or risk kept`].filter(Boolean)) }
        : { status: [scanned && !scan.on ? '○ nothing to decide' : '○ after the scan', 'dim'], notes: note('you say which are real', 'and which are not') }) },
      { name: 'FIX', status: ['○ your tickets come here', 'dim'], notes: note('set a status and owner', 'or fix it in Claude Code') },
    ],
    now: list.length ? 1 : scanned || scan.on ? -1 : 0,
    actions: list.length || scan.on ? [] : [[[` r  ${scanned ? 'Scan again' : 'Scan this project'} `, 'bar', { scan: true }]]],
  };
}

// The issues on one line each: the severity, the title, the place and the tab it is on.
function issueLines(list, at, top, rows, room, wide) {
  const places = Math.min(30, list.reduce((most, x) => Math.max(most, width(place(x))), 0));
  return list.slice(top, top + rows).map((x, n) => {
    const on = top + n === at;
    const after = wide ? [['  ', ''], ...fit([[tail(place(x), places), 'dim']], places), ['  ', ''], [tab(x).padEnd(12), 'purple']]
      : [['  ', ''], [tab(x).split(' ')[0].toLowerCase().padEnd(6), 'purple']];
    const title = fit([[x.issue.title, on ? 'bold' : '']], room - 8 - after.reduce((sum, [t]) => sum + width(t), 0));
    return [[on ? '▌ ' : '  ', 'teal'], [short(x.issue.severity).padEnd(6), severe(x.issue.severity)], ...title, ...after].map(([t, look]) => [t, look, { waiting: { at: top + n, id: x.id, moved: true } }]);
  });
}

// The heading and as many of the issues as `rows` can hold, with the chosen one in view.
function listed(data, view, rows, room, wide) {
  const list = shown(data, view);
  // What you see chosen stays chosen, but until you move, a scan that adds worse ones keeps those in view.
  const kept = chosenIn(list, view.pick);
  const at = view.pick?.moved || kept < rows ? kept : 0;
  if (list.length) view.pick = { ...view.pick, at, id: list[at].id };
  view.top = inView(view.top, at, at + 1, rows, list.length);
  const heading = [['WAITING FOR YOUR DECISION', 'brand'], [list.length ? `  ${at + 1} of ${list.length}` : '', 'bold'], ...filterMark(view.find), [wide && list.length > 1 ? '   worst first' : '', 'dim']];
  return { heading, lines: list.length ? issueLines(list, at, view.top, rows, room, wide) : note(view.find ? 'Nothing matches the filter.' : 'Nothing waits for your decision.'),
    above: view.top, below: Math.max(0, list.length - view.top - rows), found: [list.length, waiting(data).length] };
}

// The whole tab without tickets. `scan` says whether one is running: { on, tick }.
export function noTicketLines(data, view, w, height, scan = {}) {
  const all = waiting(data);
  const page = emptyPage({ art: TICKET, steps: true, ...wording(data, all, scan), list: all.length ? {
    count: all.length,
    draw(free, few, room, wide) {
      const rows = Math.min(all.length, MOST, free, Math.max(few, free - 1)); // a line is left empty above the page
      const { heading, lines } = listed(data, view, rows, room, wide);
      return [heading, ...(free - rows > 2 ? [[]] : []), ...lines];
    },
  } : null }, w, height);
  return Object.assign(page, { found: [shown(data, view).length, all.length] });
}

// The same issues on a page of their own, beside your tickets.
export function waitingLines(data, view, w, height, tickets) {
  const room = Math.min(w, 120);
  const { heading, lines, ...rest } = listed(data, view, height - 3, room, w >= 94);
  // As much of it as fits, in whole sentences.
  const about = ['Mark an issue as real to make a ticket of it. Enter shows the details first.', 'Mark an issue as real to make a ticket of it.'].find((t) => t.length <= room) ?? '';
  return Object.assign([spread(heading, button('w', `back to ${counted(tickets, 'ticket')}`), room), [[about, 'dim']], [], ...lines], rest);
}
