// The lines at the top and the bottom of every tab: what project this is and what waits for you, then the keys you
// can press. No files or terminal here.
import { cut, size, spread, width } from './text.js';
import { TABS, CHAT, TICKETS, THREATS, CODE, REDTEAM } from './tabs.js';
import { SEVERITIES, severe, short, waits, remember, keyOf, tail, SPIN } from './parts.js';
import { everyFinding, buildTickets } from './tickets.js';

// How many issues wait for your decision: findings by severity, and threats.
const waiting = remember(['findings', 'codeResults', 'threats'], (data) => {
  const open = everyFinding(data).filter(waits);
  return { any: everyFinding(data).length + data.threats.length, findings: open.length, by: SEVERITIES.map((s) => open.filter((f) => severe(f.severity) === s).length), threats: data.threats.filter(waits).length };
});

// The amber number beside a tab is how much waits for you there. CHAT shows when a chat needs you.
export function tabNotes(state) {
  const { data, chats, tick } = state;
  const count = (n) => (n ? [String(n), 'amber'] : null);
  const { findings, threats } = waiting(data);
  const notes = Array(TABS.length).fill(null);
  notes[CHAT] = state.tab === CHAT ? null : chats.some((c) => c.ask) ? ['?', 'amber'] : chats.some((c) => c.busy) || state.scanIn ? [SPIN[tick % SPIN.length], 'amber'] : chats.some((c) => c.unread) ? ['●', 'green'] : null;
  notes[TICKETS] = count(buildTickets(data).filter((t) => t.status === 'todo' || t.status === 'doing').length);
  notes[THREATS] = count(threats);
  notes[CODE] = count(findings);
  notes[REDTEAM] = count((data.redteam?.scenarios ?? []).filter((s) => s.status !== 'yes' && s.status !== 'no').length);
  return notes;
}

// The name, the project, the button that sends an issue to Claude Code, and what waits. What fits least is left out.
export function titleLine(state, w, canFix) {
  const { any, by, threats } = waiting(state.data);
  const found = (i) => ({ tab: CODE, filter: `is:open is:${SEVERITIES[i]}` });
  const counts = (text, gap) => by.flatMap((n, i) => (n ? [[text(n, i), SEVERITIES[i], found(i)], [gap, '']] : []));
  const full = state.scanning ? [[`${state.scanning}  `, 'amber', { tab: CHAT }]]
    : by.some(Boolean) ? counts((n, i) => `${n} ${short(SEVERITIES[i])}`, '  ')
    : threats ? [[`${threats} threat${threats === 1 ? '' : 's'} to check  `, 'amber', { tab: THREATS, section: 2, filter: 'is:open' }]]
    : any ? [['all triaged ✓  ', 'greenBold']] : [];
  const brief = state.scanning ? [['scanning ', 'amber', { tab: CHAT }]] : counts((n, i) => `${n}${short(SEVERITIES[i])[0]}`, ' ');
  const fix = (text) => (canFix ? [['  ', ''], [` ⚡ ${text} `, 'bar', { fix: true }]] : []);
  const about = [['  threat model + code review', 'dim']];
  const name = [[' ◆ minutes', 'brand']];
  const taken = ([more, button, right]) => size(name) + size(more) + size(button) + size(right) + 4; // the mark before the project
  const long = Math.min(18, width(state.data.repo)) + 2;
  const [more, button, right] = [[about, fix('Fix in Claude'), full], [[], fix('Fix in Claude'), full], [[], fix('Fix'), full], [[], fix('Fix'), brief], [[], fix('Fix'), []]].find((set) => taken(set) + long <= w) ?? [[], [], brief];
  return spread([...name, ...more, [`  ▸ ${cut(state.data.repo, Math.max(0, w - taken([more, button, right]) - 1))}`, 'blue'], ...button], right, w);
}

// 950, 8.2k, 1.3M
export const thousands = (n) => (n < 1000 ? `${n}` : n < 1e6 ? `${+(n / 1000).toFixed(1)}k` : `${+(n / 1e6).toFixed(1)}M`);

// What just happened. "✗" at the start of it says that something failed, "?" that it waits for a key, and "…" at
// its end that it goes on.
function news(text) {
  if (text.startsWith('✗')) return [[' ✗', 'critical'], [text.slice(1), '']];
  if (text.startsWith('?')) return [[' ?', 'amber'], [text.slice(1), 'bold']];
  return [text.endsWith('…') ? [' ●', 'amber'] : [' ✓', 'tealBold'], [` ${text}`, 'dim']];
}

const hint = ([key, what]) => {
  const target = keyOf(key) ? { press: key } : undefined;
  return [[` ${key}`, 'tealBold', target], [` ${what} `, 'dim', target]];
};

// The line while you type a filter. `found` says how many items match, and out of how many.
export function filterLine(find, found, w) {
  const keys = [...(w < 90 ? [] : hint(['↑↓', 'move'])), ...(w < 60 ? [] : hint(['Enter', 'keep'])), ...hint(['Esc', 'clear'])];
  const count = found ? `${found[0]} of ${found[1]}   ` : '';
  const room = w - size(keys) - width(count) - 6;
  return spread([[' / ', 'tealBold'], [tail(find, room), 'bold'], [' ', 'cursor'], [find ? '' : cut(' words to look for, or is:open, is:critical …', room), 'dim']], [[count, 'dim'], ...keys], w);
}

// The keys of this tab, each of which can be clicked. Whole ones only, and the last ones always have room: they
// lead to the rest. What the model has used shrinks before the keys do.
export function footLine(state, hints, w) {
  if (state.flash) return news(state.flash);
  const spans = hints.map(hint);
  const all = size(spans.flat());
  const session = [[` ◈ ${state.settings.session} `, 'purple']];
  const { usage } = state;
  const tokens = usage && `${thousands(usage.tokens)} tokens `;
  const right = [
    ...(usage ? [[[` ctx ${thousands(usage.context)}${usage.window ? `/${thousands(usage.window)}` : ''} · ${tokens}`, 'dim'], ...session], [[` ${tokens}`, 'dim'], ...session]] : []), session, [],
  ].find((set) => w - size(set) >= Math.min(all, w * 0.6));
  const kept = state.tab === CHAT ? 0 : w < 98 ? 1 : 2;
  const last = spans.slice(spans.length - kept).flat();
  let room = w - size(right) - size(last);
  const shown = spans.slice(0, spans.length - kept).filter((one) => {
    const fits = size(one) <= room;
    room = fits ? room - size(one) : 0; // the keys are in order of use, so none is skipped for a shorter one
    return fits;
  });
  return spread([...shown.flat(), ...last], right, w);
}
