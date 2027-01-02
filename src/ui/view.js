// Screen logic: state in, lines of text out. No terminal access here.
import { SETTINGS, DEFAULTS } from '../project/settings.js';
import { crop, fit, paint, size, width } from './text.js';
import { rangesOf, mark, textOf } from './selection.js';
import { TABS, CHAT, TICKETS, THREATS, CODE, GRAPHS, ARTIFACTS, OVERVIEW, PREFS, REDTEAM, HELP, tabRow } from './tabs.js';
import { step, typeInto, filterMark, decisions } from './parts.js';
import { titleLine, footLine, filterLine, tabNotes } from './bars.js';
import { newPalette, paletteKey, overlay } from './find.js';
import { emptyPage, beforeScan, MODEL, RISK } from './empty.js';
import { newChat, chatKey, chatLines, suggestions, tag, reply } from './chat-view.js';
import { chatRow, openChat, showChat, closeChat } from './chat-tabs.js';
import { newModel, modelKey, modelColumns, modelHints, noModel, findModel, findingFor, selected, follow, setSection, setPos, isWide, zoomBy, panBy, toggleWide, setKind } from './threat-model.js';
import { newGraphs, graphKey, graphColumns, graphHints, findGraph, selectNode, setView, flaggedFiles } from './graph-view.js';
import { newArtifacts, artifactKey, artifactColumns, findArtifact, chooseArtifact } from './artifacts.js';
import { newCodeReview, codeKey, codeColumns, codeFinding, findCode, selectFile, selectFinding, openFile, visualColumn, focusFor, openFinding, findingLines, pageBar } from './code-review.js';
import { overviewColumns, nextSteps, notAssessed } from './overview.js';
import { pickerLines } from './model-picker.js';
import { newTickets, ticketKey, ticketLines, chosenTicket, buildTickets } from './tickets.js';
import { waiting, waitingKey, waitingHints, waitingLines, noTicketLines } from './waiting.js';
import { newRedteam, redteamKey, redteamLines, redteamHints, tick } from './redteam.js';
import { newPref, prefKey, prefBar, prefLines, prefHints, setPrefSection, GENERAL } from './integrations.js';
import { change, choose, settingsPage } from './settings-view.js';
import { newHelp, helpLines } from './help.js';

export { TABS, CHAT, TICKETS, THREATS, CODE, GRAPHS, ARTIFACTS, OVERVIEW, PREFS, REDTEAM, HELP } from './tabs.js';
export { editKey } from './settings-view.js';

export const MIN_COLS = 40;
export const MIN_ROWS = 14;
const CHAT_ROW = 18; // the fewest rows with room for the row of chats
const RULED = 18; // and for a line under the names of the columns
const PATH_ROW = 20; // and for the attack path
// Tabs in columns. They keep for themselves which column the keys work in, and where.
const PANEL = { [THREATS]: 'tm', [CODE]: 'code', [GRAPHS]: 'graphs', [ARTIFACTS]: 'art' };
// Tabs with a list that "/" filters, where that is kept, and what changes it.
const FILTERS = {
  [TICKETS]: 'tickets', [THREATS]: 'tm', [CODE]: 'code', [GRAPHS]: 'graphs', [ARTIFACTS]: 'art', [HELP]: 'help',
};
const REFIND = { tm: findModel, code: findCode, graphs: findGraph, art: findArtifact };

export function initialState(data) {
  const chat = newChat();
  // `chat` is the open one of `chats`. `closed` can be brought back, and `scanIn` is the one a scan runs in.
  // `typing` is set while you type a filter, and `palette` while you search everywhere.
  return { data, tab: CHAT, pending: null, chat, chats: [chat], closed: [], row: { first: 0 }, scanIn: null, settings: { ...DEFAULTS }, setting: 0, edit: null, model: 'demo, no model connected', tick: 0, typing: null, palette: null, code: newCodeReview(), graphs: newGraphs(), art: newArtifacts(), help: newHelp(), sizes: {}, last: THREATS, tm: newModel(), pref: newPref(), tickets: newTickets(), redteam: newRedteam(), integrations: { servers: [], skills: [] } };
}

// `last` remembers which review tab you were on, for /finding in Chat, and HELP starts with the tab you left.
const go = (state, tab) => ({ ...state, tab, scroll: 0, typing: null, picker: null, pref: { ...state.pref, form: null, confirm: null, note: null }, last: tab === THREATS || tab === CODE ? tab : state.last,
  help: tab === HELP && state.tab !== HELP ? { ...newHelp(), from: state.tab } : state.help });
// A scan shows its progress on CHAT, and says there what went wrong.
const scan = (state) => ({ ...go(state, CHAT), pending: { type: 'scan' } });
// Links to the code and to the threat model. What they lead to is always shown, whatever the filter there was.
const openCode = (state, { file, title, line }) => ({ ...go(state, CODE), code: openFile(state.data, { ...state.code, find: '' }, file, title, line), pending: null });
const openModel = (state, link) => ({ ...go(state, THREATS), tm: follow(state.data, { ...state.tm, find: '' }, link) });

const noTickets = (state) => !buildTickets(state.data).length;
// TICKETS shows the issues that wait for you while there are no tickets, or when you ask for them.
const showsWaiting = (state) => state.tab === TICKETS && (state.tickets.waiting || noTickets(state));
const alone = (state) => (state.tab === THREATS && isWide(state.tm)) || (state.tab === CODE && state.code.open);

// What a tab shows until the first scan has filled it, or null.
function unscanned({ tab, tm, data }) {
  return tab === THREATS && !tm.form && noModel(data) ? MODEL : tab === OVERVIEW && notAssessed(data) ? RISK : null;
}
export const isBlank = (state) => !!unscanned(state);
// Where "r" scans again and you stay on the tab. An open finding or diagram covers the results, so not there.
export const rescans = (state) => (state.tab === THREATS || state.tab === CODE) && !isBlank(state) && !alone(state);

// Where the filter of the list on the screen is kept, or null if there is no list.
function filtering(state) {
  const { tab, data, tm, tickets } = state;
  const none = isBlank(state) || alone(state) || (tab === THREATS && tm.form) || (tab === TICKETS && (tickets.form || (showsWaiting(state) && !waiting(data).length)));
  return none ? null : FILTERS[tab] ?? null;
}

function setFilter(state, find) {
  const name = filtering(state);
  if (!name) return state;
  return { ...state, [name]: REFIND[name] ? REFIND[name](state.data, state[name], find) : { ...state[name], find } };
}
const startTyping = (state) => {
  const name = filtering(state);
  if (!name) return state;
  // What you type next to a filter you have is another word of it.
  const find = state[name].find.trim();
  return { ...state, typing: { pasting: false }, [name]: { ...state[name], ...(PANEL[state.tab] && { column: 0 }), find: find && `${find} ` } };
};

// Esc closes what is open on a tab, such as a filter or the full-screen diagram, before it leaves the tab.
export const closes = (state) => !!(alone(state) || state[filtering(state)]?.find || (state.tab === TICKETS && state.tickets.waiting && !noTickets(state)));

export function update(state, key) {
  // While a removal waits for its answer, any key is the answer.
  if (state.tab === PREFS && state.pref.confirm && !['shift-tab', 'new-chat'].includes(key)) {
    const { pref, action } = prefKey(state.pref, state.integrations, key);
    return { ...state, pref, pending: action };
  }
  if (key === 'shift-tab') return go(state, (state.tab + 1) % TABS.length);
  if (key === 'new-chat') return openChat(go(state, CHAT));
  if (/^\d$/.test(key)) return go(state, (Number(key) + 9) % 10);
  if (key === '?') return go(state, HELP);
  if (key === '/') return startTyping(state);
  if (key === 'escape' && state[filtering(state)]?.find) return setFilter(state, '');
  // Esc goes home to Chat; from Chat it goes to the threat model.
  if (key === 'escape' && !closes(state)) return go(state, state.tab === CHAT ? THREATS : CHAT);
  if (isBlank(state)) return key === 'r' ? scan(state) : key === 'n' && state.tab === THREATS ? { ...state, tm: modelKey(state.data, setSection(state.tm, 2), 'n').model } : state;
  // `c` sends the selected threat, finding or ticket to Claude Code to fix. The app does the send.
  if (key === 'c' && fixTarget(state)) return { ...state, pending: { type: 'fix' } };
  if (state.tab === OVERVIEW || state.tab === HELP) {
    if (key === 'return' && state.tab === OVERVIEW) return hit(state, nextSteps(state.data)[0].target);
    const by = step(key) || { pageup: -10, pagedown: 10, space: 10 }[key];
    return by ? { ...state, scroll: Math.max(0, (state.scroll ?? 0) + by) } : state;
  }
  if (state.tab === TICKETS) {
    const { data, view, open, scan: again } = (showsWaiting(state) ? waitingKey : ticketKey)(state.data, state.tickets, key);
    const next = told(state, { ...state, data, tickets: view });
    if (again) return scan(next);
    return open?.threat ? openModel(next, { type: 'threat', id: open.threat }) : open ? openCode(next, open) : next;
  }
  if (state.tab === REDTEAM) {
    const { data, view, open, run, report, scan: first } = redteamKey(state.data, state.redteam, key);
    if (first) return scan(state);
    if (open) return openCode({ ...state, redteam: view }, open);
    return { ...state, data, redteam: view, pending: run ? { type: 'redteam' } : report ? { type: 'pentest-report' } : null };
  }
  if (state.tab === CODE) return told(state, { ...state, ...codeKey(state.data, state.code, key) });
  if (state.tab === GRAPHS) return noted(state, { ...state, graphs: graphKey(state.data, state.graphs, key) }, 'graphs');
  if (state.tab === ARTIFACTS) {
    const { art, copy } = artifactKey(state.data, state.art, key, state.chat.log);
    return noted(state, { ...state, art, ...(copy && { pending: { type: 'copy', text: copy }, flash: `Copied ${copy}` }) }, 'art');
  }
  if (state.tab === PREFS) {
    if (key === '[' || key === ']') return { ...state, edit: null, picker: null, pref: setPrefSection(state.pref, state.pref.section + (key === ']' ? 1 : -1)) };
    if (state.pref.section !== GENERAL) {
      const { pref, action } = prefKey(state.pref, state.integrations, key);
      return { ...state, pref, pending: action ?? null };
    }
    if (step(key)) return { ...state, setting: Math.max(0, Math.min(SETTINGS.length - 1, state.setting + step(key))) };
    if (['return', 'space', 'right'].includes(key)) return change(state, state.setting, 1);
    return key === 'left' ? change(state, state.setting, -1) : state;
  }
  if (state.tab === THREATS) {
    const { data, model, action } = modelKey(state.data, state.tm, key);
    if (action?.type === 'open') return openCode({ ...state, tm: model }, action);
    // `pending` carries work only the app can do, such as writing a file or the clipboard.
    return told(state, noted(state, { ...state, data, tm: model, pending: action ?? null }, 'tm'));
  }
  return state;
}

// What a key did is said on the bottom line, the same on every tab. "✗" in front of it says that it did not work.
export function noted(before, after, name) {
  const { note } = after[name];
  return note && note !== before[name].note ? { ...after, flash: note, [name]: { ...after[name], note: '' } } : after;
}

// Says what a decision did, as the issue may leave the list you are in.
function told(before, after) {
  if (after.data === before.data) return after;
  const decided = (data) => {
    const all = [...data.findings, ...Object.values(data.codeResults ?? {}).flatMap((r) => r.findings), ...data.threats];
    return [all.filter((x) => x.decision === 'accepted').length, all.filter((x) => x.decision === 'false_positive').length];
  };
  const [[real, alarms], [realNow, alarmsNow]] = [decided(before.data), decided(after.data)];
  const text = realNow > real ? 'Marked as real. It is in TICKETS now.' : alarmsNow > alarms ? 'Marked as a false alarm.' : realNow < real || alarmsNow < alarms ? 'Decision undone. It waits for you again.' : '';
  return text ? { ...after, flash: text } : after;
}

// Keys while you type a filter or search everywhere. The list behind a filter can still be moved through.
export function finderKey(state, ch, key) {
  if (state.palette) {
    const { palette, target } = paletteKey(state, ch, key, !!fixTarget(state));
    const next = { ...state, palette };
    return target ? hit(next, target) : next;
  }
  const name = filtering(state);
  if (!name) return { ...state, typing: null };
  if (key.name === 'return' && !state.typing.pasting) return { ...state, typing: null, [name]: { ...state[name], find: state[name].find.trim() } };
  if (key.name === 'escape') return { ...setFilter(state, ''), typing: null };
  if (key.name === 'paste-start' || key.name === 'paste-end') return { ...state, typing: { ...state.typing, pasting: key.name === 'paste-start' } };
  if (['up', 'down', 'pageup', 'pagedown'].includes(key.name)) return { ...update(state, key.name), typing: state.typing };
  const typed = typeInto(state[name].find, ch, key);
  if (typed === null) return state;
  // Each letter looks again from where you were, so half a word does not move you on for good. That is where you
  // were before the last letter, unless the list has been moved by something else since, such as an arrow.
  const { from, now } = state.typing;
  const start = state[name] === now ? from : state[name];
  const next = setFilter({ ...state, [name]: start }, typed);
  return { ...next, typing: { ...state.typing, from: start, now: next[name] } };
}
export const openFinder = (state) => ({ ...state, typing: null, palette: newPalette() });

// The keys for the line at the bottom, those you use most first.
function hintsOf(state) {
  const { tab, data } = state;
  if (state.picker) return [['↑↓', 'move'], ['Enter', 'choose'], ['Esc', 'cancel']];
  if (state.edit) return [['Enter', 'save'], ['Ctrl+U', 'clear'], ['Esc', 'cancel']];
  if (tab === TICKETS && state.tickets.form) return [['Enter', 'next / save'], ['↑↓', 'field'], ['← →', 'choose'], ['Ctrl+S', 'save'], ['Esc', 'cancel']];
  if (tab === THREATS && state.tm.form) return [['Enter', 'next / save'], ['↑↓', 'field'], ['Ctrl+S', 'save'], ['Esc', 'cancel']];
  if (tab === PREFS && state.pref.form) return prefHints(state.pref);
  if (tab === CHAT) return [['Enter', 'send'], ['/', 'commands'], ['@', 'tag a finding'], ['Ctrl+T', 'new chat'], ['Ctrl+K', 'search'], ['Esc', 'stop or leave'], ['Ctrl+C', 'quit'], ['⇧Tab', 'next tab']];
  const stop = state.scanning ? ['Esc', 'stop the scan'] : ['Esc', 'chat'];
  const again = state.scanning ? [] : [['r', !state.local ? 'review' : notAssessed(data) ? 'scan' : 'rescan']];
  const fix = fixTarget(state) ? [['c', 'fix→Claude']] : [];
  const filtered = state[filtering(state)]?.find ? [['Esc', 'show all']] : [];
  const judge = tab === CODE ? decisions(codeFinding(data, state.code)) : [];
  const own = isBlank(state) ? [...(state.scanning ? [] : [['r', 'scan']]), ...(tab === THREATS ? [['n', 'write a threat']] : []), stop]
    : tab === TICKETS && showsWaiting(state) ? [...filtered, ...waitingHints(data, state.tickets, !!state.scanning)]
    : tab === TICKETS ? [...filtered, ['j/k', 'move'], ['e', 'edit'], ['s', 'status'], ['o', 'code'], ...fix, ['f', 'false alarm'], ['/', 'filter'], ['w', 'waiting']]
    : tab === THREATS ? [...filtered, ...modelHints(data, state.tm, fix, again)]
    : tab === CODE && state.code.open ? [['Esc', 'back'], ['[ ]', 'tab'], ...judge, ['n', 'next'], ['p', 'previous'], ...fix]
    : tab === CODE ? [...filtered, ['j/k', 'move'], ...(judge.length ? [['Enter', 'open'], ...judge] : again), ['/', 'filter'], ...fix, ...(judge.length ? again : []), ['Tab', 'column']]
    : tab === GRAPHS ? [...filtered, ...graphHints(data, state.graphs)]
    : tab === ARTIFACTS ? [...filtered, ['t', 'threats'], ['c', 'code'], ['s', 'SARIF'], ['h', 'chat'], ['j/k', 'move'], ['y', 'copy path'], ['/', 'filter'], ['Tab', 'preview']]
    : tab === OVERVIEW ? [['Enter', 'next step'], ['j/k', 'scroll'], stop]
    : tab === PREFS ? (state.pref.section === GENERAL ? [['j/k', 'pick'], ['Enter', 'change'], ['← →', 'change'], ['[ ]', 'section'], stop] : prefHints(state.pref, stop))
    : tab === REDTEAM ? redteamHints(data, state.redteam, !!state.scanning, stop)
    : [...filtered, ['j/k', 'scroll'], ['/', 'filter']];
  return [...own, ['⇧Tab', 'next tab'], ['q', 'quit'], ['Ctrl+K', 'search'], tab === HELP ? stop : ['?', 'help']];
}

export function selectedFinding(state) {
  if (state.last !== CODE) return findingFor(state.data, state.tm);
  const finding = codeFinding(state.data, state.code);
  return finding && { ...finding, file: state.data.files[state.code.file] };
}

// The item the "Fix in Claude" button acts on: the selected finding (CODE), threat
// or finding (THREAT MODEL), or ticket (TICKETS), as one normalized shape. Null when
// nothing fixable is selected (e.g. a component or an empty list), so the button hides.
export function fixTarget(state) {
  const { data } = state;
  const finding = (f) => f && { title: f.title ?? f.message, severity: f.severity, file: f.file ?? data.files?.[state.code.file], line: f.startLine ?? f.line, why: f.why, fix: f.fix };
  if (state.tab === CODE) return finding(codeFinding(data, state.code));
  if (state.tab === THREATS) {
    const ref = selected(data, state.tm);
    // Only what you have chosen: on the other sections an issue would be sent that is not on the screen.
    if (ref?.type !== 'threat') return ref?.type === 'fix' ? finding(findingFor(data, state.tm)) : null;
    const t = data.threats.find((x) => x.id === ref.id);
    return t && { title: t.title, severity: t.severity, file: t.files?.[0], line: null, why: t.description, fix: t.mitigation };
  }
  const t = state.tab === TICKETS && !showsWaiting(state) && chosenTicket(data, state.tickets);
  if (!t) return null;
  const p = t.proof?.[0];
  return { title: t.title, severity: t.severity, file: p?.file ?? t.threat?.files?.[0], line: p?.startLine ?? p?.line, why: t.description, fix: t.fix };
}

// The narrowest a column can be made. Below NARROW columns only one is shown, so none can be resized.
const MIN_COLUMN = 20;
const NARROW = 100;
const within = (n, low, high) => Math.max(low, Math.min(high, n));
const columnTabs = [THREATS, CODE, GRAPHS, ARTIFACTS, OVERVIEW];

// The widths of the columns on this tab: the usual ones, unless you have changed them.
export function columnsOf(state, cols) {
  const inner = cols - 4;
  const [left, right] = state.sizes?.[state.tab] ?? [null, null];
  if (state.tab === ARTIFACTS) {
    const first = left === null ? Math.max(28, Math.floor(inner * 0.24)) + 8 : within(Math.round(left * inner), MIN_COLUMN, cols - 3 - MIN_COLUMN);
    return [first, cols - 3 - first];
  }
  let a = left === null ? Math.max(28, Math.floor(inner * 0.24)) : within(Math.round(left * inner), MIN_COLUMN, inner - 2 * MIN_COLUMN);
  const c = right === null ? Math.max(32, Math.floor(inner * 0.3)) : within(Math.round(right * inner), MIN_COLUMN, inner - 2 * MIN_COLUMN);
  a = Math.min(a, inner - c - MIN_COLUMN);
  return [a, inner - a - c, c];
}

// Sets the width of the first column (side 0) or the last (side 1).
function setColumn(state, side, width, cols) {
  const inner = cols - 4;
  const now = columnsOf(state, cols);
  const other = state.tab === ARTIFACTS ? 0 : now[side ? 0 : 2];
  const size = [...(state.sizes[state.tab] ?? [null, null])];
  size[side] = within(width, MIN_COLUMN, state.tab === ARTIFACTS ? cols - 3 - MIN_COLUMN : inner - other - MIN_COLUMN) / inner;
  return { ...state, sizes: { ...state.sizes, [state.tab]: size } };
}

// The target at a cell of the screen, if there is one.
function targetAt(state, { x, y }, cols, rowCount) {
  let right = 0;
  return frame(state, cols, rowCount)[y - 1]?.find(([t]) => (right += width(t)) >= x)?.[2];
}

// The divider at a cell, if there is one there: 0 after the first column, 1 before the last.
export function dividerAt(state, at, cols, rowCount) {
  if (cols < NARROW || rowCount < MIN_ROWS || state.palette || ![...columnTabs, TICKETS].includes(state.tab)) return null;
  return targetAt(state, at, cols, rowCount)?.divider ?? null;
}

// The state with a divider dragged to the screen column x.
export const dragDivider = (state, divider, x, cols) => (state.tab === TICKETS ? setList(state, x - 4, cols) : setColumn(state, divider, divider ? cols - x - 1 : x - 2, cols));

// TICKETS has one divider: the list beside the ticket.
const setList = (state, size, cols) => ({ ...state, sizes: { ...state.sizes, [TICKETS]: [within(size, MIN_COLUMN, cols - 49) / (cols - 4), null] } });
const listNow = (state, cols) => (state.sizes[TICKETS] ? Math.round(state.sizes[TICKETS][0] * (cols - 4)) : Math.floor((cols - 4) * 0.33));

// Saved by name, so a new tab does not hand one tab's widths to another. Older files used the tab's number.
export const sizesByName = (sizes) => Object.fromEntries(Object.entries(sizes).map(([tab, size]) => [TABS[tab], size]));
export const sizesByTab = (saved) => Object.fromEntries(Object.entries(saved).map(([name, size]) => [/^\d+$/.test(name) ? Number(name) + (Number(name) ? 1 : 0) : TABS.indexOf(name), size]).filter(([tab]) => tab >= 0));

// < and > make the chosen column narrower or wider, = puts the usual widths back.
export function sizeKey(state, ch, cols) {
  if (cols < NARROW || isBlank(state) || ![...columnTabs, TICKETS].includes(state.tab)) return state;
  if (ch === '=') {
    const { [state.tab]: _, ...sizes } = state.sizes;
    return { ...state, sizes };
  }
  const by = ch === '>' ? 4 : -4;
  if (state.tab === TICKETS) return setList(state, listNow(state, cols) + by, cols);
  const now = columnsOf(state, cols);
  const column = focusOf(state);
  // The middle column grows by taking from the last one.
  if (column === 0) return setColumn(state, 0, now[0] + by, cols);
  if (state.tab === ARTIFACTS) return setColumn(state, 0, now[0] - by, cols);
  return setColumn(state, 1, now[2] + (column === 1 ? -by : by), cols);
}

// The column that the keys work in.
const focusOf = (state) => (state.tab === CODE ? visualColumn(state.code.column) : state[PANEL[state.tab]]?.column ?? 0);

// Turns one column by a number of steps. The keys stay with the column they were in.
function turn(state, focus, by) {
  const panel = PANEL[state.tab];
  const before = state[panel]?.column;
  let next = panel ? { ...state, [panel]: { ...state[panel], column: focus ?? before } } : state;
  for (let i = 0; i < Math.abs(by); i++) next = update(next, by > 0 ? 'down' : 'up');
  return panel ? { ...next, [panel]: { ...next[panel], column: before } } : next;
}

// The wheel moves what is under the pointer: a list by one item, a text by three lines.
export function wheel(state, { x, y, wheel: way }, cols, rowCount) {
  const by = way === 'up' ? -1 : 1;
  if (state.palette) return finderKey(state, '', { name: way });
  if (cols < MIN_COLS || rowCount < MIN_ROWS) return state;
  let right = 0;
  let column = 0;
  let borders = 0;
  let over;
  for (const [text, , target] of frame(state, cols, rowCount)[y - 1] ?? []) {
    right += width(text);
    if (right >= x) over ??= target ?? {};
    if (!target || !('divider' in target || 'split' in target)) continue;
    borders++;
    if (right < x) column++;
  }
  if (state.tab === PREFS && state.pref.confirm) return state; // a key would be the answer
  if (state.tab === PREFS || showsWaiting(state)) return update(state, way);
  // These two draw a list and a text side by side, and on a narrow screen the text alone.
  const text = state.tab === TICKETS ? 'tickets' : state.tab === REDTEAM ? 'redteam' : null;
  if (text) return borders && !column ? update(state, way) : { ...state, [text]: { ...state[text], scroll: Math.max(0, state[text].scroll + 3 * by) } };
  if (!PANEL[state.tab] || alone(state) || isBlank(state)) return turn(state, null, 3 * by);
  const at = borders ? column : focusOf(state);
  return turn(state, state.tab === CODE ? (at === 1 ? ('file' in (over ?? {}) ? 1 : 2) : focusFor(at)) : at, at || state.tab === GRAPHS ? 3 * by : by);
}

// Which columns are shown, how wide they are, and which one the keys work in.
function layout(state, cols) {
  const w = cols - 2;
  if (!columnTabs.includes(state.tab) || isBlank(state) || (state.tab === CODE && state.code.open)) return { shown: [0], widths: [w], column: 0 };
  if (state.tab === THREATS && isWide(state.tm)) return { shown: [1], widths: [w], column: 1 };
  const column = focusOf(state);
  if (cols < NARROW) return { shown: [state.tab === OVERVIEW ? 0 : column], widths: [w], column };
  const widths = columnsOf(state, cols);
  return { shown: [...widths.keys()], widths, column };
}

// What a tab draws: `blocks` of lines, one for each column shown, and for some `titles` of all its columns.
// A block may say how much of it is out of sight, `above` and `below`, and how many items the filter `found`.
function draw(state, cols, height, { shown, widths }) {
  const { data, tab } = state;
  const w = cols - 2;
  const compact = state.settings.spacing === 'compact';
  const scanning = { on: !!state.scanning, tick: state.tick };
  const empty = unscanned(state);
  if (empty) return { blocks: [emptyPage(beforeScan(empty, scanning), w - 2, height)] };
  if (tab === CODE && state.code.open) return { blocks: [findingLines(data, state.code, w - 2, height)] };
  if (PANEL[tab]) {
    // One column alone has the whole width.
    const sizes = shown.length > 1 ? widths : [w, w, w];
    const made = tab === THREATS ? modelColumns(data, state.tm, sizes, height, w, state.tick, compact)
      : tab === CODE ? codeColumns(data, state.code, sizes, height, state.tick, { compact, scan: scanning, local: state.local })
      : tab === GRAPHS ? graphColumns({ ...data, flaggedFiles: () => flaggedFiles(data) }, state.graphs, sizes, height)
      : artifactColumns(data, state.art, sizes, height);
    return { ...made, blocks: shown.map((c) => made.blocks[c]) };
  }
  if (tab === CHAT) {
    return { blocks: [chatLines(state.chat, w - 1, height, {
      model: state.model, tick: state.tick, data,
      progress: !state.scanIn || state.scanIn === state.chat ? state.progress : null, // beside the scan's own chat only
      place: height + 8 < CHAT_ROW && state.chats.length > 1 ? `chat ${state.chats.indexOf(state.chat) + 1} of ${state.chats.length}` : '',
    })] };
  }
  if (tab === REDTEAM) return { blocks: [redteamLines(data, state.redteam, w - 2, height, state.tick, { ...scanning, compact })] };
  if (tab === TICKETS) {
    if (noTickets(state)) return { blocks: [noTicketLines(data, state.tickets, w - 2, height, scanning)] };
    if (state.tickets.waiting) return { blocks: [waitingLines(data, state.tickets, w - 2, height, buildTickets(data).length)] };
    return { blocks: [ticketLines(data, state.tickets, w - 2, height, state.sizes?.[TICKETS] && Math.round(state.sizes[TICKETS][0] * (cols - 4)), { compact, waiting: waiting(data).length })] };
  }
  if (tab === PREFS) return { blocks: [state.picker ? pickerLines(state.picker, state.settings.customModel, w - 2, height) : state.pref.section === GENERAL ? settingsPage(state, w - 2, height) : prefLines(state.pref, state.integrations, w - 2, height)] };
  if (tab === HELP) {
    const lines = helpLines(state.help, state.scroll ?? 0, w - 2, height);
    state.scroll = lines.top;
    return { blocks: [lines] };
  }
  const all = overviewColumns(data, shown.length > 1 ? widths : [w, w, w], state.lastScan?.());
  const columns = shown.length > 1 ? all : [all.flatMap((b) => [...b, []])];
  // All columns scroll together; only the layout knows how far there is to go.
  const long = Math.max(...columns.map((b) => b.length));
  state.scroll = Math.min(state.scroll ?? 0, Math.max(0, long - height));
  return { blocks: columns.map((b) => Object.assign(b.slice(state.scroll), { above: 0, below: Math.max(0, b.length - state.scroll - height) })) };
}

// The whole screen as span lines, before colors.
export function frame(state, cols, rowCount) {
  const w = cols - 2;
  const place = layout(state, cols);
  const { shown, widths, column } = place;
  const open = state.tab === CODE && state.code.open;
  const named = PANEL[state.tab] && !isBlank(state) && !open;
  const model = named && state.tab === THREATS;
  // SETTINGS and an open finding have their own row of tabs under the main one, and CHAT has its chats there.
  const sections = state.tab === PREFS ? prefBar(state.pref, state.integrations) : open ? pageBar(state.code) : null;
  const chats = state.tab === CHAT && rowCount >= CHAT_ROW ? chatRow(state, w) : null;
  const path = model && rowCount >= PATH_ROW;
  const ruled = named && rowCount >= RULED;
  const height = rowCount - 8 - (sections || chats || model ? 2 : 0) - (path ? 2 : 0) - (named ? 1 : 0) - (ruled ? 1 : 0);
  const { blocks, titles, bar: own, under: below, path: steps } = draw(state, cols, height, place);

  // A line across the screen. With `side` it says how much of each column is out of sight on that side.
  const rule = (l, m, r, side) => [[l, 'frame'], ...widths.flatMap((n, i) => {
    const more = blocks[i]?.[side];
    const text = side && more ? ` ${side === 'above' ? '↑' : '↓'} ${more} more ` : '';
    return [['─'.repeat(n - width(text) - (text ? 1 : 0)), 'frame'], ...(text ? [[text, 'teal', { turn: side === 'above' ? -1 : 1, at: shown[i] }], ['─', 'frame']] : []), [i < widths.length - 1 ? m : r, 'frame']];
  })];
  const side = ['│', 'frame'];
  const full = (spans) => [side, ...fit(spans, w), side];
  // A line between two columns can be dragged.
  const after = (c) => (c < shown.length - 1 ? ['│', 'frame', { divider: c }] : side);
  // The line under a row of tabs, heavier beneath the chosen one. A column that starts there still joins it.
  const underline = ([from, to], line = rule('├', '─', '┤')) => [
    ...crop(line, 0, from + 1),
    ...crop(line, from + 1, to + 1).map(([text, , target]) => [text.replaceAll('─', '━').replaceAll('┬', '┯'), 'teal', target]),
    ...crop(line, to + 1, cols),
  ];

  const canFix = !!fixTarget(state);
  const tabs = tabRow(state.tab, tabNotes(state), w);
  // The line above the columns is the one that can say what is out of sight.
  const last = ruled ? undefined : 'above';
  const above = own ? [underline(tabs.under), full(own), ...(path ? [underline(below), full(steps), rule('├', '┬', '┤')] : [underline(below, rule('├', '┬', '┤', last))])]
    : sections ? [underline(tabs.under), full(sections.bar), underline(sections.under, rule('├', '┬', '┤', 'above'))]
    : chats ? [underline(tabs.under, [[chats.above, 'frame']]), full(chats.bar), [[chats.below, 'frame']]] : [underline(tabs.under, rule('├', '┬', '┤', last))];
  const out = [[['╭' + '─'.repeat(w) + '╮', 'frame']], full(titleLine(state, w, canFix)), rule('├', '─', '┤'), full(tabs.spans), ...above];
  if (named) {
    const title = (c, more) => [` ${titles[c].name}${more ? `  ${more}` : ''} `, c === column ? 'bar' : 'tealBold', { column: c }];
    // Without room for both, what a list is filtered by goes before how many of it are left.
    const heading = (c, room) => {
      const filter = c ? [] : filterMark(state[FILTERS[state.tab]].find);
      const line = [title(c, titles[c].more), ...filter];
      return filter.length && size(line) > room ? [title(c), ...filter] : line;
    };
    // One column alone is named beside the others, so you can see that they are there.
    const others = titles.flatMap((_, c) => (c === column ? [] : [[' ', ''], title(c)]));
    out.push(shown.length > 1 || alone(state) ? [side, ...shown.flatMap((c, i) => [...fit(heading(c, widths[i]), widths[i]), after(i)])] : full([...heading(column, w - size(others)), ...others]));
  }
  if (ruled) out.push(rule('├', '┼', '┤', 'above'));
  for (let i = 0; i < height; i++) {
    const first = blocks[0][i]?.[0];
    if (first?.[2]?.rule) {
      const label = blocks[0][i].slice(1);
      const long = label.reduce((n, [t]) => n + width(t), 0);
      out.push([['├', 'frame'], ['─'.repeat(Math.max(0, w - long - 1)), first[1]], ...label, ['─'.repeat(Math.min(1, w - long)), first[1]], ['┤', 'frame']]);
    } else out.push([side, ...shown.flatMap((_, c) => [...fit([[' ', ''], ...(blocks[c][i] ?? [])], widths[c]), after(c)])]);
  }
  out.push(rule('├', '┴', '┤', 'below'), full(state.typing ? filterLine(state[filtering(state)]?.find ?? '', blocks[0].found, w) : footLine(state, hintsOf(state), w)), [['╰' + '─'.repeat(w) + '╯', 'frame']]);
  return state.palette ? overlay(out, state, canFix, cols) : out;
}

// The screen as one write. Each line is cleared before it is written, never after: once a line has
// filled the last column, some terminals apply "clear to the end" to that column and wipe the right border.
// Given the lines already on the screen, only those that differ are written.
export function redraw(lines, rows, before) {
  const clearBelow = lines.length < rows;
  let body;
  if (!before) body = `\x1b[H${lines.map((l) => `\x1b[K${l}`).join('\r\n')}${clearBelow ? '\r\n\x1b[J' : ''}`;
  else {
    body = lines.map((l, i) => (l === before[i] ? '' : `\x1b[${i + 1};1H\x1b[K${l}`)).join('');
    if (before.length > lines.length && clearBelow) body += `\x1b[${lines.length + 1};1H\x1b[J`;
  }
  return body && `\x1b[?2026h${body}\x1b[?2026l`;
}

export function render(state, cols, rowCount, { color = false, exact = false } = {}) {
  if (cols < MIN_COLS || rowCount < MIN_ROWS) return [`Too small: need ${MIN_COLS}x${MIN_ROWS}. q quits.`.slice(0, cols)];
  const lines = frame(state, cols, rowCount);
  if (state.selection) {
    for (const { y, first, last } of rangesOf(plain(lines), state.selection.from, state.selection.to)) lines[y - 1] = mark(lines[y - 1], first, last);
  }
  // A selection is shown even with colours off.
  return lines.map((line) => (color || !state.selection ? paint(line, color, state.settings, exact) : line.map((span) => paint([span], span[1] === 'selected')).join('')));
}

const plain = (lines) => lines.map((line) => line.map(([t]) => t).join(''));

// The text a drag from one cell to another has selected.
export const selectedText = (state, { from, to }, cols, rowCount) => textOf(plain(frame(state, cols, rowCount)), from, to);

// What a left click at a 1-based cell does.
export function click(state, at, cols, rowCount) {
  if (cols < MIN_COLS || rowCount < MIN_ROWS) return state;
  const target = targetAt(state, at, cols, rowCount);
  return target ? hit(state, target) : state;
}

// Goes to a tab, and there to what the target names.
function goTo(state, target) {
  let next = go(state, target.tab);
  if ('pref' in target) next = { ...next, edit: null, pref: setPrefSection(next.pref, target.pref) };
  if ('row' in target) next = { ...next, setting: target.row };
  if ('section' in target) next = { ...next, tm: setSection(next.tm, target.section) };
  // Only a list can be filtered, so what is open on top of it is closed.
  if ('filter' in target) next = setFilter({ ...next, code: openFinding(next.code, false), tickets: { ...next.tickets, form: null, waiting: false } }, target.filter);
  if ('ticket' in target) next = { ...next, tickets: { ...next.tickets, ticket: target.ticket, scroll: 0 } };
  if ('judge' in target) next = { ...next, tickets: { ...next.tickets, form: null, find: '', waiting: true } };
  return 'press' in target ? { ...next, pending: { type: 'press', key: target.press } } : next;
}

// What a click on a target does, or choosing it in the search.
export function hit(state, target) {
  if ('shut' in target) return { ...state, palette: null };
  if ('go' in target) return hit({ ...state, palette: null }, target.go);
  // A key named on the screen is pressed for you, by the app.
  if ('press' in target && !('tab' in target)) return { ...state, pending: { type: 'press', key: target.press } };
  if (state.tm.form && state.tab === THREATS) return state;
  if (state.edit || state.typing) state = { ...state, edit: null, typing: null };
  if ('tab' in target) return goTo(state, target);
  if ('chat' in target) return showChat(state, target.chat);
  if ('closeChat' in target) return closeChat(state, target.closeChat);
  if ('newChat' in target) return openChat(go(state, CHAT));
  if ('fix' in target) return { ...state, pending: { type: 'fix' } };
  if ('stop' in target || 'quit' in target) return { ...state, pending: { type: 'stop' in target ? 'stop' : 'quit' } };
  if ('command' in target) return { ...go(state, CHAT), pending: { type: 'command', text: target.command } };
  if ('scan' in target) return scan(state);
  if ('typing' in target) return startTyping(state);
  if ('filter' in target) return setFilter(state, target.filter);
  if ('suggest' in target) {
    const choice = suggestions(state.chat)[target.suggest];
    if (choice?.mention) tag(state.chat, choice);
    else if (choice) state.chat.input = `${choice.text} `;
    return { ...state };
  }
  if ('say' in target) {
    state.chat.input = target.say;
    return { ...state };
  }
  if ('answer' in target) {
    reply(state.chat, target.answer);
    return { ...state };
  }
  if ('turn' in target) {
    if (state.tab === CHAT) {
      chatKey(state.chat, '', { name: target.turn < 0 ? 'pageup' : 'pagedown' });
      return { ...state };
    }
    if (state.tab === PREFS) return turn(state, null, target.turn * 5);
    if (!PANEL[state.tab] || alone(state)) return showsWaiting(state) ? turn(state, null, target.turn * 5) : update(state, target.turn < 0 ? 'pageup' : 'pagedown');
    // Above the middle column of CODE are its files, and below it the code. A mark between the two says which it means.
    const focus = state.tab === CODE ? target.focus ?? [0, target.turn < 0 ? 1 : 2, 3][target.at] : target.at;
    return turn(state, focus, target.turn * (target.at ? 10 : 5));
  }
  if ('check' in target) return { ...state, data: tick(state.data, state.redteam.pick, target.check) };
  if ('attack' in target) return { ...state, redteam: { ...state.redteam, pick: target.attack, scroll: 0 } };
  if ('ticket' in target) return { ...state, tickets: { ...state.tickets, ticket: target.ticket, scroll: 0, form: null } };
  if ('waiting' in target) return update({ ...state, tickets: { ...state.tickets, pick: target.waiting } }, 'return');
  if ('edit' in target) return update(state, 'e');
  if ('field' in target) return { ...state, tickets: { ...state.tickets, form: { ...state.tickets.form, at: target.field } } };
  if ('pref' in target) return { ...state, edit: null, picker: null, pref: setPrefSection(state.pref, target.pref) };
  if ('prefRow' in target) {
    const picked = { ...state, pref: { ...state.pref, row: target.prefRow, confirm: null, note: null } };
    // The last row is the button that adds one.
    return target.prefRow >= (state.pref.section === 1 ? state.integrations.servers : state.integrations.skills).length ? update(picked, 'return') : picked;
  }
  // The keys stay with the list you clicked in: column 1 is the files.
  if ('file' in target) return { ...state, code: { ...selectFile(state.data, state.code, target.file), column: 1 } };
  if ('node' in target) return { ...state, graphs: { ...selectNode(state.graphs, state.graphs.files.indexOf(target.node)), column: state.graphs.column } };
  if ('view' in target) return { ...state, graphs: setView(state.graphs, target.view) };
  if ('artifact' in target) return { ...state, art: { ...chooseArtifact(state.art, target.artifact), column: 0 } };
  if ('finding' in target) return { ...state, code: openFinding(selectFinding(state.data, state.code, target.finding)) };
  if ('back' in target) return { ...state, code: openFinding(state.code, false) };
  if ('page' in target) return { ...state, code: { ...state.code, page: target.page, view: null } };
  if ('section' in target) return { ...state, tm: setSection(state.tm, target.section) };
  if ('kind' in target) return { ...state, tm: setKind(state.tm, target.kind) };
  if ('item' in target) return { ...state, tm: { ...setPos(state.data, state.tm, target.item), column: isWide(state.tm) ? 1 : 0 } };
  if ('zoom' in target) return { ...state, tm: zoomBy(state.tm, target.zoom) };
  if ('pan' in target) return { ...state, tm: panBy(state.tm, target.pan) };
  if ('wide' in target) return { ...state, tm: toggleWide(state.tm) };
  if ('link' in target && target.link.type === 'code') return openCode(state, { file: target.link.id, title: target.link.title, line: target.link.line });
  if ('link' in target) return openModel(state, target.link);
  if ('pick' in target) return { ...state, pending: { type: 'pick', name: target.pick } };
  if ('value' in target) return choose(state, target.setting, target.value);
  if ('setting' in target) return change(state, target.setting, 1);
  if ('column' in target && state.tab === CODE) return { ...state, code: { ...state.code, column: focusFor(target.column) } };
  if ('column' in target && PANEL[state.tab]) return { ...state, [PANEL[state.tab]]: { ...state[PANEL[state.tab]], column: target.column } };
  return state;
}
