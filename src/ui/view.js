// Screen logic: state in, lines of text out. No terminal access here.
import { CLASSES } from '../scan/classes.js';
import { rangesOf, mark, textOf } from './selection.js';
import { fit, spread, wrap, paint, width } from './text.js';
import { highlight } from './highlight.js';
import { newChat, chatLines, suggestions, tag } from './chat-view.js';
import { chatRow, openChat, showChat, closeChat } from './chat-tabs.js';
import { newModel, modelKey, modelColumns, findingFor, selected, follow, setSection, setPos, isWide, zoomBy, panBy, toggleWide, setKind } from './threat-model.js';
import { newGraphs, graphKey, graphColumns, selectNode } from './graph-view.js';
import { newArtifacts, artifactKey, artifactColumns, allFindings } from './artifacts.js';
import { newCodeReview, codeKey, codeColumns, codeFinding, selectFile, selectFinding, openFile, visualColumn, focusFor, openFinding, findingLines, pageBar } from './code-review.js';
import { SETTINGS, DEFAULTS, show, checkValue } from '../project/settings.js';
import { overviewColumns } from './overview.js';
import { pickerLines } from './model-picker.js';
import { clean } from './text.js';
import { newTickets, ticketKey, ticketLines, buildTickets } from './tickets.js';
import { newRedteam, redteamKey, redteamLines, tick } from './redteam.js';
import { newPref, prefKey, prefBar, prefLines, prefHints, setPrefSection, GENERAL } from './integrations.js';

export const TABS = ['CHAT', 'TICKETS', 'THREAT MODEL', 'SECURE CODE REVIEW', 'GRAPHS', 'ARTIFACTS', 'OVERVIEW', 'SETTINGS', 'PENTEST', 'HELP'];
export const [CHAT, TICKETS, THREATS, CODE, GRAPHS, ARTIFACTS, OVERVIEW, PREFS, REDTEAM, HELP] = TABS.keys();
const SHORT_TABS = ['CHAT', 'TICKET', 'THREAT', 'CODE', 'GRAPH', 'FILES', 'STATS', 'SET', 'PEN', 'HELP'];
const TINY_TABS = ['CHAT', 'TKT', 'THR', 'CODE', 'GRF', 'ART', 'STAT', 'SET', 'PEN', '?'];
// Tabs that keep their own column focus, and where.
const PANEL = { [THREATS]: 'tm', [CODE]: 'code', [GRAPHS]: 'graphs', [ARTIFACTS]: 'art' };

// The longest set of names that fits the width.
function tabLabels(w) {
  const pad = (names, n) => names.map((name) => ' '.repeat(n) + name + ' '.repeat(n));
  return [pad(TABS, 2), pad(TABS, 1), pad(SHORT_TABS, 1), SHORT_TABS].find((labels) => labels.join(' ').length + 1 <= w) ?? TINY_TABS;
}
const SEVERITIES = ['critical', 'high', 'medium', 'low'];
const SHORT = { critical: 'CRIT', high: 'HIGH', medium: 'MED', low: 'LOW' };
const STATUS = {
  accepted: ['✓ accepted', 'green'], false_positive: ['✗ false positive', 'dim'], open: ['● open', 'amber'],
  none: ['✓ no findings', 'green'], unreviewed: ['○ not reviewed', 'purple'],
};
export const MIN_COLS = 40;
export const MIN_ROWS = 14;
const CHAT_ROW = 18; // the fewest rows with room for the row of chats

// One row per finding, plus one for each threat that has none, so gaps stay visible.
export function rows({ threats, findings, reviewed }) {
  const out = [];
  for (const threat of threats) {
    const mine = findings.filter((f) => f.threatId === threat.id);
    if (!mine.length) out.push({ threat, finding: null, status: threat.id in reviewed ? 'none' : 'unreviewed' });
    for (const finding of mine) out.push({ threat, finding, status: finding.decision ?? 'open' });
  }
  // Code findings need no threat.
  for (const finding of findings.filter((f) => !threats.some((t) => t.id === f.threatId))) out.push({ threat: null, finding, status: finding.decision ?? 'open' });
  return out;
}

export function initialState(data) {
  const chat = newChat();
  // `chat` is the open one of `chats`. `closed` can be brought back, and `scanIn` is the one a scan runs in.
  return { data, tab: CHAT, column: 0, pending: null, chat, chats: [chat], closed: [], row: { first: 0 }, scanIn: null, settings: { ...DEFAULTS }, setting: 0, edit: null, model: 'demo, no model connected', tick: 0, code: newCodeReview(), graphs: newGraphs(), art: newArtifacts(), sizes: {}, last: THREATS, tm: newModel(), pref: newPref(), tickets: newTickets(), redteam: newRedteam(), integrations: { servers: [], skills: [] } };
}

// Moves a choice to its next or previous value, or starts typing into a text setting.
function change(state, i, step) {
  const { key, values, type } = SETTINGS[i];
  if (type === 'action') return { ...state, setting: i, pending: { type: 'test' } };
  // With a proxy the model is chosen from its list, which the app has to fetch.
  if (key === 'customModel' && state.settings.apiUrl) return { ...state, setting: i, picker: { loading: true }, pending: { type: 'models' } };
  // A secret starts empty, so it is retyped whole and never shown.
  if (!values) return { ...state, setting: i, edit: { key, value: type === 'secret' ? '' : state.settings[key], error: '', pasting: false } };
  const value = values[(values.indexOf(state.settings[key]) + step + values.length) % values.length];
  return { ...state, setting: i, settings: { ...state.settings, [key]: value } };
}

// A key press while a text setting is being typed.
export function editKey(state, ch, key) {
  const edit = { ...state.edit };
  if (key.name === 'escape') return { ...state, edit: null };
  if (key.name === 'paste-start') edit.pasting = true;
  else if (key.name === 'paste-end') edit.pasting = false;
  else if (key.name === 'return' || key.name === 'enter') {
    if (!edit.pasting) {
      try {
        return { ...state, edit: null, settings: { ...state.settings, [edit.key]: checkValue(edit.key, edit.value) } };
      } catch (err) {
        edit.error = err.message;
      }
    }
  } else if (key.name === 'backspace') edit.value = [...edit.value].slice(0, -1).join('');
  else if (key.ctrl && key.name === 'u') edit.value = '';
  else if (!key.ctrl && !key.meta && ch) Object.assign(edit, { value: edit.value + clean(ch.replace(/[\r\n]+/g, '')), error: '' });
  return { ...state, edit };
}

// Follows a link from the threat model to the code.
const openCode = (state, { file, title }) => ({ ...go(state, CODE), code: openFile(state.data, state.code, file, title), pending: null });

// `last` remembers which review tab you were on, for /finding in Chat.
const go = (state, tab) => ({ ...state, tab, scroll: 0, picker: null, pref: { ...state.pref, form: null, confirm: null, note: null }, last: tab === THREATS || tab === CODE ? tab : state.last });

export function update(state, key) {
  const delta = key === 'up' || key === 'k' ? -1 : key === 'down' || key === 'j' ? 1 : 0;
  // While a removal waits for its answer, any key is the answer.
  if (state.tab === PREFS && state.pref.confirm && !['shift-tab', 'new-chat'].includes(key)) {
    const { pref, action } = prefKey(state.pref, state.integrations, key);
    return { ...state, pref, pending: action };
  }
  if (key === 'shift-tab') return go(state, (state.tab + 1) % TABS.length);
  if (key === 'new-chat') return openChat(go(state, CHAT));
  if (TABS[Number(key) - 1]) return go(state, Number(key) - 1);
  if (key === '?') return go(state, HELP);
  // Esc goes home to Chat; from Chat it goes to the threat model.
  // Esc closes the full-screen diagram before it leaves the tab.
  if (key === 'escape' && !(state.tab === THREATS && isWide(state.tm)) && !(state.tab === CODE && state.code.open)) return go(state, state.tab === CHAT ? THREATS : CHAT);
  // `c` sends the selected threat, finding or ticket to Claude Code to fix. The app does the send.
  if (key === 'c' && (state.tab === CODE || state.tab === THREATS || state.tab === TICKETS) && fixTarget(state)) return { ...state, pending: { type: 'fix' } };
  if (state.tab === OVERVIEW || state.tab === HELP) {
    const by = delta || (key === 'pageup' ? -10 : key === 'pagedown' ? 10 : 0);
    return by ? { ...state, scroll: Math.max(0, (state.scroll ?? 0) + by) } : state;
  }
  if (state.tab === TICKETS) {
    const { data, view, open } = ticketKey(state.data, state.tickets, key);
    return open ? openCode({ ...state, data, tickets: view }, open) : { ...state, data, tickets: view };
  }
  if (state.tab === REDTEAM) {
    const { data, view, open, run, report } = redteamKey(state.data, state.redteam, key);
    if (open) return openCode({ ...state, redteam: view }, open);
    return { ...state, data, redteam: view, pending: run ? { type: 'redteam' } : report ? { type: 'pentest-report' } : null };
  }
  if (state.tab === CODE) return { ...state, ...codeKey(state.data, state.code, key) };
  if (state.tab === GRAPHS) return { ...state, graphs: graphKey(state.data, state.graphs, key) };
  if (state.tab === ARTIFACTS) return { ...state, art: artifactKey(state.data, state.art, key, state.chat.log) };
  if (state.tab === PREFS) {
    if (key === '[' || key === ']') return { ...state, edit: null, picker: null, pref: setPrefSection(state.pref, state.pref.section + (key === ']' ? 1 : -1)) };
    if (state.pref.section !== GENERAL) {
      const { pref, action } = prefKey(state.pref, state.integrations, key);
      return { ...state, pref, pending: action ?? null };
    }
    if (delta) return { ...state, setting: Math.max(0, Math.min(SETTINGS.length - 1, state.setting + delta)) };
    if (['return', 'space', 'right'].includes(key)) return change(state, state.setting, 1);
    return key === 'left' ? change(state, state.setting, -1) : state;
  }
  if (state.tab === THREATS) {
    const { data, model, action } = modelKey(state.data, state.tm, key);
    if (action?.type === 'open') return openCode({ ...state, tm: model }, action);
    // `pending` carries work only the app can do, such as writing a file or the clipboard.
    return { ...state, data, tm: model, pending: action ?? null };
  }
  return state;
}

const heading = (text, style = 'tealBold') => [[text, style]];
const para = (text, w, style = '') => wrap(text, w).map((t) => [[t, style]]);

const KEYS = [['click', 'open a tab, or pick a threat, file or finding'], ['Shift+Tab', 'next tab, from anywhere'], ['1 to 9', 'jump to a tab, outside Chat'],
  ['CHAT', '+ or Ctrl+T opens another chat, × or Ctrl+W closes this one'], ['', '← → (nothing typed) or Alt+1 to 9 switch, /reopen undoes a close'],
  ['PENTEST', 'r build, j k pick, space more, t tick a test step, v reproduced or not'], ['', 'f best fixes, x save report, o open code, Esc stop'],
  ['TICKETS', 'e edit, s status, u reopen, f false alarm, o open code'], ['THREATS', 'a real (makes a ticket), f false alarm, u undo'],
  ['⚡ Fix', 'the button (or c) sends the chosen threat, finding or ticket to a running Claude Code session (minutes claude) to fix'],
  ['Tab ← →', 'switch column'], ['< > =', 'narrow, widen or reset the column, or drag the line'], ['j k ↑ ↓', 'move or scroll the column'], ['wheel', 'move or scroll the column'],
  ['THREAT MODEL', '[ ] section, Enter follow, o open code, ⌫ back, e edit, n new, PgUp PgDn scroll'], ['', 's fix status, p copy fix, r review threat, x export plan'], ['DFD', '+ - zoom, h l move sideways, z full screen'], ['COMPONENTS', 'v or click: all, stateless, stateful'],
  ['FINDING', 'click or Enter opens it, [ ] tab, n p next or previous, Esc back'],
  ['r', 'review the chosen file (SECURE CODE REVIEW), PgUp PgDn scroll code'], ['a', 'accept the finding'], ['f', 'mark as false positive'], ['u', 'undo your decision'],
  ['GRAPHS', 'v calls, imports or data flow, d depth, e export file, w export all, r rebuild'], ['ARTIFACTS', 't threats, c code, s SARIF, h chat'],
  ['Esc', 'stop a review, or back to Chat'], ['Ctrl+L', 'draw the screen again'], ['q', 'quit'],
  ['In Settings', '[ ] section, j k pick, Enter or ← → change, or click'], ['', 'MCP servers and skills: n add, x remove, t test a server'], ['In Chat', '/swarm [folder] sends every hunter; /code @name [folder] one (below)'], ['', '@ tags a finding, Enter send, Esc stop or leave, ↑ ↓ scroll, Ctrl+C quit']];

const HINTS = [
  [['Enter', 'send'], ['Ctrl+T', 'new chat'], ['Shift+Tab', 'next tab'], ['/help', 'commands'], ['Esc', 'stop or leave'], ['↑↓', 'scroll'], ['Ctrl+C', 'quit']],
  [['j/k', 'move'], ['e', 'edit'], ['s', 'status'], ['u', 'reopen'], ['f', 'false alarm'], ['o', 'code'], ['c', 'fix→Claude'], ['q', 'quit']],
  null,
  [['r', 'review'], ['⇧Tab', 'tabs'], ['Tab', 'column'], ['j/k', 'move'], ['a', 'accept'], ['f', 'false+'], ['c', 'fix→Claude'], ['q', 'quit']],
  [['j/k', 'move'], ['d', 'depth'], ['e', 'export file'], ['w', 'export all'], ['r', 'rebuild'], ['⇧Tab', 'tabs'], ['q', 'quit']],
  [['t c s h', 'make'], ['j/k', 'move'], ['Tab', 'preview'], ['⇧Tab', 'tabs'], ['q', 'quit']],
  [['j/k', 'scroll'], ['⇧Tab', 'next tab'], ['Esc', 'chat'], ['q', 'quit']],
  [['j/k', 'pick'], ['Enter ← →', 'change'], ['⇧Tab', 'next tab'], ['Esc', 'chat'], ['q', 'quit']],
  [['r', 'build'], ['j/k', 'pick'], ['t', 'tick'], ['v', 'result'], ['f', 'best fix'], ['x', 'report'], ['o', 'code'], ['q', 'quit']],
  [['⇧Tab', 'next tab'], ['Esc', 'chat'], ['q', 'quit']],
];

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
  if (state.tab === CODE) {
    const f = codeFinding(data, state.code);
    if (!f) return null;
    return { title: f.title ?? f.message, severity: f.severity, file: f.file ?? data.files?.[state.code.file], line: f.startLine ?? f.line, why: f.why, fix: f.fix };
  }
  if (state.tab === THREATS) {
    const ref = selected(data, state.tm);
    if (ref?.type === 'threat') {
      const t = data.threats.find((x) => x.id === ref.id);
      return t && { title: t.title, severity: t.severity, file: t.files?.[0], line: null, why: t.description, fix: t.mitigation };
    }
    const f = findingFor(data, state.tm);
    return f && { title: f.title, severity: f.severity, file: f.file, line: f.startLine ?? f.line, why: f.why, fix: f.fix };
  }
  if (state.tab === TICKETS) {
    const list = buildTickets(data);
    const t = list.find((c) => c.key === state.tickets.ticket) ?? list[0];
    if (!t) return null;
    const p = t.proof?.[0];
    return { title: t.title, severity: t.severity, file: p?.file ?? t.threat?.files?.[0], line: p?.startLine ?? p?.line, why: t.description, fix: t.fix };
  }
  return null;
}

function settingsLines(state, w) {
  const lines = [heading('SETTINGS', 'brand'), []];
  if (state.local) lines.push(...para(state.settings.apiUrl ? `Using the proxy at ${state.settings.apiUrl}. Code you scan or ask about is sent there.` : 'Using the local model through Ollama. Set a Proxy URL to use a LiteLLM proxy instead.', w, 'amber'), []);
  let at = 0;
  SETTINGS.forEach((s, i) => {
    const on = i === state.setting;
    const target = { setting: i };
    const editing = state.edit?.key === s.key;
    let field;
    if (editing) {
      let typed = s.type === 'secret' ? '•'.repeat([...state.edit.value].length) : state.edit.value;
      while (width(typed) > Math.max(4, w - 24)) typed = [...typed].slice(1).join('');
      field = [[' ', ''], [typed, 'bold'], [' ', 'cursor']];
    } else if (s.type === 'action') {
      field = [[' [ run test ] ', on ? 'bar' : 'teal', target]];
    } else {
      const value = state.settings[s.key];
      const text = show(s, value);
      field = [[s.values ? ` ‹ ${text} › ` : ` ${text} `, on ? 'bar' : value === false || value === '' ? 'dim' : 'teal', target]];
    }
    if (on) at = lines.length;
    lines.push([[on ? '▌ ' : '  ', 'teal', target], [s.label.padEnd(18), on ? 'bold' : '', target], ...field]);
    if (s.type === 'action' && state.test) lines.push(...para(`${state.test.ok === undefined ? '…' : state.test.ok ? '✓' : '✗'} ${state.test.text}`, w - 4, state.test.ok === undefined ? 'amber' : state.test.ok ? 'green' : 'critical').map((l) => [['    ', ''], ...l]));
  });
  const help = [[], ...(state.edit?.error ? para(state.edit.error, w, 'critical') : []),
    ...para(SETTINGS[state.setting].help, w, 'dim')];
  return { lines: [...lines, ...help], at };
}

function worstByFile(data) {
  const out = new Map();
  for (const f of allFindings(data)) {
    if (f.decision) continue;
    const before = out.get(f.file);
    if (!before || SEVERITIES.indexOf(f.severity) < SEVERITIES.indexOf(before)) out.set(f.file, f.severity);
  }
  return out;
}

function threatHints(state) {
  if (state.tm.form) return [['Enter', 'next / save'], ['↑↓', 'field'], ['Ctrl+S', 'save'], ['Esc', 'cancel']];
  const own = [[], [['v', 'stateless/stateful']], [], [], [], [['e', 'edit'], ['n', 'new']], [['e', 'edit'], ['n', 'new']],
    [['s', 'status'], ['p', 'copy'], ['r', state.local ? 'rescan' : 'review'], ['x', 'plan']]][state.tm.section];
  if (state.tm.section === 2) return [['[ ]', 'section'], ['j/k', 'move'], ['a', 'real'], ['f', 'false alarm'], ['o', 'code'], ['c', 'fix→Claude'], ['r', state.local ? 'rescan' : 'review'], ['⌫', 'back']];
  return [['[ ]', 'section'], ['j/k', 'move'], ['o', 'code'], ['Tab', 'column'], ['Enter', 'follow'], ['⌫', 'back'], ...own];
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

// The divider at a cell, if there is one there: 0 after the first column, 1 before the last.
export function dividerAt(state, { x, y }, cols, rowCount) {
  if (cols < NARROW || rowCount < MIN_ROWS || ![...columnTabs, TICKETS].includes(state.tab)) return null;
  let right = 0;
  return frame(state, cols, rowCount)[y - 1]?.find(([t]) => (right += width(t)) >= x)?.[2]?.divider ?? null;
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
  if (cols < NARROW || ![...columnTabs, TICKETS].includes(state.tab)) return state;
  if (ch === '=') {
    const { [state.tab]: _, ...sizes } = state.sizes;
    return { ...state, sizes };
  }
  const by = ch === '>' ? 4 : -4;
  if (state.tab === TICKETS) return setList(state, listNow(state, cols) + by, cols);
  const now = columnsOf(state, cols);
  const column = state.tab === CODE ? visualColumn(state.code.column) : PANEL[state.tab] ? state[PANEL[state.tab]].column : 0;
  // The middle column grows by taking from the last one.
  if (column === 0) return setColumn(state, 0, now[0] + by, cols);
  if (state.tab === ARTIFACTS) return setColumn(state, 0, now[0] - by, cols);
  return setColumn(state, 1, now[2] + (column === 1 ? -by : by), cols);
}

// The whole screen as span lines, before colors.
export function frame(state, cols, rowCount) {
  const w = cols - 2;
  const narrow = cols < NARROW;
  const three = narrow ? [w, w, w] : columnsOf({ ...state, tab: state.tab === ARTIFACTS ? THREATS : state.tab }, cols);
  const column = state.tab === CODE ? visualColumn(state.code.column) : PANEL[state.tab] ? state[PANEL[state.tab]].column : state.column;
  const big = state.tab === THREATS && isWide(state.tm); // the diagram alone on the screen
  const finding = state.tab === CODE && state.code.open; // one finding alone on the screen
  const shown = finding ? [0] : big ? [1] : [CHAT, TICKETS, PREFS, REDTEAM, HELP].includes(state.tab) ? [0] : narrow ? [state.tab === OVERVIEW ? 0 : column] : [0, 1, 2];
  if (state.tab === ARTIFACTS && !narrow) shown.pop();
  const widths = finding || big || [CHAT, TICKETS, PREFS, REDTEAM, HELP].includes(state.tab) ? [w] : state.tab === ARTIFACTS && !narrow ? columnsOf(state, cols) : shown.map((c) => three[c]);

  // SETTINGS and an open finding have their own row of tabs under the main one, and CHAT has its chats there.
  const sections = state.tab === PREFS ? prefBar(state.pref, state.integrations) : finding ? pageBar(state.code) : null;
  const chats = state.tab === CHAT && rowCount >= CHAT_ROW ? chatRow(state, w) : null;
  const height = rowCount - (sections || chats ? 10 : state.tab === THREATS ? 14 : [CODE, GRAPHS, ARTIFACTS].includes(state.tab) ? 9 : 8);
  const list = rows(state.data);
  let blocks;
  let code;
  const compact = state.settings.spacing === 'compact';
  if (state.tab === GRAPHS) state.data.flaggedFiles = () => worstByFile(state.data);
  if (finding) blocks = [findingLines(state.data, state.code, w - 2, height)];
  else if (PANEL[state.tab]) {
    if (state.tab === THREATS) code = modelColumns(state.data, state.tm, big ? [w, w, w] : three, height, w, state.tick, compact);
    else if (state.tab === CODE) code = codeColumns(state.data, state.code, three, height, state.tick, compact);
    else if (state.tab === GRAPHS) code = graphColumns(state.data, state.graphs, three, height);
    else code = artifactColumns(state.data, state.art, narrow ? [w, w] : widths, height);
    blocks = shown.map((c) => code.blocks[c]);
  } else if (state.tab === CHAT) {
    blocks = [chatLines(state.chat, w - 1, height, {
      model: state.model, tick: state.tick,
      progress: !state.scanIn || state.scanIn === state.chat ? state.progress : null, // beside the scan's own chat only
      place: !chats && state.chats.length > 1 ? `chat ${state.chats.indexOf(state.chat) + 1} of ${state.chats.length}` : '',
    })];
  } else if (state.tab === REDTEAM) {
    blocks = [redteamLines(state.data, state.redteam, w - 2, height, state.tick)];
  } else if (state.tab === TICKETS) {
    blocks = [ticketLines(state.data, state.tickets, w - 2, height, state.sizes?.[TICKETS] && Math.round(state.sizes[TICKETS][0] * (cols - 4)))];
  } else if (state.tab === PREFS && state.picker) {
    blocks = [pickerLines(state.picker, state.settings.customModel, w - 2, height)];
  } else if (state.tab === PREFS) {
    const { lines, at } = state.pref.section === GENERAL ? settingsLines(state, w - 2) : prefLines(state.pref, state.integrations, w - 2);
    blocks = [lines.slice(Math.max(0, Math.min(at - height + 6, lines.length - height)))];
  } else if (state.tab === HELP) {
    const lines = [heading('CODE REVIEW CLASSES', 'brand'), [], [['  In Chat: /code @name [folder]', 'dim']], [],
      ...CLASSES.map((c) => [[`  @${c.id.padEnd(12)}`, 'tealBold'], [c.name.padEnd(42)], [c.cwe, 'dim']]), [],
      heading('KEYS', 'brand'), [], ...KEYS.map(([k, d]) => [[`  ${k.padEnd(13)}`, 'tealBold'], [d]])];
    state.scroll = Math.min(state.scroll ?? 0, Math.max(0, lines.length - height));
    blocks = [lines.slice(state.scroll)];
  } else if (state.tab === OVERVIEW) {
    const all = overviewColumns(state.data, narrow ? [w, w, w] : three);
    const columns = narrow ? [all.flatMap((b) => [...b, []])] : all;
    // All columns scroll together; only the layout knows how far there is to go.
    state.scroll = Math.min(state.scroll ?? 0, Math.max(0, Math.max(...columns.map((b) => b.length)) - height));
    blocks = columns.map((b) => b.slice(state.scroll));
  }

  const rule = (l, m, r) => [[l + widths.map((n) => '─'.repeat(n)).join(m) + r, 'frame']];
  const bar = ['│', 'frame'];
  const full = (spans) => [bar, ...fit(spans, w), bar];
  // A line between two columns can be dragged.
  const after = (c) => (c < shown.length - 1 ? ['│', 'frame', { divider: c }] : bar);

  // The line under a row of tabs, heavier beneath the chosen one. A column that starts there still joins it.
  const underline = ([from, to], [[line]] = [['├' + '─'.repeat(w) + '┤']]) => [
    [line.slice(0, from + 1), 'frame'],
    [line.slice(from + 1, to + 1).replaceAll('─', '━').replaceAll('┬', '┯'), 'teal'],
    [line.slice(to + 1), 'frame'],
  ];

  const open = list.filter((r) => r.status === 'open');
  const fileFindings = Object.values(state.data.codeResults ?? {}).flatMap((r) => r.findings);
  const counts = SEVERITIES.flatMap((s) => {
    const n = [...open.map((r) => r.finding), ...fileFindings.filter((f) => !f.decision)].filter((f) => f.severity === s).length;
    return n ? [[`${n} ${SHORT[s]}`, s], ['  ', '']] : [];
  });
  const labels = tabLabels(w);
  const tabs = labels.flatMap((label, i) => [[i === state.tab ? label.replace(/^ /, '▸') : label, i === state.tab ? 'tealBold' : 'dim', { tab: i }], [' ', '']]);
  // Where the chosen tab's name is, without the padding around it.
  const start = 1 + labels.slice(0, state.tab).reduce((n, label) => n + width(label) + 1, 0);
  const lead = labels[state.tab].length - labels[state.tab].trimStart().length;
  const chosen = [start + Math.max(0, lead - 1), start + lead + width(labels[state.tab].trim())];
  const names = code?.titles ?? null;
  const titles = names && [bar, ...shown.flatMap((c, i) => [...fit([[` ${names[c]} `, c === column ? 'bar' : 'tealBold', { column: c }]], widths[i]), after(i)])];

  // A clickable button when a threat, finding or ticket is selected: send it to Claude Code to fix.
  const fixButton = (state.tab === CODE || state.tab === THREATS || state.tab === TICKETS) && fixTarget(state)
    ? [['  ', ''], [' ⚡ Fix in Claude ', 'bar', { fix: true }]] : [];
  const out = [
    [['╭' + '─'.repeat(w) + '╮', 'frame']],
    full(spread([[' ◆ minutes', 'brand'], ['  threat model + code review', 'dim'], [`  ▸ ${state.data.repo}`, 'blue'], ...fixButton],
      state.scanning ? [[`${state.scanning}  `, 'amber']] : counts.length ? counts : state.data.findings.length + fileFindings.length ? [['all triaged ✓  ', 'greenBold']] : [], w)),
    [['├' + '─'.repeat(w) + '┤', 'frame']],
    full([[' ', ''], ...tabs]),
    ...(code?.bar ? [underline(chosen), full(code.bar), underline(code.under), full(code.path), rule('├', '┬', '┤')]
      : sections ? [underline(chosen), full(sections.bar), underline(sections.under, rule('├', '┬', '┤'))]
      : chats ? [underline(chosen, [[chats.above]]), full(chats.bar), [[chats.below, 'frame']]] : [underline(chosen, rule('├', '┬', '┤'))]),
  ];
  if (titles) out.push(titles);
  if (titles && code?.bar) out.push(rule('├', '┼', '┤'));
  for (let i = 0; i < height; i++) {
    const [, look, target] = blocks[0][i]?.[0] ?? [];
    if (target?.rule) out.push([['├', 'frame'], ['─'.repeat(w), look], ['┤', 'frame']]);
    else out.push([bar, ...shown.flatMap((_, c) => [...fit([[' ', ''], ...(blocks[c][i] ?? [])], widths[c]), after(c)])]);
  }
  out.push(rule('├', '┴', '┤'),
    state.flash ? full([[' ✓', 'tealBold'], [` ${state.flash}`, 'dim']]) : full(spread((state.picker ? [['↑↓', 'move'], ['Enter', 'choose'], ['Esc', 'cancel']] : state.edit ? [['Enter', 'save'], ['Esc', 'cancel'], ['Ctrl+U', 'clear']] : state.tab === TICKETS && state.tickets.form ? [['Enter', 'next / save'], ['↑↓', 'field'], ['← →', 'choose'], ['Ctrl+S', 'save'], ['Esc', 'cancel']] : state.tab === THREATS ? threatHints(state) : finding ? [['Esc', 'back'], ['[ ]', 'tab'], ['a', 'accept'], ['f', 'false+'], ['n/p', 'next'], ['u', 'undo'], ['c', 'fix→Claude'], ['q', 'quit']] : state.tab === PREFS && state.pref.section !== GENERAL ? prefHints(state.pref) : state.local && state.tab === CODE ? [['r', 'rescan'], ...HINTS[CODE].slice(1)] : HINTS[state.tab])
      .reduce((kept, [k, d]) => (kept.room >= width(k) + width(d) + 3 ? { room: kept.room - width(k) - width(d) - 3, spans: [...kept.spans, [` ${k}`, 'tealBold'], [` ${d} `, 'dim']] } : { ...kept, room: 0 }), { room: w - width(state.settings.session) - (state.usage ? 30 : 4), spans: [] }).spans, [...(state.usage ? [[` ctx ${short(state.usage.context)}${state.usage.window ? `/${short(state.usage.window)}` : ''} · ${short(state.usage.tokens)} tokens `, 'dim']] : []), [` ◈ ${state.settings.session} `, 'purple']], w)),
    [['╰' + '─'.repeat(w) + '╯', 'frame']]);
  return out;
}

// 950, 8.2k, 1.3M
export const short = (n) => (n < 1000 ? `${n}` : n < 1e6 ? `${+(n / 1000).toFixed(1)}k` : `${+(n / 1e6).toFixed(1)}M`);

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

export function render(state, cols, rowCount, { color = false } = {}) {
  if (cols < MIN_COLS || rowCount < MIN_ROWS) return [`Too small: need ${MIN_COLS}x${MIN_ROWS}. q quits.`.slice(0, cols)];
  const lines = frame(state, cols, rowCount);
  if (state.selection) {
    for (const { y, first, last } of rangesOf(plain(lines), state.selection.from, state.selection.to)) lines[y - 1] = mark(lines[y - 1], first, last);
  }
  // A selection is shown even with colours off.
  return lines.map((line) => (color || !state.selection ? paint(line, color, state.settings) : line.map(([t, style]) => (style === 'selected' ? paint([[t, style]]) : t)).join('')));
}

const plain = (lines) => lines.map((line) => line.map(([t]) => t).join(''));

// The text a drag from one cell to another has selected.
export const selectedText = (state, { from, to }, cols, rowCount) => textOf(plain(frame(state, cols, rowCount)), from, to);

// What a left click at a 1-based cell does.
export function click(state, { x, y }, cols, rowCount) {
  if (cols < MIN_COLS || rowCount < MIN_ROWS) return state;
  let right = 0;
  const target = frame(state, cols, rowCount)[y - 1]?.find(([t]) => (right += width(t)) >= x)?.[2];
  if (!target) return state;
  if (state.edit) state = { ...state, edit: null };
  if (state.tm.form && state.tab === THREATS) return state;
  if ('tab' in target) return go(state, target.tab);
  if ('chat' in target) return showChat(state, target.chat);
  if ('closeChat' in target) return closeChat(state, target.closeChat);
  if ('newChat' in target) return openChat(state);
  if ('fix' in target) return { ...state, pending: { type: 'fix' } };
  if ('suggest' in target) {
    const choice = suggestions(state.chat)[target.suggest];
    if (choice?.mention) tag(state.chat, choice);
    else if (choice) state.chat.input = `${choice.text} `;
    return { ...state };
  }
  if ('check' in target) return { ...state, data: tick(state.data, state.redteam.pick, target.check) };
  if ('attack' in target) return { ...state, redteam: { ...state.redteam, pick: target.attack, scroll: 0 } };
  if ('ticket' in target) return { ...state, tickets: { ...state.tickets, ticket: target.ticket, scroll: 0, form: null } };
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
  if ('artifact' in target) return { ...state, art: { ...state.art, file: target.artifact, scroll: 0, column: 0 } };
  if ('finding' in target) return { ...state, code: openFinding(selectFinding(state.data, state.code, target.finding)) };
  if ('back' in target) return { ...state, code: openFinding(state.code, false) };
  if ('page' in target) return { ...state, code: { ...state.code, page: target.page, view: null } };
  if ('found' in target) return { ...state, tm: { ...state.tm, finding: target.found, column: 1, scroll: 0 } };
  if ('section' in target) return { ...state, tm: setSection(state.tm, target.section) };
  if ('kind' in target) return { ...state, tm: setKind(state.tm, target.kind) };
  if ('item' in target) return { ...state, tm: { ...setPos(state.data, state.tm, target.item), column: isWide(state.tm) ? 1 : 0 } };
  if ('zoom' in target) return { ...state, tm: zoomBy(state.tm, target.zoom) };
  if ('pan' in target) return { ...state, tm: panBy(state.tm, target.pan) };
  if ('wide' in target) return { ...state, tm: toggleWide(state.tm) };
  if ('link' in target && target.link.type === 'code') return openCode(state, { file: target.link.id, title: target.link.title });
  if ('link' in target) return { ...state, tm: follow(state.data, state.tm, target.link) };
  if ('pick' in target) return { ...state, pending: { type: 'pick', name: target.pick } };
  if ('setting' in target) return change(state, target.setting, 1);
  if ('column' in target && state.tab === CODE) return { ...state, code: { ...state.code, column: focusFor(target.column) } };
  if ('column' in target) return PANEL[state.tab] ? { ...state, [PANEL[state.tab]]: { ...state[PANEL[state.tab]], column: target.column } } : { ...state, column: target.column };
  return state;
}
