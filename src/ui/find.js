// Ctrl+K: one box that finds any tab, action, issue, file or setting, and takes you there. No files or terminal here.
import { SETTINGS } from '../project/settings.js';
import { clean, crop, cut, fit, inView, spread, width } from './text.js';
import { TABS, THREATS, CODE, ARTIFACTS, PREFS, REDTEAM, TICKETS } from './tabs.js';
import { severe, short, stage, remember, typeInto, tail } from './parts.js';
import { buildTickets } from './tickets.js';
import { codeFindings } from './code-review.js';
import { SECTIONS } from './threat-model.js';
import { fuzzy, marked } from './model-picker.js';

const MOST = 200; // matches kept

// What you can do, whatever tab you are on. `hint` is the key or command that does the same, with the tab it works on.
const actions = (state, canFix) => [
  state.scanning ? ['Stop the scan', 'Esc', { stop: true }] : ['Scan this project', '/scan', { scan: true }],
  canFix && ['Fix the chosen issue in Claude Code', 'c', { fix: true }],
  ['Open another chat', 'Ctrl+T', { newChat: true }],
  ['Show findings that wait for a decision', '', { tab: CODE, filter: 'is:open' }],
  ['Show threats that wait for a decision', '', { tab: THREATS, section: 2, filter: 'is:open' }],
  ['Show tickets that are not started', '', { tab: TICKETS, filter: 'is:todo' }],
  ['Send every bug hunter over the code', '/swarm', { command: '/swarm' }],
  ['Check the dependencies for known CVEs', '/cve', { command: '/cve' }],
  ['Trace which findings can be reached', '/reach', { command: '/reach' }],
  ['Build attack scenarios', 'PENTEST r', { tab: REDTEAM, press: 'r' }],
  ['Save a threat model report', 'ARTIFACTS t', { tab: ARTIFACTS, press: 't' }],
  ['Save a code review report', 'ARTIFACTS c', { tab: ARTIFACTS, press: 'c' }],
  ['Save the findings as SARIF', 'ARTIFACTS s', { tab: ARTIFACTS, press: 's' }],
  ['Save the remediation plan', 'THREAT MODEL x', { tab: THREATS, press: 'x' }],
  ['Add an MCP server', 'SETTINGS n', { tab: PREFS, pref: 1, press: 'n' }],
  ['Add a skill', 'SETTINGS n', { tab: PREFS, pref: 2, press: 'n' }],
  ['Show what minutes has learned here', '/lessons', { command: '/lessons' }],
  ['Quit', 'q', { quit: true }],
].filter(Boolean).map(([text, hint, target]) => ({ text, kind: hint, target }));

const places = [
  ...TABS.map((name, i) => ({ text: name, kind: `tab ${i < 9 ? i + 1 : '?'}`, target: { tab: i } })),
  ...SECTIONS.map((name, i) => ({ text: `THREAT MODEL › ${name}`, kind: 'section', target: { tab: THREATS, section: i, filter: '' } })),
];
const settings = SETTINGS.map((s, i) => ({ text: s.label, kind: 'setting', target: { tab: PREFS, pref: 0, row: i } }));

const issues = remember(['files', 'findings', 'codeResults', 'threats'], (data) => {
  const mark = (x) => (stage(x)[0] === 'open' ? '' : `${stage(x)[0]} · `);
  return [
    ...codeFindings(data).map((f) => ({ text: f.title, more: `${f.file}:${f.startLine}`, kind: `${mark(f)}finding`, severity: f.severity, target: { link: { type: 'code', id: f.file, title: f.title, line: f.startLine } } })),
    ...data.threats.map((t) => ({ text: t.title, more: t.id, kind: `${mark(t)}threat`, severity: t.severity, target: { link: { type: 'threat', id: t.id } } })),
    ...buildTickets(data).map((t) => ({ text: t.title, more: t.id, kind: 'ticket', severity: t.severity, target: { tab: TICKETS, filter: '', ticket: t.key } })),
    ...(data.files ?? []).map((file) => ({ text: file, kind: 'file', target: { link: { type: 'code', id: file } } })),
  ];
});

// Best first. With nothing typed yet, what you can do and where you can go.
let last = {};
export function paletteRows(state, canFix) {
  const { typed } = state.palette;
  const from = [typed, issues(state.data), !!state.scanning, canFix];
  if (last.from?.every((x, i) => x === from[i])) return last.rows;
  const every = [...actions(state, canFix), ...places];
  const look = typed.trim();
  const rows = !look ? every : [...every, ...settings, ...from[1]]
    // A place, such as the file of a finding, counts for less than its name.
    .map((row) => ({ row, score: Math.max(fuzzy(look, row.text)?.score ?? -1, (row.more && row.more.toLowerCase().includes(look.toLowerCase()) ? 900 : -1)) }))
    .filter((m) => m.score >= 0).sort((a, b) => b.score - a.score).slice(0, MOST).map((m) => m.row);
  last = { from, rows };
  return rows;
}

// Returns { palette }, null for it once it is closed, and { target } for what was chosen.
export function paletteKey(state, ch, key, canFix) {
  const { palette } = state;
  const rows = paletteRows(state, canFix);
  if (key.name === 'escape' || (key.ctrl && key.name === 'k')) return { palette: null };
  if (key.name === 'paste-start' || key.name === 'paste-end') return { palette: { ...palette, pasting: key.name === 'paste-start' } };
  if (key.name === 'return' || key.name === 'enter') return palette.pasting || !rows.length ? { palette } : { palette: null, target: rows[palette.at].target };
  const by = { up: -1, down: 1, pageup: -8, pagedown: 8 }[key.name];
  if (by) return { palette: { ...palette, at: Math.max(0, Math.min(rows.length - 1, palette.at + by)) } };
  const typed = typeInto(palette.typed, ch, key);
  return { palette: typed === null ? palette : { ...palette, typed, at: 0, top: 0 } };
}
export const newPalette = () => ({ typed: '', at: 0, top: 0, pasting: false });

// The box in the middle of the screen, over its lines, which can no longer be clicked: a click beside the box closes it.
export function overlay(lines, state, canFix, cols) {
  const { palette } = state;
  const rows = paletteRows(state, canFix);
  const w = Math.min(84, cols - 4);
  const left = Math.floor((cols - w) / 2);
  const space = Math.max(1, Math.min(14, lines.length - 8));
  palette.at = Math.max(0, Math.min(palette.at, rows.length - 1));
  palette.top = inView(palette.top, palette.at, palette.at + 1, space, rows.length);
  const inner = w - 2;
  const edge = (text) => [text, 'teal'];
  const row = (spans) => [edge('│'), ...fit(spans, inner), edge('│')];
  const item = ({ text, more, kind, severity, target }, i) => {
    const on = i === palette.at;
    const right = [[`  ${kind} `, 'dim'], ...(severity ? [[`${short(severity)} `.padStart(5), severe(severity)]] : [])];
    const room = inner - 2 - right.reduce((n, [t]) => n + width(t), 0);
    const name = cut(clean(text), room);
    const words = on ? [[name, 'bold']] : marked(name, palette.typed.trim(), '');
    const spare = room - width(name) - 2;
    return row(spread([[on ? '▌ ' : '  ', 'teal'], ...words, [more && spare > 8 ? `  ${cut(clean(more), spare)}` : '', 'dim']], right, inner)).map(([t, look]) => [t, look, { go: target }]);
  };
  const below = rows.length - palette.top - space;
  const more = below > 0 ? ` ↓ ${below} more ` : '';
  const keys = [' ↑↓ move · Enter open · Esc close ', ' Enter open · Esc close ', ' Esc close '].find((text) => width(text) + width(more) + 2 <= inner) ?? '';
  const box = [
    [edge(`╭─ SEARCH ${'─'.repeat(w - 11)}╮`)],
    row(spread([[' ❯ ', 'brand'], [tail(palette.typed, inner - 24), ''], [' ', 'cursor'], [palette.typed ? '' : inner > 60 ? ' a tab, an action, an issue, a file or a setting' : ' what are you looking for?', 'dim']],
      palette.typed ? [[`${rows.length} match${rows.length === 1 ? '' : 'es'} `, 'dim']] : [], inner)),
    [edge(`├${'─'.repeat(inner)}┤`)],
    ...(rows.length ? rows.slice(palette.top, palette.top + space).map((r, i) => item(r, palette.top + i)) : [row([['  Nothing matches.', 'dim']])]),
  ];
  while (box.length < space + 3) box.push(row([]));
  box.push([edge(`╰${more ? `─${more}` : ''}${'─'.repeat(Math.max(0, inner - width(more) - (more ? 1 : 0) - width(keys) - 1))}`), [keys, 'dim'], edge('─╯')]);
  const at = Math.max(1, Math.min(4, Math.floor((lines.length - box.length) / 2)));
  return lines.map((line, y) => {
    const shade = line.map(([text]) => [text, 'dim', { shut: true }]);
    return box[y - at] ? [...crop(shade, 0, left), ...fit(box[y - at], w), ...crop(shade, left + w, cols)] : shade;
  });
}
