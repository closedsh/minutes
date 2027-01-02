// The HELP tab: the keys, with those of the tab you came from first, then the kinds of bug. No files or terminal here.
import { CLASSES } from '../scan/classes.js';
import { fit, wrap } from './text.js';
import { TABS, CHAT, TICKETS, THREATS, CODE, GRAPHS, ARTIFACTS, OVERVIEW, PREFS, REDTEAM } from './tabs.js';
import { passes, part, filterMark } from './parts.js';

export const newHelp = () => ({ find: '', from: CHAT });

const ANYWHERE = ['ON EVERY TAB', [
  ['Ctrl+K', 'search: go to any tab, action, issue, file or setting'], ['Shift+Tab', 'next tab'], ['1 to 9, 0', 'go to a tab, outside CHAT'], ['?', 'this page, outside CHAT'],
  ['/', 'filter the list you are in, outside CHAT'], ['click', 'works on tabs, rows, buttons, counts and the keys at the bottom'], ['wheel', 'moves what is under the pointer'], ['drag', 'copies text, or moves the line between two columns'],
  ['Esc', 'back, and from there to CHAT'], ['Ctrl+L', 'draw the screen again'], ['q', 'quit, outside CHAT'],
]];
const COLUMNS = ['COLUMNS', [['Tab ← →', 'go to the next column'], ['j k ↑ ↓', 'move or scroll in it'], ['PgUp PgDn', 'scroll the text'], ['< > =', 'make it narrower, wider or as it was']]];
const FILTER = ['FILTER WORDS', [
  ['any words', 'each must be in the title, place or kind'], ['is:open', 'waits for your decision'], ['is:real is:false', 'what you decided'], ['is:fixed is:risk', 'fixed, or its risk kept'],
  ['is:critical …', 'the severity: critical, high, medium or low'], ['is:confirmed', 'what the AI thinks: also rejected and unproven'], ['is:todo is:doing', 'the status of a ticket: also done'], ['is:spoofing …', 'the kind of a threat: any name of STRIDE'],
]];
const OWN = {
  [CHAT]: [['Enter', 'send'], ['/', 'commands, /help lists them'], ['@', 'tag a finding'], ['Tab', 'use what is offered'], ['↑ ↓ PgUp PgDn', 'scroll'], ['Home End', 'first or last line'], ['Ctrl+T', 'open another chat, from any tab'], ['Ctrl+W', 'close this one'], ['← → Alt+1 to 9', 'go to another chat'], ['Esc', 'stop a reply or a scan'], ['Ctrl+U', 'clear what you typed'], ['Ctrl+C', 'quit']],
  [TICKETS]: [['j k', 'pick a ticket'], ['e', 'edit it'], ['s', 'next status'], ['u', 'undo: it waits for your decision again'], ['o', 'open its code'], ['c', 'send it to Claude Code to fix'], ['f', 'false alarm: no ticket any more'], ['w', 'the issues that wait for your decision'], ['PgUp PgDn', 'scroll the ticket']],
  [THREATS]: [['[ ]', 'section'], ['a', 'the threat is real: makes a ticket'], ['f', 'false alarm'], ['u', 'undo the decision'], ['Enter', 'go to the links, and follow one'], ['⌫', 'back to where you were'], ['o', 'open the code'], ['c', 'send it to Claude Code to fix'], ['e n', 'edit, or write a new one'], ['s p', 'fixes: next status, copy the code'], ['x', 'save the remediation plan'], ['r', 'scan again'], ['v', 'components: all, stateless or stateful'], ['+ - h l z', 'diagram: zoom, move, full screen']],
  [CODE]: [['j k', 'pick a finding'], ['Enter', 'open it on the whole screen'], ['a', 'the finding is real: makes a ticket'], ['f', 'false alarm'], ['u', 'undo the decision'], ['c', 'send it to Claude Code to fix'], ['r', 'scan again'], ['[ ] n p', 'open finding: tab, next, previous']],
  [GRAPHS]: [['j k', 'pick a file'], ['v', 'calls, imports or data flow'], ['d', 'how deep the tree goes'], ['e w', 'save the graph of this file, or of all'], ['r', 'build it again']],
  [ARTIFACTS]: [['t', 'make a threat model report'], ['c', 'make a code review report'], ['s', 'save the findings as SARIF'], ['h', 'save this chat'], ['y', 'copy the path of the file']],
  [OVERVIEW]: [['Enter', 'do the first of the next steps'], ['j k', 'scroll']],
  [PREFS]: [['[ ]', 'section'], ['j k', 'pick'], ['Enter ← →', 'change'], ['n x t', 'servers and skills: add, remove, test']],
  [REDTEAM]: [['r', 'build the scenarios'], ['j k', 'pick one'], ['t', 'tick the next test step'], ['v', 'reproduced, or not'], ['f', 'the best fixes first'], ['o', 'open the code'], ['x', 'save a report'], ['Esc', 'stop building']],
};

// The groups that `from`, the tab you were on, puts first.
const groupsFor = (from) => [
  ...(OWN[from] ? [[TABS[from], OWN[from]]] : []), ANYWHERE, FILTER, COLUMNS,
  ...Object.entries(OWN).filter(([tab]) => Number(tab) !== from).map(([tab, keys]) => [TABS[tab], keys]),
  ['KINDS OF BUG, for /code @name [folder]', CLASSES.map((c) => [`@${c.id}`, `${c.name}  ${c.cwe}`])],
];

function groupLines([title, keys], w) {
  const label = 17;
  return [[[title, 'brand']], ...keys.flatMap(([key, what]) => wrap(what, Math.max(10, w - label)).map((t, i) => [[(i ? '' : key).padEnd(label), 'tealBold'], [t, '']])), []];
}

// In two columns when there is room, each group where the shorter of them is.
export function helpLines(help, scroll, w, height) {
  const all = groupsFor(help.from).map(([title, keys]) => [title, help.find ? keys.filter(([key, what]) => passes(help.find, `${title} ${key} ${what}`)) : keys]).filter(([, keys]) => keys.length);
  const two = w >= 104;
  const size = two ? Math.floor((w - 4) / 2) : w;
  const sides = [[], []];
  for (const group of all) (two && sides[1].length < sides[0].length ? sides[1] : sides[0]).push(...groupLines(group, size));
  const lines = Array.from({ length: Math.max(sides[0].length, sides[1].length) }, (_, i) => (two ? [...fit(sides[0][i] ?? [], size + 4), ...(sides[1][i] ?? [])] : sides[0][i]));
  while (lines.length && !lines.at(-1).some(([t]) => t.trim())) lines.pop();
  const head = [...(help.find ? [[['HELP', 'bold'], ...filterMark(help.find)], []] : []), ...(all.length ? [] : [[['No key matches the filter.', 'dim']]])];
  const rows = height - head.length;
  const top = Math.max(0, Math.min(scroll, lines.length - rows));
  const shown = part(lines, top, rows);
  return Object.assign([...head, ...shown], { above: shown.above, below: shown.below, top, found: [all.reduce((n, [, keys]) => n + keys.length, 0), groupsFor(help.from).reduce((n, [, keys]) => n + keys.length, 0)] });
}
