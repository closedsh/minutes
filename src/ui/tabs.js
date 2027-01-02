// The tabs, and the row that shows them. No files or terminal here.
import { width } from './text.js';

export const TABS = ['CHAT', 'TICKETS', 'THREAT MODEL', 'SECURE CODE REVIEW', 'GRAPHS', 'ARTIFACTS', 'OVERVIEW', 'SETTINGS', 'PENTEST', 'HELP'];
export const [CHAT, TICKETS, THREATS, CODE, GRAPHS, ARTIFACTS, OVERVIEW, PREFS, REDTEAM, HELP] = TABS.keys();
const CLEAR = ['CHAT', 'TICKETS', 'THREATS', 'CODE', 'GRAPHS', 'ARTIFACTS', 'OVERVIEW', 'SETTINGS', 'PENTEST', 'HELP'];
const SHORT = ['CHAT', 'TICKET', 'THREAT', 'CODE', 'GRAPH', 'FILES', 'RISK', 'SET', 'PEN', 'HELP'];
const TINY = ['CHT', 'TKT', 'THR', 'COD', 'GRF', 'ART', 'RSK', 'SET', 'PEN', '?'];
// What is tried, the best first: the names, and the space before and after each. The notes are left out last.
const SETS = [[TABS, 2, 2], [TABS, 1, 1], [TABS, 1, 0], [CLEAR, 1, 1], [CLEAR, 1, 0], [CLEAR, 0, 0], [SHORT, 1, 0], [SHORT, 0, 0], [TINY, 0, 0]];

// The row in `w` cells, and where the chosen name is. A tab's note, such as how many things wait for you there,
// is [text, look] or null.
export function tabRow(chosen, notes, w) {
  const room = (set, noted) => set[0].reduce((n, name, i) => n + width(name) + set[1] + set[2] + 1 + (noted && notes[i] ? width(notes[i][0]) + 1 : 0), 0);
  const noted = SETS.find((set) => room(set, true) <= w);
  const [names, before, after] = noted ?? SETS.at(-1);
  const spans = [[' ', '']];
  let at = 1;
  let under = [0, 0];
  names.forEach((name, i) => {
    const on = i === chosen;
    const look = on ? 'tealBold' : 'dim';
    const note = noted && notes[i] ? [` ${notes[i][0]}`, notes[i][1]] : ['', ''];
    const long = width(name) + width(note[0]);
    if (on) under = [at + Math.max(0, before - 1), at + before + long];
    spans.push([(on ? '▸' : ' ').repeat(Math.min(1, before)) + ' '.repeat(Math.max(0, before - 1)) + name, look, { tab: i }], [...note, { tab: i }], [' '.repeat(after), look, { tab: i }], [' ', '']);
    at += long + before + after + 1;
  });
  return { spans, under };
}
