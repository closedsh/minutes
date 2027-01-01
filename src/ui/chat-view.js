// The Chat tab: what you type, what happened, and how it looks.
import { fit, wrap, clean, width } from './text.js';
import { markdown } from './markdown.js';
import { CLASSES, classOf } from '../scan/classes.js';
import { ROLES } from '../scan/swarm.js';

// `name` is what its tab says until you ask something, and `unread` marks work that ended out of sight.
export const newChat = () => ({ input: '', log: [], busy: false, scroll: 0, tokens: 0, pasting: false, cutAt: 0, hunting: null, name: '', unread: false });

const HELP = 'Ask about the code. Type @ to tag a finding. /finding <question> attaches the finding selected on Review. /scan scans the folder again. /code @ssrf [folder] hunts for one kind of bug; type /code and @ to pick. /swarm sends every hunter that applies. /cve checks your dependencies for known CVEs (via OSV), or /cve CVE-2021-23337 looks one up. /reach traces which findings are reachable from an entry point. /lessons shows what minutes has learned about this codebase from your decisions. /new (or Ctrl+T) opens another chat, /close closes this one and /reopen brings it back. /clear empties it. /forget drops the scan memory. /mcp lists, adds and removes MCP servers. /skills does the same for skills, and /skill <name> <request> uses one. /rename <name> names the session. Esc stops a reply or goes back.';

// What can follow "/". `more` marks one that needs something typed after it.
const COMMANDS = [
  ['/scan', 'scan the folder again'], ['/code', 'hunt for one kind of bug: @ssrf, @idor …', true], ['/finding', 'ask about the finding selected on Review'], ['/mcp', 'list, add and remove MCP servers'], ['/skills', 'list, add and remove skills'],
  ['/skill', 'use one of your skills', true], ['/swarm', 'send every hunter that applies, then validate and chain'], ['/cve', 'check dependencies for known CVEs, or look one up: /cve [CVE-id | package]'], ['/reach', 'trace which findings are reachable from an entry point'], ['/lessons', 'what minutes has learned about this codebase'], ['/new', 'open another chat, and ask it: /new [question]'], ['/clear', 'empty this chat'], ['/close', 'close this chat'], ['/reopen', 'bring back the chat you closed last'], ['/forget', 'drop the scan memory'], ['/rename', 'name the session', true], ['/help', 'what you can do here'],
];
const ACTIONS = {
  '/mcp': [['list', 'your servers and their tools'], ['add', '<name> <command or https address>', true], ['remove', '<name>', true]],
  '/skills': [['list', 'your skills'], ['add', '<folder with a SKILL.md>', true], ['remove', '<name>', true]],
};

// An "@" that starts a word, at the end of what is typed.
const MENTION = /(?:^|\s)@([^\s@]*)$/;

// The suggestions for what is typed so far. `text` is what the input becomes.
export function suggestions(chat) {
  const { input } = chat;
  if (chat.busy || chat.ask) return [];
  const mention = input.match(MENTION);
  // After /code, "@" names a kind of bug rather than a finding.
  if (/^\/code\s/.test(input)) {
    const typed = mention ? mention[1].toLowerCase() : /^\/code\s+$/.test(input) ? '' : null;
    if (typed === null) return [];
    const start = mention ? input.slice(0, input.length - mention[1].length - 1) : input;
    const count = (c) => chat.classes?.[c.id];
    return CLASSES.filter((c) => !input.includes(`@${c.id} `) && (c.id.startsWith(typed) || c.name.toLowerCase().includes(typed)))
      .sort((a, b) => Boolean(count(b)) - Boolean(count(a))) // those that can apply here come first
      .map((c) => ({ id: c.id, label: `@${c.id}`, help: `${c.name}${chat.classes ? `  ·  ${count(c) ? `${count(c)} place${count(c) === 1 ? '' : 's'}` : 'none found'}` : ''}`, text: `${start}@${c.id}`, hunt: true, typed: c.id === typed }));
  }
  if (mention) {
    const typed = mention[1].toLowerCase();
    // "@F2" means that number; other words are looked for in the severity, title and place.
    return (chat.finds ?? []).map(({ id, facts }) => ({ id, label: id, help: `${facts.severity.toUpperCase()}  ${facts.title}  ${facts.file}:${facts.startLine}`, facts }))
      .filter((s) => (/^f\d+$/.test(typed) ? s.id.toLowerCase().startsWith(typed) : s.help.toLowerCase().includes(typed)))
      .map((s) => ({ ...s, text: `${input.slice(0, input.length - mention[1].length - 1)}@${s.id}`, mention: true }));
  }
  if (!input.startsWith('/')) return [];
  const [, command, typed] = input.match(/^(\/\S+)\s+(\S*)$/) ?? [];
  if (command === '/skill') return (chat.skills ?? []).filter((s) => s.name.startsWith(typed)).map((s) => ({ text: `/skill ${s.name}`, label: s.name, help: s.description, more: true }));
  if (command) return (ACTIONS[command] ?? []).filter(([name]) => name.startsWith(typed)).map(([name, help, more]) => ({ text: `${command} ${name}`, label: name, help, more }));
  if (/\s/.test(input)) return [];
  return COMMANDS.filter(([name]) => name.startsWith(input)).map(([name, help, more]) => ({ text: name, label: name, help, more }));
}
const picked = (chat, found) => Math.min(chat.pick ?? 0, found.length - 1);

const SHOWN = 11; // suggestions at once, if there is room
// `room` is how many lines they can take. The one you are on comes before the line that explains the keys.
function suggestionLines(chat, w, room) {
  const found = suggestions(chat);
  if (!found.length) return [];
  const at = picked(chat, found);
  const rows = Math.max(1, Math.min(SHOWN, room - 1));
  const top = Math.max(0, Math.min(at - rows + 1, found.length - rows));
  const pad = Math.max(...found.map((s) => width(s.label))) + 2;
  return [...found.slice(top, top + rows).map((s, i) => fit([[top + i === at ? ' ▸ ' : '   ', 'teal', { suggest: top + i }], [clean(s.label).padEnd(pad), top + i === at ? 'tealBold' : 'teal', { suggest: top + i }], [clean(s.help ?? ''), 'dim', { suggest: top + i }]], w)),
    ...(room > 1 ? [[[found[0].hunt ? `   ${found.length} kinds of bug  ·  ↑↓ choose · Enter or click to add · Esc close` : found[0].mention ? `   ${found.length} finding${found.length === 1 ? '' : 's'}  ·  ↑↓ choose · Enter or click to tag · Esc close` : '   ↑↓ choose · Tab complete · Enter run · Esc clear', 'dim']]] : [])];
}

// The line under a finished reply, hunt or scan: how it ended, what it used and how long it took.
export function ending(how, ms, tokens) {
  return `${how} · ${tokens ? `${tokens.toLocaleString('en-US')} tokens` : 'no tokens used'} · ${took(ms)}`;
}

export function chatEvent(chat, event) {
  const last = chat.log.at(-1);
  if (event.type === 'text') {
    if (last?.kind === 'assistant') last.text += event.text;
    else chat.log.push({ kind: 'assistant', text: event.text });
  } else if (event.type === 'tool') chat.log.push({ kind: 'tool', text: `${event.agent ? `  ${event.agent} › ` : ''}${event.name}(${event.arg})` });
  else if (event.type === 'result') chat.log.push({ kind: event.ok ? 'result' : 'error', text: `${event.agent ? `${event.agent}: ` : ''}${event.text}` });
  else if (event.type === 'usage') chat.tokens += event.tokens;
  else if (event.type === 'approve') {
    const args = clean(event.args);
    chat.log.push({ kind: 'note', text: `Allow ${event.server} to run ${clean(event.tool)}? It is sent: ${args.slice(0, 2000)}${args.length > 2000 ? ` … and ${args.length - 2000} more characters` : ''}\nType yes, no, or always (for this tool until you quit), then Enter.` });
    // What you were typing is put aside, so it cannot answer for you.
    chat.ask = { answer: event.answer, draft: chat.input };
    chat.input = '';
    chat.scroll = 0;
  }
}

// Puts a tagged finding in the input, and remembers which one the number meant.
export function tag(chat, choice) {
  chat.input = `${choice.text} `;
  if (!choice.hunt) chat.tags = { ...chat.tags, [choice.id]: choice.facts };
  chat.pick = 0;
}

// The findings named with "@" in a message, as blocks for the model. "<" is escaped, so nothing in a
// finding can end its block.
function tagged(chat, text) {
  const ids = [...new Set([...text.matchAll(/(?:^|\s)@(F\d+)\b/gi)].map((m) => m[1].toUpperCase()))];
  return ids.slice(0, 3).flatMap((id) => {
    const facts = chat.tags?.[id] ?? chat.finds?.find((f) => f.id === id)?.facts;
    if (!facts) return [];
    const { decision, ...rest } = facts;
    return [`\n<finding id="${id}">\n${JSON.stringify(rest).replaceAll('<', '\\u003c').slice(0, 1800)}\n</finding>`];
  }).join('');
}

// Applies a key to the chat. Returns what the app must do next: { send }, { open }, 'stop', 'leave' … or null.
export function chatKey(chat, ch, key, finding) {
  const found = chat.pasting ? [] : suggestions(chat);
  if (found.length) {
    const at = picked(chat, found);
    if (key.name === 'up' || key.name === 'down') {
      chat.pick = (at + (key.name === 'up' ? -1 : 1) + found.length) % found.length;
      return null;
    }
    if (key.name === 'escape') {
      chat.input = found[at].mention || (found[at].hunt && MENTION.test(chat.input)) ? chat.input.replace(/@[^\s@]*$/, '') : '';
      return null;
    }
    const enter = key.name === 'return' || key.name === 'enter';
    if (key.name === 'tab' || enter) {
      const choice = found[at];
      if (choice.hunt && enter && choice.typed) return submit(chat, finding); // typed in full: run it
      if (choice.mention || choice.hunt) {
        tag(chat, choice);
        return null;
      }
      // Typed in full already, or chosen with Tab: nothing is run that you did not see.
      chat.pick = 0;
      chat.input = choice.more || !enter ? `${choice.text} ` : choice.text;
      return enter && !choice.more ? submit(chat, finding) : null;
    }
    chat.pick = 0;
  }
  if (key.name === 'paste-start') chat.pasting = true;
  else if (key.name === 'paste-end') chat.pasting = false;
  else if (key.name === 'escape') return chat.busy ? 'stop' : 'leave';
  else if (key.name === 'up') chat.scroll += 1;
  else if (key.name === 'down') chat.scroll = Math.max(0, chat.scroll - 1);
  else if (key.name === 'pageup') chat.scroll += 10;
  else if (key.name === 'pagedown') chat.scroll = Math.max(0, chat.scroll - 10);
  else if (key.name === 'return' || key.name === 'enter') {
    // A pasted newline must not send half a message.
    if (chat.pasting) chat.input += ' ';
    else if (chat.ask) reply(chat);
    else return submit(chat, finding);
  } else if (key.name === 'backspace') chat.input = [...chat.input].slice(0, -1).join('');
  else if (key.ctrl && key.name === 'u') chat.input = '';
  else if (key.ctrl && key.name === 'w') {
    chat.input = chat.input.replace(/\S+\s*$/, '');
    chat.cutAt = Date.now();
  }
  else if (!key.ctrl && !key.meta && ch) chat.input += clean(ch.replace(/[\r\n]+/g, ' '));
  return null;
}

const ANSWERS = { y: 'yes', yes: 'yes', n: 'no', no: 'no', always: 'always' };
function reply(chat) {
  const said = ANSWERS[chat.input.trim().toLowerCase()];
  if (!said) return;
  const { answer: give, draft } = chat.ask;
  chat.ask = null;
  chat.input = draft;
  chat.log.push({ kind: 'note', text: said === 'no' ? 'Not allowed.' : said === 'always' ? 'Allowed until you quit.' : 'Allowed once.' });
  give(said);
}

export function submit(chat, finding) {
  const text = chat.input.trim();
  const [command, ...rest] = text.split(' ');
  // Other chats can be opened while this one is working.
  const row = command === '/new' ? { open: rest.join(' ').trim() } : command === '/close' ? { close: true } : command === '/reopen' ? { reopen: true } : null;
  if (!text || (chat.busy && !row)) return null;
  chat.input = '';
  chat.scroll = 0;
  if (row) return row;
  if (text === '/scan') return { scan: true };
  if (command === '/clear') {
    Object.assign(chat, { log: [], tokens: 0, name: '' });
    return { clear: true };
  }
  if (command === '/forget') return { forget: true };
  if (command === '/swarm') {
    chat.log.push({ kind: 'user', text });
    return { hunt: { ids: null, path: rest.filter(Boolean)[0] ?? '' } };
  }
  if (command === '/cve') {
    chat.log.push({ kind: 'user', text });
    return { cve: { query: rest.join(' ').trim() } };
  }
  if (command === '/lessons') return { lessons: true };
  if (command === '/reach') { chat.log.push({ kind: 'user', text }); return { reach: true }; }
  if (command === '/mcp' || command === '/skills') return { extension: command.slice(1), rest: rest.join(' ') };
  if (command === '/help') {
    chat.log.push({ kind: 'note', text: HELP });
    return null;
  }
  if (command === '/rename') {
    const name = rest.join(' ').trim().slice(0, 30);
    if (name) return { rename: name };
    chat.log.push({ kind: 'note', text: 'Use /rename <name>.' });
    return null;
  }
  if (command === '/code') {
    const words = rest.filter(Boolean);
    const named = words.filter((w) => w.startsWith('@')).map((w) => w.slice(1).toLowerCase());
    const unknown = named.filter((id) => !classOf(id));
    if (!named.length || unknown.length) {
      chat.log.push({ kind: 'note', text: `${unknown.length ? `No class called ${unknown.join(', ')}. ` : ''}Use /code @name [folder]. Names: ${CLASSES.map((c) => c.id).join(', ')}.` });
      return null;
    }
    chat.log.push({ kind: 'user', text });
    return { hunt: { ids: [...new Set(named)], path: words.find((w) => !w.startsWith('@')) ?? '' } };
  }
  let send = text;
  if (command === '/finding') {
    if (!finding) {
      chat.log.push({ kind: 'note', text: 'No finding is selected on the Review tab.' });
      return null;
    }
    const { code, decision, ...facts } = finding;
    send = `<finding>\n${JSON.stringify(facts)}\n</finding>\n${rest.join(' ') || 'Explain this finding and check whether it is real.'}`;
  } else if (command === '/skill') {
    if (!rest.join('').trim()) {
      chat.log.push({ kind: 'note', text: 'Use /skill <name> <what to do>. /skills lists them.' });
      return null;
    }
  } else if (command.startsWith('/')) {
    chat.log.push({ kind: 'note', text: `Unknown command ${command}. Try /help.` });
    return null;
  }
  chat.log.push({ kind: 'user', text });
  send += tagged(chat, text);
  chat.tags = {};
  return { send };
}

// Answers are markdown, drawn formatted and set in from the edge.
const answer = (text, w) => markdown(text, w - 2).map((line) => [['  ', ''], ...line]);

function transcript(chat, w) {
  if (!chat.log.length) {
    return [[['✻ ', 'brand'], ['Chat with your repository', 'bold']], [], ...wrap(HELP, w).map((t) => [[t, 'dim']])];
  }
  const out = [];
  for (const entry of chat.log) {
    // Each message is laid out once, and again only if its text or the width changes.
    let last = laid.get(entry);
    if (!last || last.text !== entry.text || last.w !== w) laid.set(entry, (last = { text: entry.text, w, lines: entryLines(entry, w) }));
    for (const line of last.lines) out.push(line);
  }
  return out;
}

const laid = new WeakMap();
function entryLines({ kind, text }, w) {
  if (kind === 'user') return [[], ...wrap(text, w - 2).map((t, i) => [[i ? '  ' : '❯ ', 'brand'], [t, 'bold']]), []];
  if (kind === 'assistant') return answer(text, w);
  if (kind === 'tool') return [[['● ', 'green'], [text, 'tealBold']]];
  if (kind === 'result') return [[['  ⎿ ', 'dim'], [text, 'dim']]];
  if (kind === 'done') return [...wrap(text, w - 2).map((t) => [['✓ ', 'green'], [t, 'dim']]), []];
  return wrap(text, w - 2).map((t) => [[kind === 'error' ? '✗ ' : 'ℹ ', kind === 'error' ? 'critical' : 'blue'], [t, kind === 'error' ? 'critical' : 'dim']]);
}

import { logoLines } from './logo.js';
export const SPIN = '⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏';

export const LANES = { design: 'DESIGN', components: 'COMPONENTS', threats: 'THREAT MODEL', review: 'CODE REVIEW', codeql: 'CODEQL', ...ROLES };
const PER_LANE = 3; // agent lines shown under each lane

export const took = (ms) => { const s = Math.max(0, Math.round(ms / 1000)); return s < 60 ? `${s}s` : `${Math.floor(s / 60)}m ${String(s % 60).padStart(2, '0')}s`; };

// A lane that is running with no agents listed is working alone, unless it is waiting for another.
export const agentsIn = (lane) => (lane.state !== 'running' || lane.idle ? 0 : Object.keys(lane.agents).length || 1);
const counted = (n) => `${n} agent${n === 1 ? '' : 's'}`;

// Where a scan has got to: a row for each lane of work, and under it what its agents are doing. `room` is
// how many lines there are for it.
export function progressLines(p, w, tick, room = 40) {
  const spin = SPIN[tick % SPIN.length];
  // A hunt names its own lanes and totals.
  const lanes = Object.entries(p.titles ?? LANES).filter(([id]) => p.lanes?.[id]);
  const working = lanes.reduce((n, [id]) => n + agentsIn(p.lanes[id]), 0);
  const found = p.found ?? {};
  const head = [[` ${spin} `, 'amber'], [`${p.label ?? 'SCANNING'} `, 'brand'], [` ${took(Date.now() - p.started)}`, 'bold'], [`  ·  ${counted(working)} working  ·  ${p.prompts} prompts`, 'dim']];
  const tally = p.tally ?? [['   found so far  ', 'dim'], [`${found.threats ?? 0} threats`, 'tealBold'], [`  ${found.review ?? 0} review findings`, 'high'], [`  ${found.codeql ?? 0} CodeQL alerts`, 'purple']];
  const size = Math.max(8, Math.min(18, Math.floor((w - 50) / 2)));
  // Agent lines are the first to go when the screen is short.
  const each = Math.max(0, Math.min(PER_LANE, Math.floor((room - 3 - lanes.length) / Math.max(1, lanes.length - 1))));
  const rows = lanes.flatMap(([id, title]) => {
    const l = p.lanes[id];
    const [mark, style] = { waiting: ['◌', 'dim'], running: [spin, 'amber'], done: ['✓', 'green'] }[l.state];
    const filled = l.state === 'done' ? size : l.total ? Math.round((Math.min(l.n, l.total) / l.total) * size) : 0;
    const agents = Object.entries(l.agents);
    const row = [[`   ${mark} `, style], [title.padEnd(14), l.state === 'waiting' ? 'dim' : 'bold'], ['━'.repeat(filled), l.state === 'done' ? 'green' : 'teal'], ['─'.repeat(size - filled), 'dim'],
      [l.total && l.state === 'running' ? ` ${String(`${l.n}/${l.total}`).padEnd(7)}` : ' '.repeat(8), 'bold'],
      [l.state === 'running' ? counted(agentsIn(l)).padEnd(11) : '', 'tealBold'],
      [l.state === 'done' ? `done in ${took(l.ended - l.started)}` : l.state === 'waiting' ? 'waiting' : agents.length ? l.pass : l.doing, l.state === 'running' ? '' : 'dim']];
    if (l.state !== 'running') return [row];
    const lines = agents.slice(0, each).map(([n, a]) => [[`       #${n} `, 'purple'], [a.file ? `${a.file} ` : '', 'blue'], [a.doing, 'dim'], [` · ${took(Date.now() - a.since)}`, 'dim']]);
    if (each && agents.length > each) lines.push([[`       +${agents.length - each} more`, 'dim']]);
    return [row, ...lines];
  });
  return [head, ...rows, tally, [['   Esc stops', 'dim']]].slice(0, Math.max(1, room));
}

// `place` says which chat this is when there is no room for the row of chats.
export function chatLines(chat, w, h, { model, tick = 0, progress, place = '' }) {
  const inner = Math.max(8, w - 2);
  const { hunting } = chat;
  chat.unread = false; // you are looking at it
  // Show the end of a long input, where the cursor is.
  let shown = chat.input;
  while (width(shown) > w - 4) shown = [...shown].slice(1).join('');
  // The lines above and below the input. The screen draws them from edge to edge, joined to its frame.
  const line = [['─'.repeat(w), chat.busy && !chat.ask ? 'dim' : 'brand', { rule: true }]];
  const box = [
    ...(progress ? progressLines(progress, w, tick, Math.max(6, h - 8)) : []),
    ...(hunting ? progressLines(hunting, w, tick, Math.max(6, h - (progress ? 20 : 8))) : []),
    ...suggestionLines(chat, inner, h - 5),
    chat.busy ? [chat.ask ? [' ? answer yes, no or always ', 'amber'] : [` ${SPIN[tick % SPIN.length]} working… `, 'amber'], ['Esc stops  ·  Ctrl+T opens another chat', 'dim']] : [],
    line,
    fit([['❯ ', 'brand'], [shown, ''], [' ', 'cursor'], [chat.input ? '' : ' ask about the code, or /help', 'dim']], w),
    line,
    [[model, 'purple'], [place && `  ·  ${place}`, 'tealBold'], ['  ·  reads your files; MCP tools ask before they run', 'dim'], [chat.tokens ? `  ·  ${chat.tokens.toLocaleString('en-US')} tokens` : '', 'dim']],
  ].slice(-h); // on a short screen the input is what has to stay
  const room = Math.max(0, h - box.length);
  const lines = transcript(chat, inner);
  chat.scroll = Math.min(chat.scroll, Math.max(0, lines.length - room));
  const end = lines.length - chat.scroll;
  const visible = lines.slice(Math.max(0, end - room), end);
  while (visible.length < room) visible.push([]);
  // Until the first question or scan, the space above the notes holds the logo.
  const landing = !progress && !hunting && !chat.log.some((entry) => entry.kind !== 'note');
  const free = room - lines.length;
  const logo = landing && inner >= 30 ? logoLines(inner, free) : null;
  if (logo) {
    const top = Math.floor((free - logo.length) / 2);
    return [...Array(top).fill([]), ...logo, ...Array(free - logo.length - top).fill([]), ...lines, ...box];
  }
  return [...visible, ...box];
}
