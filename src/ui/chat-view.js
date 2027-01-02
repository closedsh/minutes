// The Chat tab: what you type, what happened, and how it looks.
import { fit, size, wrap, clean, width } from './text.js';
import { SPIN, counted, button, tail } from './parts.js';
import { logoLines } from './logo.js';
import { notAssessed } from './overview.js';
import { markdown } from './markdown.js';
import { CLASSES, classOf } from '../scan/classes.js';
import { ROLES } from '../scan/swarm.js';

// `name` is what its tab says until you ask something, and `unread` marks work that ended out of sight. `busy` is
// when the work it does now began.
export const newChat = () => ({ input: '', log: [], busy: false, scroll: 0, tokens: 0, pasting: false, cutAt: 0, hunting: null, name: '', unread: false });

// What can follow "/", with the group /help shows it in. `more` marks one that needs something typed after it.
const COMMANDS = [
  ['/scan', 'scan the folder again', 'FIND'], ['/code', 'hunt for one kind of bug: @ssrf, @idor …', 'FIND', true], ['/finding', 'ask about the finding chosen on SECURE CODE REVIEW', 'ASK'],
  ['/mcp', 'list, add and remove MCP servers', 'SET UP'], ['/skills', 'list, add and remove skills', 'SET UP'], ['/skill', 'use one of your skills: /skill <name> <request>', 'ASK', true],
  ['/swarm', 'send every hunter that applies, then validate and chain', 'FIND'], ['/cve', 'check dependencies for known CVEs, or look one up: /cve [CVE-id | package]', 'FIND'],
  ['/reach', 'trace which findings are reachable from an entry point', 'FIND'], ['/lessons', 'what minutes has learned about this codebase', 'FIND'],
  ['/new', 'open another chat, and ask it: /new [question]', 'CHATS'], ['/clear', 'empty this chat', 'CHATS'], ['/close', 'close this chat', 'CHATS'], ['/reopen', 'bring back the chat you closed last', 'CHATS'],
  ['/forget', 'drop the scan memory', 'SET UP'], ['/rename', 'name the session', 'SET UP', true], ['/help', 'what you can do here', 'SET UP'],
];
const GROUPS = [
  ['ASK', [['any words', 'ask about the code; it reads your files to answer'], ['@', 'tag a finding, and ask about it']]], ['FIND', []],
  ['CHATS', [['Ctrl+T', 'open another chat, from any tab']]], ['SET UP', []], ['KEYS', [['Esc', 'stop a reply, or leave'], ['Ctrl+K', 'search for a tab, an issue, a file or a setting']]],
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
  return COMMANDS.filter(([name]) => name.startsWith(input)).map(([name, help, , more]) => ({ text: name, label: name, help, more }));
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
  // What the first page offers.
  else if (key.name === 'tab' && !chat.pasting) chat.input ||= chat.offer ?? '';
  else if (key.name === 'up') chat.scroll += 1;
  else if (key.name === 'down') chat.scroll = Math.max(0, chat.scroll - 1);
  else if (key.name === 'pageup') chat.scroll += 10;
  else if (key.name === 'pagedown') chat.scroll = Math.max(0, chat.scroll - 10);
  else if (key.name === 'home') chat.scroll = Infinity; // as far as there is to go
  else if (key.name === 'end') chat.scroll = 0;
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

// Answers the question a chat is waiting on, with what you typed or the button you clicked.
const ANSWERS = { y: 'yes', yes: 'yes', n: 'no', no: 'no', always: 'always' };
export function reply(chat, typed = chat.input) {
  const said = ANSWERS[typed.trim().toLowerCase()];
  if (!said || !chat.ask) return;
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
    chat.log.push((chat.show = { kind: 'help', text: '' }));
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
      chat.log.push({ kind: 'note', text: 'No finding is chosen on SECURE CODE REVIEW.' });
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
  if (!chat.log.length) return [[['✻ ', 'brand'], ['Chat with your repository', 'bold']], ...wrap('Ask about the code. Type / for the commands, or @ to tag a finding.', w - 2).map((t) => [['  ', ''], [t, 'dim']])];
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
  if (kind === 'help') return helpTable(w);
  if (kind === 'done') return [...wrap(text, w - 2).map((t) => [['✓ ', 'green'], [t, 'dim']]), []];
  return wrap(text, w - 2).map((t) => [[kind === 'error' ? '✗ ' : 'ℹ ', kind === 'error' ? 'critical' : 'blue'], [t, kind === 'error' ? 'critical' : 'dim']]);
}

// /help: everything you can type, in groups, and in two columns if there is room. A command can be clicked to type it.
function helpTable(w) {
  const label = Math.max(...COMMANDS.map(([name]) => name.length), ...GROUPS.flatMap(([, rows]) => rows.map(([name]) => name.length))) + 2;
  const two = w >= 100;
  const column = two ? Math.floor((w - 6) / 2) : w - 2;
  const groups = GROUPS.map(([title, rows]) => [[], [[title, 'brand']],
    ...[...rows, ...COMMANDS.filter(([, , group]) => group === title)].flatMap(([name, help, , more]) => {
      const target = name.startsWith('/') ? { say: more ? `${name} ` : name } : undefined;
      return wrap(help, Math.max(10, column - label)).map((t, i) => [[(i ? '' : name).padEnd(label), 'tealBold', target], [t, '', target]]);
    })]);
  const [left, right] = two ? [groups.slice(0, 2).flat(), groups.slice(2).flat()] : [groups.flat(), []];
  return [...Array.from({ length: Math.max(left.length, right.length) }, (_, i) => [['  ', ''], ...(right[i]?.length ? [...fit(left[i] ?? [], column + 4), ...right[i]] : left[i] ?? [])]), []];
}

export const LANES = { design: 'DESIGN', components: 'COMPONENTS', threats: 'THREAT MODEL', review: 'CODE REVIEW', codeql: 'CODEQL', ...ROLES };
const PER_LANE = 3; // agent lines shown under each lane

export const took = (ms) => { const s = Math.max(0, Math.round(ms / 1000)); return s < 60 ? `${s}s` : `${Math.floor(s / 60)}m ${String(s % 60).padStart(2, '0')}s`; };

// A lane that is running with no agents listed is working alone, unless it is waiting for another.
export const agentsIn = (lane) => (lane.state !== 'running' || lane.idle ? 0 : Object.keys(lane.agents).length || 1);

// Where a scan has got to: a row for each lane of work, and under it what its agents are doing. `room` is
// how many lines there are for it.
export function progressLines(p, w, tick, room = 40) {
  const spin = SPIN[tick % SPIN.length];
  // A hunt names its own lanes and totals.
  const lanes = Object.entries(p.titles ?? LANES).filter(([id]) => p.lanes?.[id]);
  const working = lanes.reduce((n, [id]) => n + agentsIn(p.lanes[id]), 0);
  const found = p.found ?? {};
  const head = [[` ${spin} `, 'amber'], [`${p.label ?? 'SCANNING'} `, 'brand'], [` ${took(Date.now() - p.started)}`, 'bold'], [`  ·  ${counted(working, 'agent')} working  ·  ${counted(p.prompts, 'prompt')}`, 'dim']];
  const tally = p.tally ?? [['   found so far  ', 'dim'], [counted(found.threats ?? 0, 'threat'), 'tealBold'], [`  ${counted(found.review ?? 0, 'review finding')}`, 'high'], [`  ${counted(found.codeql ?? 0, 'CodeQL alert')}`, 'purple']];
  const size = Math.max(8, Math.min(18, Math.floor((w - 50) / 2)));
  // Agent lines are the first to go when the screen is short.
  const each = Math.max(0, Math.min(PER_LANE, Math.floor((room - 3 - lanes.length) / Math.max(1, lanes.length - 1))));
  const rows = lanes.map(([id, title]) => {
    const l = p.lanes[id];
    const [mark, style] = { waiting: ['◌', 'dim'], running: [spin, 'amber'], done: ['✓', 'green'] }[l.state];
    const filled = l.state === 'done' ? size : l.total ? Math.round((Math.min(l.n, l.total) / l.total) * size) : 0;
    const agents = Object.entries(l.agents);
    const row = [[`   ${mark} `, style], [title.padEnd(14), l.state === 'waiting' ? 'dim' : 'bold'], ['━'.repeat(filled), l.state === 'done' ? 'green' : 'teal'], ['─'.repeat(size - filled), 'dim'],
      [l.total && l.state === 'running' ? ` ${String(`${l.n}/${l.total}`).padEnd(7)}` : ' '.repeat(8), 'bold'],
      [l.state === 'running' ? counted(agentsIn(l), 'agent').padEnd(11) : '', 'tealBold'],
      [l.state === 'done' ? `done in ${took(l.ended - l.started)}` : l.state === 'waiting' ? 'waiting' : agents.length ? l.pass : l.doing, l.state === 'running' ? '' : 'dim']];
    if (l.state !== 'running') return [row];
    const lines = agents.slice(0, each).map(([n, a]) => [[`       #${n} `, 'purple'], [a.file ? `${a.file} ` : '', 'blue'], [a.doing, 'dim'], [` · ${took(Date.now() - a.since)}`, 'dim']]);
    if (each && agents.length > each) lines.push([[`       +${agents.length - each} more`, 'dim']]);
    return [row, ...lines];
  });
  const all = rows.flat();
  if (all.length < room) return [head, ...all, tally, [['   Esc stops', 'dim']]].slice(0, room);
  // Without room for every lane, those at work come first.
  const atWork = (i) => p.lanes[lanes[i][0]].state === 'running';
  return [head, ...rows.filter((_, i) => atWork(i)).flat(), ...rows.filter((_, i) => !atWork(i)).flat()].slice(0, Math.max(1, room));
}

// What you could begin with, which depends on whether there are results to ask about.
const startersFor = (data) => (notAssessed(data)
  ? [['/scan', 'find threats and bugs in this project'], ['What does this project do?'], ['Where does input from outside come in?']]
  : [['What should I fix first, and why?'], ['Explain the worst finding in plain words'], ['What could an attacker reach from outside?']]);
const starterLine = ([text, about = ''], i) => {
  const target = { say: text };
  return [...(i ? [['  ▸  ', 'teal', target]] : [[' Tab ', 'bar', target]]), [`  ${text}`, i ? '' : 'bold', target], [about && `  ${about}`, 'dim', target]];
};

// `place` says which chat this is when there is no room for the row of chats.
export function chatLines(chat, w, h, { model, tick = 0, progress, place = '', data }) {
  const inner = Math.max(8, w - 2);
  const { hunting } = chat;
  chat.unread = false; // you are looking at it
  // The lines above and below the input. The screen draws them from edge to edge, joined to its frame.
  const line = [['─'.repeat(w), chat.busy && !chat.ask ? 'dim' : 'brand', { rule: true }]];
  const upper = [...line];
  const status = chat.ask ? [[' ? ', 'amber'], ['allow it?  ', 'bold'], ...[['yes', 'yes'], ['no', 'no'], ['always', inner < 50 ? 'always' : 'always, until you quit']].flatMap(([answer, text], i) => [[` ${text} `, i ? 'pill' : 'bar', { answer }], [' ', '']])]
    : chat.busy ? [[` ${SPIN[tick % SPIN.length]} working… `, 'amber'], [chat.busy > 1 ? `${took(Date.now() - chat.busy)}  ·  ` : '', 'dim'], ['Esc stops  ·  Ctrl+T opens another chat', 'dim']] : [];
  // How far the work is, in the lines that the input and the last of what was said leave for it.
  const panel = (p, most, taken) => (p ? progressLines(p, w, tick, Math.max(1, Math.min(h - 6 - taken, Math.max(6, most)))) : []);
  const scan = panel(progress, h - 8, 0);
  const menu = suggestionLines(chat, inner, h - 5);
  const box = [
    ...scan,
    ...panel(hunting, h - (progress ? 20 : 8), scan.length),
    ...menu,
    status,
    upper,
    fit([['❯ ', 'brand'], [tail(chat.input, w - 4), ''], [' ', 'cursor'], [chat.input ? '' : ' ask about the code, or /help', 'dim']], w),
    line,
    [[model, 'purple'], [place && `  ·  ${place}`, 'tealBold'], ['  ·  reads your files; MCP tools ask before they run', 'dim'], [chat.tokens ? `  ·  ${chat.tokens.toLocaleString('en-US')} tokens` : '', 'dim']],
  ].slice(-h); // on a short screen the input is what has to stay
  const room = Math.max(0, h - box.length);
  const lines = transcript(chat, inner);
  // A page to read, such as /help, begins at its top if it is longer than the screen.
  if (chat.show) {
    const before = chat.log.slice(0, chat.log.indexOf(chat.show)).reduce((n, entry) => n + laid.get(entry).lines.length, 0);
    chat.scroll = Math.max(0, lines.length - room - before - 1); // without the empty line above it
    chat.show = null;
  }
  chat.scroll = Math.min(chat.scroll, Math.max(0, lines.length - room));
  // Read further up, it says how much has come since.
  if (chat.scroll && room) upper.push([` ↓ ${counted(chat.scroll, 'newer line')} · End `, 'teal', { press: 'End' }]);
  const end = lines.length - chat.scroll;
  const visible = lines.slice(Math.max(0, end - room), end);
  while (visible.length < room) visible.push([]);
  // Until the first question or scan, the space above the notes holds the logo and what you could begin with. On
  // a short screen only the first of those is left, just above the input.
  const landing = !progress && !hunting && !chat.log.some((entry) => entry.kind !== 'note');
  const starters = landing && data ? startersFor(data) : [];
  chat.offer = starters[0]?.[0];
  const offered = starters.map(starterLine);
  const long = Math.max(0, ...offered.map(size));
  const block = offered.length && long <= inner ? offered.map((spans) => [[' '.repeat(Math.floor((inner - long) / 2)), ''], ...spans]) : null;
  const logo = (rows) => (landing ? logoLines(inner, rows) : null);
  const free = room - lines.length;
  const rest = free + menu.length; // the same before you typed anything
  const both = block && logo(rest - block.length - 2);
  const first = both ? [...both, [], [], ...block] : logo(rest) ?? (block && rest > block.length ? block : null);
  // As you type, what is offered goes away. The logo stays where it is, or gives way to the list of commands.
  const kept = both ?? logo(rest);
  const page = !chat.input ? first : kept?.length <= free ? kept : logo(free);
  if (!page) return [...visible, ...box];
  if (offered.length && !chat.input && !status.length && page !== block && !both) status.push([' ', ''], ...offered[0]);
  const top = Math.min(free - page.length, Math.floor((rest - first.length) / 2));
  return [...Array(top).fill([]), ...page, ...Array(free - page.length - top).fill([]), ...lines, ...box];
}
