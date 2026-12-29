// The Chat tab: what you type, what happened, and how it looks.
import { fit, wrap, clean, width } from './text.js';
import { highlight } from './highlight.js';

export const newChat = () => ({ input: '', log: [], busy: false, scroll: 0, tokens: 0, pasting: false });

const HELP = 'Ask about the code. /finding <question> attaches the finding selected on Review. /scan scans the folder again. /clear starts over. /forget drops the scan memory. /rename <name> names the session. Esc stops a reply or goes back.';

export function chatEvent(chat, event) {
  const last = chat.log.at(-1);
  if (event.type === 'text') {
    if (last?.kind === 'assistant') last.text += event.text;
    else chat.log.push({ kind: 'assistant', text: event.text });
  } else if (event.type === 'tool') chat.log.push({ kind: 'tool', text: `${event.agent ? `  ${event.agent} › ` : ''}${event.name}(${event.arg})` });
  else if (event.type === 'result') chat.log.push({ kind: event.ok ? 'result' : 'error', text: `${event.agent ? `${event.agent}: ` : ''}${event.text}` });
  else if (event.type === 'usage') chat.tokens += event.tokens;
}

// Applies a key to the chat. Returns what the app must do next: { send }, { clear }, 'stop', 'leave' or null.
export function chatKey(chat, ch, key, finding) {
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
    else return submit(chat, finding);
  } else if (key.name === 'backspace') chat.input = [...chat.input].slice(0, -1).join('');
  else if (key.ctrl && key.name === 'u') chat.input = '';
  else if (!key.ctrl && !key.meta && ch) chat.input += clean(ch.replace(/[\r\n]+/g, ' '));
  return null;
}

function submit(chat, finding) {
  const text = chat.input.trim();
  if (!text || chat.busy) return null;
  chat.input = '';
  chat.scroll = 0;
  if (text === '/scan') return { scan: true };
  const [command, ...rest] = text.split(' ');
  if (command === '/clear') {
    chat.log = [];
    chat.tokens = 0;
    return { clear: true };
  }
  if (command === '/forget') return { forget: true };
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
  let send = text;
  if (command === '/finding') {
    if (!finding) {
      chat.log.push({ kind: 'note', text: 'No finding is selected on the Review tab.' });
      return null;
    }
    const { code, decision, ...facts } = finding;
    send = `<finding>\n${JSON.stringify(facts)}\n</finding>\n${rest.join(' ') || 'Explain this finding and check whether it is real.'}`;
  } else if (command.startsWith('/')) {
    chat.log.push({ kind: 'note', text: `Unknown command ${command}. Try /help.` });
    return null;
  }
  chat.log.push({ kind: 'user', text });
  return { send };
}

function answer(text, w) {
  const out = [];
  let fenced = false;
  for (const line of text.split('\n')) {
    if (line.trimStart().startsWith('```')) fenced = !fenced;
    else if (fenced) out.push([['  │ ', 'frame'], ...highlight(clean(line), 'x.js')]);
    else {
      const heading = /^#{1,6} /.test(line);
      const indent = line.match(/^ */)[0].slice(0, 8);
      for (const t of wrap(line.replace(/^#{1,6} /, '').trim(), w - 2 - indent.length)) out.push([['  ' + indent, ''], [t, heading ? 'brand' : '']]);
    }
  }
  return out;
}

function transcript(chat, w) {
  if (!chat.log.length) {
    return [[['✻ ', 'brand'], ['Chat with your repository', 'bold']], [], ...wrap(HELP, w).map((t) => [[t, 'dim']])];
  }
  const out = [];
  for (const { kind, text } of chat.log) {
    if (kind === 'user') out.push([], ...wrap(text, w - 2).map((t, i) => [[i ? '  ' : '❯ ', 'brand'], [t, 'bold']]), []);
    else if (kind === 'assistant') out.push(...answer(text, w));
    else if (kind === 'tool') out.push([['● ', 'green'], [text, 'tealBold']]);
    else if (kind === 'result') out.push([['  ⎿ ', 'dim'], [text, 'dim']]);
    else out.push(...wrap(text, w - 2).map((t) => [[kind === 'error' ? '✗ ' : 'ℹ ', kind === 'error' ? 'critical' : 'blue'], [t, kind === 'error' ? 'critical' : 'dim']]));
  }
  return out;
}

import { logoLines } from './logo.js';
const SPIN = '⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏';

// Where a scan has got to, with a line for every agent at work.
function progressLines(p, w, tick) {
  const seconds = (since) => Math.round((Date.now() - since) / 1000);
  const size = Math.max(10, Math.min(30, w - 40));
  const done = p.total ? Math.round((p.n / p.total) * size) : 0;
  const agents = Object.entries(p.agents ?? {});
  const what = (a) => `${a.pass && a.stage > 5 ? `${a.pass} · ` : ''}${a.round ? `round ${a.round} · ` : ''}${a.doing}`;
  return [
    [[` ${SPIN[tick % SPIN.length]} `, 'amber'], [p.stage ? `step ${p.stage}/${p.steps ?? p.stage} ${p.pass}  ` : '', 'bold'], ['█'.repeat(done), 'teal'], ['░'.repeat(size - done), 'dim'], [p.total ? `  ${p.n}/${p.total} done` : '', 'bold']],
    // Design, assets and actors build on each other, so one agent does those alone.
    agents.length ? [[`   ${agents.length} agent${agents.length === 1 ? '' : 's'} running`, 'tealBold'], [p.limit ? ` of ${p.limit}` : '', 'dim']] : [['   1 agent running', 'tealBold'], ['  this step cannot be split', 'dim']],
    ...agents.map(([id, a]) => [[`   #${id} `, 'purple'], [`${a.file} `, 'blue'], [what(a), ''], [` · ${seconds(a.since)}s`, 'dim']]),
    ...(agents.length ? [] : [[[`   ${p.file ? `${p.file} · ` : ''}${p.doing}`, '']]]),
    [[`   prompt ${p.prompts} · ${p.tokens ? `${p.tokens} tokens written` : 'reading'} · total ${seconds(p.started)}s · Esc stops`, 'dim']],
  ];
}

export function chatLines(chat, w, h, { model, tick = 0, local, progress }) {
  const inner = Math.max(8, w - 2);
  // Show the end of a long input, where the cursor is.
  let shown = chat.input;
  while (width(shown) > inner - 5) shown = [...shown].slice(1).join('');
  const style = chat.busy ? 'dim' : 'brand';
  const box = [
    ...(progress ? progressLines(progress, w, tick) : []),
    chat.busy ? [[` ${SPIN[tick % SPIN.length]} working… `, 'amber'], ['Esc stops', 'dim']] : [],
    [[`╭${'─'.repeat(inner - 2)}╮`, style]],
    [['│', style], ...fit([[' ❯ ', 'brand'], [shown, ''], [' ', 'cursor'], [chat.input ? '' : ' ask about the code, or /help', 'dim']], inner - 2), ['│', style]],
    [[`╰${'─'.repeat(inner - 2)}╯`, style]],
    [[` ${model}`, 'purple'], [`  ·  ${local ? 'sees scan findings and files you name' : 'read-only tools'}`, 'dim'], [chat.tokens ? `  ·  ${chat.tokens.toLocaleString('en-US')} tokens` : '', 'dim']],
  ];
  const room = Math.max(0, h - box.length);
  const lines = transcript(chat, inner);
  chat.scroll = Math.min(chat.scroll, Math.max(0, lines.length - room));
  const end = lines.length - chat.scroll;
  const visible = lines.slice(Math.max(0, end - room), end);
  while (visible.length < room) visible.push([]);
  // Until the first question or scan, the space above the notes holds the logo.
  const landing = !progress && !chat.log.some((entry) => entry.kind !== 'note');
  const free = room - lines.length;
  const logo = landing && inner >= 30 ? logoLines(inner, free) : null;
  if (logo) {
    const top = Math.floor((free - logo.length) / 2);
    return [...Array(top).fill([]), ...logo, ...Array(free - logo.length - top).fill([]), ...lines, ...box];
  }
  return [...visible, ...box];
}
