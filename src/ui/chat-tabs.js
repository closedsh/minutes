// The row of chats on the Chat tab. It works like the tabs of a browser: each chat is a conversation of
// its own, × closes one and + opens another.
import { fit, inView, width } from './text.js';
import { SPIN } from './parts.js';
import { newChat } from './chat-view.js';

const WIDE = 26; // the cells of a tab when there is room
const SLIM = 13; // and the fewest it shrinks to
const COUNT = 4; // the cells that say how many tabs are left out at one end
const PLUS = 5; // the cells kept for the +
const KEPT = 10; // closed chats that can be brought back
const HELD = 700; // ms in which Ctrl+W still belongs to the words it was deleting

const INTRO = 'A new chat: it knows the scan results, not what you said in the others.';

// A chat is named after your first question, or else your first command.
export function titleOf(chat) {
  const first = (test) => chat.log.find((entry) => entry.kind === 'user' && test(entry.text))?.text;
  return first((text) => !text.startsWith('/')) ?? first(() => true) ?? (chat.name || 'New chat');
}

// A scan runs in the chat it was started from, which can go on talking meanwhile.
const working = (state, chat) => chat.busy || chat === state.scanIn;
const unused = (state, chat) => !chat.input && !working(state, chat) && chat.log.every((entry) => entry.kind === 'note');
const blank = (more) => ({ ...newChat(), log: [{ kind: 'note', text: INTRO }], ...more });

// `input` was typed in the open chat. It may tag findings, and the tags go with it.
export function openChat(state, input = '') {
  const chat = blank(input ? { input, tags: state.chat.tags, finds: state.chat.finds } : {});
  return { ...state, chats: [...state.chats, chat], chat };
}

export const showChat = (state, i) => (state.chats[i] ? { ...state, chat: state.chats[i] } : state);

// The chat beside the open one, going round at the ends.
const stepChat = (state, by) => showChat(state, (state.chats.indexOf(state.chat) + by + state.chats.length) % state.chats.length);

// Closes a chat, the open one unless told otherwise. Chats are not saved, so it can be brought back.
// The app stops what the chat was doing.
export function closeChat(state, i = state.chats.indexOf(state.chat)) {
  const chat = state.chats[i];
  const left = state.chats.filter((c) => c !== chat);
  const empty = chat && unused(state, chat);
  if (!chat || (empty && !left.length)) return state;
  const next = { ...state, chats: left.length ? left : [blank()] };
  if (!empty) {
    next.closed = [{ chat, at: i }, ...state.closed].slice(0, KEPT);
    next.flash = `${working(state, chat) ? 'Stopped and closed' : 'Closed'}. /reopen brings back “${titleOf(chat)}”.`;
  }
  return chat === state.chat ? showChat(next, Math.min(i, next.chats.length - 1)) : next;
}

// Puts the chat you closed last back where it was.
export function reopenChat(state) {
  const [last, ...closed] = state.closed;
  if (!last) return { ...state, flash: 'You have not closed a chat.' };
  return { ...state, closed, chats: state.chats.toSpliced(last.at, 0, last.chat), chat: last.chat };
}

// The keys of a browser for its tabs, and ← → while nothing is typed. Returns null for any other key.
export function rowKey(state, key) {
  const { chat } = state;
  if (chat.pasting) return null;
  if (key.ctrl && key.name === 'w' && !chat.input) {
    // Held down to delete a line, it stops at the start of the line.
    if (Date.now() - chat.cutAt > HELD) return closeChat(state);
    chat.cutAt = Date.now();
    return state;
  }
  if (key.meta && /^[1-9]$/.test(key.name)) return showChat(state, Number(key.name) - 1);
  const by = key.ctrl ? { pageup: -1, pagedown: 1 }[key.name] : chat.input ? 0 : { left: -1, right: 1 }[key.name];
  return by ? stepChat(state, by) : null;
}

// The row in `w` cells, as spans, and the lines above and below it. The open chat has no line under it,
// so its tab runs into the page.
export function chatRow(state, w) {
  const { chats } = state;
  const at = chats.indexOf(state.chat);
  // Tabs shrink together as more are opened. Once they are as slim as they get, the row slides instead,
  // and says how many are left out at each end.
  const all = chats.length * (SLIM + 1) <= w - PLUS;
  const room = w - PLUS - (all ? 0 : 2 * (COUNT + 1));
  const shown = all ? chats.length : Math.max(1, Math.floor(room / (SLIM + 1)));
  const size = Math.min(WIDE, Math.floor(room / shown) - 1);
  const first = (state.row.first = inView(state.row.first, at, at + 1, shown, chats.length));
  const after = chats.length - first - shown;

  const tab = (chat, i) => {
    const open = chat === state.chat;
    const target = { chat: i };
    const [mark, style] = chat.ask ? ['?', 'amber'] : working(state, chat) ? [SPIN[state.tick % SPIN.length], 'amber']
      : open ? ['▸', 'tealBold'] : chat.unread ? ['●', 'green'] : [`${i + 1}`, 'dim'];
    const close = chats.length > 1 ? [['× ', 'dim', { closeChat: i }]] : [];
    const name = fit([[titleOf(chat), open ? 'bold' : 'dim']], size - 3 - width(mark) - 2 * close.length);
    return { open, size, spans: [...[[' '], [mark, style], [' '], ...name, [' ']].map(([text, look = '']) => [text, look, target]), ...close] };
  };
  const count = (text, chat) => ({ size: COUNT, spans: fit([[text, 'teal', { chat }]], COUNT) });
  const cells = [
    ...(first > 0 ? [count(` ‹${first}`, first - 1)] : []),
    ...chats.slice(first, first + shown).map((chat, i) => tab(chat, first + i)),
    ...(after > 0 ? [count(` ${after}›`, first + shown)] : []),
  ];

  const rest = '─'.repeat(w - cells.reduce((n, cell) => n + cell.size + 1, 0));
  const under = cells.map(({ open, size: n }, i) => (open ? `${' '.repeat(n)}└` : `${'─'.repeat(n)}${cells[i + 1]?.open ? '┘' : '┴'}`));
  return {
    above: `├${cells.map((cell) => `${'─'.repeat(cell.size)}┬`).join('')}${rest}┤`,
    bar: [...cells.flatMap((cell) => [...cell.spans, ['│', 'frame']]), [' ', ''], [' + ', 'bar', { newChat: true }]],
    below: `${cells[0].open ? '│' : '├'}${under.join('')}${rest}┤`,
  };
}
