// The GENERAL section of SETTINGS: the choices in groups, and beside them what the chosen one does. No files or
// terminal here: the app saves what changes.
import { SETTINGS, DEFAULTS, show, checkValue } from '../project/settings.js';
import { cut, fit, inView, wrap } from './text.js';
import { button, buttons, part, tail, typeInto } from './parts.js';

// Moves a choice to its next or previous value, or starts typing into a text setting.
export function change(state, i, by) {
  const { key, values, type } = SETTINGS[i];
  if (type === 'action') return { ...state, setting: i, pending: { type: 'test' } };
  // With a proxy the model is chosen from its list, which the app has to fetch.
  if (key === 'customModel' && state.settings.apiUrl) return { ...state, setting: i, picker: { loading: true }, pending: { type: 'models' } };
  // A secret starts empty, so it is retyped whole and never shown.
  if (!values) return { ...state, setting: i, edit: { key, value: type === 'secret' ? '' : state.settings[key], error: '', pasting: false } };
  return choose(state, i, values[(values.indexOf(state.settings[key]) + by + values.length) % values.length]);
}
export const choose = (state, i, value) => ({ ...state, setting: i, settings: { ...state.settings, [SETTINGS[i].key]: value } });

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
  } else {
    const value = typeInto(edit.value, ch, key);
    if (value !== null) Object.assign(edit, { value, error: '' });
  }
  return { ...state, edit };
}

const para = (text, w, style = '') => wrap(text, Math.max(10, w)).map((t) => [[t, style]]);

// The choices, `w` cells wide, and the line of the chosen one.
function choices(state, w) {
  const lines = [];
  let at = 0;
  SETTINGS.forEach((s, i) => {
    if (s.group) lines.push(...(i ? [[]] : []), [[s.group, 'brand']]);
    const on = i === state.setting;
    const target = { setting: i };
    const room = Math.max(4, w - (s.values ? 26 : 22)); // beside the name, and the arrows if there are any
    let field;
    if (state.edit?.key === s.key) field = [[' ', ''], [tail(s.type === 'secret' ? '•'.repeat([...state.edit.value].length) : state.edit.value, room), 'bold'], [' ', 'cursor']];
    else if (s.type === 'action') field = [[' [ run test ] ', on ? 'bar' : 'teal', target]];
    else {
      const value = state.settings[s.key];
      const text = tail(show(s, value), room);
      field = [[s.values ? ` ‹ ${text} › ` : ` ${text} `, on ? 'bar' : value === false || value === '' ? 'dim' : 'teal', target]];
    }
    if (on) at = lines.length;
    lines.push([[on ? '▌ ' : '  ', 'teal', target], [s.label.padEnd(18), on ? 'bold' : '', target], ...field]);
    const { test } = state;
    if (s.type === 'action' && test) lines.push(...para(`${test.ok === undefined ? '…' : test.ok ? '✓' : '✗'} ${test.text}`, w - 4, test.ok === undefined ? 'amber' : test.ok ? 'green' : 'critical').map((l) => [['    ', ''], ...l]));
  });
  return { lines, at };
}

// What the chosen setting does, and every value it can have.
function about(state, w) {
  const i = state.setting;
  const s = SETTINGS[i];
  const now = state.settings[s.key];
  const usual = DEFAULTS[s.key];
  const values = (s.values ?? []).map((value) => {
    const target = { setting: i, value };
    return [[value === now ? '● ' : '○ ', value === now ? 'teal' : 'dim', target], [show(s, value), value === now ? 'bold' : '', target], [value === usual ? '  usual' : '', 'dim', target]];
  });
  return [[[s.label.toUpperCase(), 'brand']], ...(state.edit?.error ? para(state.edit.error, w, 'critical') : []), ...para(s.help, w), [],
    ...(s.values ? values : state.edit ? [buttons([['Enter', 'save'], ['Esc', 'cancel']])]
      : [button('Enter', s.type === 'action' ? 'run the test' : s.key === 'customModel' && state.settings.apiUrl ? 'choose from the list' : 'type a new one', { setting: i })])];
}

export function settingsPage(state, w, height) {
  // Where your code goes. On a short screen it gives way to the list.
  const where = state.settings.apiUrl ? `Using the proxy at ${state.settings.apiUrl}. Code you scan or ask about is sent there.` : 'Using the local model through Ollama. Set a Proxy URL to use a LiteLLM proxy instead.';
  const intro = !state.local || height < 8 ? [] : height < 14 ? [[[cut(where, w), 'amber']]] : para(where, w, 'amber');
  if (intro.length && height > 16) intro.push([]);
  const wide = w >= 90;
  const left = wide ? Math.min(58, Math.floor(w * 0.52)) : w;
  const { lines, at } = choices(state, left);
  // Without room beside the choices, what the chosen one does stays below them.
  const below = wide || height < 8 ? [] : [[], ...(state.edit?.error ? para(state.edit.error, w, 'critical') : []), ...para(SETTINGS[state.setting].help, w, 'dim')].slice(0, Math.max(2, Math.floor(height / 3)));
  const rows = Math.max(1, height - intro.length - below.length);
  // The name of the group above the first of its settings comes into view with it.
  const top = (state.pref.top = inView(state.pref.top, Math.max(0, at - 1), at + 1, rows, lines.length));
  const shown = part(lines, top, rows);
  const right = wide ? about(state, w - left - 3) : [];
  const body = wide ? Array.from({ length: rows }, (_, i) => [...fit(shown[i] ?? [], left), [' │ ', 'frame'], ...(right[i] ?? [])]) : [...shown, ...Array(Math.max(0, rows - shown.length)).fill([])];
  return Object.assign([...intro, ...body, ...below], { above: shown.above, below: shown.below });
}
