// The sections of SETTINGS: your preferences, and the MCP servers and skills you have added.
// No files or terminal here: the app hands in the lists and carries out what is asked for.
import { wrap, clean, inView, size, width } from './text.js';
import { step, buttons, part, tail, typeInto } from './parts.js';

export const PREF_SECTIONS = ['GENERAL', 'MCP SERVERS', 'SKILLS'];
export const [GENERAL, MCP, SKILLS] = PREF_SECTIONS.keys();
export const newPref = () => ({ section: GENERAL, row: 0, form: null, confirm: null, note: null, status: {} });

const FORMS = {
  [MCP]: [
    { key: 'name', label: 'Name', help: 'A short name, such as files or docs.' },
    { key: 'target', label: 'Command or address', help: 'A program with its arguments, such as npx -y @modelcontextprotocol/server-filesystem /path, or an https address.' },
    { key: 'extra', label: 'Header or variable', secret: true, help: 'Optional. For an address, "Authorization: Bearer <token>". For a program, KEY=value. Enter saves.' },
  ],
  [SKILLS]: [{ key: 'folder', label: 'Folder', help: 'A folder that holds a SKILL.md file, such as ~/skills/my-skill. It is copied in.' }],
};
const list = (pref, found) => (pref.section === MCP ? found?.servers : found?.skills) ?? [];

export const setPrefSection = (pref, section) => ({ ...newPref(), status: pref.status, section: (section + PREF_SECTIONS.length) % PREF_SECTIONS.length });
const openForm = (pref) => ({ ...pref, row: 0, confirm: null, note: null, form: { at: 0, values: {}, error: '', pasting: false } });

// A key in MCP SERVERS or SKILLS. `action` is work for the app.
export function prefKey(pref, found, key) {
  const items = list(pref, found);
  const row = Math.min(pref.row, items.length); // the last row adds one
  const item = items[row];
  if (pref.confirm) {
    const action = key === 'y' ? { type: 'integration', op: 'remove', section: pref.section, name: pref.confirm } : null;
    return { pref: { ...pref, confirm: null }, action };
  }
  const delta = step(key);
  if (delta) return { pref: { ...pref, row: Math.max(0, Math.min(items.length, row + delta)), note: null } };
  if (key === 'n' || (key === 'return' && !item)) return { pref: openForm(pref) };
  if ((key === 'x' || key === 'd') && item) return { pref: { ...pref, row, confirm: item.name } };
  if ((key === 't' || key === 'return') && item && pref.section === MCP) return { pref: { ...pref, row }, action: { type: 'integration', op: 'test', section: MCP, name: item.name } };
  return { pref };
}

// Typing into the form. Enter goes to the next field, and on the last one asks the app to add it.
export function prefFormKey(pref, ch, key) {
  const fields = FORMS[pref.section];
  const form = { ...pref.form, values: { ...pref.form.values } };
  const field = fields[form.at].key;
  const value = form.values[field] ?? '';
  const set = (next) => { form.values[field] = next; form.error = ''; };
  if (key.name === 'escape') return { pref: { ...pref, form: null } };
  if (key.name === 'paste-start') form.pasting = true;
  else if (key.name === 'paste-end') form.pasting = false;
  else if (key.name === 'up') form.at = Math.max(0, form.at - 1);
  else if (key.name === 'down') form.at = Math.min(fields.length - 1, form.at + 1);
  else if (key.name === 'return' || key.name === 'enter') {
    if (form.pasting) return { pref: { ...pref, form } };
    if (form.at < fields.length - 1) form.at++;
    else return { pref: { ...pref, form }, action: { type: 'integration', op: 'add', section: pref.section, values: form.values } };
  } else {
    const typed = typeInto(value, ch, key);
    if (typed !== null) set(typed);
  }
  return { pref: { ...pref, form } };
}

// The row of sections, and where the chosen one is.
export function prefBar(pref, found) {
  const counts = [null, found?.servers?.length ?? 0, found?.skills?.length ?? 0];
  let at = 1;
  let chosen = [0, 0];
  const spans = [[' ', '']];
  PREF_SECTIONS.forEach((name, i) => {
    const on = i === pref.section;
    const label = `${on ? '▸' : ' '}${name}${counts[i] === null ? '' : ` ${counts[i]}`} `;
    if (on) chosen = [at, at + width(label)];
    spans.push([label, on ? 'tealBold' : 'dim', { pref: i }], ['   ', '']);
    at += width(label) + 3;
  });
  return { bar: spans, under: chosen };
}

// What each list is for, and something to try while it is empty.
const ABOUT = {
  [MCP]: ['Tool servers for CHAT. Each call asks you before it runs. A server runs with your rights, so add only ones you trust.',
    ['No servers yet. Two examples of what to add:', 'files    npx -y @modelcontextprotocol/server-filesystem /path/to/docs', 'tracker  https://mcp.example.com/sse']],
  [SKILLS]: ['Instructions for one kind of task, used by CHAT. Only your own are used; a project cannot bring one.',
    ['No skills yet. A skill is a folder with a SKILL.md file that says how to do one thing your way.', 'In CHAT, /skill <name> <request> uses one.']],
};

// The lines of the page, `height` of them, with the chosen row in view.
export function prefLines(pref, found, w, height) {
  const mcp = pref.section === MCP;
  const [about, examples] = ABOUT[pref.section];
  const lines = [];
  const para = (text, style = '', indent = '') => lines.push(...wrap(text, Math.max(10, w - indent.length)).map((t) => [[indent, ''], [t, style]]));
  const shown = (at) => part(lines, (pref.top = inView(pref.top, Math.max(0, at - 1), at + 3, height, lines.length)), height);
  para(about, 'dim');
  lines.push([]);
  if (found?.error) para(found.error, 'critical');
  if (pref.form) {
    const fields = FORMS[pref.section];
    lines.push([[mcp ? 'ADD AN MCP SERVER' : 'ADD A SKILL', 'brand']], []);
    const at = lines.length + pref.form.at;
    fields.forEach((field, i) => {
      const on = i === pref.form.at;
      const value = pref.form.values[field.key] ?? '';
      const typed = tail(field.secret ? '•'.repeat([...value].length) : value, Math.max(4, w - 26));
      lines.push([[on ? '▌ ' : '  ', 'teal'], [field.label.padEnd(20), on ? 'bold' : ''], [typed, on ? 'bold' : 'teal'], [on ? ' ' : '', on ? 'cursor' : '']]);
    });
    lines.push([]);
    if (pref.form.error) para(pref.form.error, 'critical');
    para(fields[pref.form.at].help, 'dim');
    return shown(at);
  }
  const items = list(pref, found);
  const row = Math.min(pref.row, items.length);
  let at = 0;
  // Buttons go beside what they are for, or below it if they would be cut off there.
  const beside = (text, keys) => lines.push(...(size(text) + 3 + size(keys) <= w ? [[...text, ['   ', ''], ...keys]] : [text, [['    ', ''], ...keys]]));
  items.forEach((item, i) => {
    const on = i === row;
    const target = { prefRow: i };
    if (on) at = lines.length;
    const name = [[on ? '▌ ' : '  ', 'teal', target], [clean(item.name), on ? 'bold' : 'teal', target]];
    if (on && !pref.confirm) beside(name, buttons([...(mcp ? [['t', 'test']] : []), ['x', 'remove']]));
    else lines.push(name);
    para(clean(mcp ? item.what : item.description || 'no description'), 'dim', '    ');
    const said = mcp && pref.status[item.name];
    if (said) para(said.text, said.ok === undefined ? 'amber' : said.ok ? 'green' : 'critical', '    ');
    lines.push([]);
  });
  if (!items.length && !found?.error) {
    examples.forEach((text) => para(text, 'dim', '  '));
    lines.push([]);
  }
  const add = { prefRow: items.length };
  if (row === items.length) at = lines.length;
  lines.push([[row === items.length ? '▌ ' : '  ', 'teal', add], [` [ + add ${mcp ? 'MCP server' : 'skill'} ] `, row === items.length ? 'bar' : 'teal', add]]);
  if (pref.confirm) {
    lines.push([]);
    beside([[`Remove ${clean(pref.confirm)}?`, 'amber']], buttons([['y', 'remove it'], ['n', 'keep it']]));
    at = lines.length - 1;
  }
  if (pref.note) lines.push([], [[clean(pref.note), 'green']]);
  return shown(at);
}

export const prefHints = (pref, leave) => (pref.form ? [['Enter', 'next / save'], ['↑↓', 'field'], ['Ctrl+U', 'clear'], ['Esc', 'cancel']]
  : pref.confirm ? [['y', 'remove it'], ['n', 'keep it']] : [['j/k', 'pick'], ['n', 'add'], ['x', 'remove'], ...(pref.section === MCP ? [['t', 'test']] : []), ['[ ]', 'section'], leave]);
