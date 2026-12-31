// The sections of SETTINGS: your preferences, and the MCP servers and skills you have added.
// No files or terminal here: the app hands in the lists and carries out what is asked for.
import { wrap, clean, width } from './text.js';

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
  const delta = key === 'up' || key === 'k' ? -1 : key === 'down' || key === 'j' ? 1 : 0;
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
  } else if (key.name === 'backspace') set([...value].slice(0, -1).join(''));
  else if (key.ctrl && key.name === 'u') set('');
  else if (!key.ctrl && !key.meta && ch) set(value + clean(ch.replace(/[\r\n]+/g, '')));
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

export function prefLines(pref, found, w) {
  const mcp = pref.section === MCP;
  const lines = [];
  const para = (text, style = '', indent = '') => lines.push(...wrap(text, Math.max(10, w - indent.length)).map((t) => [[indent, ''], [t, style]]));
  para(mcp ? 'Tool servers for CHAT. Each call asks you before it runs. A server runs with your rights, so add only ones you trust.'
    : 'Instructions for one kind of task, used by CHAT. Only your own are used; a project cannot bring one.', 'dim');
  lines.push([]);
  if (found?.error) para(found.error, 'critical');
  if (pref.form) {
    const fields = FORMS[pref.section];
    lines.push([[mcp ? 'Add an MCP server' : 'Add a skill', 'brand']], []);
    const at = lines.length + pref.form.at;
    fields.forEach((field, i) => {
      const on = i === pref.form.at;
      let typed = pref.form.values[field.key] ?? '';
      if (field.secret) typed = '•'.repeat([...typed].length);
      while (width(typed) > Math.max(4, w - 26)) typed = [...typed].slice(1).join('');
      lines.push([[on ? '▌ ' : '  ', 'teal'], [field.label.padEnd(20), on ? 'bold' : ''], [typed, on ? 'bold' : 'teal'], [on ? ' ' : '', on ? 'cursor' : '']]);
    });
    lines.push([]);
    if (pref.form.error) para(pref.form.error, 'critical');
    para(fields[pref.form.at].help, 'dim');
    return { lines, at };
  }
  const items = list(pref, found);
  const row = Math.min(pref.row, items.length);
  let at = 0;
  items.forEach((item, i) => {
    const on = i === row;
    const target = { prefRow: i };
    if (on) at = lines.length;
    lines.push([[on ? '▌ ' : '  ', 'teal', target], [clean(item.name), on ? 'bold' : 'teal', target]]);
    para(clean(mcp ? item.what : item.description || 'no description'), 'dim', '    ');
    const said = mcp && pref.status[item.name];
    if (said) para(said.text, said.ok === undefined ? 'amber' : said.ok ? 'green' : 'critical', '    ');
    lines.push([]);
  });
  const add = { prefRow: items.length };
  if (row === items.length) at = lines.length;
  lines.push([[row === items.length ? '▌ ' : '  ', 'teal', add], [` [ + add ${mcp ? 'MCP server' : 'skill'} ] `, row === items.length ? 'bar' : 'teal', add]]);
  if (pref.confirm) lines.push([], [[`Remove ${clean(pref.confirm)}?  y removes it, any other key keeps it.`, 'amber']]);
  if (pref.note) lines.push([], [[clean(pref.note), 'green']]);
  return { lines, at };
}

export const prefHints = (pref) => (pref.form ? [['Enter', 'next / save'], ['↑↓', 'field'], ['Ctrl+U', 'clear'], ['Esc', 'cancel']]
  : [['[ ]', 'section'], ['j/k', 'pick'], ['n', 'add'], ['x', 'remove'], ...(pref.section === MCP ? [['t', 'test']] : []), ['Esc', 'chat']]);
