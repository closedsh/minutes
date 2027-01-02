// Your preferences. Kept in your home folder, never in the reviewed repository,
// so a repository cannot choose the model, the cost or where your key is sent.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

// `group` names the settings from that one on.
export const SETTINGS = [
  { group: 'MODEL', key: 'model', label: 'Model', values: ['claude-opus-5-6', 'claude-sonnet-5-6', 'claude-haiku-5-5', 'claude-fable-5-2'], help: 'Used with a proxy when Proxy model name is empty. Not used by the local model.' },
  { key: 'customModel', label: 'Proxy model name', type: 'text', help: 'Press Enter to choose from the models your proxy lists, or to type a name. For AWS Bedrock the list is asked of bedrock-mantle in the same region, with your key. If empty, Model above is used.' },
  { key: 'apiUrl', label: 'Proxy URL', type: 'text', help: 'Empty means the local model. Otherwise a LiteLLM proxy, or AWS Bedrock such as https://bedrock-runtime.<region>.amazonaws.com/openai/v1. Your code and the key below are sent there.' },
  { key: 'apiKey', label: 'Proxy key', type: 'secret', help: 'Only a key typed here is sent. Saved as plain text, readable only by you.' },
  { key: 'test', label: 'Test connection', type: 'action', persist: false, help: 'Press Enter to send one short question to the proxy, or to the local model if no URL is set.' },
  { key: 'effort', label: 'Thinking effort', values: ['low', 'medium', 'high', 'xhigh'], help: 'Higher thinks longer and uses more tokens.' },
  { group: 'CHAT', key: 'steps', label: 'Steps per reply', values: [10, 25, 50], help: 'How many rounds of file reading one chat reply, or one subagent, may take.' },
  { key: 'subagents', label: 'Subagents', values: [true, false], help: 'Lets chat hand separate tasks to helpers that run side by side. Each one uses its own tokens.' },
  { key: 'session', label: 'Session name', type: 'text', persist: false, help: 'Shown at the bottom. Lasts until you quit. /rename in Chat does the same.' },
  { group: 'SCAN', key: 'agents', label: 'Scan agents', values: ['auto', 1, 2, 4, 8], help: 'How many agents each part of a scan uses. Threats, AI review and CodeQL run side by side, with up to twice this many questions at once. auto is 4 with a proxy and 1 for the local model.' },
  { key: 'swarm', label: 'Agent swarm', values: [true, false], help: 'After a scan, hunters for each kind of bug go over the code, what they raise is merged and validated, and the attack chains are built. Has no token limit, so it can use a lot on a large project; turn it off here if you want to stay on a budget.' },
  { key: 'codeql', label: 'CodeQL', values: [true, false], help: 'Builds a CodeQL database and runs its security queries in a scan. GitHub’s licence limits this on code that is not open source.' },
  { group: 'LOOK', key: 'bold', label: 'Bold text', values: [true, false], help: 'Off draws everything in the normal weight. The font and its size are set in your terminal.' },
  { key: 'highlight', label: 'Selection style', values: ['filled', 'underline', 'reverse'], help: 'How the chosen tab, row or button is marked.' },
  { key: 'accent', label: 'Highlight colour', values: ['teal', 'blue', 'purple', 'green', 'orange'], help: 'The colour of selections and key names.' },
  { key: 'spacing', label: 'List spacing', values: ['comfortable', 'compact'], help: 'compact removes the blank lines between threats and findings, so more fit. The font and its size are set in your terminal.' },
  { key: 'color', label: 'Colours', values: [true, false], help: 'NO_COLOR=1 turns colours off regardless.' },
  { key: 'mouse', label: 'Mouse', values: [true, false], help: 'On: click, scroll, and drag to copy. Off: your terminal selects text itself.' },
];

export const DEFAULTS = { model: 'claude-opus-5-6', customModel: '', apiUrl: '', apiKey: '', effort: 'high', steps: 25, subagents: true, agents: 'auto', swarm: true, codeql: true, session: 'untitled', color: true, mouse: true, bold: true, highlight: 'filled', accent: 'teal', spacing: 'comfortable' };

// Returns the value to store, or throws with a message for the user.
export function checkValue(key, raw) {
  const value = raw.trim();
  if (key === 'session') return value.slice(0, 30) || DEFAULTS.session;
  if (key === 'apiKey' || key === 'customModel') {
    if (/\s/.test(value)) throw new Error('must not contain spaces');
    return value;
  }
  if (key !== 'apiUrl' || !value) return value;
  let url;
  try { url = new URL(value); } catch { throw new Error('not a valid URL'); }
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && local)) throw new Error('use https (http only for this computer)');
  if (url.username || url.password) throw new Error('put the key in API key, not in the URL');
  return value.replace(/\/+$/, '');
}

export const configDir = () => path.join(process.env.XDG_CONFIG_HOME || path.join(os.homedir(), '.config'), 'threat-review-harness');
const file = () => path.join(configDir(), 'settings.json');

function valid(setting, value) {
  if (setting.persist === false) return false;
  if (setting.values) return setting.values.includes(value);
  try { return typeof value === 'string' && checkValue(setting.key, value) === value; } catch { return false; }
}

function saved() {
  let data;
  try { data = JSON.parse(fs.readFileSync(file(), 'utf8')); } catch { return {}; }
  return Object.fromEntries(SETTINGS.filter((s) => valid(s, data?.[s.key])).map((s) => [s.key, data[s.key]]));
}

export const loadSettings = () => ({ ...DEFAULTS, ...saved() });

// Writes one choice, so a one-off --model flag is never saved by accident.
export function saveSetting(key, value) {
  if (SETTINGS.find((s) => s.key === key)?.persist === false) return;
  fs.mkdirSync(configDir(), { recursive: true, mode: 0o700 });
  const tmp = `${file()}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify({ ...saved(), [key]: value }, null, 2) + '\n', { mode: 0o600, flag: 'wx' });
  fs.renameSync(tmp, file());
}

// Column widths you have dragged, per tab, each as a share of the screen. Kept apart from the choices above.
const columnsFile = () => path.join(configDir(), 'columns.json');
const share = (x) => x === null || (typeof x === 'number' && x > 0 && x < 1);
export function loadColumns() {
  try {
    return Object.fromEntries(Object.entries(JSON.parse(fs.readFileSync(columnsFile(), 'utf8'))).filter(([, v]) => Array.isArray(v) && v.length === 2 && v.every(share)));
  } catch { return {}; }
}
export function saveColumns(sizes) {
  // Only a matter of looks, so failing to write it is not worth stopping for.
  try {
    fs.mkdirSync(configDir(), { recursive: true, mode: 0o700 });
    const tmp = `${columnsFile()}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(sizes) + '\n', { mode: 0o600 });
    fs.renameSync(tmp, columnsFile());
  } catch { /* see above */ }
}

export const modelOf = (settings) => settings.customModel || settings.model;

export function show(setting, value) {
  if (value === true || value === false) return value ? 'on' : 'off';
  if (setting.type === 'secret') return value ? `••••${value.length > 8 ? value.slice(-4) : ''}` : 'not set';
  return value === '' ? 'not set' : String(value);
}
