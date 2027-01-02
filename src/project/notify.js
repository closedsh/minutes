// Send the last scan's findings to a running Claude Code "channel" (the
// plugins/claude-code-channel server), so Claude Code can pick them up and fix
// the code. This is how minutes talks to Claude Code: it POSTs to the channel's
// localhost port; the channel pushes the text into the session as a <channel> tag.
//
// The channel must be running in a Claude Code session started with the channel
// enabled. Nothing here reaches the network — it only talks to 127.0.0.1.

import fs from 'node:fs';
import path from 'node:path';
import { openScreenData } from './screen.js';
import { configDir } from './settings.js';
import { allFindings } from '../eval/eval.js';
import { counted } from '../shared/words.js';

// `minutes claude` writes the channel's port and token here; fall back to them so
// a manual `minutes notify` from another terminal reaches the same session.
function channelConfig() {
  try {
    const file = path.join(configDir(), 'claude-channel.mcp.json');
    const env = JSON.parse(fs.readFileSync(file, 'utf8'))?.mcpServers?.minutes?.env ?? {};
    return { port: env.MINUTES_CHANNEL_PORT, token: env.MINUTES_CHANNEL_TOKEN };
  } catch { return {}; }
}

const RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
const sevRank = (f) => RANK[String(f.severity ?? '').toLowerCase()] ?? 0;
const lineOf = (f) => f.startLine ?? f.line ?? null;

// Where to reach the channel, from the environment or the file `minutes claude` wrote.
function channelTarget({ url, token } = {}) {
  const saved = channelConfig();
  const port = process.env.MINUTES_CHANNEL_PORT || saved.port || '8790';
  return {
    url: url || process.env.MINUTES_CHANNEL_URL || `http://127.0.0.1:${port}`,
    token: token || process.env.MINUTES_CHANNEL_TOKEN || saved.token || 'minutes',
  };
}

// POST one message to the channel. Throws a friendly error if it isn't reachable.
async function post(url, token, content, meta) {
  let res;
  try {
    res = await fetch(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-minutes-token': token },
      body: JSON.stringify({ content, meta }),
    });
  } catch (err) {
    throw new Error(
      `could not reach Claude Code at ${url} (${err.message}). ` +
      'Open one with "minutes claude" first, then try again.',
    );
  }
  if (!res.ok) {
    const detail = res.status === 403 ? ' (token mismatch)' : '';
    throw new Error(`the channel returned ${res.status}${detail}.`);
  }
}

// Send a single item (a finding, threat or ticket) to Claude Code to fix. Used by
// the "Fix in Claude" button in the app. `item` is a normalized target from view.js.
export async function sendToClaude(item, { url, token } = {}) {
  const t = channelTarget({ url, token });
  const sev = String(item.severity ?? 'unknown').toUpperCase();
  const where = item.file ? `${item.file}${item.line ? `:${item.line}` : ''}` : 'unknown location';
  const why = item.why ? `\n${item.why}` : '';
  const fix = item.fix ? `\nSuggested fix: ${item.fix}` : '';
  const content =
    `Fix this security issue found by the minutes review:\n\n` +
    `[${sev}] ${where} — ${item.title ?? 'issue'}${why}${fix}\n\n` +
    `Open ${where}, confirm the problem, and fix it. Call the reply tool when done.`;
  const meta = {
    kind: 'fix_one',
    severity: String(item.severity ?? 'unknown').toLowerCase(),
    ...(item.file ? { file: item.file.replace(/[^A-Za-z0-9_]/g, '_') } : {}),
  };
  await post(t.url, t.token, content, meta);
  return { text: `Sent “${(item.title ?? 'issue').slice(0, 40)}” to Claude Code.` };
}

// Drop the ones you already judged not real; keep unreviewed and accepted.
const worthSending = (f) => f.decision !== 'rejected' && f.decision !== 'false-positive';

function formatFindings(findings, { dir, limit }) {
  const shown = findings.slice(0, limit);
  const lines = shown.map((f, i) => {
    const sev = String(f.severity ?? 'unknown').toUpperCase();
    const where = f.file ? `${f.file}${lineOf(f) ? `:${lineOf(f)}` : ''}` : 'unknown location';
    const title = f.title ?? f.message ?? f.ruleId ?? 'finding';
    const why = f.why ? `\n   ${f.why}` : '';
    const fix = f.fix ? `\n   fix: ${f.fix}` : '';
    return `${i + 1}. [${sev}] ${where} — ${title}${why}${fix}`;
  });
  const more = findings.length > shown.length ? `\n\n…and ${findings.length - shown.length} more in .harness/artifacts.` : '';
  return `minutes found ${counted(findings.length, 'security finding')} in ${dir}. ` +
    `Fix the code, highest severity first:\n\n${lines.join('\n')}${more}`;
}

export async function notify({ dir = '.', url, token, limit = 20 } = {}) {
  const t = channelTarget({ url, token });

  const { data } = openScreenData(dir, { needModel: false });
  const findings = allFindings(data)
    .filter(worthSending)
    .sort((a, b) => sevRank(b) - sevRank(a));

  if (!findings.length) {
    return { sent: 0, text: 'No findings to send. Run a scan first (minutes scan), then notify.' };
  }

  const content = formatFindings(findings, { dir, limit });
  const meta = {
    count: String(findings.length),
    severity: String(findings[0].severity ?? 'unknown').toLowerCase(),
  };
  await post(t.url, t.token, content, meta);
  return { sent: findings.length, text: `Sent ${counted(findings.length, 'finding')} to Claude Code at ${t.url}.` };
}
