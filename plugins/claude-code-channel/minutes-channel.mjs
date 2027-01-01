#!/usr/bin/env node
// minutes → Claude Code channel.
//
// A Claude Code "channel" (research preview): a tiny MCP server that pushes
// minutes' security findings into a running Claude Code session so Claude Code
// can act on them, and exposes a `reply` tool so Claude Code can send a short
// status note back to the person running minutes.
//
// Reference: https://code.claude.com/docs/en/channels-reference.md
//
// Zero dependencies: it speaks newline-delimited JSON-RPC over stdio with only
// Node built-ins, so there is nothing to `npm install`. Claude Code spawns this
// over stdio and also lets it open a localhost HTTP port that `minutes notify`
// POSTs findings to. The port is bound to 127.0.0.1; every request must look
// plainly local (Host localhost/127.0.0.1, no Origin) and carry the shared
// token, so a web page open on this machine cannot inject into your session.

import http from 'node:http';
import fs from 'node:fs';
import readline from 'node:readline';

const PROTOCOL = '2025-06-18';
const PORT = Number(process.env.MINUTES_CHANNEL_PORT || 8790);
const TOKEN = process.env.MINUTES_CHANNEL_TOKEN || 'minutes';
const REPLY_LOG = process.env.MINUTES_CHANNEL_LOG || '';

const INSTRUCTIONS =
  'Security findings from the minutes harness arrive as ' +
  '<channel source="minutes" count="N" severity="..." ...> tags. Each lists a file, a line, a ' +
  'severity and what is wrong. Investigate and fix the code, highest severity first; the finding ' +
  'names the file and line to start from. When you have fixed or triaged them, call the reply tool ' +
  'with a short note (what you changed, what needs a human) so the person running minutes sees it.';

const TOOLS = [{
  name: 'reply',
  description: 'Send a short status note back to the person running minutes (what you fixed or triaged).',
  inputSchema: {
    type: 'object',
    properties: { text: { type: 'string', description: 'The note to send back.' } },
    required: ['text'],
  },
}];

// --- stdio JSON-RPC (newline-delimited, same framing minutes' own client uses) ---
const send = (msg) => process.stdout.write(`${JSON.stringify(msg)}\n`);
const reply = (id, result) => send({ jsonrpc: '2.0', id, result });
const fail = (id, code, message) => send({ jsonrpc: '2.0', id, error: { code, message } });

function onReply(text) {
  const line = `[${new Date().toISOString()}] ${text}`;
  broadcast(line);
  if (REPLY_LOG) { try { fs.appendFileSync(REPLY_LOG, line + '\n'); } catch { /* best effort */ } }
  process.stderr.write(`minutes-channel reply: ${text}\n`);
}

readline.createInterface({ input: process.stdin }).on('line', (line) => {
  let msg;
  try { msg = JSON.parse(line); } catch { return; } // ignore non-JSON lines
  const { id, method, params } = msg;
  if (method === undefined) return; // a response to us; we send no requests, so ignore

  switch (method) {
    case 'initialize':
      return reply(id, {
        protocolVersion: PROTOCOL,
        capabilities: {
          experimental: { 'claude/channel': {} }, // presence registers the channel listener
          tools: {}, // enables the reply tool (two-way)
        },
        serverInfo: { name: 'minutes', version: '0.1.0' },
        instructions: INSTRUCTIONS,
      });
    case 'notifications/initialized':
      return; // notification, no response
    case 'ping':
      return reply(id, {});
    case 'tools/list':
      return reply(id, { tools: TOOLS });
    case 'tools/call': {
      if (params?.name === 'reply') {
        onReply(String(params?.arguments?.text ?? ''));
        return reply(id, { content: [{ type: 'text', text: 'sent' }] });
      }
      return fail(id, -32602, `unknown tool: ${params?.name}`);
    }
    default:
      // Any other request gets a clean "not supported"; notifications are ignored.
      if (id !== undefined) fail(id, -32601, 'not supported');
  }
});

// Push a channel event into the session.
function pushEvent(content, meta) {
  send({ jsonrpc: '2.0', method: 'notifications/claude/channel', params: { content, meta } });
}

// --- Outbound test stream: `curl -N 127.0.0.1:8790/events` watches replies ---
const listeners = new Set();
function broadcast(text) {
  const chunk = text.split('\n').map((l) => `data: ${l}\n`).join('') + '\n';
  for (const emit of listeners) emit(chunk);
}

// --- Inbound HTTP: minutes POSTs findings here; GET /events streams replies ---
const isLocalHost = (host) => /^(localhost|127\.0\.0\.1)(:\d+)?$/i.test(host || '');

// meta keys must be identifiers (letters, digits, underscore); values become strings.
function sanitizeMeta(meta) {
  const out = {};
  if (meta && typeof meta === 'object') {
    for (const [k, v] of Object.entries(meta)) {
      if (/^[A-Za-z0-9_]+$/.test(k)) out[k] = String(v);
    }
  }
  return out;
}

const server = http.createServer((req, res) => {
  // Refuse anything that isn't plainly local: a browser adds Origin on a POST or
  // a cross-site read, and DNS rebinding leaves a non-local Host.
  if (!isLocalHost(req.headers.host) || req.headers.origin) { res.writeHead(403); res.end('forbidden'); return; }

  if (req.method === 'GET' && (req.url || '').startsWith('/events')) {
    res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache', Connection: 'keep-alive' });
    res.write(': connected\n\n');
    const emit = (chunk) => res.write(chunk);
    listeners.add(emit);
    req.on('close', () => listeners.delete(emit));
    return;
  }

  if (req.method !== 'POST') { res.writeHead(405); res.end('POST only'); return; }

  // Shared-token gate on the sender, so only minutes on this machine can inject.
  if ((req.headers['x-minutes-token'] || '') !== TOKEN) { res.writeHead(403); res.end('forbidden'); return; }

  let body = '';
  req.on('data', (c) => { body += c; if (body.length > 1_000_000) req.destroy(); });
  req.on('end', () => {
    let content = body;
    let meta = {};
    try {
      const parsed = JSON.parse(body); // minutes sends { content, meta }; plain text also works
      if (parsed && typeof parsed === 'object' && typeof parsed.content === 'string') {
        content = parsed.content;
        meta = sanitizeMeta(parsed.meta);
      }
    } catch { /* a plain-text body is fine */ }
    pushEvent(content, meta);
    res.writeHead(200); res.end('ok');
  });
});

server.on('error', (err) => process.stderr.write(`minutes-channel http error: ${err.message}\n`));
server.listen(PORT, '127.0.0.1', () => process.stderr.write(`minutes-channel listening on 127.0.0.1:${PORT}\n`));
