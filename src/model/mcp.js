// MCP servers for chat. Only you add them: the list is in your home folder and nothing in a project can
// change it. A server is a program on this computer (spoken to on stdin and stdout) or an https address.
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { configDir } from '../project/settings.js';
import { program } from '../project/update.js';
import { piecesOf } from '../shared/stream.js';

const PROTOCOL = '2025-06-18';
const NAME = /^[a-zA-Z0-9_-]{1,32}$/;
const LIMIT = 4_000_000; // characters of one message
const CONNECT = 30_000;
const CALL = 120_000;
const file = () => path.join(configDir(), 'mcp.json');

export function readServers() {
  let text;
  try { text = fs.readFileSync(file(), 'utf8'); } catch (err) {
    if (err.code === 'ENOENT') return {};
    throw err;
  }
  try { return JSON.parse(text).mcpServers ?? {}; } catch { throw new Error(`${file()} is not valid JSON. Fix it or delete it.`); }
}

function writeServers(servers) {
  fs.mkdirSync(configDir(), { recursive: true, mode: 0o700 });
  const tmp = `${file()}.${process.pid}`;
  fs.writeFileSync(tmp, JSON.stringify({ mcpServers: servers }, null, 2) + '\n', { mode: 0o600 });
  fs.renameSync(tmp, file());
}

const local = (url) => ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
function address(text) {
  const url = new URL(text);
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && local(url))) throw new Error('An MCP address must use https (http only on this computer).');
  return url;
}
// What is shown of a server: never its headers, environment or the secret parts of an address.
export function describeServer(server) {
  if (server.url) { const url = new URL(server.url); return `${url.origin}${url.pathname}`; }
  return [server.command, ...(server.args ?? [])].join(' ');
}

export function addServer(name, server) {
  if (!NAME.test(name)) throw new Error('A server name is up to 32 letters, digits, - or _.');
  if (server.url) address(server.url);
  else if (!server.command) throw new Error('Give a command or an https address.');
  const servers = readServers();
  if (Object.hasOwn(servers, name)) throw new Error(`There is already a server called ${name}. Remove it first.`);
  writeServers({ ...servers, [name]: server });
}

export function removeServer(name) {
  const servers = readServers();
  if (!Object.hasOwn(servers, name)) throw new Error(`There is no server called ${name}.`);
  delete servers[name];
  writeServers(servers);
}

// JSON-RPC over a child process: one message a line.
function overStdio(server) {
  const command = path.isAbsolute(server.command) ? server.command : program(server.command);
  if (!command) throw new Error(`${server.command} was not found on your PATH`);
  // Only what a program needs to start, and what you set for it. Keys in your shell are not passed on.
  const env = Object.fromEntries(['HOME', 'USER', 'LANG', 'TMPDIR', 'SystemRoot', 'APPDATA'].flatMap((k) => (process.env[k] ? [[k, process.env[k]]] : [])));
  env.PATH = (process.env.PATH ?? '').split(path.delimiter).filter(path.isAbsolute).join(path.delimiter);
  Object.assign(env, server.env);
  // Started outside the project, so a runner such as npx cannot pick up a program the project brought.
  fs.mkdirSync(configDir(), { recursive: true, mode: 0o700 });
  const group = process.platform !== 'win32';
  const child = spawn(command, server.args ?? [], { cwd: configDir(), env, stdio: ['pipe', 'pipe', 'ignore'], detached: group });
  const waiting = new Map();
  let held = '';
  let gone = null;
  const end = (why) => {
    gone ??= new Error(why);
    for (const w of waiting.values()) w.reject(gone);
    waiting.clear();
  };
  const write = (message) => child.stdin.write(`${JSON.stringify(message)}\n`);
  const close = () => {
    end('the server was closed');
    if (child.exitCode !== null || child.pid === undefined) return;
    try { group ? process.kill(-child.pid) : child.kill(); } catch { /* already gone */ }
  };
  child.on('error', (err) => end(err.message));
  child.on('exit', (code) => end(`the server stopped (code ${code})`));
  child.stdin.on('error', () => {});
  child.stdout.setEncoding('utf8');
  child.stdout.on('data', (piece) => {
    held += piece;
    const lines = held.split('\n');
    held = lines.pop();
    if (held.length > LIMIT) return close();
    for (const line of lines) {
      let message;
      try { message = JSON.parse(line); } catch { continue; } // a server that prints other things
      if (message.method) {
        if (message.id !== undefined) write({ jsonrpc: '2.0', id: message.id, ...(message.method === 'ping' ? { result: {} } : { error: { code: -32601, message: 'not supported' } }) });
      } else waiting.get(message.id)?.resolve(message);
    }
  });
  return {
    close,
    get gone() { return !!gone; },
    async send(message, signal) {
      if (gone) throw gone;
      signal.throwIfAborted();
      if (message.id === undefined) return void write(message);
      let stop;
      try {
        return await new Promise((resolve, reject) => {
          stop = () => reject(signal.reason);
          signal.addEventListener('abort', stop, { once: true });
          waiting.set(message.id, { resolve, reject });
          write(message);
        });
      } finally {
        signal.removeEventListener('abort', stop);
        waiting.delete(message.id);
      }
    },
  };
}

// The streamable HTTP transport: an answer is one JSON body or a stream of events.
function overHttp(server) {
  const url = address(server.url);
  let session = '';
  let gone = false;
  return {
    close: () => { gone = true; },
    get gone() { return gone; },
    async send(message, signal) {
      const res = await fetch(url, {
        method: 'POST', signal, body: JSON.stringify(message), redirect: 'error',
        headers: { ...server.headers, 'content-type': 'application/json', accept: 'application/json, text/event-stream', 'mcp-protocol-version': PROTOCOL, ...(session && { 'mcp-session-id': session }) },
      });
      if (!res.ok) {
        await res.body?.cancel();
        // A session the server has forgotten is started again next time.
        if (res.status === 404 && session) gone = true;
        throw new Error(`the server answered ${res.status}`);
      }
      session = res.headers.get('mcp-session-id') ?? session;
      if (message.id === undefined) return void (await res.body?.cancel());
      const events = res.headers.get('content-type')?.includes('text/event-stream');
      let text = '';
      const decoder = new TextDecoder();
      for await (const piece of piecesOf(res.body, signal)) {
        text += decoder.decode(piece, { stream: true });
        if (text.length > LIMIT) throw new Error('the answer is too large');
        if (!events) continue;
        const blocks = text.split(/\r?\n\r?\n/);
        text = blocks.pop();
        for (const block of blocks) {
          const data = block.split(/\r?\n/).filter((l) => l.startsWith('data:')).map((l) => l.slice(5).trim()).join('\n');
          let answer;
          try { answer = JSON.parse(data); } catch { continue; }
          if (answer.id === message.id && !answer.method) return answer;
        }
      }
      if (events) throw new Error('the server closed the stream without an answer');
      return JSON.parse(text);
    },
  };
}

async function connect(server, signal) {
  const transport = server.url ? overHttp(server) : overStdio(server);
  let id = 0;
  const limit = (ms, own) => (own ? AbortSignal.any([own, AbortSignal.timeout(ms)]) : AbortSignal.timeout(ms));
  const request = async (method, params, own, ms = CALL) => {
    const answer = await transport.send({ jsonrpc: '2.0', id: ++id, method, params }, limit(ms, own));
    if (answer.error) throw new Error(String(answer.error.message ?? 'the server refused the request').slice(0, 300));
    return answer.result ?? {};
  };
  try {
    await request('initialize', { protocolVersion: PROTOCOL, capabilities: {}, clientInfo: { name: 'minutes', version: '1' } }, signal, CONNECT);
    await transport.send({ jsonrpc: '2.0', method: 'notifications/initialized' }, limit(CONNECT, signal));
    const tools = [];
    let cursor;
    for (let page = 0; page < 10; page++) {
      const result = await request('tools/list', cursor ? { cursor } : {}, signal, CONNECT);
      tools.push(...(result.tools ?? []).filter((t) => typeof t?.name === 'string'));
      if (!(cursor = result.nextCursor)) break;
    }
    return { transport, tools, request };
  } catch (err) {
    transport.close();
    throw err;
  }
}

const schemaOf = (tool) => (tool.inputSchema?.type === 'object' && JSON.stringify(tool.inputSchema).length < 8000 ? tool.inputSchema : { type: 'object', properties: {} });

// Waits for something other chats may be waiting for too: to stop is to give up the wait, not the thing.
function waitFor(promise, signal) {
  if (!signal) return promise;
  signal.throwIfAborted();
  return new Promise((resolve, reject) => {
    const stop = () => reject(signal.reason);
    signal.addEventListener('abort', stop, { once: true });
    promise.then(resolve, reject).finally(() => signal.removeEventListener('abort', stop));
  });
}

// The connections of one session. Each server is started when first needed, and again if its settings change.
export function createMcp({ servers = readServers } = {}) {
  const open = new Map(); // name -> { key, made }
  const over = new AbortController(); // ends what is still being started when the session ends
  let named = new Map(); // the name the model uses -> { server, tool }
  const drop = (name) => {
    open.get(name)?.made.then((c) => c.transport.close(), () => {});
    open.delete(name);
  };
  const start = (name, server) => {
    const held = { key: JSON.stringify(server), made: connect(server, over.signal) };
    held.made.catch(() => { held.dead = true; });
    open.set(name, held);
    return held;
  };
  return {
    get configured() { try { return Object.keys(servers()).length > 0; } catch { return false; } },
    // Every tool of every server, in the shape the model is given. A server that fails is left out.
    async tools(signal, max = 64) {
      const list = servers();
      const defs = [];
      const failures = [];
      const seen = [];
      for (const name of [...open.keys()]) if (!Object.hasOwn(list, name)) drop(name);
      await Promise.all(Object.entries(list).map(async ([name, server]) => {
        const old = open.get(name);
        if (old && (old.key !== JSON.stringify(server) || old.dead)) drop(name);
        const held = open.get(name) ?? start(name, server);
        try {
          let c = await waitFor(held.made, signal);
          if (c.transport.gone) {
            // Unless another chat has started it again already.
            if (open.get(name) === held) drop(name);
            c = await waitFor((open.get(name) ?? start(name, server)).made, signal);
          }
          seen.push([name, c.tools]);
        } catch (err) {
          signal?.throwIfAborted();
          failures.push(`${name}: ${err.message}`);
        }
      }));
      // Swapped in whole, so a reply running in another chat never finds its tools missing.
      const names = new Map();
      for (const [server, tools] of seen.sort((a, b) => a[0].localeCompare(b[0]))) {
        for (const tool of tools) {
          if (defs.length >= max) break;
          const base = `mcp__${server}__${tool.name}`.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 60);
          let id = base;
          for (let n = 2; names.has(id); n++) id = `${base}_${n}`;
          names.set(id, { server, tool: tool.name });
          defs.push({ type: 'function', function: { name: id, description: `From the MCP server ${server}. ${String(tool.description ?? '').slice(0, 600)}`, parameters: schemaOf(tool) } });
        }
      }
      named = names;
      const total = seen.reduce((n, [, tools]) => n + tools.length, 0);
      if (total > defs.length) failures.push(`only ${defs.length} of ${total} tools are offered`);
      return { defs, failures, servers: seen.map(([name, tools]) => ({ name, tools: tools.map((t) => t.name) })) };
    },
    find: (id) => named.get(id),
    forget: drop,
    async call(id, args, signal) {
      const { server, tool } = named.get(id) ?? {};
      if (!open.has(server)) throw new Error('that MCP server is no longer connected');
      const c = await open.get(server).made;
      const result = await c.request('tools/call', { name: tool, arguments: args }, signal);
      const text = (result.content ?? []).map((part) => (part.type === 'text' ? part.text : part.type === 'resource' ? part.resource?.text ?? '[resource]' : `[${part.type}]`)).join('\n')
        || (result.structuredContent ? JSON.stringify(result.structuredContent) : '(no output)');
      if (result.isError) throw new Error(text.slice(0, 600));
      return text;
    },
    close: () => { over.abort(); for (const name of [...open.keys()]) drop(name); },
  };
}
