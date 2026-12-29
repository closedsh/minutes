// The JavaScript twin of driver.py, for CommonJS files. Runs only inside the sandbox.
'use strict';
const Module = require('module');
const path = require('path');

const spec = JSON.parse(require('fs').readFileSync(0, 'utf8'));
const ROOT = '/work';
const { kind: KIND, mark: MARK, payload: PAYLOAD } = spec;
const hits = [];
let armed = false;

const where = () => {
  const found = new Error().stack.split('\n').map((l) => /\/work\/(.+?):(\d+):\d+/.exec(l)).find(Boolean);
  return found ? [found[1], Number(found[2])] : [null, 0];
};
function unquoted(text, needle) {
  let quote = '';
  for (let i = 0; i < text.length; i++) {
    if (text[i] === '\\') { i++; continue; }
    if (quote) quote = text[i] === quote ? '' : quote;
    else if ('\'"`'.includes(text[i])) quote = text[i];
    if (!quote && text.startsWith(needle, i)) return true;
  }
  return false;
}
function record(kind, value, dangerous) {
  if (!armed || kind !== KIND) return;
  const [file, line] = where();
  if (file) hits.push({ dangerous: !!dangerous, value: String(value).slice(0, 200), file, line });
}

// Stands for any library, value or call that is not modelled here.
const anything = () => new Proxy(function stub() {}, {
  get: (t, key) => (key === 'then' ? undefined : key === Symbol.toPrimitive ? () => '' : key === 'prototype' ? t.prototype : anything()),
  apply: () => anything(), construct: () => anything(),
});
const inputs = () => new Proxy({}, { get: (t, key) => (typeof key === 'symbol' || key === 'then' ? undefined : PAYLOAD), has: () => true });

const command = (cmd, shell) => record('command', cmd, shell && unquoted(String(cmd), `;${MARK}`));
const done = (args) => { const cb = args.findLast?.((a) => typeof a === 'function'); if (cb) cb(null, '', ''); };
const childProcess = {
  exec: (cmd, ...rest) => { command(cmd, true); done(rest); return anything(); },
  execSync: (cmd) => { command(cmd, true); return ''; },
  spawn: (cmd, args = [], options) => { command([cmd, ...[].concat(args)].join(' '), !!options?.shell); return anything(); },
  execFile: (cmd, args = [], ...rest) => { command([cmd, ...[].concat(args)].join(' '), !!rest[0]?.shell); done(rest); return anything(); },
};
childProcess.spawnSync = childProcess.spawn;
childProcess.execFileSync = (...a) => { childProcess.spawn(...a); return ''; };

const opened = (p) => { if (String(p).includes(MARK)) record('path', p, false); };
const reader = (p, ...rest) => { opened(p); done(rest); return ''; };
const promised = { readFile: async (p) => { opened(p); return ''; }, writeFile: async (p) => opened(p), unlink: async (p) => opened(p), readdir: async (p) => { opened(p); return []; }, stat: async (p) => { opened(p); return anything(); } };
const fs = { readFile: reader, readFileSync: reader, writeFile: reader, writeFileSync: reader, createReadStream: (p) => { opened(p); return anything(); }, createWriteStream: (p) => { opened(p); return anything(); }, unlink: reader, unlinkSync: reader, readdir: reader, readdirSync: (p) => { opened(p); return []; }, stat: reader, statSync: (p) => { opened(p); return anything(); }, existsSync: () => true, promises: promised };

const database = () => {
  const query = (sql, ...rest) => { record('sql', sql, String(sql).includes(`x'${MARK}`)); done(rest); return Promise.resolve([[], []]); };
  const db = new Proxy({ query, execute: query, all: query, get: query, run: query, each: query, exec: query, raw: query, prepare: (sql) => { query(sql); return { all: () => [], get: () => undefined, run: () => ({}) }; } }, {
    get: (t, key) => (key in t ? t[key] : key === 'then' ? undefined : () => db),
  });
  const make = function () { return db; };
  return new Proxy(make, { get: (t, key) => (['createConnection', 'createPool', 'Client', 'Pool', 'Database', 'verbose'].includes(key) ? (key === 'verbose' ? () => database() : make) : db[key]), construct: () => db });
};

const routes = [];
const fetched = (url) => { let host = ''; try { host = new URL(String(url?.url ?? url)).hostname; } catch { /* not a full address */ } record('ssrf', url?.url ?? url, host.startsWith(MARK)); return Promise.resolve(anything()); };
function app() {
  const self = new Proxy(function () {}, {
    get: (t, key) => (['get', 'post', 'put', 'patch', 'delete', 'all', 'use'].includes(key)
      ? (...args) => { const [, line] = where(); for (const h of args.flat()) if (typeof h === 'function') routes.push({ file: where()[0], line, handler: h }); return self; }
      : key === 'then' ? undefined : () => self),
  });
  return self;
}
const express = Object.assign(() => app(), { Router: () => app(), json: () => () => {}, urlencoded: () => () => {}, static: () => () => {} });

const FAKES = { express, fs, 'node:fs': fs, 'fs/promises': promised, 'node:fs/promises': promised, child_process: childProcess, 'node:child_process': childProcess,
  mysql: database(), mysql2: database(), 'mysql2/promise': database(), pg: database(), sqlite3: database(), 'better-sqlite3': database(), axios: Object.assign(fetched, { get: fetched, post: fetched }), request: fetched, 'node-fetch': fetched };
const load = Module._load;
Module._load = function (name, parent, ...rest) {
  if (!parent?.filename?.startsWith(`${ROOT}/`)) return load.call(this, name, parent, ...rest);
  if (Object.hasOwn(FAKES, name)) return FAKES[name];
  try { return load.call(this, name, parent, ...rest); } catch (err) {
    if (err.code === 'MODULE_NOT_FOUND' && !name.startsWith('.')) return anything();
    throw err;
  }
};
global.fetch = fetched;

const response = () => {
  let type = 'text/html';
  const body = (value) => {
    if (KIND !== 'xss' || typeof value !== 'string' || !value.includes(MARK) || !type.includes('html')) return res;
    const [file, line] = where();
    hits.push({ dangerous: value.includes(`<x${MARK}`), value: value.slice(0, 200), file: file ?? spec.file, line: line || spec.line });
    return res;
  };
  const res = new Proxy({
    send: body, write: body, end: body,
    type: (t) => { type = String(t).includes('html') ? 'text/html' : String(t); return res; },
    set: (name, value) => { if (/content-type/i.test(name)) type = String(value); return res; },
    setHeader: (name, value) => { if (/content-type/i.test(name)) type = String(value); return res; },
    json: () => res, render: () => res,
    redirect: (...a) => { record('ssrf', a.at(-1), String(a.at(-1)).includes(MARK)); return res; },
    sendFile: (p) => { opened(p); return res; }, download: (p) => { opened(p); return res; },
  }, { get: (t, key) => (key in t ? t[key] : key === 'then' ? undefined : () => res) });
  return res;
};

// eval and Function are replaced, so the text is seen and not run.
const realFunction = global.Function;
function arm() {
  armed = true;
  global.eval = (code) => record('code', code, typeof code === 'string' && unquoted(code, MARK));
  global.Function = function (...a) { record('code', a.at(-1), unquoted(String(a.at(-1)), MARK)); return () => {}; };
}

async function main() {
  const loaded = require(path.join(ROOT, spec.file));
  // The route registered nearest above the entry line, else the exported function by name.
  const route = routes.filter((r) => r.file === spec.file && r.line <= spec.line).sort((a, b) => b.line - a.line)[0];
  const named = spec.name && [loaded?.[spec.name], typeof loaded === 'function' && loaded.name === spec.name ? loaded : null].find((f) => typeof f === 'function');
  const direct = named ?? (typeof loaded === 'function' ? loaded : null);
  if (!route && !direct) return { verdict: 'unreached', detail: 'no route or exported function holds that line' };
  let error = '';
  arm();
  try {
    if (route) {
      const req = { query: inputs(), body: inputs(), params: inputs(), headers: inputs(), cookies: inputs(), url: `/${PAYLOAD}`, path: `/${PAYLOAD}`, method: 'POST', get: () => PAYLOAD, header: () => PAYLOAD };
      await route.handler(req, response(), () => {});
    } else await direct(...Array(Math.max(1, direct.length)).fill(PAYLOAD));
    await new Promise((r) => setImmediate(r));
  } catch (err) {
    error = `${err?.name}: ${String(err?.message).slice(0, 120)}`;
  }
  armed = false;
  global.Function = realFunction;
  if (KIND === 'path') {
    const home = spec.baseline ? path.posix.dirname(path.posix.normalize(spec.baseline)) : null;
    for (const h of hits) h.dangerous = home !== null && path.posix.dirname(path.posix.normalize(h.value)) !== home;
  }
  const hit = hits.find((h) => h.dangerous) ?? hits[0];
  if (hit) return { verdict: hit.dangerous ? 'confirmed' : 'blocked', value: hit.value, file: hit.file, line: hit.line };
  return { verdict: 'unreached', detail: error || 'the payload did not reach a call of this kind' };
}

const out = process.stdout.write.bind(process.stdout);
process.stdout.write = () => true;
const answer = (value) => out(`\n${spec.nonce}${JSON.stringify(value)}\n`, () => process.exit(0));
main().then(answer, (err) => answer({ verdict: 'unreached', detail: `could not load: ${String(err?.message).slice(0, 120)}` }));
