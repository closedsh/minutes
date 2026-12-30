import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { accountUrl, login, loginCommand } from '../src/project/login.js';
import { loadSettings } from '../src/project/settings.js';

// A stand-in for the account server: it trades a code for a key only if the secret matches the challenge.
async function fakeAccount(answer = {}) {
  const issued = new Map();
  const calls = [];
  const server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      calls.push({ url: req.url, logits: req.headers['x-logits'], body });
      const { code, verifier } = JSON.parse(body || '{}');
      const row = issued.get(code);
      issued.delete(code); // a code works once
      const ok = row && crypto.createHash('sha256').update(verifier).digest('base64url') === row.challenge;
      res.writeHead(ok ? 201 : 400, { 'content-type': 'application/json' });
      res.end(JSON.stringify(ok ? { key: 'sk-abcdef1234567890', model: 'deepseek.v3.2', proxyUrl: 'https://logits.example.test', email: 'ann@example.test', balance: { usd: 0, tokens: 0, allowed: false, reason: 'no dollar credit left' }, ...answer } : { error: 'This sign-in is wrong, used or out of time. Run it again.' }));
    });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  // What the signed-in browser does: read the address, get a code, go back to the port on this computer.
  const approve = async (url, { state, cancel } = {}) => {
    const q = new URLSearchParams(new URL(url).hash.split('?')[1]);
    const code = crypto.randomBytes(24).toString('base64url');
    issued.set(code, { challenge: q.get('challenge') });
    const back = new URL(`http://127.0.0.1:${q.get('port')}/callback`);
    if (cancel) back.searchParams.set('error', 'denied'); else back.searchParams.set('code', code);
    back.searchParams.set('state', state ?? q.get('state'));
    return fetch(back);
  };
  return { base, calls, approve, close: () => server.close() };
}

const withConfig = async (fn) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'minutes-login-'));
  const old = process.env.XDG_CONFIG_HOME;
  process.env.XDG_CONFIG_HOME = dir;
  try { return await fn(dir); } finally { process.env.XDG_CONFIG_HOME = old; if (old === undefined) delete process.env.XDG_CONFIG_HOME; fs.rmSync(dir, { recursive: true, force: true }); }
};

test('login opens the sign-in page with a port, state and challenge, and returns the key, address and model', async () => {
  const a = await fakeAccount();
  try {
    let opened;
    const got = await login({ base: a.base, name: 'minutes on laptop', open: (url) => { opened = url; void a.approve(url); } });
    const q = new URLSearchParams(new URL(opened).hash.split('?')[1]);
    assert.match(q.get('port'), /^\d+$/);
    assert.equal(q.get('name'), 'minutes on laptop');
    assert.equal(q.get('challenge').length, 43);
    assert.ok(!opened.includes('verifier') && !opened.includes('sk-'), 'the page address holds no secret');
    assert.deepEqual({ key: got.key, model: got.model, proxyUrl: got.proxyUrl, email: got.email }, { key: 'sk-abcdef1234567890', model: 'deepseek.v3.2', proxyUrl: 'https://logits.example.test', email: 'ann@example.test' });
    assert.equal(a.calls[0].url, '/api/cli/token');
    assert.equal(a.calls[0].logits, '1');
  } finally { a.close(); }
});

test('a callback with the wrong state is refused and the right one still works', async () => {
  const a = await fakeAccount();
  try {
    let wrong;
    const got = await login({ base: a.base, open: (url) => { void (async () => { wrong = await a.approve(url, { state: 'x'.repeat(22) }); await a.approve(url); })(); } });
    assert.equal(got.key, 'sk-abcdef1234567890');
    assert.equal(wrong.status, 400);
  } finally { a.close(); }
});

test('only a request addressed to 127.0.0.1 is answered (DNS rebinding)', async () => {
  const a = await fakeAccount();
  try {
    let status;
    await login({ base: a.base, open: (url) => {
      const q = new URLSearchParams(new URL(url).hash.split('?')[1]);
      const req = http.request({ host: '127.0.0.1', port: q.get('port'), path: `/callback?code=${'a'.repeat(30)}&state=${q.get('state')}`, headers: { host: 'evil.example:80' } }, (res) => { status = res.statusCode; res.resume(); void a.approve(url); });
      req.end();
    } });
    assert.equal(status, 404);
  } finally { a.close(); }
});

test('cancelling in the browser ends the login with nothing saved', async () => {
  const a = await fakeAccount();
  try {
    await assert.rejects(login({ base: a.base, open: (url) => { void a.approve(url, { cancel: true }); } }), /cancelled/i);
    assert.equal(a.calls.length, 0);
  } finally { a.close(); }
});

test('it gives up when the browser never comes back', async () => {
  const a = await fakeAccount();
  try { await assert.rejects(login({ base: a.base, open: () => {}, timeoutMs: 100 }), /Timed out/); } finally { a.close(); }
});

test('an answer that would put something unsafe in SETTINGS is refused', async () => {
  for (const answer of [{ proxyUrl: 'http://evil.example.test' }, { proxyUrl: 'https://user:pw@logits.example.test' }, { proxyUrl: '' }, { key: 'not a key' }, { key: 'sk-abc def12345' }, { model: 'bad model!' }]) {
    const a = await fakeAccount(answer);
    try { await assert.rejects(login({ base: a.base, open: (url) => { void a.approve(url); } }), /does not understand|https|URL|key/i, JSON.stringify(answer)); } finally { a.close(); }
  }
});

test('the server saying no is shown as it is', async () => {
  const a = await fakeAccount();
  try {
    await assert.rejects(login({ base: a.base, open: (url) => { void (async () => { const q = new URLSearchParams(new URL(url).hash.split('?')[1]); await fetch(`http://127.0.0.1:${q.get('port')}/callback?code=${'b'.repeat(30)}&state=${q.get('state')}`); })(); } }), /wrong, used or out of time/);
  } finally { a.close(); }
});

test('the account address must be https, or http on this computer', () => {
  assert.equal(accountUrl({}), 'https://app.closed.sh');
  assert.equal(accountUrl({ MINUTES_ACCOUNT_URL: 'http://127.0.0.1:3330/' }), 'http://127.0.0.1:3330');
  for (const bad of ['http://app.closed.sh', 'https://u:p@app.closed.sh', 'https://app.closed.sh/x', 'https://app.closed.sh/?a=1', 'nonsense']) {
    assert.throws(() => accountUrl({ MINUTES_ACCOUNT_URL: bad }), /MINUTES_ACCOUNT_URL/, bad);
  }
});

test('the command saves the address, model and key, and says when there is no credit yet', async () => {
  await withConfig(async (dir) => {
    const a = await fakeAccount();
    try {
      const lines = [];
      await loginCommand({ base: a.base, out: (l) => lines.push(l), open: (url) => { void a.approve(url); } });
      const s = loadSettings();
      assert.deepEqual([s.apiUrl, s.customModel, s.apiKey], ['https://logits.example.test', 'deepseek.v3.2', 'sk-abcdef1234567890']);
      assert.match(lines.join('\n'), /Signed in as ann@example.test/);
      assert.match(lines.join('\n'), /no credit yet/);
      assert.equal(fs.statSync(path.join(dir, 'threat-review-harness', 'settings.json')).mode & 0o777, 0o600);
      assert.ok(!lines.join('\n').includes('sk-abcdef'), 'the key is never printed');
    } finally { a.close(); }
  });
});

test('a proxy already in SETTINGS is replaced only if you say yes', async () => {
  await withConfig(async () => {
    const { saveSetting } = await import('../src/project/settings.js');
    saveSetting('apiUrl', 'https://my-own.example.test');
    saveSetting('apiKey', 'my-own-key');
    const a = await fakeAccount();
    try {
      const open = (url) => { void a.approve(url); };
      const lines = [];
      await loginCommand({ base: a.base, out: (l) => lines.push(l), open, ask: async () => 'n' });
      assert.equal(loadSettings().apiKey, 'my-own-key');
      assert.deepEqual(lines, ['Nothing changed.']);
      await assert.rejects(loginCommand({ base: a.base, out: () => {}, open }), /--yes/); // no terminal to ask on
      assert.equal(loadSettings().apiKey, 'my-own-key');
      await loginCommand({ base: a.base, out: () => {}, open, ask: async () => 'y' });
      assert.equal(loadSettings().apiKey, 'sk-abcdef1234567890');
      saveSetting('apiKey', 'again');
      await loginCommand({ base: a.base, out: () => {}, open, yes: true });
      assert.equal(loadSettings().apiKey, 'sk-abcdef1234567890');
    } finally { a.close(); }
  });
});
