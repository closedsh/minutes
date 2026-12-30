// `minutes login`: signs in to the hosted model in your browser, then saves the address, model and a new API key in
// SETTINGS. The browser sends a one-time code back to a port on this computer only; this program trades the code for
// the key, using a secret it never shared (PKCE), so the key itself is never in a web address.
import crypto from 'node:crypto';
import http from 'node:http';
import os from 'node:os';
import readline from 'node:readline/promises';
import { spawn } from 'node:child_process';
import { checkValue, loadSettings, saveSetting } from './settings.js';

export const DEFAULT_URL = 'https://app.closed.sh';

// Where the account lives. Only https, or http on this computer for trying it out.
export function accountUrl(env = process.env) {
  const raw = (env.MINUTES_ACCOUNT_URL || DEFAULT_URL).replace(/\/+$/, '');
  let url;
  try { url = new URL(raw); } catch { throw new Error('MINUTES_ACCOUNT_URL is not a valid URL'); }
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && local)) throw new Error('MINUTES_ACCOUNT_URL must be https (http only for this computer)');
  if (url.username || url.password || url.search || url.hash || url.pathname !== '/') throw new Error('MINUTES_ACCOUNT_URL must be just a host');
  return url.origin;
}

export function pkce() {
  const verifier = crypto.randomBytes(32).toString('base64url');
  return { verifier, challenge: crypto.createHash('sha256').update(verifier).digest('base64url') };
}

const DONE = (title, text) => `<!doctype html><meta charset="utf-8"><title>${title}</title><body style="font:16px system-ui;max-width:32rem;margin:15vh auto;padding:0 1rem"><h1 style="font-size:1.25rem">${title}</h1><p>${text}</p>`;

// Waits for the browser to come back to this computer. Only the right state is accepted, so another page cannot
// hand over a code, and only a request addressed to 127.0.0.1 is answered, which stops DNS rebinding.
function waitForBrowser(state) {
  let finish;
  const result = new Promise((resolve, reject) => { finish = { resolve, reject }; });
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://127.0.0.1');
    const send = (status, body) => { res.writeHead(status, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'" }); res.end(body); };
    if (req.method !== 'GET' || url.pathname !== '/callback' || req.headers.host !== `127.0.0.1:${server.address().port}`) return send(404, DONE('Not found', ''));
    const got = Buffer.from(url.searchParams.get('state') ?? '');
    const want = Buffer.from(state);
    if (got.length !== want.length || !crypto.timingSafeEqual(got, want)) return send(400, DONE('Wrong sign-in', 'This is not the sign-in minutes started. Run <code>minutes login</code> again.'));
    if (url.searchParams.get('error')) {
      send(200, DONE('Cancelled', 'You can close this tab. Nothing was saved.'));
      return finish.reject(new Error('You cancelled the sign-in in the browser.'));
    }
    const code = url.searchParams.get('code') ?? '';
    if (!/^[A-Za-z0-9_-]{20,100}$/.test(code)) return send(400, DONE('Wrong sign-in', 'The code is missing.'));
    send(200, DONE('Signed in to minutes', 'You can close this tab and go back to your terminal.'));
    finish.resolve(code);
  });
  const ready = new Promise((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', () => resolve(server.address().port)); });
  return { ready, result, close: () => server.close() };
}

const KEY = /^sk-[A-Za-z0-9_-]{8,200}$/;
const MODEL = /^[A-Za-z0-9._:/-]{1,100}$/;

// Runs the sign-in. `open` shows the page to the person: a browser, or a test.
export async function login({ base = accountUrl(), open, name = `minutes on ${os.hostname().slice(0, 30)}`, timeoutMs = 5 * 60_000, signal } = {}) {
  const { verifier, challenge } = pkce();
  const state = crypto.randomBytes(16).toString('base64url');
  const browser = waitForBrowser(state);
  let timer;
  try {
    const port = await browser.ready;
    const params = new URLSearchParams({ port: String(port), state, challenge, name });
    const url = `${base}/#/cli?${params}`;
    open?.(url);
    const code = await Promise.race([
      browser.result,
      new Promise((_, reject) => { timer = setTimeout(() => reject(new Error('Timed out waiting for the browser. Run "minutes login" again.')), timeoutMs); }),
      new Promise((_, reject) => signal?.addEventListener('abort', () => reject(new Error('Cancelled.')), { once: true })),
    ]);
    let res;
    try {
      res = await fetch(`${base}/api/cli/token`, {
        method: 'POST', redirect: 'error', signal: AbortSignal.timeout(20_000),
        headers: { 'content-type': 'application/json', 'x-logits': '1' }, body: JSON.stringify({ code, verifier }),
      });
    } catch (err) {
      throw new Error(`${base} could not be reached (${err.cause?.code ?? err.cause?.message ?? err.message})`);
    }
    const body = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(typeof body.error === 'string' ? body.error.slice(0, 200) : `The account answered ${res.status}`);
    // What the server sends goes into SETTINGS, so it is checked as if you had typed it.
    const proxyUrl = checkValue('apiUrl', String(body.proxyUrl ?? ''));
    if (!proxyUrl || !KEY.test(body.key) || !MODEL.test(body.model)) throw new Error('The account gave an answer this program does not understand.');
    return { key: body.key, model: body.model, proxyUrl, email: String(body.email ?? '').slice(0, 200), balance: body.balance ?? null };
  } finally {
    clearTimeout(timer);
    browser.close();
  }
}

// Opens the address in your browser. It is also printed, in case this cannot.
export function openBrowser(url) {
  const wsl = process.platform === 'linux' && /microsoft/i.test(os.release());
  const [cmd, args] = process.platform === 'darwin' ? ['open', [url]] : process.platform === 'win32' || wsl ? ['explorer.exe', [url]] : ['xdg-open', [url]];
  try {
    const child = spawn(cmd, args, { stdio: 'ignore', detached: true });
    child.on('error', () => {});
    child.unref();
  } catch { /* the address is printed */ }
}

const clean = (s) => String(s).replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2066-\u2069]/g, '?');
const money = (n) => (n === 0 || n >= 0.01 ? `$${n.toFixed(2)}` : `$${n.toFixed(4)}`);

// The command itself.
export async function loginCommand({ yes = false, out = console.log, open = openBrowser, ask, base } = {}) {
  const before = loadSettings();
  if (before.apiUrl && !yes) {
    const question = `SETTINGS already use ${clean(before.apiUrl)}. Replace it with your closed account? [y/N] `;
    if (!ask && !process.stdin.isTTY) throw new Error(`SETTINGS already use ${clean(before.apiUrl)}. Run "minutes login --yes" to replace it.`);
    const answer = ask ? await ask(question) : await (async () => { const rl = readline.createInterface({ input: process.stdin, output: process.stdout }); try { return await rl.question(question); } finally { rl.close(); } })();
    if (!/^y(es)?$/i.test(answer.trim())) return out('Nothing changed.');
  }
  const controller = new AbortController();
  const stop = () => controller.abort();
  process.once('SIGINT', stop);
  try {
    out('Opening your browser to sign in. If it does not open, go to the address below.');
    const got = await login({ base, signal: controller.signal, open: (url) => { out(`\n  ${url}\n`); open(url); out('Waiting for you to approve in the browser (Ctrl+C cancels)...'); } });
    saveSetting('apiUrl', got.proxyUrl);
    saveSetting('customModel', got.model);
    saveSetting('apiKey', got.key);
    out(`\nSigned in${got.email ? ` as ${clean(got.email)}` : ''}. Saved the address, model (${got.model}) and a new API key in SETTINGS.`);
    const b = got.balance;
    if (b && b.allowed === false) out(`You have no credit yet (${clean(b.reason || 'none')}). An admin adds credit; until then the hosted model refuses calls.`);
    else if (b) out(`Credit left: ${b.usd === null ? 'no dollar cap' : money(b.usd)}, ${b.tokens === null ? 'no token cap' : `${b.tokens} tokens`}.`);
    out('Your code and questions now go to that address. Run "minutes" in a project to use it; SETTINGS has "Test connection".');
  } finally {
    process.off('SIGINT', stop);
  }
}
