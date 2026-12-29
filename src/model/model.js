// The model behind the app. With no URL in SETTINGS it is the local one, served by Ollama.
// With a URL it is that LiteLLM proxy, AWS Bedrock, or anything else speaking the OpenAI chat format.
import { fileContext, projectContext } from '../scan/context.js';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { setTimeout as sleep } from 'node:timers/promises';
import { redact } from '../shared/redact.js';

export const MODEL = 'qwen2.5-coder:7b';
const KEEP = '10m'; // loading takes seconds, so do not do it for every question
const OLLAMA = 'http://127.0.0.1:11434';
const LOCAL_CONTEXT = 8192;

// Only a key typed on SETTINGS is ever sent; nothing is taken from the environment.
function target(prefs = {}) {
  if (!prefs.apiUrl) return { proxy: false, base: OLLAMA, model: MODEL };
  return { proxy: true, base: prefs.apiUrl.replace(/\/+$/, '').replace(/\/v1$/, ''), key: prefs.apiKey, model: prefs.customModel || prefs.model };
}
const viaOf = (base) => (/^https:\/\/bedrock-(runtime|mantle)\./.test(base) ? 'AWS Bedrock' : 'proxy');
export const labelOf = (prefs) => (target(prefs).proxy ? `${target(prefs).model} via ${viaOf(target(prefs).base)}` : 'qwen2.5-coder 7B (local)');
export const agentsOf = (prefs) => (Number.isInteger(prefs.agents) ? prefs.agents : target(prefs).proxy ? 4 : 1);
// Changes when a different model would be answering.
export const idOf = (prefs) => (target(prefs).proxy ? `${target(prefs).base}|${target(prefs).model}` : MODEL);

async function call(to, route, { body, signal } = {}, attempt = 1) {
  const who = to.proxy ? 'Proxy' : 'Ollama';
  let res;
  try {
    res = await fetch(to.base + route, {
      method: body ? 'POST' : 'GET', signal, body: body && JSON.stringify(body),
      redirect: 'error', // the code must not be passed on to another address
      headers: { 'content-type': 'application/json', ...(to.key && { authorization: `Bearer ${to.key}` }) },
    });
  } catch (err) {
    if (signal?.aborted) throw err;
    throw new Error(`${who} at ${to.base} could not be reached (${err.cause?.code ?? err.cause?.message ?? err.message})`);
  }
  // Several agents can trip a rate limit, so wait and try again.
  if ((res.status === 429 || res.status === 503) && attempt < 4) {
    await res.body?.cancel();
    await sleep(Math.min(Number(res.headers.get('retry-after')) || 2 ** attempt, 30) * 1000, undefined, { signal });
    return call(to, route, { body, signal }, attempt + 1);
  }
  if (!res.ok) {
    let text = (await res.text()).slice(0, 300);
    if (to.key) text = text.replaceAll(to.key, '[key]');
    throw Object.assign(new Error(`${who} answered ${res.status}: ${text}`), { status: res.status });
  }
  return res;
}

// Agents starting together must not each start Ollama.
let starting = null;
const ensureLocal = (to) => (starting ??= startLocal(to).finally(() => { starting = null; }));

// Starts Ollama if it is not running. The model has to be pulled already.
async function startLocal(to) {
  const tags = () => call(to, '/api/tags').then((r) => r.json());
  let list = await tags().catch(() => null);
  if (!list) {
    const server = spawn('ollama', ['serve'], { detached: true, stdio: 'ignore' });
    server.on('error', () => {});
    server.unref();
    for (let i = 0; i < 40 && !list; i++) {
      await sleep(250);
      list = await tags().catch(() => null);
    }
    if (!list) throw new Error('could not start Ollama (is "ollama" installed?)');
  }
  if (!list.models.some((m) => m.name === MODEL)) throw new Error(`model not found. Run: ollama pull ${MODEL}`);
}

// Splits a streamed body into lines.
async function* linesOf(body) {
  const decoder = new TextDecoder();
  let buffer = '';
  for await (const chunk of body) {
    buffer += decoder.decode(chunk, { stream: true });
    const lines = buffer.split('\n');
    buffer = lines.pop();
    yield* lines;
  }
  if (buffer) yield buffer;
}

// Bedrock refuses a schema that leaves objects open.
export function closed(schema) {
  if (schema.type === 'array') return { ...schema, items: closed(schema.items) };
  if (schema.type !== 'object') return schema;
  return { ...schema, additionalProperties: false, properties: Object.fromEntries(Object.entries(schema.properties).map(([k, s]) => [k, closed(s)])) };
}

// What has been sent to the model since the app started. `context` is the size of the last exchange:
// its prompt and reply. Answers reused from memory cost nothing and are not counted.
export const usage = { context: 0, window: 0, tokens: 0 };

const noSchema = new Set(); // proxies and models that refused a response format

// Streams one reply. Returns the whole text and the tokens used.
export async function generate(messages, { prefs, signal, onText = () => {}, limit = 700, format, temperature = 0.2 } = {}) {
  const to = target(prefs);
  let text = '';
  let tokens = 0;
  const add = (piece) => { if (piece) { text += piece; onText(piece); } };
  const count = () => {
    if (!tokens) return;
    Object.assign(usage, { context: tokens, window: to.proxy ? 0 : LOCAL_CONTEXT, tokens: usage.tokens + tokens });
  };
  if (to.proxy && !to.key && viaOf(to.base) === 'AWS Bedrock') {
    throw Object.assign(new Error('No Bedrock API key is saved. In SETTINGS choose Proxy key, paste the key, and press Enter.'), { status: 401 });
  }

  if (!to.proxy) {
    await ensureLocal(to);
    const res = await call(to, '/api/chat', { signal, body: { model: to.model, keep_alive: KEEP, messages, stream: true, format, options: { temperature, num_ctx: LOCAL_CONTEXT, num_predict: limit, repeat_penalty: format ? 1.1 : 1.15 } } });
    for await (const line of linesOf(res.body)) {
      if (!line) continue;
      const part = JSON.parse(line);
      if (part.error) throw new Error(`Ollama: ${part.error}`);
      add(part.message?.content);
      if (part.done) tokens = (part.prompt_eval_count ?? 0) + (part.eval_count ?? 0);
    }
    count();
    return { text: text.trim(), tokens };
  }

  const send = (schema) => call(to, '/v1/chat/completions', {
    signal,
    // Room to spare: some models spend part of this on thinking.
    body: { model: to.model, messages, stream: true, temperature, max_tokens: limit * 4, stream_options: { include_usage: true }, ...(schema && { response_format: { type: 'json_schema', json_schema: { name: 'answer', schema: closed(schema) } } }) },
  });
  let res;
  try {
    res = await send(noSchema.has(idOf(prefs)) ? null : format);
  } catch (err) {
    if (err.status !== 400 || !format || noSchema.has(idOf(prefs))) throw err;
    res = await send(null); // the prompt spells out the shape too
    noSchema.add(idOf(prefs));
  }
  for await (const line of linesOf(res.body)) {
    if (!line.startsWith('data:')) continue;
    const data = line.slice(5).trim();
    if (data === '[DONE]') break;
    const part = JSON.parse(data);
    if (part.error) throw new Error(`Proxy: ${String(part.error.message ?? part.error).slice(0, 300)}`);
    add(part.choices?.[0]?.delta?.content);
    tokens = part.usage?.total_tokens ?? tokens;
  }
  count();
  return { text: text.trim(), tokens };
}

// Not every proxied model obeys a schema, so what comes back is forced into its shape.
export function conform(value, schema) {
  if (schema.type === 'object') return Object.fromEntries(Object.entries(schema.properties).map(([k, s]) => [k, conform(value?.[k], s)]));
  if (schema.type === 'array') return (Array.isArray(value) ? value : []).slice(0, schema.maxItems).map((v) => conform(v, schema.items));
  if (schema.type === 'boolean') return value === true || value === 'true';
  const string = typeof value === 'string' ? value : value == null ? '' : JSON.stringify(value);
  return schema.enum?.find((e) => e.toLowerCase() === string.trim().toLowerCase()) ?? string;
}

// One structured answer. Models often wrap JSON in prose or a code fence, so only the object is read.
export async function ask(prompt, schema, signal, onText, prefs) {
  const { text } = await generate([{ role: 'user', content: prompt }], { prefs, signal, onText, format: schema, temperature: 0, limit: 900 });
  return conform(JSON.parse(text.slice(text.indexOf('{'), text.lastIndexOf('}') + 1)), schema);
}

// Where the models are listed. An OpenAI-style proxy lists them itself. Bedrock's runtime address does not,
// so its list is asked of Bedrock's other address in the same region, with the same key.
export function listAddress(prefs) {
  const to = target(prefs);
  const region = to.base.match(/^https:\/\/bedrock-runtime\.([a-z0-9-]{1,30})\.amazonaws\.com(\/|$)/)?.[1];
  return region ? { ...to, base: `https://bedrock-mantle.${region}.api.aws`, route: '/v1/models' } : { ...to, route: '/v1/models' };
}

export async function listModels(prefs, signal = AbortSignal.timeout(30_000)) {
  if (!target(prefs).proxy) throw new Error('Set a Proxy URL first. The local model is fixed.');
  const to = listAddress(prefs);
  const res = await call(to, to.route, { signal });
  const body = await res.json().catch(() => null);
  // Names with spaces or control characters could not be saved or drawn.
  const ids = [...new Set((body?.data ?? []).map((m) => m?.id).filter((id) => typeof id === 'string' && /^[\x21-\x7e]{1,200}$/.test(id)))].sort().slice(0, 1000);
  if (!ids.length) throw new Error('The proxy answered without a list of models.');
  return ids;
}

// The "Test connection" button. Never throws.
export async function testConnection(prefs, signal = AbortSignal.timeout(60_000)) {
  const to = target(prefs);
  const started = Date.now();
  try {
    const { text } = await generate([{ role: 'user', content: 'Reply with the single word OK.' }], { prefs, signal, limit: 20 });
    return { ok: true, text: `${to.proxy ? `Proxy works: ${to.model}` : 'Local model works'} answered in ${((Date.now() - started) / 1000).toFixed(1)}s${text ? `: ${text.slice(0, 40)}` : ''}` };
  } catch (err) {
    let models = '';
    if (to.proxy) {
      try {
        const list = await (await call(to, '/v1/models', { signal })).json();
        models = ` Models on this proxy: ${list.data.map((m) => m.id).slice(0, 20).join(', ')}. Put one in "Proxy model name".`;
      } catch { /* the first error says enough */ }
    }
    return { ok: false, text: (signal.aborted ? `No answer from ${to.base} within 60s.` : err.message) + models };
  }
}

// Chat. The model does not drive tools here, so the context is put in front of it.
export function createModelChat({ repo, getData, memory }) {
  let history = [];
  function context(question) {
    const data = getData();
    const findings = data.findings.filter((f) => f.decision !== 'false_positive').slice(0, 30);
    const parts = [`You are a helpful assistant inside a security review tool for the project "${repo.name}". Answer briefly in plain text. If you are unsure, say so.`,
      projectContext(data, memory),
      `Scan findings:\n${findings.map((f) => `- ${f.severity}: ${f.title} (${f.file}:${f.startLine})`).join('\n') || 'none'}`];
    // A file named in the question is attached, cut to fit the model, with secret values hidden.
    const named = (data.files ?? []).find((f) => question.includes(f)) ?? (data.files ?? []).find((f) => question.includes(path.basename(f)));
    if (named) {
      const about = fileContext(named, { data, memory, limit: 1500 });
      if (about) parts.push(about);
      try { parts.push(`File ${named}:\n${repo.readLines(named).map(redact).join('\n').slice(0, 8000)}`); } catch { /* not readable: answer without it */ }
    }
    return parts.filter(Boolean).join('\n\n');
  }
  return {
    get history() { return history; },
    clear: () => { history = []; },
    async send(text, onEvent, signal, prefs) {
      const turns = history;
      const question = { role: 'user', content: text.slice(0, 6000) };
      const reply = await generate([{ role: 'system', content: context(text) }, ...turns.slice(-6), question], { prefs, signal, onText: (t) => onEvent({ type: 'text', text: t }) });
      turns.push(question, { role: 'assistant', content: reply.text });
      onEvent({ type: 'usage', tokens: reply.tokens });
    },
  };
}
