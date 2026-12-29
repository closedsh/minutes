// The local model, served by Ollama. Hardcoded for now.
import path from 'node:path';
import { spawn } from 'node:child_process';

export const MODEL = 'qwen2.5-coder:7b';
export const LABEL = 'qwen2.5-coder 7B (local)';
const KEEP = '10m'; // loading takes seconds, so do not do it for every question
const URL_BASE = 'http://127.0.0.1:11434';

const call = (route, options) => fetch(URL_BASE + route, options).then(async (res) => {
  if (!res.ok) throw new Error(`Ollama: ${(await res.text()).slice(0, 300)}`);
  return res;
});

// Starts Ollama if it is not running. The model has to be pulled already.
export async function ensureModel() {
  const tags = () => call('/api/tags').then((r) => r.json());
  let list = await tags().catch(() => null);
  if (!list) {
    const server = spawn('ollama', ['serve'], { detached: true, stdio: 'ignore' });
    server.on('error', () => {});
    server.unref();
    for (let i = 0; i < 40 && !list; i++) {
      await new Promise((r) => setTimeout(r, 250));
      list = await tags().catch(() => null);
    }
    if (!list) throw new Error('could not start Ollama (is "ollama" installed?)');
  }
  if (!list.models.some((m) => m.name === MODEL)) throw new Error(`model not found. Run: ollama pull ${MODEL}`);
}

// Streams one reply. Returns the whole text and the tokens used.
export async function generate(messages, { signal, onText = () => {}, limit = 700, format, temperature = 0.2, repeat = 1.15 } = {}) {
  const res = await call('/api/chat', {
    method: 'POST', signal,
    body: JSON.stringify({ model: MODEL, keep_alive: KEEP, messages, stream: true, format, options: { temperature, num_ctx: 8192, num_predict: limit, repeat_penalty: repeat } }),
  });
  let text = '';
  let tokens = 0;
  let buffer = '';
  const decoder = new TextDecoder();
  for await (const chunk of res.body) {
    buffer += decoder.decode(chunk, { stream: true });
    const lines = buffer.split('\n');
    buffer = lines.pop();
    for (const line of lines.filter(Boolean)) {
      const part = JSON.parse(line);
      if (part.error) throw new Error(`Ollama: ${part.error}`);
      const piece = part.message?.content ?? '';
      text += piece;
      if (piece) onText(piece);
      if (part.done) tokens = (part.prompt_eval_count ?? 0) + (part.eval_count ?? 0);
    }
  }
  return { text: text.trim(), tokens };
}

// One structured answer. The schema is enforced while the model writes.
export async function ask(prompt, schema, signal, onText) {
  await ensureModel();
  const { text } = await generate([{ role: 'user', content: prompt }], { signal, onText, format: schema, temperature: 0, repeat: 1.1, limit: 900 });
  return JSON.parse(text);
}

export async function explain(finding, signal, onText) {
  await ensureModel();
  const { text } = await generate([{ role: 'user', content: `A scanner flagged this line as "${finding.title}".\n${finding.evidence}\nIn one or two short sentences, say what an attacker could do with it.` }], { signal, onText, limit: 90 });
  return text;
}

// Chat. The model is too small to drive tools, so the context is put in front of it.
export function createLocalChat({ repo, getData }) {
  let history = [];
  function context(question) {
    const data = getData();
    const findings = data.findings.filter((f) => f.decision !== 'false_positive').slice(0, 30);
    const parts = [`You are a helpful assistant inside a security review tool for the project "${repo.name}". Answer briefly in plain text. If you are unsure, say so.`,
      `Scan findings:\n${findings.map((f) => `- ${f.severity}: ${f.title} (${f.file}:${f.startLine})`).join('\n') || 'none'}`];
    // A file named in the question is attached, cut to fit the model.
    const named = (data.files ?? []).find((f) => question.includes(f)) ?? (data.files ?? []).find((f) => question.includes(path.basename(f)));
    if (named) {
      try { parts.push(`File ${named}:\n${repo.readLines(named).join('\n').slice(0, 8000)}`); } catch { /* not readable: answer without it */ }
    }
    return parts.join('\n\n');
  }
  return {
    get history() { return history; },
    clear: () => { history = []; },
    async send(text, onEvent, signal) {
      await ensureModel();
      const turns = history;
      const question = { role: 'user', content: text.slice(0, 6000) };
      const reply = await generate([{ role: 'system', content: context(text) }, ...turns.slice(-6), question], { signal, onText: (t) => onEvent({ type: 'text', text: t }) });
      turns.push(question, { role: 'assistant', content: reply.text });
      onEvent({ type: 'usage', tokens: reply.tokens });
    },
  };
}
