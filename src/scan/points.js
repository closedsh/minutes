// Entry and exit points. CodeQL lists the handlers, inputs and calls of the libraries it knows, over every
// file; the model adds what it saw while reading; then the model reads the code at each one and says
// whether it is real, what it takes in or sends out, and what checks guard it.
import { redact } from '../shared/redact.js';
import { pool } from '../shared/pool.js';
import { object, oneOf, text, shape } from './model-review.js';

const BATCH = 10;
const MOST = 200; // of entry points, and of exit points
const PROMPT = 12_000; // characters of code in one question, shared between its points
const short = (s, n = 120) => String(s ?? '').replace(/\s+/g, ' ').trim().slice(0, n);
const indent = (line) => line.length - line.trimStart().length;

// The last line of the handler that a route at `line` declares, if it is written there.
export function handlerEnd(file, lines, line) {
  let at = line - 1;
  if (/\.py$/i.test(file)) {
    while (at < lines.length && !/^\s*(async\s+)?def\s/.test(lines[at])) at++;
    const depth = indent(lines[at] ?? '');
    // Past the signature, the body is what is indented further than the def.
    while (at < lines.length - 1 && !/:\s*(#.*)?$/.test(lines[at])) at++;
    while (at < lines.length - 1 && (!lines[at + 1].trim() || indent(lines[at + 1]) > depth)) at++;
    return at + 1;
  }
  let open = 0;
  for (; at < lines.length; at++) {
    for (const ch of lines[at]) open += ch === '(' || ch === '{' ? 1 : ch === ')' || ch === '}' ? -1 : 0;
    if (open <= 0) return at + 1;
  }
  return line;
}

// One list from both sources. An input read inside a handler is part of that endpoint, not a way in of its own.
export function mergePoints(found, seen, readLines) {
  const read = (file) => { try { return readLines(file); } catch { return []; } };
  const points = new Map();
  for (const p of found) {
    const code = redact(read(p.file)[p.line - 1] ?? '').trim().slice(0, 200);
    const route = p.kind === 'endpoint' ? p.url : '';
    const name = p.kind === 'endpoint' ? (route || (p.detail === 'route' ? short(code, 60) : p.detail)) : p.kind === 'input' ? `${p.detail || 'outside'} input` : `${p.kind} call`;
    points.set(`${p.side} ${p.file}:${p.line}`, { side: p.side, kind: p.kind, file: p.file, line: p.line, name: short(name, 80), data: p.kind === 'endpoint' && p.detail !== 'route' ? `handled by ${p.detail}` : '', code, route });
  }
  for (const p of seen) {
    const key = `${p.side} ${p.file}:${p.line}`;
    const known = points.get(key);
    if (known) Object.assign(known, { name: known.kind === 'endpoint' && known.route ? known.name : p.name, data: p.data || known.data });
    else points.set(key, { ...p, kind: 'other', route: '' });
  }
  const all = [...points.values()];
  for (const end of all.filter((p) => p.kind === 'endpoint')) {
    const last = handlerEnd(end.file, read(end.file), end.line);
    for (const p of all) if (p.side === 'entry' && p.kind !== 'endpoint' && p.file === end.file && p.line > end.line && p.line <= last) p.within = end.line;
  }
  const order = (p) => (p.kind === 'endpoint' ? 0 : p.kind === 'other' ? 2 : 1);
  const side = (name) => all.filter((p) => p.side === name && !p.within).sort((a, b) => order(a) - order(b) || a.file.localeCompare(b.file) || a.line - b.line);
  return { entries: side('entry').slice(0, MOST), exits: side('exit').slice(0, MOST), dropped: Math.max(0, side('entry').length - MOST) + Math.max(0, side('exit').length - MOST) };
}

const around = (point, lines) => {
  const [from, to] = point.kind === 'endpoint' ? [point.line - 2, Math.min(handlerEnd(point.file, lines, point.line), point.line + 40)] : [point.line - 8, point.line + 4];
  return lines.slice(Math.max(0, from - 1), Math.max(to, point.line + 3)).map((l, n) => `${Math.max(1, from) + n}: ${redact(l).slice(0, 160)}`).join('\n');
};

// Returns the points that stand, each marked `checked` when the model agreed. One CodeQL reports as a route
// is kept even if the model doubts it, and shown as unconfirmed: leaving out a real endpoint is worse.
export async function verifyPoints({ ask, points, readLines, agents = 1, signal, onStep = () => {} }) {
  // Several points in one question, those of a file together, since each question takes a while.
  const sorted = [...points].sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line);
  const batches = Array.from({ length: Math.ceil(sorted.length / BATCH) }, (_, i) => sorted.slice(i * BATCH, (i + 1) * BATCH));
  const said = new Map();
  let finished = 0;
  await pool(batches, agents, async (batch, i, agent) => {
    signal?.throwIfAborted();
    const { file } = batch[0];
    onStep({ agent, file, doing: 'checking entry and exit points', n: finished, total: batches.length });
    try {
      const ids = batch.map((p, n) => `P${n + 1}`);
      const share = Math.floor(PROMPT / batch.length);
      const shown = batch.map((p, n) => `${ids[n]}: claimed ${p.side} point in ${p.file} at line ${p.line} (${p.kind}${p.route ? `, route ${p.route}` : ''})\n${around(p, readLines(p.file)).slice(0, share)}`).join('\n\n');
      const answer = await ask(shape(`Check each claimed point of this project's attack surface against the code. An entry point is where data from outside comes in: an API route handler, a request field, a command line argument, a file or message read. An exit point is where data leaves: a response, a database query, a network call, a file written, a command run, a page rendered. A declaration, an import or a call that moves no such data is not real.\n\n${shown}\n\nFor each, give the reason, from the code and in under 20 words, that it is or is not real, then say whether it is real; give it a short name (for a route: the method and path); what data comes in or goes out; and for an entry point the login or permission check that guards it, or "none".`,
        { items: [{ id: '<id>', reason: '<what in the code shows it>', real: true, name: '<name>', data: '<what moves>', auth: '<check, or none>' }] }),
      { maxTokens: 2500, ...object({ items: { type: 'array', maxItems: batch.length, items: object({ id: oneOf(ids), reason: text, real: { type: 'boolean' }, name: text, data: text, auth: text }) } }) });
      for (const item of answer.items ?? []) if (batch[ids.indexOf(item.id)]) said.set(batch[ids.indexOf(item.id)], item);
    } catch (err) {
      if (!(err instanceof SyntaxError)) throw err;
    } finally {
      onStep({ agent, done: true, n: ++finished, total: batches.length });
    }
  });
  let rejected = 0;
  const why = [];
  const kept = points.flatMap((p) => {
    const item = said.get(p);
    if (item && item.real !== true && p.kind !== 'endpoint') {
      rejected++;
      why.push(`${p.file}:${p.line} (${p.name}): ${short(item.reason, 200) || 'no reason given'}`);
      return [];
    }
    const { within, ...point } = p;
    const real = item?.real === true;
    return [{ ...point, ...(real && { name: short(item.name, 80) || p.name, data: short(item.data) || p.data }), auth: real && p.side === 'entry' ? short(item.auth) : '', checked: real, reason: short(item?.reason, 300) }];
  });
  return { points: kept, rejected, why };
}
