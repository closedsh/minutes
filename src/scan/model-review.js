// The model's own code review: it reads every line, and is not told what any other tool found. A small
// model gets small pieces; a large one gets whole files. JSON is forced and only lines that exist are kept;
// validate.js then judges what it raises. Also holds what every question to the model is built from.
import { redact } from '../shared/redact.js';
import { pool } from '../shared/pool.js';
import { hashOf } from '../shared/hash.js';

export const REVIEWABLE = /\.([mc]?[jt]s|[jt]sx|py|go|java|rb|php|cs|rs|kt|swift|c|cc|cpp|sh)$/i;
// How much is read at once, and how much may be raised from it. A large model sees a whole file, or
// whole functions of a long one, so it can tell what was done to a value further up.
export const SMALL = { lines: 50, items: 3 };
export const LARGE = { lines: 400, items: 12 };
const MAX_FILES = 30;
// Used only if the model names no actors or assets of its own.
export const ACTORS = [{ id: 'A1', name: 'Outside attacker', goal: 'Abuse the input the app accepts', access: 'The public interface', skill: 'Medium' }];
export const ASSETS = [{ id: 'D1', name: 'Application data', sensitivity: 'Private', location: 'database and files' }];
const MAX_ROUNDS = 25; // per piece; lines run out first, this is only a backstop
const SEVERITY = ['critical', 'high', 'medium', 'low'];
export const object = (properties) => ({ type: 'object', properties, required: Object.keys(properties) });
export const text = { type: 'string' };
export const oneOf = (values) => ({ type: 'string', enum: values });
// The model is not shown the schema, so the prompt spells out the shape. Without it, it answers with empty lists.
export const shape = (prompt, example) => `${prompt}\nAnswer in JSON as ${JSON.stringify(example)}.`;

// How a line is shown to the model, and how one it has raised is recognised.
const shown = (line) => redact(line).slice(0, 200);
const lineAt = (lines, n) => shown(lines[n - 1] ?? '').trim();

// With whole files to read, one bug must not be reported again on every line that passes the value along.
const AT_THE_HARM = ' Report each bug once, on the line where the harm happens. A line that only hands a value to another file is not a bug: that file is reviewed on its own. Before you report a line, look for the check that makes it safe, above it and in the connected code.';
const question = (file, code) => `You are doing a secure code review of the file ${file}. Read the code itself; what is said above about the project helps but may be incomplete or wrong. Check for injection into SQL, commands or code, path traversal, cross-site scripting, server side request forgery, unsafe deserialization, missing authentication or authorization, access to another user's data, hard-coded secrets, weak cryptography, unsafe error handling and logic that can be abused.\n\n${code}\n\nWhich lines have a security bug? A line is a bug only if outside input can reach it, a needed check is missing, or it exposes a secret. In \"why\" name where the data comes from and what it reaches. In \"fix\" give the exact change.`;
const FIELDS = { title: text, why: text, fix: text, severity: oneOf(SEVERITY) };

// One round: what the model raises among the lines not raised yet. `ask(prompt, schema)` returns
// parsed JSON. It is passed in, so the harness can be tested without a model.
async function round(ask, file, lines, [from, to], tried, { about, size }) {
  const chunk = lines.slice(from, to).map(shown);
  const open = [...new Set(chunk.map((l) => l.trim()).filter((l) => l.length > 8 && !tried.has(l) && !/^(\/\/|#|\*|import |from |def |class |function |export function )/.test(l)))];
  if (!open.length) return [];
  const fields = FIELDS;
  const example = { items: [{ line: '<the whole line, copied>', ...Object.fromEntries(Object.entries(fields).map(([k, v]) => [k, v.enum ? v.enum.join(' | ') : `<${k}>`])) }] };
  const asked = `${about ? `${about}\n\n` : ''}${question(file, chunk.join('\n'))}${size.lines > SMALL.lines ? AT_THE_HARM : ''}`;
  const answer = await ask(`${shape(asked, example)} Use an empty list only if no line qualifies.`, // A long list of allowed lines is too much to force; an answer that names no real line is dropped anyway.
    { ...object({ items: { type: 'array', maxItems: size.items, items: object({ line: size.lines > SMALL.lines ? text : oneOf(open), ...fields }) } }), ...(size.items > SMALL.items && { maxTokens: 3000 }) });
  return (answer.items ?? []).flatMap((item) => {
    item = { ...item, line: String(item.line ?? '').trim() };
    const at = chunk.findIndex((l) => l.trim() === item.line);
    if (at < 0 || !open.includes(item.line) || tried.has(item.line) || !item.title?.trim()) return [];
    tried.add(item.line);
    // A proxied model may not keep to the allowed values, and the saved files only accept these.
    const severity = SEVERITY.includes(item.severity) ? item.severity : 'medium';
    return [{ ...item, severity, at: from + at + 1 }];
  });
}

// Where to cut a file: at the last line before the limit that starts something at the left edge, so a
// function is not cut in two.
export function pieces(lines, size) {
  const out = [];
  for (let from = 0; from < lines.length;) {
    let to = Math.min(lines.length, from + size);
    if (to < lines.length && size > SMALL.lines) {
      for (let at = to; at > from + size / 2; at--) {
        if (/^(async\s+)?(def|class|function|func|fn|export|public|private|protected|@)\b|^@/.test(lines[at] ?? '')) { to = at; break; }
      }
    }
    out.push([from, to]);
    from = to;
  }
  return out;
}

// Loops one pass over a whole file until it stops turning up anything new.
async function exhaust({ ask, file, lines, skip, stats, signal, onStep, onEvent, known, rounds }) {
  const pass = 'review';
  const found = [];
  const tried = new Set(skip);
  let failed = false;
  for (const piece of pieces(lines, known.size.lines)) {
    try {
      for (let n = 1; n <= rounds; n++) {
        signal?.throwIfAborted();
        onStep({ pass, round: n, doing: 'looking for more' });
        const claims = await round(ask, file, lines, piece, tried, known);
        if (!claims.length) break;
        stats.rounds++;
        onEvent({ type: 'raised', pass, round: n, file, count: claims.length });
        for (const claim of claims) {
          stats.review.proposed++;
          found.push(claim);
        }
      }
    } catch (err) {
      // A cut-off or malformed answer loses the rest of that chunk only.
      if (!(err instanceof SyntaxError)) throw err;
      failed = true;
      stats.failed++;
    }
  }
  return { found, failed };
}

// Forgets the model's earlier findings in a file, except ones you have acted on.
const untouched = (f) => f.by === 'model' && !f.decision && (f.fixStatus ?? 'todo') === 'todo';
function clear(data, file, lines) {
  const present = lines && new Set(lines.map((l) => shown(l).trim()));
  const drop = new Set(data.findings.filter((f) => untouched(f) && f.file === file).map((f) => f.threatId));
  const result = data.codeResults[file];
  return {
    ...data,
    findings: data.findings.filter((f) => !drop.has(f.threatId)).map((f) => (f.file === file && f.fixStatus === 'done' && present && !present.has(f.remediation?.before) ? { ...f, confirmed: true } : f)), threats: data.threats.filter((t) => !drop.has(t.id)),
    codeResults: result ? { ...data.codeResults, [file]: { ...result, findings: result.findings.filter((f) => !untouched(f)) } } : data.codeResults,
  };
}

const reviewFinding = (lines, claim) => ({
  by: 'model', title: claim.title.trim().slice(0, 80), severity: claim.severity, startLine: claim.at, endLine: claim.at,
  why: claim.why, flow: [], evidence: `Line ${claim.at}: ${claim.line}`, fix: claim.fix, note: '',
  remediation: { title: claim.fix, before: claim.line, after: '', effort: '', test: '' }, decision: null, fixStatus: 'todo',
});

// Lines the model's own review already covers, such as ones you have decided on.
const flagged = (data, file, lines) => (data.codeResults[file]?.findings ?? []).filter((f) => !untouched(f)).map((f) => lineAt(lines, f.startLine));

// Works through the files, reporting after each one. `current` and `apply` let you keep
// deciding on findings while it runs. Unchanged files are skipped unless `force` is set.
export async function llmScan({ ask, files, readLines, current, apply, onStep = () => {}, onEvent = () => {}, force = false, signal, model = '', context = () => '', agents = 1, rounds = 1, size = SMALL }) {
  // A different model reads every file again.
  const stamp = (lines) => `${model}:${hashOf(lines)}`;
  const todo = files.filter((f) => REVIEWABLE.test(f)).flatMap((file) => {
    let lines;
    try { lines = readLines(file); } catch { return []; }
    const done = current().codeResults[file]?.modelHash === stamp(lines);
    return force || !done ? [{ file, lines }] : [];
  });
  const stats = { files: Math.min(todo.length, MAX_FILES), left: Math.max(0, todo.length - MAX_FILES), rounds: 0, failed: 0, review: { proposed: 0 } };
  let finished = 0;
  // One agent per file. Results are written without waiting in between, so agents cannot undo each other.
  await pool(todo.slice(0, MAX_FILES), agents, async ({ file, lines }, i, agent) => {
    const skip = flagged(current(), file, lines);
    const review = await exhaust({ ask, file, lines, skip, stats, signal, onEvent, known: { about: context(file), size }, rounds: rounds === 'all' ? MAX_ROUNDS : rounds, onStep: (step) => onStep({ ...step, file, agent, n: finished, total: stats.files }) });
    let data = clear(current(), file, lines);
    const found = review.found.map((claim) => reviewFinding(lines, claim));
    const before = data.codeResults[file]?.findings ?? [];
    // A file with a failed chunk is tried again next time.
    data = { ...data, codeResults: { ...data.codeResults, [file]: { findings: [...before, ...found.filter((f) => !before.some((o) => o.startLine === f.startLine))], hash: hashOf(lines), summary: 'The AI review has nothing that passed validation here. That does not mean the file is safe.', modelHash: review.failed ? '' : stamp(lines) } } };
    apply(data);
    finished++;
    onStep({ agent, done: true, n: finished, total: stats.files });
  });
  return stats;
}
