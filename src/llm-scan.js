// The threat model, driven by the model. A small model invents things, so the harness keeps it
// on a short lead: small chunks, forced JSON, only lines that exist, and a second opinion.
// Each chunk is asked once by default. With more rounds it is asked again, without the lines already raised.
import { redact } from './redact.js';
import { pool } from './pool.js';
import { hashOf } from './code-review.js';
import { STRIDE } from './schema.js';
import { statement, GOALS, PARTS } from './statement.js';

const SOURCE = /\.([mc]?[jt]s|[jt]sx|py)$/i;
const CHUNK = 50;
const MAX_FILES = 30;
// Used only if the model names no actors or assets of its own.
export const ACTORS = [{ id: 'A1', name: 'Outside attacker', goal: 'Abuse the input the app accepts', access: 'The public interface', skill: 'Medium' }];
export const ASSETS = [{ id: 'D1', name: 'Application data', sensitivity: 'Private', location: 'database and files' }];
const MAX_ROUNDS = 25; // per chunk; lines run out first, this is only a backstop
const SEVERITY = ['critical', 'high', 'medium', 'low'];
export const object = (properties) => ({ type: 'object', properties, required: Object.keys(properties) });
export const text = { type: 'string' };
export const oneOf = (values) => ({ type: 'string', enum: values });
// The model is not shown the schema, so the prompt spells out the shape. Without it, it answers with empty lists.
export const shape = (prompt, example) => `${prompt}\nAnswer in JSON as ${JSON.stringify(example)}.`;

// How a line is shown to the model, and how one it has raised is recognised.
const shown = (line) => redact(line).slice(0, 200);
const lineAt = (lines, n) => shown(lines[n - 1] ?? '').trim();

const PASSES = {
  threat: {
    question: (file, code) => `You are threat modelling the file ${file} with STRIDE. Use the facts above: follow outside input from the entry points, through the calls, to the lines that act on it, and across the trust boundaries.\n\n${code}\n\nWhich lines could one of the threat actors abuse? For each, ${PARTS}`,
    fields: (actors, assets) => ({ title: text, prerequisites: text, action: text, impact: text, goal: oneOf(GOALS), fix: text, stride: oneOf(STRIDE), severity: oneOf(SEVERITY), actor: oneOf(actors.map((a) => a.name)), asset: oneOf(assets.map((a) => a.name)) }),
  },
  review: {
    question: (file, code) => `You are doing a secure code review of the file ${file}. Check for injection into SQL, commands or code, path traversal, cross-site scripting, server side request forgery, unsafe deserialization, missing authorization, hard-coded secrets and weak cryptography. Use the facts above: a function that other files call gets their input, and a check the design says is missing matters.\n\n${code}\n\nWhich lines have a security bug? A line is a bug only if outside input can reach it or it exposes a secret. In "why" name where the data comes from and what it reaches. In "fix" give the exact change.`,
    fields: () => ({ title: text, why: text, fix: text, severity: oneOf(SEVERITY) }),
  },
};

// One round: what the model raises among the lines not raised yet. `ask(prompt, schema)` returns
// parsed JSON. It is passed in, so the harness can be tested without a model.
async function round(ask, pass, file, lines, from, tried, { about, actors, assets }) {
  const chunk = lines.slice(from, from + CHUNK).map(shown);
  const open = [...new Set(chunk.map((l) => l.trim()).filter((l) => l.length > 8 && !tried.has(l) && !/^(\/\/|#|\*|import |from |def |class |function |export function )/.test(l)))];
  if (!open.length) return [];
  const { question } = PASSES[pass];
  const fields = PASSES[pass].fields(actors, assets);
  const example = { items: [{ line: '<the whole line, copied>', ...Object.fromEntries(Object.entries(fields).map(([k, v]) => [k, v.enum ? v.enum.join(' | ') : `<${k}>`])) }] };
  const answer = await ask(`${shape(about ? `${about}\n\n${question(file, chunk.join('\n'))}` : question(file, chunk.join('\n')), example)} Use an empty list only if no line qualifies.`, object({ items: { type: 'array', maxItems: 3, items: object({ line: oneOf(open), ...fields }) } }));
  return (answer.items ?? []).flatMap((item) => {
    const at = chunk.findIndex((l) => l.trim() === item.line);
    if (at < 0 || tried.has(item.line) || !item.title?.trim()) return [];
    tried.add(item.line);
    // A proxied model may not keep to the allowed values, and the saved files only accept these.
    const severity = SEVERITY.includes(item.severity) ? item.severity : 'medium';
    return [{ ...item, severity, ...('stride' in item && { stride: STRIDE.includes(item.stride) ? item.stride : 'Tampering' }), at: from + at + 1 }];
  });
}

// Loops one pass over a whole file until it stops turning up anything new.
async function exhaust({ ask, pass, file, lines, skip, stats, signal, onStep, onEvent, known, rounds }) {
  const found = [];
  const tried = new Set(skip);
  let failed = false;
  for (let from = 0; from < lines.length; from += CHUNK) {
    try {
      for (let n = 1; n <= rounds; n++) {
        signal?.throwIfAborted();
        onStep({ pass, round: n, doing: 'looking for more' });
        const claims = await round(ask, pass, file, lines, from, tried, known);
        if (!claims.length) break;
        stats.rounds++;
        onEvent({ type: 'raised', pass, round: n, file, count: claims.length });
        for (const claim of claims) {
          stats[pass].proposed++;
          onStep({ pass, round: n, doing: `checking "${claim.title.trim().slice(0, 60)}"` });
          const reason = await confirmed(ask, lines, claim, known.about);
          if (reason !== null) found.push({ claim, reason });
          onEvent({ type: 'verdict', pass, file, line: claim.at, title: claim.title.trim().slice(0, 80), kept: reason !== null });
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

async function confirmed(ask, lines, claim, about) {
  const around = lines.slice(Math.max(0, claim.at - 6), claim.at + 5).map(redact).join('\n');
  const answer = await ask(`${about ? `${about}\n\n` : ''}Code:\n${around}\n\nSomeone claims this line allows "${claim.title}":\n${claim.line}\n\nIs the claim true? It is true only if the line itself is unsafe: a value an outsider could control reaches it and does harm, or it exposes something secret.\nAnswer in JSON as {"reason": "<one sentence>", "true_claim": true or false}.`, object({ reason: text, true_claim: { type: 'boolean' } }));
  return answer.true_claim === true ? String(answer.reason ?? '') : null;
}

const idOf = (file, line) => `M-${hashOf([file, line]).slice(0, 6)}`;

function add(data, file, lines, claim, reason, { actors, assets }) {
  const id = idOf(file, claim.line);
  if (data.findings.some((f) => f.threatId === id)) return data;
  const actor = actors.find((a) => a.name === claim.actor) ?? actors[0];
  const asset = assets.find((a) => a.name === claim.asset) ?? assets[0];
  const title = claim.title.trim().slice(0, 80);
  const rank = 4 - SEVERITY.indexOf(claim.severity);
  const description = statement({ ...claim, impact: claim.impact || title.toLowerCase(), source: actor.name, asset: asset.name });
  const threat = { id, stride: claim.stride, severity: claim.severity, title, description, files: [file], actors: [actor.id], assets: [asset.id], likelihood: Math.max(1, rank - 1), impact: rank, preconditions: claim.prerequisites ? [claim.prerequisites] : [] };
  const from = Math.max(1, claim.at - 4);
  const finding = {
    threatId: id, by: 'model', title, severity: claim.severity, file, startLine: claim.at, endLine: claim.at,
    why: description, flow: [], evidence: `Line ${claim.at}: ${claim.line}`, fix: claim.fix, note: reason,
    remediation: { title: claim.fix, before: claim.line, after: '', effort: '', test: '' },
    code: { start: from, lines: lines.slice(from - 1, claim.at + 4).map(redact) },
    decision: null, fixStatus: 'todo',
  };
  const include = (list, item) => (list.some((x) => x.id === item.id) ? list : [...list, item]);
  return {
    ...data,
    threats: include(data.threats, threat), findings: [...data.findings, finding],
    actors: include(data.actors, actor), assets: include(data.assets, asset),
    reviewed: { ...data.reviewed, [id]: 'Proposed by the model and passed its own second check.' },
  };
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

const reviewFinding = (lines, claim, reason) => ({
  by: 'model', title: claim.title.trim().slice(0, 80), severity: claim.severity, startLine: claim.at, endLine: claim.at,
  why: claim.why, flow: [], evidence: `Line ${claim.at}: ${claim.line}`, fix: claim.fix, note: reason,
  remediation: { title: claim.fix, before: claim.line, after: '', effort: '', test: '' }, decision: null, fixStatus: 'todo',
});

// Lines in a file that already have a finding, so the code review looks elsewhere.
const flagged = (data, file, lines) => [...data.findings.filter((f) => f.file === file), ...(data.codeResults[file]?.findings ?? [])].map((f) => lineAt(lines, f.startLine));

// Works through the files, reporting after each one. `current` and `apply` let you keep
// deciding on findings while it runs. Unchanged files are skipped unless `force` is set.
export async function llmScan({ ask, files, readLines, current, apply, onStep = () => {}, onEvent = () => {}, force = false, signal, model = '', context = () => '', actors = ACTORS, assets = ASSETS, agents = 1, rounds = 1, passes = ['threat', 'review'] }) {
  // A different model reads every file again.
  const stamp = (lines) => `${model}:${hashOf(lines)}`;
  const todo = files.filter((f) => SOURCE.test(f)).flatMap((file) => {
    let lines;
    try { lines = readLines(file); } catch { return []; }
    const done = current().codeResults[file]?.modelHash === stamp(lines);
    return force || !done ? [{ file, lines }] : [];
  });
  const stats = { files: Math.min(todo.length, MAX_FILES), left: Math.max(0, todo.length - MAX_FILES), rounds: 0, failed: 0, threat: { proposed: 0, kept: 0 }, review: { proposed: 0, kept: 0 } };
  let finished = 0;
  // One agent per file. Results are written without waiting in between, so agents cannot undo each other.
  await pool(todo.slice(0, MAX_FILES), agents, async ({ file, lines }, i, agent) => {
    const known = { about: context(file), actors, assets };
    const run = (pass, skip) => exhaust({ ask, pass, file, lines, skip, stats, signal, onEvent, known, rounds: rounds === 'all' ? MAX_ROUNDS : rounds, onStep: (step) => onStep({ ...step, file, agent, n: finished, total: stats.files }) });

    // Lines CodeQL already reported are not raised a second time.
    const reported = current().findings.filter((f) => f.by === 'codeql' && f.file === file).map((f) => lineAt(lines, f.startLine));
    // The pipeline writes threats from the design instead, and asks only for the review here.
    const threats = passes.includes('threat') ? await run('threat', reported) : { found: [], failed: false };
    let data = clear(current(), file, lines);
    for (const { claim, reason } of threats.found) {
      const before = data.findings.length;
      data = add(data, file, lines, claim, reason, known);
      stats.threat.kept += data.findings.length - before;
    }
    const result = { summary: '', findings: [], ...data.codeResults[file], hash: hashOf(lines) };
    data = { ...data, codeResults: { ...data.codeResults, [file]: result } };
    apply(data);

    const review = await run('review', flagged(data, file, lines));
    data = current();
    const found = review.found.map(({ claim, reason }) => reviewFinding(lines, claim, reason));
    stats.review.kept += found.length;
    const now = data.codeResults[file];
    // A file with a failed chunk is tried again next time.
    apply({ ...data, codeResults: { ...data.codeResults, [file]: { ...now, findings: [...now.findings, ...found], summary: 'The model raised nothing more that it could confirm. That does not mean the file is safe.', modelHash: threats.failed || review.failed ? '' : stamp(lines) } } });
    finished++;
    onStep({ agent, done: true, n: finished, total: stats.files });
  });
  return stats;
}
