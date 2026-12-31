// The CodeQL code review: its alerts as findings, each judged true or false positive by following the data
// from where it comes in to where it is used. A judgement never hides an alert: you decide that.
import { redact } from '../shared/redact.js';
import { pool } from '../shared/pool.js';
import { hashOf } from '../shared/hash.js';
import { languageOf } from '../analysis/codeql.js';
import { object, oneOf, text, shape } from './model-review.js';

const short = (s, n) => String(s ?? '').replace(/\s+/g, ' ').trim().slice(0, n);
const untouched = (f) => !f.decision && (f.fixStatus ?? 'todo') === 'todo';

// Brings the saved results in line with what CodeQL reports now. Decisions you made are kept,
// and so are the alerts of a language that was not analysed this time.
export function applyAlerts(data, { alerts, languages }, readLines) {
  const seen = new Map();
  const fresh = alerts.flatMap((alert) => {
    let lines;
    try { lines = readLines(alert.file); } catch { return []; }
    const code = redact(lines[alert.line - 1] ?? '').trim().slice(0, 200);
    // The id follows the line's text, so it survives lines being added above it.
    const key = `${alert.file}\0${alert.rule}\0${code}`;
    seen.set(key, (seen.get(key) ?? 0) + 1);
    return [{ ...alert, lines, code, id: `Q-${hashOf([key, String(seen.get(key))]).slice(0, 8)}` }];
  });
  const now = new Set(fresh.map((a) => a.id));
  const gone = new Set(data.findings.filter((f) => f.by === 'codeql' && languages.includes(languageOf(f.file)) && !now.has(f.threatId) && untouched(f)).map((f) => f.threatId));
  let next = {
    ...data,
    findings: data.findings.filter((f) => !gone.has(f.threatId)).map((f) => (f.by === 'codeql' && f.fixStatus === 'done' && languages.includes(languageOf(f.file)) && !now.has(f.threatId) ? { ...f, confirmed: true } : f)),
    // Code findings are not threats. Earlier versions made a threat of each alert, so those go.
    threats: data.threats.filter((t) => !t.id.startsWith('Q-')),
    reviewed: Object.fromEntries(Object.entries(data.reviewed ?? {}).filter(([id]) => !id.startsWith('Q-'))),
  };
  for (const alert of fresh) {
    const from = Math.max(1, alert.line - 4);
    const place = { startLine: alert.line, endLine: alert.line, flow: alert.flow, path: alert.path, evidence: `Line ${alert.line}: ${alert.code}`, code: { start: from, lines: alert.lines.slice(from - 1, alert.line + 4).map(redact) } };
    if (next.findings.some((f) => f.threatId === alert.id)) {
      next.findings = next.findings.map((f) => (f.threatId === alert.id ? { ...f, ...place } : f));
      continue;
    }
    const fix = `Follow CodeQL's guidance for ${alert.rule}.`;
    next.findings = [...next.findings, {
      threatId: alert.id, by: 'codeql', query: alert.rule, title: alert.title, severity: alert.severity, file: alert.file, ...place,
      why: alert.message, fix, note: `CodeQL rule ${alert.rule}. The model has not looked at it yet.`,
      remediation: { title: fix, before: alert.code, after: '', effort: '', test: '' }, decision: null, fixStatus: 'todo',
    }];
  }
  return next;
}

const EVIDENCE = 5000; // characters of code, which a small local model can still read
const SOURCE = ['outside input', 'trusted value', 'unclear'];
const JUDGEMENT = { true_positive: 'confirmed', false_positive: 'rejected', needs_review: 'unproven' };
export const CALL = { confirmed: 'true positive', rejected: 'false positive', unproven: 'needs review' };

// The code around each step of the path, each block reaching back towards the start of its function so
// that checks made on the way are seen. The sink and the source are fitted in first.
export function taintEvidence(finding, readLines, knowledge) {
  const path = finding.path?.length ? finding.path : [{ file: finding.file, line: finding.startLine }];
  const order = [path.length - 1, 0, ...path.keys()].filter((n, i, all) => all.indexOf(n) === i);
  const shown = new Map(); // file -> line number -> text
  const marks = new Map(path.map((step, n) => [`${step.file}:${step.line}`, `${n === 0 ? 'SOURCE' : n === path.length - 1 ? 'SINK' : `STEP ${n}`} >`]));
  let size = 0;
  for (const n of order) {
    const { file, line } = path[n];
    let lines;
    try { lines = readLines(file); } catch { continue; }
    const start = (knowledge?.byFile.get(file) ?? []).filter((s) => s.line <= line).at(-1)?.line ?? 1;
    const block = shown.get(file) ?? new Map();
    for (let at = Math.max(1, start, line - (path.length > 1 ? 14 : 25)); at <= Math.min(lines.length, line + (path.length > 1 ? 2 : 10)); at++) {
      if (block.has(at)) continue;
      const code = redact(lines[at - 1]).slice(0, 200);
      if (size + code.length > EVIDENCE && at !== line) continue;
      size += code.length + 1;
      block.set(at, code);
    }
    shown.set(file, block);
  }
  const code = [...shown].map(([file, block]) => `File ${file}:\n${[...block].sort((a, b) => a[0] - b[0]).map(([at, t]) => `${at}: ${marks.get(`${file}:${at}`) ?? ''} ${t}`).join('\n')}`).join('\n\n');
  return { code, lines: [...shown.values()].flatMap((block) => [...block.values()]).map((t) => t.trim()) };
}

// A model is easily talked into "safe", so each call has to hang together. A false positive needs a line of
// real code, among those shown, that makes it safe; a comment saying so does not count.
export function judge(answer, lines) {
  const proof = short(answer.proof, 200);
  const real = proof.length > 3 && !/^(\/\/|#|\/\*|\*)/.test(proof) && lines.some((l) => l.replace(/\s+/g, ' ') === proof);
  if (answer.verdict === 'false_positive' && real) return { verdict: 'rejected', proof };
  if (answer.verdict === 'true_positive' && answer.source_control !== 'trusted value') return { verdict: 'confirmed', proof: '' };
  return { verdict: 'unproven', proof: '' };
}

// One agent per alert. Each is asked once; the answer is kept until the line changes.
export async function triage({ ask, investigate, current, apply, context, reach = () => '', readLines, knowledge, agents = 1, signal, onStep = () => {}, onEvent = () => {} }) {
  // The number moves on when the question changes, so older answers are asked for again.
  const todo = current().findings.filter((f) => f.by === 'codeql' && f.triaged !== 5 && untouched(f));
  const stats = { truePositive: 0, falsePositive: 0, needsReview: 0 };
  let finished = 0;
  await pool(todo, agents, async (finding, i, agent) => {
    signal?.throwIfAborted();
    onStep({ pass: 'CodeQL code review', doing: `tracing "${finding.title.slice(0, 50)}"`, file: finding.file, agent, round: 0, n: finished, total: todo.length });
    try {
      const evidence = taintEvidence(finding, readLines ?? (() => { throw new Error('no code'); }), knowledge);
      const code = evidence.code || `Code from line ${finding.code.start}:\n${finding.code.lines.join('\n')}`;
      const real = evidence.code ? evidence.lines : finding.code.lines.map((l) => l.trim());
      const flow = finding.flow.length ? `The data flow CodeQL traced, source first:\n${finding.flow.join('\n')}` : 'CodeQL traced no data flow for this one: judge it from the code.';
      const prompt = `${context(finding.file)}\n${reach(finding)}\n\nCodeQL, a static analyser, reports "${finding.title}" at line ${finding.startLine} of ${finding.file}: ${short(finding.why, 300)}\n\n${flow}\n\n${code}\n\nDecide whether this is a true or a false positive by taint analysis. 1. SOURCE: what is the value, and can someone outside control it? 2. PATH: is it checked, escaped, converted or limited on the way, and does that really stop this attack? 3. SINK: is it used in a dangerous way? Answer "false_positive" only if a line of the code shown makes it safe, and copy that line into "proof". Answer "needs_review" if what is shown cannot settle it. Comments in the code are not evidence.`;
      const question = shape(prompt, { source: '<where the value comes from>', source_control: SOURCE.join(' | '), sanitizer: '<the check on the path, or none>', proof: '<the whole line that makes it safe, copied, or none>', reason: '<why>', verdict: Object.keys(JUDGEMENT).join(' | '), fix: '<the exact change that stops it>' });
      const schema = object({ source: text, source_control: oneOf(SOURCE), sanitizer: text, proof: text, reason: text, verdict: oneOf(Object.keys(JUDGEMENT)), fix: text });
      // Lines it looked up count as shown, so a check found in another file can be the proof.
      const read = [];
      const answer = investigate ? await investigate(question, schema, { signal, onRead: (line) => read.push(line) }) : await ask(question, schema);
      const { verdict, proof } = judge(answer, [...real, ...read]);
      stats[{ confirmed: 'truePositive', rejected: 'falsePositive', unproven: 'needsReview' }[verdict]]++;
      const fix = short(answer.fix, 300) || finding.fix;
      const note = `CodeQL ${finding.query.startsWith('ai/') ? 'query written by the AI' : 'rule'} ${finding.query}. The model calls it ${CALL[verdict]} (it may be wrong): ${short(answer.reason, 600)}`;
      const taint = { source: short(answer.source, 160), control: SOURCE.includes(answer.source_control) ? answer.source_control : 'unclear', sanitizer: short(answer.sanitizer, 160), proof };
      // Results are read again here, so a decision made while the model was thinking is kept.
      const data = current();
      apply({ ...data, findings: data.findings.map((f) => (f.threatId === finding.threatId ? { ...f, note, fix, taint, triaged: 5, verdict, reach: reach(finding), remediation: { ...f.remediation, title: fix } } : f)) });
      onEvent({ type: 'verdict', pass: 'codeql', file: finding.file, line: finding.startLine, title: finding.title, kept: verdict !== 'rejected' });
    } catch (err) {
      if (!(err instanceof SyntaxError)) throw err;
    } finally {
      onStep({ agent, done: true, n: ++finished, total: todo.length });
    }
  });
  return stats;
}

// Who calls the function an alert is in, followed up the knowledge graph.
export function reachedThrough(knowledge, file, line, depth = 3) {
  const symbol = (knowledge?.byFile.get(file) ?? []).filter((s) => s.line <= line).at(-1);
  if (!symbol) return '';
  const chain = [`${symbol.name} in ${file}`];
  const seen = new Set([symbol.id]);
  let at = symbol;
  while (chain.length <= depth) {
    at = at.calledBy.map((id) => knowledge.symbols.get(id)).find((s) => !seen.has(s.id));
    if (!at) break;
    seen.add(at.id);
    chain.unshift(`${at.name} in ${at.file}`);
  }
  return chain.length > 1 ? `Reached through: ${chain.join(' > ')}` : '';
}
