// Every finding is validated after it is raised. The model's own findings are judged again with more of the
// code than they were raised from, and only then compared with CodeQL's, which it was not shown.
import { redact } from '../shared/redact.js';
import { pool } from '../shared/pool.js';
import { object, oneOf, text, shape } from './model-review.js';

export const VERDICTS = ['confirmed', 'unproven', 'rejected'];
const short = (s, n = 300) => String(s ?? '').replace(/\s+/g, ' ').trim().slice(0, n);
const NEAR = 2; // lines apart at which two reports are about the same thing
const waiting = (f) => (f.by === 'model' || f.by === 'hunt') && !f.verdict && !f.decision;

// With `investigate`, the model reads more of the project before it judges.
export async function validate({ ask, investigate, current, apply, readLines, context = () => '', reach = () => '', agents = 1, signal, onStep = () => {}, onEvent = () => {}, only = () => true }) {
  const todo = Object.entries(current().codeResults ?? {}).flatMap(([file, r]) => r.findings.filter((f) => waiting(f) && only(file, f)).map((finding) => ({ file, finding })));
  const stats = { confirmed: 0, unproven: 0, rejected: 0 };
  let finished = 0;
  await pool(todo, agents, async ({ file, finding }, i, agent) => {
    signal?.throwIfAborted();
    onStep({ pass: 'validation', doing: `validating "${finding.title.slice(0, 50)}"`, file, agent, round: 0, n: finished, total: todo.length });
    try {
      let lines;
      try { lines = readLines(file); } catch { return; }
      const from = Math.max(1, finding.startLine - 30);
      const code = lines.slice(from - 1, finding.startLine + 20).map((l, n) => `${from + n}: ${redact(l)}`).join('\n');
      const path = reach({ file, startLine: finding.startLine });
      const question = shape(`${context(file)}\n${path}\n\nCode of ${file}:\n${code}\n\nA reviewer claims line ${finding.startLine} has this bug: "${finding.title}". Their reason: ${short(finding.why)}\n\nTry to disprove it. Look for where the value comes from, and for checks, escaping or limits before it is used. Answer "confirmed" only if outside input reaches the line and nothing stops it, a needed sign-in or ownership check is missing, or a secret is exposed. Answer "rejected" if the code shows it cannot happen. Answer "unproven" if what is shown cannot settle it.`, { reason: '<what in the code decides it>', verdict: VERDICTS.join(' | ') });
      const schema = object({ reason: text, verdict: oneOf(VERDICTS) });
      const answer = investigate ? await investigate(question, schema, { signal }) : await ask(question, schema);
      const verdict = VERDICTS.includes(answer.verdict) ? answer.verdict : 'unproven';
      stats[verdict]++;
      // Results are read again here, so a decision made while the model was thinking is kept.
      const data = current();
      const result = data.codeResults[file];
      const findings = result.findings.flatMap((f) => {
        if (f.startLine !== finding.startLine || !waiting(f)) return [f];
        return verdict === 'rejected' ? [] : [{ ...f, verdict, note: short(answer.reason, 500), reach: path }];
      });
      apply({ ...data, codeResults: { ...data.codeResults, [file]: { ...result, findings } } });
      onEvent({ type: 'verdict', pass: 'review', file, line: finding.startLine, title: finding.title, kept: verdict !== 'rejected' });
      // A rejected claim is not kept, so this is the only place its reason can be read.
      if (verdict === 'rejected') onEvent({ type: 'step', text: `Rejected "${finding.title}" at ${file}:${finding.startLine}: ${short(answer.reason) || 'no reason given'}` });
    } catch (err) {
      if (!(err instanceof SyntaxError)) throw err;
    } finally {
      onStep({ agent, done: true, n: ++finished, total: todo.length });
    }
  });
  return stats;
}

// Marks what the model and CodeQL each found on their own. Agreement is the strongest check there is here.
export function corroborate(data) {
  const near = (a, b) => a.file === b.file && Math.abs(a.startLine - b.startLine) <= NEAR;
  const codeql = data.findings.filter((f) => f.by === 'codeql');
  const model = Object.entries(data.codeResults ?? {}).flatMap(([file, r]) => r.findings.filter((f) => f.by === 'model').map((f) => ({ ...f, file })));
  return {
    ...data,
    findings: data.findings.map((f) => (f.by === 'codeql' ? { ...f, also: model.some((m) => near(m, f)) ? 'the AI review' : '' } : f)),
    codeResults: Object.fromEntries(Object.entries(data.codeResults ?? {}).map(([file, r]) => [file, { ...r,
      findings: r.findings.map((f) => (f.by !== 'model' ? f : codeql.some((c) => c.verdict !== 'rejected' && near(c, { ...f, file })) ? { ...f, also: 'CodeQL', verdict: 'confirmed', ...(f.verdict !== 'confirmed' && { note: `${f.note ? `${f.note} ` : ''}Confirmed because CodeQL found the same place on its own.` }) } : { ...f, also: '' })) }])),
  };
}
