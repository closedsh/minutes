// The secure code review: CodeQL's alerts as findings, and the model's view of each one. CodeQL decides what is
// reported; a small model only explains it, so its doubts are shown but never hide an alert.
import { redact } from '../shared/redact.js';
import { pool } from '../shared/pool.js';
import { hashOf } from '../shared/hash.js';
import { languageOf } from '../analysis/codeql.js';
import { object, text, shape } from './model-review.js';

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
    const place = { startLine: alert.line, endLine: alert.line, flow: alert.flow, evidence: `Line ${alert.line}: ${alert.code}`, code: { start: from, lines: alert.lines.slice(from - 1, alert.line + 4).map(redact) } };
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

// One agent per alert. Each is asked once; the answer is kept until the line changes.
export async function triage({ ask, current, apply, context, reach = () => '', agents = 1, signal, onStep = () => {}, onEvent = () => {} }) {
  // The number moves on when the question changes, so older answers are asked for again.
  const todo = current().findings.filter((f) => f.by === 'codeql' && f.triaged !== 4 && untouched(f));
  let finished = 0;
  await pool(todo, agents, async (finding, i, agent) => {
    signal?.throwIfAborted();
    onStep({ pass: 'code review', doing: `checking CodeQL "${finding.title.slice(0, 50)}"`, file: finding.file, agent, round: 0, n: finished, total: todo.length });
    try {
      const prompt = `${context(finding.file)}\n${reach(finding)}\n\nCodeQL, a static analyser, reports "${finding.title}" at line ${finding.startLine} of ${finding.file}: ${short(finding.why, 300)}\n\nCode from line ${finding.code.start}:\n${finding.code.lines.join('\n')}\n${finding.flow.length ? `\nThe data travels:\n${finding.flow.join('\n')}\n` : ''}\nCan this be exploited, and what exact change to the code stops it?`;
      const answer = await ask(shape(prompt, { reason: '<why it can or cannot be exploited>', exploitable: true, fix: '<the change>' }),
        object({ reason: text, exploitable: { type: 'boolean' }, fix: text }));
      const fix = short(answer.fix, 300) || finding.fix;
      const note = `CodeQL rule ${finding.query}. The model ${answer.exploitable === true ? 'agrees it can be exploited' : 'doubts it can be exploited (it may be wrong)'}: ${short(answer.reason, 300)}`;
      // Results are read again here, so a decision made while the model was thinking is kept.
      const data = current();
      apply({ ...data, findings: data.findings.map((f) => (f.threatId === finding.threatId ? { ...f, note, fix, triaged: 4, verdict: answer.exploitable === true ? 'confirmed' : 'unproven', reach: reach(finding), remediation: { ...f.remediation, title: fix } } : f)) });
      onEvent({ type: 'verdict', pass: 'codeql', file: finding.file, line: finding.startLine, title: finding.title, kept: true });
    } catch (err) {
      if (!(err instanceof SyntaxError)) throw err;
    } finally {
      onStep({ agent, done: true, n: ++finished, total: todo.length });
    }
  });
  return todo.length;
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
