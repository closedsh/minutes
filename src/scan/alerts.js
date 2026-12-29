// The secure code review: CodeQL's alerts as findings and threats, and the model's view of each one. CodeQL decides what is
// reported; a small model only explains it, so its doubts are shown but never hide an alert.
import { redact } from '../shared/redact.js';
import { pool } from '../shared/pool.js';
import { hashOf } from '../shared/hash.js';
import { languageOf } from '../analysis/codeql.js';
import { object, oneOf, text, shape } from './model-review.js';
import { statement, GOALS, PARTS } from './statement.js';

const short = (s, n) => String(s ?? '').replace(/\s+/g, ' ').trim().slice(0, n);
const STRIDE_BY_CWE = [
  [[78, 94, 95, 502, 269, 862, 863], 'Elevation of privilege'],
  [[200, 209, 312, 319, 327, 328, 359, 532, 798, 916], 'Information disclosure'],
  [[400, 730, 770, 1333], 'Denial of service'],
  [[287, 290, 295, 346, 352, 601], 'Spoofing'],
  [[117, 778], 'Repudiation'],
];
export const strideOf = (cwes) => STRIDE_BY_CWE.find(([list]) => cwes.some((c) => list.includes(c)))?.[1] ?? 'Tampering';

const untouched = (f) => !f.decision && (f.fixStatus ?? 'todo') === 'todo';

// Brings the saved results in line with what CodeQL reports now. Decisions you made are kept,
// and so are the alerts of a language that was not analysed this time.
export function applyAlerts(data, { alerts, languages }, readLines, actors, assets) {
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
    threats: data.threats.filter((t) => !gone.has(t.id)),
    reviewed: { ...data.reviewed },
  };
  const include = (list, item) => (!item || list.some((x) => x.id === item.id) ? list : [...list, item]);
  for (const alert of fresh) {
    const from = Math.max(1, alert.line - 4);
    const place = { startLine: alert.line, endLine: alert.line, flow: alert.flow, evidence: `Line ${alert.line}: ${alert.code}`, code: { start: from, lines: alert.lines.slice(from - 1, alert.line + 4).map(redact) } };
    const known = next.findings.some((f) => f.threatId === alert.id);
    if (known && next.threats.some((t) => t.id === alert.id)) {
      next.findings = next.findings.map((f) => (f.threatId === alert.id ? { ...f, ...place } : f));
      continue;
    }
    const fix = `Follow CodeQL's guidance for ${alert.rule}.`;
    const rank = { critical: 4, high: 3, medium: 2, low: 1 }[alert.severity];
    const stride = strideOf(alert.cwes);
    // Until the model has looked, the statement says only what CodeQL knows.
    const description = statement({ source: actors[0]?.name, prerequisites: 'who can supply input to the application', action: `reach the code at ${alert.file} line ${alert.line}`, impact: alert.title.toLowerCase(), stride, asset: assets[0]?.name });
    // A finding whose threat is missing is looked at again, so the threat gets the model's wording.
    if (known) next.findings = next.findings.map((f) => (f.threatId === alert.id ? { ...f, ...place, triaged: 0 } : f));
    else next.findings = [...next.findings, {
      threatId: alert.id, by: 'codeql', query: alert.rule, title: alert.title, severity: alert.severity, file: alert.file, ...place,
      why: alert.message, fix, note: `CodeQL rule ${alert.rule}. The model has not looked at it yet.`,
      remediation: { title: fix, before: alert.code, after: '', effort: '', test: '' }, decision: null, fixStatus: 'todo',
    }];
    next.threats = [...next.threats, { id: alert.id, stride, severity: alert.severity, title: alert.title, description, files: [alert.file], actors: actors[0] ? [actors[0].id] : [], assets: assets[0] ? [assets[0].id] : [], likelihood: Math.max(1, rank - 1), impact: rank, preconditions: [] }];
    next.actors = include(next.actors, actors[0]);
    next.assets = include(next.assets, assets[0]);
    next.reviewed[alert.id] = 'Reported by CodeQL.';
  }
  return next;
}

// One agent per alert. Each is asked once; the answer is kept until the line changes.
export async function triage({ ask, current, apply, actors, assets, context, reach = () => '', agents = 1, signal, onStep = () => {}, onEvent = () => {} }) {
  // The number moves on when the question changes, so older answers are asked for again.
  const todo = current().findings.filter((f) => f.by === 'codeql' && f.triaged !== 4 && untouched(f));
  let finished = 0;
  await pool(todo, agents, async (finding, i, agent) => {
    signal?.throwIfAborted();
    onStep({ pass: 'code review', doing: `checking CodeQL "${finding.title.slice(0, 50)}"`, file: finding.file, agent, round: 0, n: finished, total: todo.length });
    try {
      const prompt = `${context(finding.file)}\n${reach(finding)}\n\nCodeQL, a static analyser, reports "${finding.title}" at line ${finding.startLine} of ${finding.file}: ${short(finding.why, 300)}\n\nCode from line ${finding.code.start}:\n${finding.code.lines.join('\n')}\n${finding.flow.length ? `\nThe data travels:\n${finding.flow.join('\n')}\n` : ''}\nThreat model this alert. Which threat actor would use it, and what exact change to the code stops it? Also ${PARTS}`;
      const answer = await ask(shape(prompt, { reason: '<why it can or cannot be exploited>', exploitable: true, prerequisites: 'with <what they need>', action: '<verb ...>', impact: '<what it leads to>', goal: GOALS.join(' | '), fix: '<the change>', actor: actors.map((a) => a.name).join(' | '), asset: assets.map((a) => a.name).join(' | ') }),
        object({ reason: text, exploitable: { type: 'boolean' }, prerequisites: text, action: text, impact: text, goal: oneOf(GOALS), fix: text, actor: oneOf(actors.map((a) => a.name)), asset: oneOf(assets.map((a) => a.name)) }));
      const actor = actors.find((a) => a.name === answer.actor) ?? actors[0];
      const asset = assets.find((a) => a.name === answer.asset) ?? assets[0];
      const fix = short(answer.fix, 300) || finding.fix;
      const note = `CodeQL rule ${finding.query}. The model ${answer.exploitable === true ? 'agrees it can be exploited' : 'doubts it can be exploited (it may be wrong)'}: ${short(answer.reason, 300)}`;
      // Results are read again here, so a decision made while the model was thinking is kept.
      const data = current();
      const threat = data.threats.find((t) => t.id === finding.threatId);
      const description = answer.action && answer.impact ? statement({ ...answer, source: actor.name, asset: asset.name, stride: threat?.stride }) : threat?.description;
      const include = (list, item) => (list.some((x) => x.id === item.id) ? list : [...list, item]);
      apply({
        ...data,
        findings: data.findings.map((f) => (f.threatId === finding.threatId ? { ...f, note, fix, triaged: 4, reach: reach(finding), remediation: { ...f.remediation, title: fix } } : f)),
        threats: data.threats.map((t) => (t.id === finding.threatId ? { ...t, description, actors: [actor.id], assets: [asset.id] } : t)),
        actors: include(data.actors, actor), assets: include(data.assets, asset),
      });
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
