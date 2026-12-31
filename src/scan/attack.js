// The serious threats are checked against the code before you read them, and each is broken into the ways it
// could be carried out (after ThreatForest's attack trees and verifier). Nothing is removed: a threat the
// code does not support is marked, and the decision stays yours.
import { redact } from '../shared/redact.js';
import { pool } from '../shared/pool.js';
import { object, oneOf, text, shape } from './model-review.js';

export const CHECKS = ['supported', 'unsupported', 'unsure'];
const MAX_THREATS = 12;
const short = (s, n = 200) => String(s ?? '').replace(/\s+/g, ' ').trim().slice(0, n);
const RANK = ['critical', 'high'];

export async function checkThreats({ ask, investigate, current, apply, readLines, agents = 1, signal, onStep = () => {}, onEvent = () => {} }) {
  const todo = current().threats.filter((t) => t.id.startsWith('D-') && RANK.includes(t.severity) && !t.check)
    .sort((a, b) => RANK.indexOf(a.severity) - RANK.indexOf(b.severity)).slice(0, MAX_THREATS);
  const stats = { supported: 0, unsupported: 0, unsure: 0 };
  let finished = 0;
  await pool(todo, agents, async (threat, i, agent) => {
    signal?.throwIfAborted();
    onStep({ pass: 'threats', doing: `checking "${short(threat.title, 40)}" against the code`, file: threat.files[0] ?? '', agent, round: 0, n: finished, total: todo.length });
    try {
      const code = threat.files.slice(0, 3).flatMap((file) => {
        try { return [`--- ${file}\n${readLines(file).slice(0, 150).map((l, n) => `${n + 1}: ${redact(l)}`).join('\n')}`]; }
        catch { return []; }
      }).join('\n').slice(0, 9000);
      const question = shape(`A threat model says: ${threat.description}\n\n${code}\n\nFirst check it against the code, trying to show it is wrong: does the code already stop it, or is the part it needs missing? Answer "unsupported" only if the code shows that, "supported" if the code shows the way is open, and "unsure" otherwise, naming the line that decides it in "evidence". Then, unless it is unsupported, give up to 3 different ways an attacker could reach this goal, each as short steps in order, every step something they do or something the code fails to do.`,
        { evidence: '<the file and line that decide it>', verdict: CHECKS.join(' | '), paths: [{ steps: ['<step>'] }] });
      const schema = { maxTokens: 1500, ...object({ evidence: text, verdict: oneOf(CHECKS), paths: { type: 'array', maxItems: 3, items: object({ steps: { type: 'array', maxItems: 5, items: text } }) } }) };
      const answer = investigate ? await investigate(question, schema, { signal }) : await ask(question, schema);
      const verdict = CHECKS.includes(answer.verdict) ? answer.verdict : 'unsure';
      stats[verdict]++;
      const tree = verdict === 'unsupported' ? [] : (answer.paths ?? []).map((p) => (p.steps ?? []).map((s) => short(s, 160)).filter(Boolean)).filter((steps) => steps.length);
      // Read again, so a decision made while the model was thinking is kept.
      apply({ ...current(), threats: current().threats.map((t) => (t.id === threat.id ? { ...t, check: { verdict, evidence: short(answer.evidence, 300) }, tree } : t)) });
    } catch (err) {
      if (!(err instanceof SyntaxError)) throw err;
    } finally {
      onStep({ agent, done: true, n: ++finished, total: todo.length });
    }
  });
  if (todo.length) onEvent({ type: 'step', text: `Serious threats checked against the code: ${stats.supported} supported, ${stats.unsupported} not supported, ${stats.unsure} unsure.` });
  return stats;
}
