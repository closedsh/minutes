// The threat model. Threats are written from the data flow diagram, one process at a time, then for the
// project as a whole. The code review's findings are kept apart.
import { pool } from '../shared/pool.js';
import { hashOf } from '../shared/hash.js';
import { object, oneOf, text, shape } from './model-review.js';
import { STRIDE } from '../project/schema.js';
import { statement, problems, GOALS, PARTS } from './statement.js';
import { flowLine } from './dfd.js';
import { callsOf } from '../analysis/knowledge.js';

// From least to most: the place in the list is the rating, 1 to 4.
const LIKELIHOOD = ['rare', 'possible', 'likely', 'very likely'];
const SEVERITY = ['critical', 'high', 'medium', 'low'];
const short = (s, n = 200) => String(s ?? '').replace(/\s+/g, ' ').trim().slice(0, n);
const include = (list, item) => (!item || list.some((x) => x.id === item.id) ? list : [...list, item]);

// One agent per process of the diagram.
export async function designThreats({ ask, files, current, apply, knowledge, brief = '', actors, assets, agents = 1, signal, onStep = () => {}, onEvent = () => {} }) {
  const { hld, dfd, boundaries = [] } = current();
  if (!hld || !dfd) return 0;
  // Each process of the diagram, then the project as a whole (null).
  const todo = [...dfd.processes, null];
  const made = new Map();
  let finished = 0;
  let failed = 0;
  let refused = 0;
  await pool(todo, agents, async (process, i, agent) => {
    signal?.throwIfAborted();
    const file = process?.files[0] ?? '';
    onStep({ pass: 'threats', doing: process ? `writing threats for ${short(process.name, 40)}` : 'looking at the project as a whole', file, agent, n: finished, total: todo.length, round: 0 });
    try {
      const flows = process ? dfd.flows.filter((f) => f.from === process.name || f.to === process.name).slice(0, 25) : dfd.flows.filter((f) => f.crosses).slice(0, 30);
      const lld = (process?.files ?? []).flatMap((f) => (hld.lld?.[f] ? [[f, hld.lld[f]]] : [])).slice(0, 6);
      const design = [!process && brief, `Project: ${short(hld.overview, 600)}`, boundaries.length && `Trust boundaries: ${boundaries.join('; ')}`,
        `External entities: ${dfd.externals.join(', ')}`, dfd.stores.length && `Data stores: ${dfd.stores.join(', ')}`,
        process ? `The process "${process.name}" (${process.files.slice(0, 5).join(', ')})` : `Processes: ${dfd.processes.map((p) => p.name).join(', ')}`,
        flows.length && `Data flows:\n${flows.map(flowLine).join('\n')}`,
        ...(process ? process.files.slice(0, 4).map((f) => callsOf(knowledge, f)) : []),
        lld.length && `Functions:\n${lld.flatMap(([, d]) => d.functions.map((f) => `- ${f.name}: takes ${f.input}; checks ${f.checks}; does ${f.danger}`)).join('\n')}`,
        lld.some(([, d]) => d.missing.length) && `Missing controls: ${lld.flatMap(([, d]) => d.missing).join('; ')}`,
        `Threat actors: ${actors.map((a) => a.name).join(', ')}`, `Assets: ${assets.map((a) => a.name).join(', ')}`].filter(Boolean).join('\n').slice(0, 6000);
      const ids = flows.map((f) => f.id);
      const fields = { title: text, stride: oneOf(STRIDE), severity: oneOf(SEVERITY), likelihood: oneOf(LIKELIHOOD), actor: oneOf(actors.map((a) => a.name)), asset: oneOf(assets.map((a) => a.name)), prerequisites: text, action: text, impact: text, goal: oneOf(GOALS), fix: text, why: text, rating: text, ...(process && ids.length && { flow: oneOf(ids) }) };
      const example = { items: [Object.fromEntries(Object.entries(fields).map(([k, v]) => [k, v.enum ? v.enum.join(' | ') : `<${k}>`]))] };
      const what = process
        ? 'Using only this, apply STRIDE to the data flow diagram around this process and list its threats. A process can have all six kinds; a data flow can be tampered with, disclosed or denied; a data store can also be repudiated; an external entity can be spoofed or deny what it did. Look first at flows that cross a trust boundary. Name the flow each threat uses.'
        : 'Look at the diagram as a whole: authentication, authorization between users, secrets, configuration, dependencies, logging and how separate weaknesses combine. List the threats to it.';
      const answer = await ask(shape(`${design}\n\n${what} For each threat, severity is how bad the harm is, and likelihood is how easy it is for that actor to do it here. In "why", name the data flow, function or missing control in the design that makes the threat possible. In "rating", say why you chose that severity and likelihood. ${PARTS} Use an empty list if there is nothing more.`, example),
        { maxTokens: 2500, ...object({ items: { type: 'array', maxItems: 4, items: object(fields) } }) });
      for (let item of answer.items ?? []) {
        if (!short(item.title)) continue;
        // Parts that break the sentence are asked for once more, and dropped if they still do.
        const wrong = problems(item);
        if (wrong.length) {
          const fixed = await ask(shape(`A threat statement was written in parts that break its grammar: ${wrong.join('; ')}.\n${JSON.stringify({ prerequisites: item.prerequisites, action: item.action, impact: item.impact })}\nRewrite them with the same meaning. ${PARTS}`, { prerequisites: 'with ...', action: '<verb ...>', impact: '<result>' }),
            object({ prerequisites: text, action: text, impact: text }));
          item = { ...item, ...fixed };
          if (problems(item).length) { refused++; continue; }
        }
        const actor = actors.find((a) => a.name === item.actor) ?? actors[0];
        const asset = assets.find((a) => a.name === item.asset) ?? assets[0];
        const severity = SEVERITY.includes(item.severity) ? item.severity : 'medium';
        const stride = STRIDE.includes(item.stride) ? item.stride : 'Tampering';
        const rank = 4 - SEVERITY.indexOf(severity);
        const flow = flows.find((f) => f.id === item.flow);
        const id = `D-${hashOf([process?.name ?? 'project', stride, short(item.title, 80).toLowerCase()]).slice(0, 6)}`;
        made.set(id, {
          threat: { id, stride, severity, title: short(item.title, 80), description: statement({ ...item, source: actor?.name, asset: asset?.name, stride }), files: flow?.file ? [flow.file] : (process?.files ?? []).slice(0, 5),
            ...(flow && { flow: flowLine(flow) }), actors: actor ? [actor.id] : [], assets: asset ? [asset.id] : [], likelihood: LIKELIHOOD.indexOf(item.likelihood) + 1 || Math.max(1, rank - 1), impact: rank, preconditions: item.prerequisites ? [short(item.prerequisites)] : [], mitigation: short(item.fix, 300), why: short(item.why, 400), rating: short(item.rating, 300) },
          actor, asset,
        });
      }
    } catch (err) {
      if (!(err instanceof SyntaxError)) throw err;
      failed++;
    } finally {
      onStep({ agent, done: true, n: ++finished, total: todo.length });
    }
  });
  let data = current();
  // Threats from earlier scans go, unless an answer was unreadable or you have acted on one.
  if (!failed) {
    const acted = new Set(data.findings.filter((f) => f.decision || (f.fixStatus ?? 'todo') !== 'todo').map((f) => f.threatId));
    data = { ...data, threats: data.threats.filter((t) => !t.id.startsWith('D-') || made.has(t.id) || acted.has(t.id) || t.decision) };
  }
  for (const [id, { threat, actor, asset }] of made) {
    const { decision, fixStatus, ticket } = data.threats.find((t) => t.id === id) ?? {};
    data = { ...data, threats: [...data.threats.filter((t) => t.id !== id), { ...threat, ...(decision && { decision }), ...(fixStatus && { fixStatus }), ...(ticket && { ticket }) }], actors: include(data.actors, actor), assets: include(data.assets, asset), reviewed: { ...data.reviewed, [id]: 'Written from the data flow diagram.' } };
  }
  apply(data);
  onEvent({ type: 'step', text: `Threats from the data flow diagram: ${made.size}.${refused ? ` ${refused} dropped for not fitting the threat grammar.` : ''}` });
  return made.size;
}
