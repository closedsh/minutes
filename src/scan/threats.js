// Threats that no CodeQL alert shows, such as a missing login or rate limit. They are written from the
// design and the knowledge graph: what comes in, who calls whom, and what leaves.
import { pool } from '../shared/pool.js';
import { hashOf } from '../shared/hash.js';
import { object, oneOf, text, shape } from './model-review.js';
import { STRIDE } from '../project/schema.js';
import { statement, GOALS, PARTS } from './statement.js';
import { callsOf } from '../analysis/knowledge.js';

const SEVERITY = ['critical', 'high', 'medium', 'low'];
const short = (s, n = 200) => String(s ?? '').replace(/\s+/g, ' ').trim().slice(0, n);
const include = (list, item) => (!item || list.some((x) => x.id === item.id) ? list : [...list, item]);

// One agent per file that takes input.
export async function designThreats({ ask, files, current, apply, knowledge, brief = '', actors, assets, agents = 1, signal, onStep = () => {}, onEvent = () => {} }) {
  const { hld, entries = [], exits = [], boundaries = [], findings = [] } = current();
  if (!hld) return 0;
  // Each file that takes input, then the project as a whole (null).
  const todo = [...files.filter((f) => entries.some((e) => e.file === f) || hld.lld?.[f]), null];
  const made = new Map();
  let finished = 0;
  let failed = 0;
  await pool(todo, agents, async (file, i, agent) => {
    signal?.throwIfAborted();
    onStep({ pass: 'threats', doing: file ? 'writing threats from the graphs' : 'looking at the project as a whole', file: file ?? '', agent, n: finished, total: todo.length, round: 0 });
    try {
      const lld = hld.lld?.[file];
      const at = (items) => items.filter((x) => x.file === file).map((x) => `${x.name} (line ${x.line}: ${x.data})`).join(', ');
      const known = findings.filter((f) => f.file === file && f.by === 'codeql').map((f) => `${f.title} at line ${f.startLine}`);
      const reviewed = [...findings, ...Object.entries(current().codeResults ?? {}).flatMap(([name, r]) => r.findings.map((f) => ({ ...f, file: name })))];
      const design = file === null ? [brief, `Project: ${short(hld.overview, 700)}`, boundaries.length && `Trust boundaries: ${boundaries.join('; ')}`,
        entries.length && `Ways in: ${entries.slice(0, 20).map((e) => `${e.name} (${e.file})`).join(', ')}`, exits.length && `Data leaves at: ${exits.slice(0, 20).map((e) => `${e.name} (${e.file})`).join(', ')}`,
        reviewed.length && `Already found: ${reviewed.slice(0, 25).map((f) => `${f.title} (${f.file})`).join('; ')}`,
        `Threat actors: ${actors.map((a) => a.name).join(', ')}`, `Assets: ${assets.map((a) => a.name).join(', ')}`].filter(Boolean).join('\n').slice(0, 6000) : [`Project: ${short(hld.overview, 500)}`, boundaries.length && `Trust boundaries: ${boundaries.join('; ')}`, hld.summaries?.[file] && `File ${file}: ${hld.summaries[file]}`,
        at(entries) && `Ways in: ${at(entries)}`, at(exits) && `Data leaves at: ${at(exits)}`, callsOf(knowledge, file),
        lld?.functions.length && `Functions:\n${lld.functions.map((f) => `- ${f.name}: takes ${f.input}; checks ${f.checks}; does ${f.danger}`).join('\n')}`,
        lld?.flows.length && `Data flows: ${lld.flows.join(' | ')}`, lld?.missing.length && `Missing controls: ${lld.missing.join('; ')}`,
        `Threat actors: ${actors.map((a) => a.name).join(', ')}`, `Assets: ${assets.map((a) => a.name).join(', ')}`].filter(Boolean).join('\n').slice(0, 5000);
      const fields = { title: text, stride: oneOf(STRIDE), severity: oneOf(SEVERITY), actor: oneOf(actors.map((a) => a.name)), asset: oneOf(assets.map((a) => a.name)), prerequisites: text, action: text, impact: text, goal: oneOf(GOALS), fix: text };
      const example = { items: [Object.fromEntries(Object.entries(fields).map(([k, v]) => [k, v.enum ? v.enum.join(' | ') : `<${k}>`]))] };
      const answer = await ask(shape(`${design}\n\n${file === null ? 'Look at the project as a whole: authentication, authorization between users, secrets, configuration, dependencies, logging and how separate weaknesses combine. List the threats not already covered above' : 'Using only this, list the threats against ' + file}${known.length ? ` that are not already covered by these CodeQL results: ${known.join('; ')}` : ''}. Think of each STRIDE kind. For each, ${PARTS} Use an empty list if there is nothing more.`, example),
        object({ items: { type: 'array', maxItems: 3, items: object(fields) } }));
      for (const item of answer.items ?? []) {
        if (!short(item.title)) continue;
        const actor = actors.find((a) => a.name === item.actor) ?? actors[0];
        const asset = assets.find((a) => a.name === item.asset) ?? assets[0];
        const severity = SEVERITY.includes(item.severity) ? item.severity : 'medium';
        const stride = STRIDE.includes(item.stride) ? item.stride : 'Tampering';
        const rank = 4 - SEVERITY.indexOf(severity);
        const id = `D-${hashOf([file ?? 'project', stride, short(item.title, 80).toLowerCase()]).slice(0, 6)}`;
        made.set(id, {
          threat: { id, stride, severity, title: short(item.title, 80), description: statement({ ...item, source: actor?.name, asset: asset?.name, stride }), files: file ? [file] : [],
            actors: actor ? [actor.id] : [], assets: asset ? [asset.id] : [], likelihood: Math.max(1, rank - 1), impact: rank, preconditions: item.prerequisites ? [short(item.prerequisites)] : [], mitigation: short(item.fix, 300) },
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
    data = { ...data, threats: data.threats.filter((t) => !t.id.startsWith('D-') || made.has(t.id) || acted.has(t.id)) };
  }
  for (const [id, { threat, actor, asset }] of made) {
    data = { ...data, threats: [...data.threats.filter((t) => t.id !== id), threat], actors: include(data.actors, actor), assets: include(data.assets, asset), reviewed: { ...data.reviewed, [id]: 'Written from the design and the knowledge graph.' } };
  }
  apply(data);
  onEvent({ type: 'step', text: `Threats from the graphs and design: ${made.size}.` });
  return made.size;
}
