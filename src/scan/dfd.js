// The data flow diagram the threats are written from. The shape comes from facts already found: the design's
// components, the entry and exit points, and who calls whom. The model only names what is outside the
// processes, and says which of those each way in and out connects to.
import { object, oneOf, text, shape } from './model-review.js';
import { pool } from '../shared/pool.js';
import { counted } from '../shared/words.js';

const short = (s, n = 60) => String(s ?? '').replace(/\s+/g, ' ').trim().slice(0, n);
const BATCH = 15;
const MAX_CALLS = 40;

async function request(ask, prompt, schema, example) {
  for (let attempt = 1; ; attempt++) {
    try { return await ask(shape(prompt, example), schema); }
    catch (err) { if (!(err instanceof SyntaxError)) throw err; if (attempt === 2) return {}; }
  }
}

// One process per component of the design; a file in none of them is a process of its own.
function processesOf(hld, files) {
  const left = new Set(files);
  const out = [];
  for (const c of hld.components ?? []) {
    const mine = (c.files ?? []).filter((f) => left.delete(f));
    if (mine.length) out.push({ name: short(c.name) || mine[0], files: mine });
  }
  for (const file of left) out.push({ name: file, files: [file] });
  return out.map((p, i) => ({ id: `P${i + 1}`, ...p }));
}

export async function buildDfd({ ask, current, apply, knowledge, signal, agents = 1, onEvent = () => {}, onStep = () => {} }) {
  const { hld, entries = [], exits = [] } = current();
  if (!hld) return null;
  const processes = processesOf(hld, [...new Set([...entries, ...exits].map((p) => p.file).concat(Object.keys(hld.lld ?? {})))]);
  const processOf = new Map(processes.flatMap((p) => p.files.map((f) => [f, p.name])));
  const points = [...entries.map((p) => ({ ...p, kind: 'in' })), ...exits.map((p) => ({ ...p, kind: 'out' }))];
  const total = 1 + Math.ceil(points.length / BATCH);
  const step = (n) => { signal?.throwIfAborted(); onStep({ doing: 'drawing the data flow diagram', file: '', n, total, round: 0 }); };

  step(0);
  const named = await request(ask, `Overview: ${short(hld.overview, 600)}\nInput arrives by: ${(hld.entryPoints ?? []).join('; ')}\nData is kept in: ${(hld.dataStores ?? []).join('; ')}\nExternal services: ${(hld.external ?? []).join('; ')}\nThe processes are: ${processes.map((p) => p.name).join(', ')}\n\nFor a data flow diagram, name the external entities (people and systems outside this project that send it data or receive data from it) and the data stores (databases, files, queues, environment) it uses. Do not repeat a process.`,
    object({ external_entities: { type: 'array', maxItems: 6, items: text }, data_stores: { type: 'array', maxItems: 8, items: text } }),
    { external_entities: ['<who or what is outside>'], data_stores: ['<where data is kept>'] });
  const names = (list, fallback) => { const out = [...new Set((list ?? []).map((v) => short(v)).filter((v) => v && !processes.some((p) => p.name === v)))]; return out.length ? out : fallback; };
  const externals = names(named.external_entities, ['User']);
  const stores = names(named.data_stores, []).filter((s) => !externals.includes(s));

  const ends = new Map();
  const batches = Array.from({ length: Math.ceil(points.length / BATCH) }, (_, i) => points.slice(i * BATCH, (i + 1) * BATCH));
  let finished = 0;
  await pool(batches, agents, async (batch, i, agent) => {
    signal?.throwIfAborted();
    onStep({ agent, doing: 'connecting ways in and out', file: batch[0].file, n: 1 + finished, total, round: 0 });
    const answer = await request(ask, `External entities: ${externals.join(', ')}\nData stores: ${stores.join(', ') || 'none'}\n\nFor each line below, say which one of those it receives data from (for "in") or sends data to (for "out").\n${batch.map((p) => `${p.id} (${p.kind}, ${p.file}): ${p.name}, ${p.data}: ${short(p.code, 120)}`).join('\n')}`,
      object({ items: { type: 'array', maxItems: BATCH, items: object({ id: oneOf(batch.map((p) => p.id)), element: oneOf([...externals, ...stores]) }) } }),
      { items: [{ id: '<id>', element: '<name from the lists>' }] });
    for (const item of answer.items ?? []) if (externals.includes(item.element) || stores.includes(item.element)) ends.set(item.id, item.element);
      onStep({ agent, done: true, n: 1 + ++finished, total });
  });

  const flows = points.map((p) => {
    const other = ends.get(p.id) ?? externals[0];
    const process = processOf.get(p.file);
    return { from: p.kind === 'in' ? other : process, to: p.kind === 'in' ? process : other, data: short(p.data || p.name, 80), file: p.file, line: p.line, crosses: externals.includes(other) };
  });
  // Calls that pass from one process to another, from the knowledge graph.
  const seen = new Set();
  for (const symbol of knowledge?.symbols.values() ?? []) {
    for (const id of symbol.calls) {
      const other = knowledge.symbols.get(id);
      const [from, to] = [processOf.get(symbol.file), processOf.get(other.file)];
      if (!from || !to || from === to || seen.has(`${from}\0${to}`) || seen.size >= MAX_CALLS) continue;
      seen.add(`${from}\0${to}`);
      flows.push({ from, to, data: `call to ${other.name}`, file: other.file, line: other.line, crosses: false });
    }
  }
  const dfd = { externals, stores, processes, flows: flows.map((f, i) => ({ id: `F${i + 1}`, ...f })) };
  apply({ ...current(), dfd });
  onEvent({ type: 'step', text: `Data flow diagram: ${externals.length} external, ${counted(processes.length, 'process', 'processes')}, ${counted(stores.length, 'store')}, ${counted(dfd.flows.length, 'flow')}.` });
  return dfd;
}

export const flowLine = (f) => `${f.id}: ${f.from} -> ${f.to}: ${f.data}${f.crosses ? ' [crosses a trust boundary]' : ''}`;

// External entities are boxes, processes rounded, stores cylinders. Thick arrows cross a trust boundary.
export function dfdMermaid(dfd) {
  const label = (s) => String(s).replace(/["\\`|<>\u0000-\u001f]/g, '_');
  const ids = new Map();
  const out = ['flowchart LR'];
  for (const [kind, list, open, close] of [['E', dfd.externals, '[', ']'], ['P', dfd.processes.map((p) => p.name), '(', ')'], ['D', dfd.stores, '[(', ')]']]) {
    list.forEach((name, i) => { ids.set(name, `${kind}${i + 1}`); out.push(`  ${kind}${i + 1}${open}"${label(name)}"${close}`); });
  }
  for (const f of dfd.flows) if (ids.has(f.from) && ids.has(f.to)) out.push(`  ${ids.get(f.from)} ${f.crosses ? '==>' : '-->'}|"${f.id} ${label(f.data)}"| ${ids.get(f.to)}`);
  return out.join('\n') + '\n';
}
