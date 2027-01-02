// Every component of the system, as a cloud architect would inventory it: what runs, what keeps data, what
// carries it and what it depends on. The model reads all the source and configuration, part by part.
import { object, oneOf, text, shape } from './model-review.js';
import { pool } from '../shared/pool.js';
import { redact } from '../shared/redact.js';
import { counted } from '../shared/words.js';

export const CATEGORIES = ['Client', 'API', 'Service', 'Function', 'Scheduled job', 'Database', 'Cache', 'Queue or stream', 'Object storage', 'File system', 'Search index',
  'Identity and access', 'Secrets and keys', 'Network and gateway', 'Observability', 'Build and deploy', 'External service', 'Library', 'Other'];

// Configuration and infrastructure say what runs where; lock files and generated files say nothing new.
const CONFIG = /(^|\/)(Dockerfile[^/]*|Containerfile|Makefile|Procfile|Gemfile|go\.mod|pom\.xml|build\.gradle(\.kts)?|requirements[^/]*\.txt)$|\.(tf|tfvars\.example|ya?ml|toml|ini|conf|cfg|properties|json|sql|proto|graphql|sh)$/i;
const SKIP = /(^|\/)(node_modules|vendor|dist|build|\.git|\.harness|tests?|__tests__|fixtures)\/|(-lock\.json|\.lock|\.min\.js)$/i;
const BATCH = 9000; // characters of files in one question
const PER_FILE = 4000;
const MAX_BATCHES = 80;
const MERGE = 60; // names compared in one question

const short = (s, n = 200) => String(s ?? '').replace(/\s+/g, ' ').trim().slice(0, n);
const listOf = (items, max) => ({ type: 'array', maxItems: max, items });
const key = (name) => name.toLowerCase().replace(/[^a-z0-9]+/g, '');

// The files worth reading, configuration first, cut into questions.
export function batches(files, readLines, isSource) {
  const wanted = files.filter((f) => !SKIP.test(f) && (CONFIG.test(f) || isSource(f))).sort((a, b) => CONFIG.test(b) - CONFIG.test(a) || a.localeCompare(b));
  const out = [];
  let size = 0;
  for (const file of wanted) {
    let body;
    try { body = readLines(file).map(redact).join('\n').slice(0, PER_FILE); } catch { continue; }
    if (!body.trim()) continue;
    if (!out.length || size + body.length > BATCH) { out.push([]); size = 0; }
    out.at(-1).push({ file, body });
    size += body.length;
  }
  return { parts: out.slice(0, MAX_BATCHES), left: out.slice(MAX_BATCHES).reduce((n, b) => n + b.length, 0) };
}

async function request(ask, prompt, schema, example) {
  for (let attempt = 1; ; attempt++) {
    try { return await ask(shape(prompt, example), schema); }
    catch (err) { if (!(err instanceof SyntaxError) || attempt === 2) throw err; }
  }
}

// One entry for each name. What two readings say is put together.
const join = (a, b) => ({
  ...a,
  state: a.state === 'stateful' || b.state === 'stateful' ? 'stateful' : 'stateless',
  category: a.category === 'Other' ? b.category : a.category,
  ...Object.fromEntries(['description', 'technology', 'data', 'exposure', 'why'].map((k) => [k, b[k].length > a[k].length ? b[k] : a[k]])),
  interfaces: [...new Set([...a.interfaces, ...b.interfaces])].slice(0, 12),
  connects: [...new Set([...a.connects, ...b.connects])].slice(0, 12),
  files: [...new Set([...a.files, ...b.files])].slice(0, 20),
});

export async function listComponents({ ask, files, readLines, isSource, overview = '', agents = 1, signal, onStep = () => {}, onEvent = () => {} }) {
  const { parts, left } = batches(files, readLines, isSource);
  const found = [];
  let finished = 0;
  await pool(parts, agents, async (part, i, agent) => {
    signal?.throwIfAborted();
    onStep({ agent, doing: 'listing components', file: part[0].file, n: finished, total: parts.length });
    const names = part.map((p) => p.file);
    try {
      const answer = await request(ask, `${overview ? `The project: ${short(overview, 500)}\n\n` : ''}${part.map((p) => `File ${p.file}:\n${p.body}`).join('\n\n')}\n\nAs a cloud architect taking inventory, list every component these files show: each thing that runs (clients, APIs, services, functions, jobs), keeps data (databases, caches, queues, object storage, files, sessions held in memory), sits in between (gateways, load balancers, networks), guards (identity, secrets), watches, builds or deploys, and each outside service it calls. Libraries count only when they are a server, a client of a server or a security control. A component is "stateful" if it keeps data between requests, otherwise "stateless". List only what the files show.`,
        object({ components: listOf(object({ name: text, category: oneOf(CATEGORIES), state: oneOf(['stateless', 'stateful']), description: text, technology: text, data: text, exposure: text, interfaces: listOf(text, 8), connects: listOf(text, 8), files: listOf(oneOf(names), 10), why: text }), 15) }),
        { components: [{ name: '<name an architect would use>', category: CATEGORIES.join(' | '), state: 'stateless | stateful', description: '<what it is and does, one or two sentences>', technology: '<product, language or framework>', data: '<what data it holds or handles>', exposure: '<who can reach it: internet, internal, local only, or unknown>', interfaces: ['<route, port, topic, table or command>'], connects: ['<name of a component it talks to>'], files: ['<file>'], why: '<what in the files shows it exists>' }] });
      found[i] = (answer.components ?? []).filter((c) => short(c.name)).map((c) => ({
        name: short(c.name, 80), category: CATEGORIES.includes(c.category) ? c.category : 'Other', state: c.state === 'stateful' ? 'stateful' : 'stateless',
        description: short(c.description, 500), technology: short(c.technology, 120), data: short(c.data, 300), exposure: short(c.exposure, 120), why: short(c.why, 300),
        interfaces: (c.interfaces ?? []).map((v) => short(v, 100)).filter(Boolean), connects: (c.connects ?? []).map((v) => short(v, 80)).filter(Boolean),
        files: (c.files ?? []).filter((f) => names.includes(f)),
      }));
    } catch (err) {
      if (!(err instanceof SyntaxError)) throw err;
      onEvent({ type: 'step', text: `Components of ${names.join(', ')} could not be listed.` });
    } finally {
      onStep({ agent, done: true, n: ++finished, total: parts.length });
    }
  });

  const byName = new Map();
  for (const c of found.flat().filter(Boolean)) byName.set(key(c.name), byName.has(key(c.name)) ? join(byName.get(key(c.name)), c) : c);
  let all = [...byName.values()].sort((a, b) => a.category.localeCompare(b.category) || a.name.localeCompare(b.name));

  // Different parts of the project name one thing in different ways. Those are joined, never dropped.
  if (parts.length > 1) {
    const joined = [];
    for (let at = 0; at < all.length; at += MERGE) {
      signal?.throwIfAborted();
      onStep({ doing: 'joining the names that mean one component', n: parts.length, total: parts.length });
      const some = all.slice(at, at + MERGE);
      const ids = some.map((_, i) => `K${i + 1}`);
      let same = [];
      try {
        same = (await request(ask, `${some.map((c, i) => `${ids[i]}: ${c.name} (${c.category}; ${c.technology}) ${short(c.description, 100)}`).join('\n')}\n\nSome of these are the same component under different names. For each such one, give its id and the id of the entry it is the same as. Leave out every component that is its own.`,
          object({ items: listOf(object({ id: oneOf(ids), same_as: oneOf(ids) }), MERGE) }), { items: [{ id: 'K2', same_as: 'K1' }] })).items ?? [];
      } catch (err) {
        if (!(err instanceof SyntaxError)) throw err;
      }
      const into = new Map(same.filter((s) => ids.includes(s.id) && ids.includes(s.same_as) && s.id !== s.same_as).map((s) => [s.id, s.same_as]));
      // Followed to the end of each chain; a ring stops where it started.
      const root = (id, seen = new Set()) => (into.has(id) && !seen.has(id) ? root(into.get(id), seen.add(id)) : id);
      const merged = new Map();
      some.forEach((c, i) => { const r = root(ids[i]); merged.set(r, merged.has(r) ? join(merged.get(r), c) : c); });
      joined.push(...merged.values());
    }
    all = joined;
  }
  if (left) onEvent({ type: 'step', text: `Not read for components: ${counted(left, 'more file')}.` });
  const stateful = all.filter((c) => c.state === 'stateful').length;
  onEvent({ type: 'step', text: `Components: ${all.length} (${all.length - stateful} stateless, ${stateful} stateful).` });
  return all.map((c, i) => ({ id: `C${i + 1}`, ...c }));
}
