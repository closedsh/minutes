// The model's work, in the order a person would threat model: design, code graph, assets,
// attackers, then threats and code review. Each step is given what the earlier ones found.
import { buildGraph, mermaid, isSource } from './graph.js';
import { ACTORS, ASSETS, redact } from './rules.js';
import { hashOf } from './code-review.js';
import { llmScan, shape, object, oneOf, text } from './llm-scan.js';

export const STEPS = ['design (HLD)', 'code graph', 'assets', 'threat actors', 'threats', 'code review'];
const MAX_FILES = 30;
const list = (items, max = 8) => ({ type: 'array', maxItems: max, items });
const short = (s, n = 200) => String(s ?? '').replace(/\s+/g, ' ').trim().slice(0, n);

// One retry, because a cut-off answer would otherwise lose a whole step.
async function request(ask, prompt, schema, example) {
  for (let attempt = 1; ; attempt++) {
    try { return await ask(shape(prompt, example), schema); }
    catch (err) { if (!(err instanceof SyntaxError) || attempt === 2) throw err; }
  }
}

async function design({ ask, files, readLines, onStep, onEvent, signal }) {
  const step = (n, doing, extra = {}) => { signal?.throwIfAborted(); onStep({ stage: n, pass: STEPS[n - 1], doing, n: 0, total: 0, file: '', round: 0, ...extra }); };

  // 1. What each file does, then how they fit together.
  const notes = [];
  for (const [i, file] of files.entries()) {
    step(1, 'reading what it does', { n: i + 1, total: files.length, file });
    let code;
    try { code = readLines(file).map(redact).join('\n').slice(0, 6000); } catch { continue; }
    try {
      const note = await request(ask, `File ${file}:\n${code}\n\nWhat does this file do, where does its input come from, and what data does it touch?`,
        object({ purpose: text, inputs: text, data: text }), { purpose: '<one sentence>', inputs: '<short>', data: '<short>' });
      notes.push({ file, purpose: short(note.purpose), inputs: short(note.inputs, 120), data: short(note.data, 120) });
    } catch (err) {
      if (!(err instanceof SyntaxError)) throw err;
    }
  }
  step(1, 'writing the high level design');
  const summary = notes.map((n) => `- ${n.file}: ${n.purpose} Input: ${n.inputs}. Data: ${n.data}.`).join('\n').slice(0, 14_000);
  const names = notes.map((n) => n.file);
  const hld = await request(ask, `These are the files of one project:\n${summary}\n\nWrite its high level design. Use only what the files show.`,
    object({ overview: text, components: list(object({ name: text, role: text, files: list(oneOf(names), 10) })), entry_points: list(text), data_stores: list(text), external_services: list(text), trust_boundaries: list(text, 6) }),
    { overview: '<two or three sentences>', components: [{ name: '<name>', role: '<what it does>', files: ['<file>'] }], entry_points: ['<how input gets in>'], data_stores: ['<where data is kept>'], external_services: ['<what it calls>'], trust_boundaries: ['<untrusted> > <trusted>'] });
  onEvent({ type: 'step', text: `Design: ${short(hld.overview, 300)}` });

  // 2. Who imports whom, read from the source. No model needed.
  step(2, 'linking the files');
  const graph = buildGraph(files, readLines);
  const links = [...graph.nodes].flatMap(([file, node]) => node.imports.map((to) => `${file} -> ${to}`));
  const roots = [...graph.nodes].filter(([, node]) => !node.importedBy.length).map(([file]) => file);
  onEvent({ type: 'step', text: `Code graph: ${graph.nodes.size} file(s), ${links.length} link(s), ${roots.length} not imported by anything.` });

  const about = [`Overview: ${short(hld.overview, 600)}`, `Entry points: ${(hld.entry_points ?? []).map((e) => short(e, 80)).join('; ')}`,
    `Data stores: ${(hld.data_stores ?? []).map((e) => short(e, 80)).join('; ')}`, `Links between files: ${links.slice(0, 40).join(', ') || 'none'}`].join('\n');

  // 3. What is worth taking.
  step(3, 'listing what is worth protecting');
  const assets = named((await request(ask, `${about}\n\nFiles:\n${summary.slice(0, 6000)}\n\nList the assets an attacker would want from this project. An asset is data, a secret or a system with value, such as customer records, a password, an API key, the database or the server. A feature, function or library is not an asset.`,
    object({ assets: list(object({ name: text, sensitivity: text, location: text })) }),
    { assets: [{ name: '<asset>', sensitivity: '<how sensitive>', location: '<where it lives>' }] })).assets, 'MD', ['sensitivity', 'location']);
  onEvent({ type: 'step', text: `Assets: ${assets.map((a) => a.name).join(', ') || 'none named'}` });

  // 4. Who would want it.
  step(4, 'listing who would attack');
  const actors = named((await request(ask, `${about}\nAssets: ${assets.map((a) => a.name).join(', ')}\n\nList the threat actors: who would attack this project, what they want and what access they start with.`,
    object({ actors: list(object({ name: text, goal: text, access: text, skill: oneOf(['Low', 'Medium', 'High']) }), 6) }),
    { actors: [{ name: '<who>', goal: '<what they want>', access: '<what they start with>', skill: 'Low | Medium | High' }] })).actors, 'MA', ['goal', 'access', 'skill']);
  onEvent({ type: 'step', text: `Threat actors: ${actors.map((a) => a.name).join(', ') || 'none named'}` });

  const lines = (value) => (value ?? []).map((v) => short(v)).filter(Boolean);
  return {
    hld: {
      overview: short(hld.overview, 800),
      components: (hld.components ?? []).map((c) => ({ name: short(c.name, 80), role: short(c.role), files: c.files ?? [] })),
      entryPoints: lines(hld.entry_points), dataStores: lines(hld.data_stores), external: lines(hld.external_services),
      graph: mermaid(graph), summaries: Object.fromEntries(notes.map((n) => [n.file, n.purpose])),
    },
    boundaries: lines(hld.trust_boundaries),
    assets: assets.length ? assets : ASSETS,
    actors: actors.length ? actors : ACTORS,
    graph,
  };
}

const named = (items, prefix, fields) => [...new Map((items ?? []).map((x) => [short(x.name, 60), x])).entries()].filter(([name]) => name)
  .map(([name, x], i) => ({ id: `${prefix}${i + 1}`, name, ...Object.fromEntries(fields.map((f) => [f, short(x[f], 120)])) }));

// Replaces the last design, keeping ids (and so your edits) for names that are still there.
function install(data, made) {
  const merge = (old, fresh) => {
    const out = fresh.map((item) => old.find((o) => o.name === item.name) ?? item);
    let n = Math.max(0, ...old.map((o) => Number(o.id.slice(2)) || 0));
    for (const item of out) if (!old.includes(item) && old.some((o) => o.id === item.id)) item.id = item.id.slice(0, 2) + ++n;
    const used = new Set(data.threats.flatMap((t) => [...(t.actors ?? []), ...(t.assets ?? [])]));
    return [...out, ...old.filter((o) => !out.includes(o) && used.has(o.id))];
  };
  return { ...data, hld: made.hld, boundaries: made.boundaries.length ? made.boundaries : data.boundaries, actors: merge(data.actors, made.actors), assets: merge(data.assets, made.assets) };
}

// Points the rule threats at the actors and assets of this project instead of the generic ones.
async function assignRuleThreats({ ask, current, apply, actors, assets, onStep, signal }) {
  const generic = new Set([...ACTORS, ...ASSETS].map((x) => x.id));
  for (const threat of current().threats.filter((t) => t.id.startsWith('T-') && [...t.actors, ...t.assets].some((id) => generic.has(id)))) {
    signal?.throwIfAborted();
    onStep({ stage: 5, pass: STEPS[4], doing: `who and what: ${threat.title}`, n: 0, total: 0, file: '', round: 0 });
    try {
      const pick = await request(ask, `Threat: ${threat.title} in ${threat.files.join(', ')}. ${threat.description}\nWhich actor would carry it out, and which asset is at risk?`,
        object({ actor: oneOf(actors.map((a) => a.name)), asset: oneOf(assets.map((a) => a.name)) }), { actor: actors.map((a) => a.name).join(' | '), asset: assets.map((a) => a.name).join(' | ') });
      const actor = actors.find((a) => a.name === pick.actor);
      const asset = assets.find((a) => a.name === pick.asset);
      if (actor && asset) apply({ ...current(), threats: current().threats.map((t) => (t.id === threat.id ? { ...t, actors: [actor.id], assets: [asset.id] } : t)) });
    } catch (err) {
      if (!(err instanceof SyntaxError)) throw err;
    }
  }
  // Generic entries that nothing points at any more are dropped.
  const used = new Set(current().threats.flatMap((t) => [...t.actors, ...t.assets]));
  const keep = (x) => !generic.has(x.id) || used.has(x.id);
  apply({ ...current(), actors: current().actors.filter(keep), assets: current().assets.filter(keep) });
}

export async function runPipeline({ ask, files, readLines, current, apply, onStep = () => {}, onEvent = () => {}, force = false, signal, model = '' }) {
  // Files the rules already flagged come first, in case there are too many for one run.
  const flagged = new Set(current().findings.map((f) => f.file));
  const source = files.filter(isSource).sort((a, b) => flagged.has(b) - flagged.has(a));
  const picked = source.slice(0, MAX_FILES);
  const stamp = `${model}:${hashOf([...picked].sort().map((file) => { try { return `${file} ${hashOf(readLines(file))}`; } catch { return file; } }))}`;

  let graph;
  if (picked.length && (force || current().hld?.stamp !== stamp)) {
    const made = await design({ ask, files: picked, readLines, onStep, onEvent, signal });
    made.hld.stamp = stamp;
    graph = made.graph;
    apply(install(current(), made));
    await assignRuleThreats({ ask, current, apply, actors: made.actors, assets: made.assets, onStep, signal });
  }

  const { hld } = current();
  graph ??= buildGraph(picked, readLines);
  // What the model is told about a file while it looks for threats in it.
  const context = (file) => {
    const node = graph.nodes.get(file);
    return [hld?.overview && `Project: ${hld.overview}`, hld?.summaries?.[file] && `This file: ${hld.summaries[file]}`,
      node?.imports.length && `It uses: ${node.imports.join(', ')}`, node?.importedBy.length && `It is used by: ${node.importedBy.join(', ')}`].filter(Boolean).join('\n');
  };
  const mine = current();
  const own = (items, prefix, fallback) => { const found = items.filter((x) => x.id.startsWith(prefix)); return found.length ? found : fallback; };
  return llmScan({
    ask, files: source, readLines, current, apply, force, signal, context, model: `${model}+design`,
    actors: own(mine.actors, 'MA', ACTORS), assets: own(mine.assets, 'MD', ASSETS),
    onStep: (s) => onStep({ ...s, stage: s.pass === 'review' ? 6 : 5 }), onEvent,
  });
}
