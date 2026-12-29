// The model's work, in the order a person would threat model: design, code graph, assets,
// attackers, then the code review and threats. Each step is given what the earlier ones found.
import { buildGraph, mermaid, isSource } from '../analysis/graph.js';
import { callsOf } from '../analysis/knowledge.js';
import { applyAlerts, triage, reachedThrough } from './alerts.js';
import { designThreats } from './threats.js';
import { writeQueries } from './write-queries.js';
import { buildDfd } from './dfd.js';
import { validate, corroborate } from './validate.js';
import { fileContext, loadBrief, relatedCode } from './context.js';
import { redact } from '../shared/redact.js';
import { pool } from '../shared/pool.js';
import { hashOf } from '../shared/hash.js';
import { llmScan, REVIEWABLE, shape, object, oneOf, text, ACTORS, ASSETS } from './model-review.js';

export const STEPS = ['code graphs', 'design (HLD)', 'assets', 'threat actors', 'detailed design (LLD)', 'data flow diagram', 'AI code review', 'AI validation', 'CodeQL code review', 'threats'];
const MAX_LLD = 20;
const MAX_FILES = 30;
const list = (items, max = 8) => ({ type: 'array', maxItems: max, items });
// The lines the model may point at as a way in or out.
const candidates = (lines) => [...new Set(lines.map((l) => redact(l).slice(0, 200).trim()).filter((l) => l.length > 8 && !/^(\/\/|#|\*|import )/.test(l)))].slice(0, 120);

const short = (s, n = 200) => String(s ?? '').replace(/\s+/g, ' ').trim().slice(0, n);

const reports = (alerts) => alerts.map((a) => `${a.title} (${a.file}:${a.line})`).join('; ');

// One retry, because a cut-off answer would otherwise lose a whole step.
async function request(ask, prompt, schema, example) {
  for (let attempt = 1; ; attempt++) {
    try { return await ask(shape(prompt, example), schema); }
    catch (err) { if (!(err instanceof SyntaxError) || attempt === 2) throw err; }
  }
}

async function design({ ask, files, readLines, onStep, onEvent, signal, agents, graph, wiring, knowledge, brief }) {
  const step = (n, doing, extra = {}) => { signal?.throwIfAborted(); onStep({ stage: n, pass: STEPS[n - 1], doing, n: 0, total: 0, file: '', round: 0, ...extra }); };

  // 1. What each file does, then how they fit together.
  const found = [];
  let read = 0;
  await pool(files, agents, async (file, i, agent) => {
    step(2, 'reading what it does', { agent, n: read, total: files.length, file });
    try {
      let lines;
      try { lines = readLines(file); } catch { return; }
      const code = lines.map(redact).join('\n').slice(0, 6000);
      const real = candidates(lines);
      const points = real.length ? list(object({ line: oneOf(real), name: text, data: text }), 5) : list(object({ line: text, name: text, data: text }), 0);
      // Only lines that exist are kept, with their numbers.
      const placed = (items) => (items ?? []).flatMap((x) => {
        const at = lines.findIndex((l) => redact(l).slice(0, 200).trim() === x.line);
        return at < 0 || !real.includes(x.line) || !short(x.name) ? [] : [{ name: short(x.name, 80), file, line: at + 1, code: x.line, data: short(x.data, 120) }];
      });
      const note = await request(ask, `File ${file}:\n${code}\n\nWhat does this file do, where does its input come from, and what data does it touch? Also list its entry points (lines where outside input comes in: routes, request fields, arguments, files or messages read) and its exit points (lines where data leaves: responses, database writes, network calls, files written, commands run, pages rendered).`,
        object({ purpose: text, inputs: text, data: text, entry_points: points, exit_points: points }),
        { purpose: '<one sentence>', inputs: '<short>', data: '<short>', entry_points: [{ line: '<the whole line, copied>', name: '<short name>', data: '<what comes in>' }], exit_points: [{ line: '<the whole line, copied>', name: '<short name>', data: '<what goes out>' }] });
      found[i] = { file, purpose: short(note.purpose), inputs: short(note.inputs, 120), data: short(note.data, 120), entries: placed(note.entry_points), exits: placed(note.exit_points) };
    } catch (err) {
      if (!(err instanceof SyntaxError)) throw err;
    } finally {
      onStep({ agent, done: true, n: ++read, total: files.length });
    }
  });
  const notes = found.filter(Boolean); // in file order, whichever agent finished first
  step(2, 'writing the high level design');
  const summary = notes.map((n) => `- ${n.file}: ${n.purpose} Input: ${n.inputs}. Data: ${n.data}.`).join('\n').slice(0, 14_000);
  const names = notes.map((n) => n.file);
  const hld = await request(ask, `${brief ? `${brief}\n\n` : ''}These are the files of one project:\n${summary}\n${wiring ? `\nCalls between files: ${wiring}\n` : ''}\nAs a security architect, write its high level design for a threat model: what it is for, its components, every way outside input gets in, where data is kept, what it calls, and each trust boundary as "less trusted > more trusted". Use only what is shown here.`,
    object({ overview: text, components: list(object({ name: text, role: text, files: list(oneOf(names), 10) })), entry_points: list(text), data_stores: list(text), external_services: list(text), trust_boundaries: list(text, 6) }),
    { overview: '<two or three sentences>', components: [{ name: '<name>', role: '<what it does>', files: ['<file>'] }], entry_points: ['<how input gets in>'], data_stores: ['<where data is kept>'], external_services: ['<what it calls>'], trust_boundaries: ['<untrusted> > <trusted>'] });
  onEvent({ type: 'step', text: `Design: ${short(hld.overview, 300)}` });

  const links = [...graph.nodes].flatMap(([file, node]) => node.imports.map((to) => `${file} -> ${to}`));

  const about = [brief && brief.slice(0, 900), `Overview: ${short(hld.overview, 600)}`, `Entry points: ${(hld.entry_points ?? []).map((e) => short(e, 80)).join('; ')}`,
    `Data stores: ${(hld.data_stores ?? []).map((e) => short(e, 80)).join('; ')}`, `Links between files: ${links.slice(0, 40).join(', ') || 'none'}`,
    wiring && `Calls between files: ${wiring}`].filter(Boolean).join('\n');

  // 3. What is worth taking.
  step(3, 'listing what is worth protecting');
  const assets = named((await request(ask, `${about}\n\nFiles:\n${summary.slice(0, 6000)}\n\nList the assets an attacker would want from this project. An asset is data, a secret or a system with value, such as customer records, a password, an API key, the database or the server. A feature, function or library is not an asset.`,
    object({ assets: list(object({ name: text, sensitivity: text, location: text })) }),
    { assets: [{ name: '<asset>', sensitivity: '<how sensitive>', location: '<where it lives>' }] })).assets, 'MD', ['sensitivity', 'location']);
  onEvent({ type: 'step', text: `Assets: ${assets.map((a) => a.name).join(', ') || 'none named'}` });

  // 4. Who would want it.
  step(4, 'listing who would attack');
  const actors = named((await request(ask, `${about}\nAssets: ${assets.map((a) => a.name).join(', ')}\n\nList the threat actors: who would attack this project, what they want and what access they start with. Name each by who they are, such as "external attacker", "authenticated user" or "malicious insider", never by the attack they use.`,
    object({ actors: list(object({ name: text, goal: text, access: text, skill: oneOf(['Low', 'Medium', 'High']) }), 6) }),
    { actors: [{ name: '<who>', goal: '<what they want>', access: '<what they start with>', skill: 'Low | Medium | High' }] })).actors, 'MA', ['goal', 'access', 'skill']);
  onEvent({ type: 'step', text: `Threat actors: ${actors.map((a) => a.name).join(', ') || 'none named'}` });

  // 6. The inside of each file that takes input, sends data or has an alert.
  const facts = (n) => [
    n.entries.length && `Outside input comes in at: ${n.entries.map((e) => `line ${e.line} (${e.name})`).join(', ')}`,
    n.exits.length && `Data leaves at: ${n.exits.map((e) => `line ${e.line} (${e.name})`).join(', ')}`,
  ].filter(Boolean).join('\n');
  const deep = notes.filter((n) => facts(n) || callsOf(knowledge, n.file)).sort((a, b) => Boolean(facts(b)) - Boolean(facts(a))).slice(0, MAX_LLD);
  const detail = {};
  let drawn = 0;
  await pool(deep, agents, async (n, i, agent) => {
    step(5, 'drawing its functions and data flows', { agent, n: drawn, total: deep.length, file: n.file });
    try {
      const code = readLines(n.file).map((l, at) => `${at + 1}: ${redact(l)}`).join('\n').slice(0, 6000);
      const d = await request(ask, `Overview: ${short(hld.overview, 400)}\nTrust boundaries: ${(hld.trust_boundaries ?? []).join('; ')}\n${facts(n)}\n${callsOf(knowledge, n.file)}\n\nFile ${n.file}:\n${code}\n\nWrite the low level design of this file for a security review. For each function that handles outside input or sensitive data say what it takes in, what it checks before using it, and what dangerous thing it does with it. Then list how data flows from input to effect, and which controls are missing.`,
        object({ functions: list(object({ name: text, input: text, checks: text, danger: text }), 6), data_flows: list(text, 5), missing_controls: list(text, 5) }),
        { functions: [{ name: '<function>', input: '<what comes in and from whom>', checks: '<checks done, or none>', danger: '<query, command, file, page... or none>' }], data_flows: ['<source> > <step> > <effect>'], missing_controls: ['<control>'] });
      detail[n.file] = {
        functions: (d.functions ?? []).map((f) => ({ name: short(f.name, 60), input: short(f.input, 120), checks: short(f.checks, 120), danger: short(f.danger, 120) })).filter((f) => f.name),
        flows: (d.data_flows ?? []).map((v) => short(v, 160)).filter(Boolean), missing: (d.missing_controls ?? []).map((v) => short(v, 120)).filter(Boolean),
      };
    } catch (err) {
      if (!(err instanceof SyntaxError)) throw err;
    } finally {
      onStep({ agent, done: true, n: ++drawn, total: deep.length });
    }
  });
  if (deep.length) onEvent({ type: 'step', text: `Detailed design: ${Object.keys(detail).length} file(s).` });

  const lines = (value) => (value ?? []).map((v) => short(v)).filter(Boolean);
  const numbered = (key, prefix) => notes.flatMap((n) => n[key]).map((x, i) => ({ id: `${prefix}${i + 1}`, ...x }));
  const entries = numbered('entries', 'EN');
  const exits = numbered('exits', 'EX');
  onEvent({ type: 'step', text: `Entry points: ${entries.length}. Exit points: ${exits.length}.` });

  return {
    entries,
    exits,
    hld: {
      overview: short(hld.overview, 800),
      components: (hld.components ?? []).map((c) => ({ name: short(c.name, 80), role: short(c.role), files: c.files ?? [] })),
      entryPoints: lines(hld.entry_points), dataStores: lines(hld.data_stores), external: lines(hld.external_services),
      graph: mermaid(graph), summaries: Object.fromEntries(notes.map((n) => [n.file, n.purpose])),
      lld: Object.fromEntries(files.filter((f) => detail[f]).map((f) => [f, detail[f]])),
    },
    boundaries: lines(hld.trust_boundaries),
    assets: assets.length ? assets : ASSETS,
    actors: actors.length ? actors : ACTORS,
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
  return { ...data, hld: made.hld, entries: made.entries, exits: made.exits, boundaries: made.boundaries.length ? made.boundaries : data.boundaries, actors: merge(data.actors, made.actors), assets: merge(data.assets, made.assets) };
}

// Earlier versions also scanned with fixed patterns. Those results go, except ones you acted on.
function dropPatternResults(data) {
  const old = data.findings.filter((f) => f.rule && !f.decision && (f.fixStatus ?? 'todo') === 'todo');
  if (!old.length && !data.threats.some((t) => t.id.startsWith('T-'))) return data;
  const findings = data.findings.filter((f) => !old.includes(f));
  const threats = data.threats.filter((t) => !t.id.startsWith('T-') || findings.some((f) => f.threatId === t.id));
  const used = new Set(threats.flatMap((t) => [...t.actors, ...t.assets]));
  const keep = (x) => !/^[AD]\d$/.test(x.id) || used.has(x.id);
  return { ...data, findings, threats, actors: data.actors.filter(keep), assets: data.assets.filter(keep) };
}

// Earlier versions tested threats and made them from single lines. Those results go, except ones
// you acted on.
function dropModelResults(data) {
  const old = (f) => f.by === 'test' && !f.decision && (f.fixStatus ?? 'todo') === 'todo';
  const kept = data.findings.filter((f) => !old(f));
  const codeResults = Object.fromEntries(Object.entries(data.codeResults ?? {}).map(([file, r]) => [file, r.findings.some(old) ? { ...r, findings: r.findings.filter((f) => !old(f)) } : r]));
  const threats = data.threats.filter((t) => !t.id.startsWith('M-') || kept.some((f) => f.threatId === t.id));
  const same = kept.length === data.findings.length && threats.length === data.threats.length && Object.keys(codeResults).every((f) => codeResults[f] === data.codeResults[f]);
  return same ? data : { ...data, findings: kept, threats, codeResults };
}

export async function runPipeline({ ask, files, readLines, current, apply, onStep = () => {}, onEvent = () => {}, force = false, signal, model = '', agents = 1, knowledge: build, codeql, query, memory }) {
  if (memory) ask = memory.remember(ask, model);
  const cleaned = dropModelResults(dropPatternResults(current()));
  if (cleaned !== current()) apply(cleaned);

  // Files that already have findings come first, in case there are too many for one run.
  const flagged = new Set(current().findings.map((f) => f.file));
  // Loaded before anything is asked: what the project says it is, and what you decided before.
  const brief = loadBrief(files, readLines);
  const decisions = memory?.decisions() ?? [];
  const remembered = decisions.length ? `\nThe user has decided before: ${decisions.slice(-8).map((d) => `"${d.title}" in ${d.file}: ${d.decision.replace('_', ' ')}`).join('; ')}.` : '';
  onEvent({ type: 'step', text: `Context loaded: ${brief.used.join(', ') || 'no project documents found'}; ${decisions.length} earlier decision(s)${memory?.lastScan() ? `; last scan ${memory.lastScan().at.slice(0, 10)}` : ''}.` });

  const source = files.filter(isSource).sort((a, b) => flagged.has(b) - flagged.has(a));
  const picked = source.slice(0, MAX_FILES);
  const stamp = `${model}:v8:${hashOf([brief.text])}:${hashOf([...picked].sort().map((file) => { try { return `${file} ${hashOf(readLines(file))}`; } catch { return file; } }))}`;

  const redesign = picked.length && (force || current().hld?.stamp !== stamp);
  const step = (stage, doing) => { signal?.throwIfAborted(); onStep({ stage, pass: STEPS[stage - 1], doing, n: 0, total: 0, file: '', round: 0 }); };

  // 1. Who imports whom, read from the source, and who calls whom when Graphify is there.
  if (redesign || (picked.length && build)) step(1, 'linking files and functions');
  const graph = buildGraph(picked, readLines);
  if (redesign) {
    const links = [...graph.nodes.values()].reduce((n, node) => n + node.imports.length, 0);
    onEvent({ type: 'step', text: `Code graph: ${graph.nodes.size} file(s), ${links} link(s).` });
  }
  let knowledge = null;
  if (picked.length && build) {
    try {
      knowledge = await build(files, readLines, { signal });
      if (knowledge) {
        apply({ ...current(), knowledge });
        onEvent({ type: 'step', text: `Knowledge graph: ${knowledge.symbols.size} function(s) and class(es), ${knowledge.calls} call(s).` });
      }
    } catch (err) {
      signal?.throwIfAborted();
      onEvent({ type: 'step', text: err.message });
    }
  }

  let analysed = { alerts: [], languages: [] };
  // The calls that cross files, for the design steps.
  const calls = picked.map((f) => callsOf(knowledge, f, 4)).filter(Boolean).join('. ').slice(0, 2500);

  if (redesign) {
    const made = await design({ ask, files: picked, readLines, onStep, onEvent, signal, agents, graph, wiring: calls, knowledge, brief: `${brief.text}${remembered}` });
    made.hld.stamp = stamp;
    apply(install(current(), made));
  }

  const { hld } = current();
  const context = (file) => fileContext(file, { data: current(), graph, knowledge, alerts: analysed.alerts, memory });
  const mine = current();
  const own = (items, prefix, fallback) => { const found = items.filter((x) => x.id.startsWith(prefix)); return found.length ? found : fallback; };
  const actors = own(mine.actors, 'MA', ACTORS);
  const assets = own(mine.assets, 'MD', ASSETS);
  // 7. The data flow diagram the threats are written from.
  if (redesign || !current().dfd) await buildDfd({ ask, current, apply, knowledge, signal, onEvent, onStep: (s) => onStep({ ...s, stage: 6, pass: STEPS[5] }) });
  // 8. AI code review: the model reads the code itself. It is not told what CodeQL or anything else found.
  const staged = (stage) => (s) => onStep(s.done ? s : { ...s, stage });
  const reach = (f) => reachedThrough(knowledge, f.file, f.startLine);
  const blind = (file) => fileContext(file, { data: current(), graph, knowledge, memory });
  const review = await llmScan({
    ask, files: files.filter((f) => REVIEWABLE.test(f)), readLines, current, apply, force, signal, agents, model: `${model}+review2`,
    context: (file) => [brief.text.slice(0, 700), blind(file), relatedCode(file, knowledge, readLines)].filter(Boolean).join('\n\n'),
    onStep: staged(7), onEvent,
  });
  // 8. Validation of what the model raised.
  const validation = await validate({ ask, current, apply, readLines, context: blind, reach, agents, signal, onStep: staged(8), onEvent });
  // 9. CodeQL code review, after the AI's own: its queries for every CWE, then each alert traced from
  // source to sink and called true or false positive.
  if (source.length && codeql) {
    step(9, 'running the queries for every CWE');
    try {
      analysed = await codeql(files, readLines, { signal });
      for (const problem of analysed.failed ?? []) onEvent({ type: 'step', text: problem });
      // Then queries the model writes for this project. One already reported in the same place is not repeated.
      if (query && analysed.languages.length) {
        const made = await writeQueries({ ask, data: current(), languages: analysed.languages, run: (language, ql, options) => query(language, ql, files, readLines, options), signal, onEvent, onStep: (s) => step(9, s.doing) });
        const known = new Set(analysed.alerts.map((a) => `${a.file}:${a.line}`));
        analysed = { ...analysed, alerts: [...analysed.alerts, ...made.alerts.filter((a) => !known.has(`${a.file}:${a.line}`))] };
        if (made.tried) onEvent({ type: 'step', text: `AI-written queries: ${made.ran} of ${made.tried} ran.` });
      }
      if (analysed.languages.length) {
        apply(applyAlerts(current(), analysed, readLines));
        onEvent({ type: 'step', text: `CodeQL (${analysed.languages.join(', ')}): ${analysed.alerts.length} alert(s).${analysed.dropped ? ` ${analysed.dropped} more, less severe, are not shown.` : ''}` });
      }
      if (analysed.missing?.length) onEvent({ type: 'step', text: `CodeQL is not installed for ${analysed.missing.join(' and ')}.` });
    } catch (err) {
      signal?.throwIfAborted();
      onEvent({ type: 'step', text: err.message });
    }
  }
  const checked = await triage({ ask, current, apply, context, reach, readLines, knowledge, agents, signal, onStep: staged(9), onEvent });
  if (checked.truePositive + checked.falsePositive + checked.needsReview) onEvent({ type: 'step', text: `CodeQL alerts traced: ${checked.truePositive} true positive, ${checked.falsePositive} false positive, ${checked.needsReview} need review.` });
  apply(corroborate(current()));
  // 10. Threats, from the data flow diagram.
  if (redesign || !current().threats.some((t) => t.id.startsWith('D-'))) await designThreats({ ask, files: picked, current, apply, knowledge, brief: `${brief.text}${remembered}`, actors, assets, agents, signal, onStep: staged(10), onEvent });
  let change = null;
  if (memory) {
    apply(memory.recall(current()));
    change = memory.compare(current());
  }
  return { change, review: { ...review.review, ...validation }, left: review.left, files: Math.max(picked.length, review.files), alerts: analysed.alerts.length, checked, threats: current().threats.length, analysed: analysed.languages };
}
