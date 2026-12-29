// Threats come from the design (HLD, LLD and the call graph), not from reading code line by line.
// Each one is then tested: an agent calls the ways in with a marked payload until one test proves
// it or none are left. The verdict comes from what the code did, never from the model's opinion.
import { randomBytes } from 'node:crypto';
import { redact } from './redact.js';
import { pool } from './pool.js';
import { hashOf } from './code-review.js';
import { object, oneOf, text, shape } from './llm-scan.js';
import { STRIDE } from './schema.js';
import { statement, GOALS, PARTS } from './statement.js';
import { callsOf } from './knowledge.js';

const SEVERITY = ['critical', 'high', 'medium', 'low'];
const MAX_TESTS = 12; // per threat
export const KINDS = {
  sql: { means: 'SQL injection', stride: 'Tampering', payload: (m) => `x'${m} OR '1'='1` },
  command: { means: 'shell command injection', stride: 'Elevation of privilege', payload: (m) => `x;${m}` },
  path: { means: 'path traversal', stride: 'Information disclosure', payload: (m) => `../../${m}`, baseline: (m) => m },
  xss: { means: 'cross-site scripting', stride: 'Tampering', payload: (m) => `<x${m}>` },
  code: { means: 'code or template injection', stride: 'Elevation of privilege', payload: (m) => `__import__('${m}')` },
  ssrf: { means: 'server side request forgery or open redirect', stride: 'Spoofing', payload: (m) => `http://${m}.invalid/` },
  deserialize: { means: 'unsafe deserialization', stride: 'Elevation of privilege', payload: (m) => m },
};
const short = (s, n = 200) => String(s ?? '').replace(/\s+/g, ' ').trim().slice(0, n);
const include = (list, item) => (!item || list.some((x) => x.id === item.id) ? list : [...list, item]);

// Forgets earlier design threats you have not acted on, with their findings.
function drop(data, keep) {
  const acted = new Set(data.findings.filter((f) => f.decision || (f.fixStatus ?? 'todo') !== 'todo').map((f) => f.threatId));
  const gone = new Set(data.threats.filter((t) => t.id.startsWith('D-') && !keep.has(t.id) && !acted.has(t.id)).map((t) => t.id));
  return { ...data, threats: data.threats.filter((t) => !gone.has(t.id)), findings: data.findings.filter((f) => !gone.has(f.threatId)) };
}

// One agent per file that takes input, asked about its design only.
export async function designThreats({ ask, files, current, apply, knowledge, actors, assets, agents = 1, signal, onStep = () => {}, onEvent = () => {} }) {
  const { hld, entries = [], exits = [], boundaries = [] } = current();
  if (!hld) return 0;
  const todo = files.filter((f) => entries.some((e) => e.file === f) || hld.lld?.[f]);
  const made = new Map();
  let finished = 0;
  let failed = 0;
  await pool(todo, agents, async (file, i, agent) => {
    signal?.throwIfAborted();
    onStep({ pass: 'threats', doing: 'writing threats from the design', file, agent, n: finished, total: todo.length, round: 0 });
    try {
      // The ways in: this file's own, else those of the files that call it, else its functions.
      const callers = new Set((knowledge?.byFile.get(file) ?? []).flatMap((s) => s.calledBy.map((id) => knowledge.symbols.get(id).file)));
      let ways = entries.filter((e) => e.file === file);
      if (!ways.length) ways = entries.filter((e) => callers.has(e.file));
      if (!ways.length) ways = (knowledge?.byFile.get(file) ?? []).slice(0, 6).map((s) => ({ name: s.name, file, line: s.line, data: 'the arguments' }));
      if (!ways.length) return;
      const names = ways.slice(0, 8).map((e, n) => `${n + 1}. ${e.name}`);
      const lld = hld.lld?.[file];
      const design = [`Project: ${short(hld.overview, 500)}`, boundaries.length && `Trust boundaries: ${boundaries.join('; ')}`, hld.summaries?.[file] && `File ${file}: ${hld.summaries[file]}`,
        lld?.functions.length && `Functions:\n${lld.functions.map((f) => `- ${f.name}: takes ${f.input}; checks ${f.checks}; does ${f.danger}`).join('\n')}`,
        lld?.flows.length && `Data flows: ${lld.flows.join(' | ')}`, lld?.missing.length && `Missing controls: ${lld.missing.join('; ')}`, callsOf(knowledge, file),
        exits.some((e) => e.file === file) && `Data leaves at: ${exits.filter((e) => e.file === file).map((e) => e.name).join(', ')}`,
        `Ways in:\n${ways.slice(0, 8).map((e, n) => `${names[n]} (${e.file}): ${e.data}`).join('\n')}`,
        `Threat actors: ${actors.map((a) => a.name).join(', ')}`, `Assets: ${assets.map((a) => a.name).join(', ')}`].filter(Boolean).join('\n').slice(0, 5000);
      const kinds = [...Object.keys(KINDS), 'other'];
      const fields = { title: text, entry: oneOf(names), kind: oneOf(kinds), stride: oneOf(STRIDE), severity: oneOf(SEVERITY), actor: oneOf(actors.map((a) => a.name)), asset: oneOf(assets.map((a) => a.name)), prerequisites: text, action: text, impact: text, goal: oneOf(GOALS), fix: text };
      const example = { items: [Object.fromEntries(Object.entries(fields).map(([k, v]) => [k, v.enum ? v.enum.join(' | ') : `<${k}>`]))] };
      const answer = await ask(shape(`${design}\n\nUsing only this design, list the threats against ${file}. One threat per way in and kind of attack. "kind" is one of: ${Object.entries(KINDS).map(([k, v]) => `${k} (${v.means})`).join(', ')}, or other. For each, ${PARTS}`, example),
        object({ items: { type: 'array', maxItems: 4, items: object(fields) } }));
      for (const item of answer.items ?? []) {
        const way = ways[names.indexOf(item.entry)] ?? ways[0];
        if (!short(item.title)) continue;
        const kind = kinds.includes(item.kind) ? item.kind : 'other';
        const actor = actors.find((a) => a.name === item.actor) ?? actors[0];
        const asset = assets.find((a) => a.name === item.asset) ?? assets[0];
        const severity = SEVERITY.includes(item.severity) ? item.severity : 'medium';
        const stride = STRIDE.includes(item.stride) ? item.stride : KINDS[kind]?.stride ?? 'Tampering';
        const rank = 4 - SEVERITY.indexOf(severity);
        const id = `D-${hashOf([file, kind, `${way.file}:${way.line}`, kind === 'other' ? short(item.title) : '']).slice(0, 6)}`;
        made.set(id, {
          threat: { id, stride, severity, title: short(item.title, 80), description: statement({ ...item, source: actor?.name, asset: asset?.name, stride }), files: [...new Set([file, way.file])],
            actors: actor ? [actor.id] : [], assets: asset ? [asset.id] : [], likelihood: Math.max(1, rank - 1), impact: rank, preconditions: item.prerequisites ? [short(item.prerequisites)] : [],
            test: { kind, entry: { file: way.file, line: way.line, name: way.name }, fix: short(item.fix, 300), status: 'untested', detail: '' } },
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
  // With an unreadable answer the older threats stay, so nothing is lost by a bad reply.
  if (!failed) data = drop(data, new Set(made.keys()));
  for (const [id, { threat, actor, asset }] of made) {
    data = { ...data, threats: [...data.threats.filter((t) => t.id !== id), threat], actors: include(data.actors, actor), assets: include(data.assets, asset), reviewed: { ...data.reviewed, [id]: 'Written from the design. Not tested yet.' } };
  }
  apply(data);
  onEvent({ type: 'step', text: `Threats from the design: ${made.size}.` });
  return made.size;
}

// Where a threat can be tried, the one it names first: then the other ways in, then plain functions.
export function testsFor(threat, entries, knowledge) {
  const { entry } = threat.test;
  const functionAt = (file, line) => (knowledge?.byFile.get(file) ?? []).filter((s) => s.line <= line).at(-1)?.name.replace(/^\.|\(\)$/g, '');
  const ways = [entry, ...entries.filter((e) => threat.files.includes(e.file)), ...entries,
    ...threat.files.flatMap((file) => (knowledge?.byFile.get(file) ?? []).map((s) => ({ file, line: s.line, name: s.name })))];
  const seen = new Set();
  return ways.filter((w) => /\.(py|c?js)$/i.test(w.file)).map((w) => ({ file: w.file, line: w.line, name: functionAt(w.file, w.line) }))
    .filter((w) => !seen.has(`${w.file}:${w.name ?? w.line}`) && seen.add(`${w.file}:${w.name ?? w.line}`)).slice(0, MAX_TESTS);
}

// Tries one threat until a test proves it. Without proof: blocked if a test saw the input made safe.
export async function testThreat({ sandbox, threat, entries, knowledge, signal, onTry = () => {} }) {
  const kind = KINDS[threat.test.kind];
  if (!kind) return { status: 'unproven', detail: 'There is no automated test for this kind of threat.', tries: 0 };
  if (!sandbox) return { status: 'unproven', detail: 'Not run: tests need bubblewrap (bwrap) for a sandbox.', tries: 0 };
  const tests = testsFor(threat, entries, knowledge);
  let blocked = null;
  let last = '';
  let tries = 0;
  for (const way of tests) {
    signal?.throwIfAborted();
    onTry(way, ++tries, tests.length);
    const mark = `zq${randomBytes(4).toString('hex')}`;
    const spec = { ...way, kind: threat.test.kind, mark };
    let baseline;
    if (kind.baseline) baseline = (await sandbox.probe({ ...spec, payload: kind.baseline(mark) }, signal)).value;
    const result = await sandbox.probe({ ...spec, payload: kind.payload(mark), baseline }, signal);
    const test = `${way.name ?? 'the handler'} at ${way.file}:${way.line} given ${kind.payload(mark)}`;
    if (result.verdict === 'confirmed') return { status: 'confirmed', detail: `The test sent ${test}. It reached ${result.file}:${result.line} unchanged.`, tries, way, payload: kind.payload(mark), sink: result };
    if (result.verdict === 'blocked') blocked ??= { detail: `The test sent ${test}. It reached ${result.file}:${result.line} only in a harmless form.`, way, sink: result };
    else last = result.detail;
  }
  if (blocked) return { status: 'blocked', tries, ...blocked };
  return { status: 'unproven', tries, detail: `${tries} test(s) never reached a ${kind.means} call${last ? `: ${clean(last)}` : ''}.` };
}
const clean = (s) => short(redact(String(s)), 160);

// Runs until every design threat has a verdict. The agents end with it.
export async function verifyThreats({ open, files, readLines, current, apply, knowledge, agents = 1, signal, onStep = () => {}, onEvent = () => {} }) {
  const todo = current().threats.filter((t) => t.id.startsWith('D-') && t.test);
  const stats = { confirmed: 0, blocked: 0, unproven: 0 };
  if (!todo.length) return stats;
  const sandbox = open(files, readLines);
  let finished = 0;
  try {
    await pool(todo, agents, async (threat, i, agent) => {
      const step = (doing, file) => onStep({ pass: 'testing threats', doing, file, agent, n: finished, total: todo.length, round: 0 });
      step(`testing "${threat.title.slice(0, 50)}"`, threat.test.entry.file);
      try {
        const result = await testThreat({ sandbox, threat, entries: current().entries ?? [], knowledge, signal, onTry: (way, n, of) => step(`test ${n}/${of} · "${threat.title.slice(0, 40)}"`, way.file) });
        stats[result.status]++;
        // Read again here, so a decision made while the test ran is kept.
        const data = current();
        const old = data.findings.find((f) => f.threatId === threat.id);
        const acted = old && (old.decision || (old.fixStatus ?? 'todo') !== 'todo');
        let findings = data.findings.filter((f) => f.threatId !== threat.id || acted);
        if (result.status === 'confirmed' && !acted) findings = [...findings, proof(threat, result, readLines)];
        apply({
          ...data, findings,
          threats: data.threats.map((t) => (t.id === threat.id ? { ...t, files: [...new Set([...t.files, ...(result.sink ? [result.sink.file] : [])])], test: { ...t.test, status: result.status, detail: result.detail } } : t)),
          reviewed: { ...data.reviewed, [threat.id]: result.detail },
        });
        onEvent({ type: 'tested', id: threat.id, title: threat.title, status: result.status, tries: result.tries });
      } finally {
        onStep({ agent, done: true, n: ++finished, total: todo.length });
      }
    });
  } finally {
    sandbox?.close();
  }
  return stats;
}

// The finding a successful test leaves behind, at the line the payload reached.
function proof(threat, { detail, way, payload, sink }, readLines) {
  let lines = [];
  try { lines = readLines(sink.file); } catch { /* shown without code */ }
  const from = Math.max(1, sink.line - 4);
  const code = redact(lines[sink.line - 1] ?? '').trim().slice(0, 200);
  const fix = threat.test.fix || 'Stop the input from reaching this call unchanged.';
  return {
    threatId: threat.id, by: 'test', title: threat.title, severity: threat.severity, file: sink.file, startLine: sink.line, endLine: sink.line,
    why: threat.description, flow: [`${way.file}:${way.line}  input ${payload}`, `${sink.file}:${sink.line}  ${code}`], evidence: `Line ${sink.line}: ${code}`, fix, note: `Confirmed by a sandbox test. ${detail}`,
    remediation: { title: fix, before: code, after: '', effort: '', test: detail }, code: { start: from, lines: lines.slice(from - 1, sink.line + 4).map(redact) },
    decision: null, fixStatus: 'todo',
  };
}
