// Reachability: is a finding actually reachable from somewhere untrusted input comes in? A flat list of
// findings wastes a reviewer's time on bugs that nothing can trigger. Using the call graph (from Graphify)
// and the entry points the scan already found, we ask, for each finding, whether a chain of calls leads
// from an entry point to the function the finding sits in.
//
// This is call-graph reachability, a strong proxy for taint — not a data-flow proof. A path means the sink
// can be reached; it does not prove attacker data arrives unsanitised. No path from a known entry is the
// useful half: it marks findings that are far likelier to be dead code, internal-only, or false positives.
import { counted } from '../shared/words.js';

// The function that contains a line: of the symbols in that file, the last one that begins on or before
// the line. Symbols are sorted by line, so functions span from their line to just before the next one.
export function containingSymbol(knowledge, file, line) {
  const inFile = knowledge?.byFile?.get(file);
  if (!inFile?.length) return null;
  let found = null;
  for (const s of inFile) { if (s.line <= line) found = s; else break; }
  return found;
}

// Every symbol id that can reach `id` by following "is called by" edges (its transitive callers).
function ancestors(knowledge, id, cap = 20000) {
  const seen = new Set();
  const queue = [id];
  while (queue.length) {
    const s = knowledge.symbols.get(queue.shift());
    if (!s) continue;
    for (const caller of s.calledBy) if (!seen.has(caller)) { seen.add(caller); queue.push(caller); if (seen.size >= cap) return seen; }
  }
  return seen;
}

// The shortest call path from `from` to `to` as a list of symbol ids, or null if none exists.
function callPath(knowledge, from, to) {
  if (from === to) return [from];
  const prev = new Map([[from, null]]);
  const queue = [from];
  while (queue.length) {
    const cur = queue.shift();
    if (cur === to) break;
    const s = knowledge.symbols.get(cur);
    if (!s) continue;
    for (const next of s.calls) if (!prev.has(next)) { prev.set(next, cur); queue.push(next); }
  }
  if (!prev.has(to)) return null;
  const out = [];
  for (let c = to; c != null; c = prev.get(c)) out.unshift(c);
  return out;
}

// Map each entry point to the symbol that contains it, so a reached symbol can name the entry it came from.
function entrySymbols(knowledge, entries) {
  const byId = new Map();
  for (const e of entries ?? []) {
    const s = containingSymbol(knowledge, e.file, e.line);
    if (s && !byId.has(s.id)) byId.set(s.id, e);
  }
  return byId;
}

const labelOf = (knowledge, id) => { const s = knowledge.symbols.get(id); return s ? `${s.name} (${s.file}:${s.line})` : id; };
const entryName = (e) => e.route || e.name || `${e.file}:${e.line}`;

// Decide one finding's reachability against a prepared map of entry symbols.
function reachOne(knowledge, entryMap, sink) {
  if (!sink) return { status: 'unknown', reason: 'no function found at this line in the call graph' };
  // The finding's own function is an entry point: input arrives right here.
  if (entryMap.has(sink.id)) return { status: 'reachable', via: entryMap.get(sink.id), depth: 0, path: [sink.id] };
  const anc = ancestors(knowledge, sink.id);
  // Among the entry functions that can reach this sink, keep the one with the shortest call path.
  let best = null;
  for (const id of entryMap.keys()) {
    if (!anc.has(id)) continue;
    const path = callPath(knowledge, id, sink.id);
    if (path && (!best || path.length < best.path.length)) best = { via: entryMap.get(id), path };
  }
  if (best) return { status: 'reachable', via: best.via, depth: best.path.length - 1, path: best.path };
  return { status: 'no-path', reason: 'no call path from a known entry point' };
}

const findingLine = (f) => f.startLine ?? f.line ?? 1;
const allFindings = (data) => [...(data.findings ?? []), ...Object.entries(data.codeResults ?? {}).flatMap(([file, r]) => (r.findings ?? []).map((f) => ({ ...f, file })))];

// Work out reachability for every finding. Returns one row each, plus totals.
export function analyzeReach(data, knowledge) {
  const findings = allFindings(data);
  if (!knowledge || !knowledge.symbols?.size) return { ready: false, rows: [], totals: {}, findings: findings.length };
  const entryMap = entrySymbols(knowledge, data.entries);
  const rows = findings.map((f) => {
    const sink = containingSymbol(knowledge, f.file, findingLine(f));
    const result = reachOne(knowledge, entryMap, sink);
    return { finding: f, symbol: sink, ...result };
  });
  const totals = rows.reduce((n, r) => { n[r.status] = (n[r.status] ?? 0) + 1; return n; }, {});
  return { ready: true, rows, totals, entries: entryMap.size, findings: findings.length };
}

const RANK = { critical: 4, high: 3, medium: 2, low: 1, unknown: 0, info: 0 };
const ORDER = { reachable: 0, unknown: 1, 'no-path': 2 };

// The markdown shown in chat for a /reach run.
export function reachReport(analysis, knowledge) {
  if (!analysis.ready) {
    return analysis.findings
      ? '**Reachability**: this needs the call graph, which Graphify builds. Install it with `uv tool install graphifyy`, then run a scan and try again.'
      : '**Reachability**: no findings yet. Run `/scan` (or `/code`/`/swarm`) first, then `/reach`.';
  }
  if (!analysis.findings) return '**Reachability**: no findings to trace. Run a scan first.';
  const t = analysis.totals;
  const head = `**Reachability** (call graph): ${counted(analysis.findings, 'finding')} against ${counted(analysis.entries, 'entry point')} — ${t.reachable ?? 0} reachable, ${t['no-path'] ?? 0} with no path from an entry, ${t.unknown ?? 0} not in the graph.`;
  // Worst, then reachable first: a reachable critical is what a reviewer should open now.
  const rows = [...analysis.rows].sort((a, b) =>
    ORDER[a.status] - ORDER[b.status] || (RANK[b.finding.severity] ?? 0) - (RANK[a.finding.severity] ?? 0));
  const line = (r) => {
    const f = r.finding;
    const where = `\`${f.file}:${findingLine(f)}\``;
    const head2 = `- ${f.severity ? `${f.severity} ` : ''}${f.title} ${where}`;
    if (r.status === 'reachable') {
      const via = `reachable from **${entryName(r.via)}**${r.depth ? ` in ${counted(r.depth, 'call')}` : ' (input arrives here)'}`;
      const path = r.path.length > 1 ? `\n    path: ${r.path.map((id) => labelOf(knowledge, id)).join(' → ')}` : '';
      return `${head2}\n    ${via}${path}`;
    }
    if (r.status === 'no-path') return `${head2}\n    no call path from a known entry point — check whether anything external can trigger it`;
    return `${head2}\n    ${r.reason}`;
  };
  return [head, '',
    ...rows.slice(0, 40).map(line),
    ...(rows.length > 40 ? [`\n…and ${rows.length - 40} more.`] : []),
    '\nThis is call-graph reachability, not a data-flow proof: a path shows the function can be reached, not that attacker data reaches it unchecked. "No path" is a strong hint the finding is unreachable or internal, worth a second look before you spend time on it.'].join('\n');
}
