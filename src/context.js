// What the model is told. Every question about a file, and every chat reply, gets its context here,
// most useful first, so what is cut to fit the model is what matters least.
import { callsOf } from './knowledge.js';

const short = (s, n) => String(s ?? '').replace(/\s+/g, ' ').trim().slice(0, n);
const join = (parts, limit) => parts.filter(Boolean).join('\n').slice(0, limit);
const SAID = { accepted: 'a real problem', false_positive: 'a false positive' };
const decided = (decisions) => decisions.length && `The user has already decided: ${decisions.slice(-8).map((d) => `"${d.title}" in ${d.file} is ${SAID[d.decision] ?? d.decision}`).join('; ')}. Do not raise a false positive again.`;

export function fileContext(file, { data, graph, knowledge, alerts = [], memory, limit = 3000 }) {
  const { hld } = data;
  const node = graph?.nodes.get(file);
  const at = (items) => (items ?? []).filter((x) => x.file === file).map((x) => `line ${x.line} (${x.name})`).join(', ');
  const lld = hld?.lld?.[file];
  const known = alerts.filter((a) => a.file === file);
  return join([
    hld?.overview && `Project: ${hld.overview}`, decided(memory?.decisions(file) ?? []), data.boundaries?.length && `Trust boundaries: ${data.boundaries.join('; ')}`,
    hld?.summaries?.[file] && `This file: ${hld.summaries[file]}`,
    at(data.entries) && `Entry points: ${at(data.entries)}`, callsOf(knowledge, file), at(data.exits) && `Exit points: ${at(data.exits)}`,
    known.length && `CodeQL reports: ${known.map((a) => `${a.title} (line ${a.line})`).join('; ')}`,
    lld?.functions.length && `Functions: ${lld.functions.map((f) => `${f.name} takes ${f.input}; checks ${f.checks}; does ${f.danger}`).join(' | ')}`,
    lld?.flows.length && `Data flows: ${lld.flows.join(' | ')}`, lld?.missing.length && `Missing controls: ${lld.missing.join('; ')}`,
    node?.imports.length && `It uses: ${node.imports.join(', ')}`, node?.importedBy.length && `It is used by: ${node.importedBy.join(', ')}`,
  ], limit);
}

// What chat knows about the whole project from the scans so far.
export function projectContext(data, memory, limit = 2500) {
  const change = memory?.lastScan()?.change;
  return join([
    data.hld?.overview && `Project: ${short(data.hld.overview, 600)}`,
    data.boundaries?.length && `Trust boundaries: ${data.boundaries.join('; ')}`,
    data.threats?.length && `Threats:\n${data.threats.slice(0, 12).map((t) => `- ${t.severity}: ${short(t.description, 200)}`).join('\n')}`,
    change && `Since the scan before: ${change.added} new, ${change.gone} gone, ${change.same} unchanged.`,
    decided(memory?.decisions() ?? []),
  ], limit);
}
