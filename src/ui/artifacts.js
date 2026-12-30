// The ARTIFACTS tab: reports made from your results, and where they are kept.
import { dfdMermaid, flowLine } from '../scan/dfd.js';
import { knowledgeJson } from '../analysis/knowledge.js';
import { wrap, clean, inView } from './text.js';
import { markdown, isMarkdown } from './markdown.js';
import { highlight } from './highlight.js';

const stamp = (date) => date.toISOString().slice(0, 19).replace(/[-:]/g, '').replace('T', '-');
export const artifactName = (kind, ext, n = 1) => `${kind}-${stamp(new Date())}${n > 1 ? `-${n}` : ''}.${ext}`;

// For the demo: the same interface as the folder on disk, kept in memory.
export function memoryArtifacts() {
  const files = new Map();
  return {
    list: () => [...files.keys()].reverse(),
    read: (name) => files.get(name),
    write: (kind, ext, text) => {
      let n = 1;
      while (files.has(artifactName(kind, ext, n))) n++;
      const name = artifactName(kind, ext, n);
      files.set(name, text);
      return name;
    },
  };
}

// Findings from both review tabs, without the ones marked false positive.
export function allFindings(data) {
  const fromThreats = data.findings.map((f) => ({ ...f, source: f.threatId }));
  const fromFiles = Object.entries(data.codeResults ?? {}).flatMap(([file, r]) => r.findings.map((f) => ({ ...f, file, source: 'code-review' })));
  return [...fromThreats, ...fromFiles].filter((f) => f.decision !== 'false_positive');
}

const ORDER = ['critical', 'high', 'medium', 'low'];
const section = (f) => [`### ${f.severity.toUpperCase()}: ${f.title}`, '', `\`${f.file}\` lines ${f.startLine}-${f.endLine} · ${f.decision ?? 'open'} · from reading code, not tested`, '',
  ...(f.verdict || f.also ? [`Validation: ${f.verdict ?? 'not validated'}${f.also ? `, found independently by ${f.also} too` : ''}`, ''] : []),
  f.why, '', '**Evidence:** ' + f.evidence, '', '**Fix:** ' + f.fix, ''];
const tidy = (lines) => lines.join('\n').split('\n').map(clean).join('\n') + '\n';
const sorted = (list) => [...list].sort((a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity));

export function threatReport(data) {
  const found = allFindings(data);
  return tidy([`# Threat model: ${data.repo}`, '', ...(data.hld?.overview ? ['## Overview', '', data.hld.overview, ''] : []), '## Trust boundaries', '', ...data.boundaries.map((b) => `- ${b}`), '',
    ...(data.components?.length ? ['## Components', '', ...['stateless', 'stateful'].flatMap((state) => [`### ${state[0].toUpperCase()}${state.slice(1)}`, '', ...data.components.filter((c) => c.state === state).flatMap((c) => [`- **${c.name}** (${c.category}${c.technology ? `, ${c.technology}` : ''}): ${c.description}`, ...(c.data ? [`  - Data: ${c.data}`] : []), ...(c.files.length ? [`  - Files: ${c.files.join(', ')}`] : [])]), ''])] : []),
    ...data.threats.flatMap((t) => {
      const mine = found.filter((f) => f.source === t.id || t.files.includes(f.file));
      return [`## ${t.id}`, '', t.description, '', `${t.stride} · ${t.severity}`, '', ...(t.flow ? [`Data flow: ${t.flow}`, ''] : []),
        ...(t.why ? [`**Why:** ${t.why}`, ''] : []),
        ...(t.rating ? [`**Why this rating:** ${t.rating}`, ''] : []),
        ...(t.mitigation ? [`**Mitigation:** ${t.mitigation}`, ''] : []),
        ...(mine.length ? [`Code findings in its files: ${mine.length}. See the code review report.`, ''] : [])];
    })]);
}

export function codeReport(data) {
  const results = data.codeResults ?? {};
  // A file CodeQL reported on is listed even if the model did not read it.
  const entries = [...new Set([...Object.keys(results), ...data.findings.map((f) => f.file)])].map((file) => [file, results[file] ?? { findings: [] }]);
  return tidy([`# Code review: ${data.repo}`, '', `Files reviewed: ${Object.keys(results).length} of ${data.files?.length ?? 0}. Files not listed were not reviewed.`, '',
    ...entries.flatMap(([file, r]) => {
      const mine = [...r.findings.map((f) => ({ ...f, file })), ...data.findings.filter((f) => f.file === file)].filter((f) => f.decision !== 'false_positive');
      return [`## ${file}`, '', ...(mine.length ? sorted(mine).flatMap(section) : ['No findings.', ''])];
    })]);
}

export function sarif(data) {
  const level = { critical: 'error', high: 'error', medium: 'warning', low: 'note' };
  const found = sorted(allFindings(data));
  return JSON.stringify({
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json', version: '2.1.0',
    runs: [{
      tool: { driver: { name: 'minutes', rules: [...new Set(found.map((f) => f.source))].map((id) => ({ id })) } },
      results: found.map((f) => ({
        ruleId: f.source, level: level[f.severity], message: { text: `${f.title}. ${f.why}` },
        locations: [{ physicalLocation: { artifactLocation: { uri: f.file.split('/').map(encodeURIComponent).join('/') },
          region: { startLine: Math.max(1, f.startLine), endLine: Math.max(1, f.startLine, f.endLine) } } }],
      })),
    }],
  }, null, 2) + '\n';
}

export const transcript = (log) => tidy(['# Chat', '', ...log.map((l) => ({ user: `**You:** ${l.text}\n`, assistant: `${l.text}\n`, tool: `- \`${l.text}\``, result: `  - ${l.text}`, error: `> ${l.text}`, note: `> ${l.text}` })[l.kind])]);

export const newArtifacts = () => ({ file: 0, column: 0, scroll: 0, note: '' });

export function remediationPlan(data) {
  const order = ['todo', 'doing', 'done', 'accepted'];
  const list = sorted(allFindings(data))
    .sort((a, b) => order.indexOf(a.fixStatus ?? 'todo') - order.indexOf(b.fixStatus ?? 'todo'));
  return tidy([`# Remediation plan: ${data.repo}`, '', ...list.flatMap((f) => {
    const r = f.remediation ?? { title: f.fix, before: '', after: '', effort: '', test: '' };
    return [`## ${r.title}`, '', `Status: ${f.fixStatus ?? 'todo'}${f.confirmed ? ' (a later review no longer reports it)' : ''} · ${f.severity} · effort ${r.effort || 'unknown'}`, '',
      `Finding: ${f.title} (\`${f.file}\` lines ${f.startLine}-${f.endLine})`, '',
      ...(r.after ? ['```', ...r.before.split('\n').map((l) => `- ${l}`), ...r.after.split('\n').map((l) => `+ ${l}`), '```', ''] : []), ...(r.test ? [`Test: ${r.test}`, ''] : [])];
  })]);
}

export function lldReport(data) {
  return tidy([`# Low level design: ${data.repo}`, '', 'Written by a local model from the source, the code graphs and CodeQL. Check it before relying on it.', '',
    ...Object.entries(data.hld.lld).flatMap(([file, d]) => [`## ${file}`, '', ...d.functions.map((f) => `- **${f.name}**: takes ${f.input}; checks ${f.checks}; does ${f.danger}`), '',
      ...(d.flows.length ? ['Data flows:', '', ...d.flows.map((x) => `- ${x}`), ''] : []), ...(d.missing.length ? ['Missing controls:', '', ...d.missing.map((x) => `- ${x}`), ''] : [])])]);
}

export function dfdReport(data) {
  const d = data.dfd;
  const list = (title, items) => (items.length ? [`## ${title}`, '', ...items.map((x) => `- ${x}`), ''] : []);
  return tidy([`# Data flow diagram: ${data.repo}`, '', 'Drawn from the design, the entry and exit points and the calls between files. Check it before relying on it.', '',
    '```mermaid', ...dfdMermaid(d).trimEnd().split('\n'), '```', '',
    ...list('External entities', d.externals), ...list('Processes', d.processes.map((p) => `${p.name} (${p.files.join(', ')})`)), ...list('Data stores', d.stores), ...list('Data flows', d.flows.map(flowLine))]);
}

// Written after every scan, so ARTIFACTS has them.
export function hldReport(data) {
  const h = data.hld;
  const list = (title, items) => (items?.length ? [`## ${title}`, '', ...items.map((x) => `- ${x}`), ''] : []);
  return tidy([`# High level design: ${data.repo}`, '', 'Written by a local model from the source. Check it before relying on it.', '', h.overview, '',
    ...list('Components', h.components?.map((c) => `**${c.name}**: ${c.role} (${c.files.join(', ')})`)),
    ...list('Entry points', data.entries?.length ? data.entries.map((e) => `${e.name}: ${e.data} (${e.file}:${e.line})`) : h.entryPoints),
    ...list('Exit points', data.exits?.map((e) => `${e.name}: ${e.data} (${e.file}:${e.line})`)), ...list('Data stores', h.dataStores), ...list('External services', h.external), ...list('Trust boundaries', data.boundaries),
    ...list('Assets', data.assets?.map((a) => `${a.name}: ${a.sensitivity}, ${a.location}${a.why ? `. Why: ${a.why}` : ''}`)), ...list('Threat actors', data.actors?.map((a) => `${a.name}: ${a.goal} (${a.access})${a.why ? `. Why: ${a.why}` : ''}`)),
    '## Code graph', '', '```mermaid', ...h.graph.trimEnd().split('\n'), '```', '']);
}

export function writeReports(data) {
  if (data.hld) data.artifacts.write('hld', 'md', hldReport(data));
  if (data.hld?.lld && Object.keys(data.hld.lld).length) data.artifacts.write('lld', 'md', lldReport(data));
  if (data.dfd) data.artifacts.write('dfd', 'md', dfdReport(data));
  if (data.knowledge) data.artifacts.write('knowledge-graph', 'json', knowledgeJson(data.knowledge));
  data.artifacts.write('threat-report', 'md', threatReport(data));
  data.artifacts.write('code-report', 'md', codeReport(data));
  data.artifacts.write('findings', 'sarif', sarif(data));
}

const MAKE = { t: ['threat-report', 'md', threatReport], c: ['code-report', 'md', codeReport], s: ['findings', 'sarif', sarif] };

export function artifactKey(data, art, key, log) {
  const delta = key === 'up' || key === 'k' ? -1 : key === 'down' || key === 'j' ? 1 : 0;
  if (['tab', 'left', 'right'].includes(key)) return { ...art, column: 1 - art.column };
  if (delta && art.column === 1) return { ...art, scroll: Math.max(0, art.scroll + delta) };
  if (delta) return { ...art, file: Math.max(0, Math.min(data.artifacts.list().length - 1, art.file + delta)), scroll: 0, note: '' };
  const make = key === 'h' ? ['chat', 'md', () => transcript(log)] : MAKE[key];
  if (!make) return art;
  try {
    const [kind, ext, build] = make;
    const name = data.artifacts.write(kind, ext, build(data));
    return { ...art, file: Math.max(0, data.artifacts.list().indexOf(name)), scroll: 0, note: `Saved ${name}` };
  } catch (err) {
    return { ...art, note: err.message };
  }
}

export function artifactColumns(data, art, widths, height) {
  const names = data.artifacts.list();
  art.file = Math.max(0, Math.min(art.file, names.length - 1));
  const name = names[art.file];
  // The names start below the nine lines of choices.
  const top = (art.top = inView(art.top, art.file, art.file + 1, Math.max(1, height - 9), names.length));
  const left = [
    ...(art.note ? [...wrap(art.note, widths[0] - 2).map((t) => [[t, 'green']]), []] : []),
    [['MAKE', 'brand']],
    ...[['t', 'threat model report'], ['c', 'code review report'], ['s', 'findings as SARIF'], ['h', 'save this chat']].map(([k, d]) => [[` ${k}  `, 'tealBold'], [d, 'dim']]),
    [], [['SAVED', 'brand']],
    ...names.slice(top).map((n, i) => [[top + i === art.file ? '▌' : ' ', 'teal', { artifact: top + i }], [n, top + i === art.file ? 'bold' : '', { artifact: top + i }]]),
  ];
  if (!names.length) left.push([[' nothing yet', 'dim']]);

  let right = [[['Press t, c, s or h to make one.', 'dim']]];
  if (name) {
    let text = '';
    try { text = data.artifacts.read(name); } catch (err) { text = err.message; }
    right = isMarkdown(name) ? markdown(text, widths[1] - 2) : text.split('\n').slice(0, 2000).map((line) => highlight(clean(line), 'x.js'));
  }
  art.scroll = Math.min(art.scroll, Math.max(0, right.length - height));
  return { titles: ['ARTIFACTS', `PREVIEW  ${name ?? ''}`], blocks: [left, right.slice(art.scroll)] };
}
