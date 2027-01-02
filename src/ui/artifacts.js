// The ARTIFACTS tab: reports made from your results, and where they are kept.
import { dfdMermaid, flowLine } from '../scan/dfd.js';
import { knowledgeJson } from '../analysis/knowledge.js';
import { clean, inView, spread } from './text.js';
import { STATUS, step, stepIn, passes, severe, bySeverity, stage, linesOf, dated, tail, part } from './parts.js';
import { emptyPage, note } from './empty.js';
import { PAGE } from './logo.js';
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

const section = (f) => [`### ${severe(f.severity).toUpperCase()}: ${f.title}`, '', `\`${f.file}\` ${linesOf(f)} · ${stage(f)[0]} · from reading code, not tested`, '',
  ...(f.verdict || f.also ? [`Validation: ${f.verdict ?? 'not validated'}${f.also ? `, found independently by ${f.also} too` : ''}`, ''] : []),
  f.why, '', ...(f.evidence ? [`**Evidence:** ${f.evidence}`, ''] : []), ...(f.fix ? [`**Fix:** ${f.fix}`, ''] : [])];
const tidy = (lines) => lines.join('\n').split('\n').map(clean).join('\n') + '\n';
const sorted = (list) => [...list].sort(bySeverity);

export function threatReport(data) {
  const found = allFindings(data);
  return tidy([`# Threat model: ${data.repo}`, '', ...(data.hld?.overview ? ['## Overview', '', data.hld.overview, ''] : []), '## Trust boundaries', '', ...data.boundaries.map((b) => `- ${b}`), '',
    ...(data.components?.length ? ['## Components', '', ...['stateless', 'stateful'].flatMap((state) => [`### ${state[0].toUpperCase()}${state.slice(1)}`, '', ...data.components.filter((c) => c.state === state).flatMap((c) => [`- **${c.name}** (${c.category}${c.technology ? `, ${c.technology}` : ''}): ${c.description}`, ...(c.data ? [`  - Data: ${c.data}`] : []), ...(c.files.length ? [`  - Files: ${c.files.join(', ')}`] : [])]), ''])] : []),
    ...data.threats.filter((t) => t.decision !== 'false_positive').flatMap((t) => {
      const mine = found.filter((f) => f.source === t.id || t.files.includes(f.file));
      return [`## ${t.id}`, '', t.description, '', `${t.stride} · ${t.severity} · ${stage(t)[0]}`, '', ...(t.flow ? [`Data flow: ${t.flow}`, ''] : []),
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
        ruleId: f.source, level: level[severe(f.severity)], message: { text: `${f.title}. ${f.why}` },
        locations: [{ physicalLocation: { artifactLocation: { uri: f.file.split('/').map(encodeURIComponent).join('/') },
          region: { startLine: Math.max(1, f.startLine), endLine: Math.max(1, f.startLine, f.endLine) } } }],
      })),
    }],
  }, null, 2) + '\n';
}

export const transcript = (log) => tidy(['# Chat', '', ...log.map((l) => ({ user: `**You:** ${l.text}\n`, assistant: `${l.text}\n`, tool: `- \`${l.text}\``, result: `  - ${l.text}`, error: `> ${l.text}`, note: `> ${l.text}` })[l.kind])]);

// `name` is the file you chose, or null until you do: then it is the newest. `file` is its place in the list.
export const newArtifacts = () => ({ file: 0, name: null, column: 0, scroll: 0, find: '' });
// A scan adds files above the one you are reading, which stays the chosen one.
const placeIn = (names, art) => {
  const at = names.indexOf(art.name);
  return Math.max(0, Math.min(at < 0 ? art.file : at, names.length - 1));
};
export const chooseArtifact = (art, name) => ({ ...art, name, scroll: 0 });

export function remediationPlan(data) {
  const order = ['todo', 'doing', 'done', 'accepted'];
  const list = sorted(allFindings(data))
    .sort((a, b) => order.indexOf(a.fixStatus ?? 'todo') - order.indexOf(b.fixStatus ?? 'todo'));
  return tidy([`# Remediation plan: ${data.repo}`, '', ...list.flatMap((f) => {
    const r = f.remediation ?? { title: f.fix, before: '', after: '', effort: '', test: '' };
    return [`## ${r.title}`, '', `Status: ${(STATUS[f.fixStatus] ?? STATUS.todo)[0]}${f.confirmed ? ' (a later review no longer reports it)' : ''} · ${severe(f.severity)} · effort ${r.effort || 'unknown'}`, '',
      `Finding: ${f.title} (\`${f.file}\` ${linesOf(f)})`, '',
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
const BUTTONS = [['t', 'threat model report'], ['c', 'code review report'], ['s', 'findings as SARIF'], ['h', 'save this chat']];

// What a saved file is, from its name: the kind, and when it was made, which the name gives in UTC.
const KINDS = { hld: 'High level design', lld: 'Low level design', dfd: 'Data flow diagram', 'knowledge-graph': 'Knowledge graph', 'threat-report': 'Threat model report', 'code-report': 'Code review report', findings: 'Findings as SARIF',
  'remediation-plan': 'Remediation plan', 'pentest-report': 'Pentest report', 'graph-file': 'Graph of one file', 'graph-repo': 'Graph of all files', chat: 'Chat' };
export function describeArtifact(name) {
  const [, kind, y, mo, d, h, mi, s] = /^(.+?)-(\d{4})(\d\d)(\d\d)-(\d\d)(\d\d)(\d\d)(?:-\d+)?\.\w+$/.exec(name) ?? [];
  return KINDS[kind] ? { what: KINDS[kind], when: dated(Date.UTC(y, mo - 1, d, h, mi, s)) } : { what: name, when: '' };
}

// The places of the files that pass the filter.
const shownArtifacts = (names, find) => names.flatMap((name, i) => (!find || passes(find, `${name} ${describeArtifact(name).what}`) ? [i] : []));
export function findArtifact(data, before, find) {
  const art = { ...before, find };
  const names = data.artifacts.list();
  const list = shownArtifacts(names, find);
  return !find || !list.length || list.includes(placeIn(names, art)) ? art : chooseArtifact(art, names[list[0]]);
}

// Returns { art }, with { copy } for the path of a file to copy.
export function artifactKey(data, art, key, log) {
  const delta = step(key);
  const by = { pageup: -10, pagedown: 10 }[key] ?? (art.column === 1 ? delta : 0);
  if (['tab', 'left', 'right'].includes(key)) return { art: { ...art, column: 1 - art.column } };
  const names = data.artifacts.list();
  const at = placeIn(names, art);
  const name = names[at];
  if (by) return { art: { ...art, name: name ?? null, scroll: Math.max(0, art.scroll + by) } };
  if (delta) return { art: chooseArtifact(art, names[stepIn(shownArtifacts(names, art.find), at, delta)] ?? null) };
  if (key === 'y' && name) return { art, copy: data.artifacts.path?.(name) ?? name };
  const make = key === 'h' ? ['chat', 'md', () => transcript(log)] : MAKE[key];
  if (!make) return { art };
  try {
    const [kind, ext, build] = make;
    const made = data.artifacts.write(kind, ext, build(data));
    return { art: { ...chooseArtifact(art, made), find: '', note: `Saved ${made}.` } };
  } catch (err) {
    return { art: { ...art, note: `✗ ${err.message}` } };
  }
}

const NOTHING = { art: PAGE, title: 'No reports yet', about: 'Reports, diagrams and exports are kept here, in .harness/artifacts. A scan writes them too.', boxes: [
  { name: 'THREAT MODEL', notes: note('who could attack, how,', 'and what to do about it') },
  { name: 'CODE REVIEW', notes: note('every finding with its', 'evidence and its fix') },
  { name: 'SARIF', notes: note('for GitHub code scanning', 'and other security tools') },
], actions: [BUTTONS.slice(0, 3).flatMap(([key, text], i) => [[i ? '  ' : '', ''], [` ${key}  ${text} `, i ? 'pill' : 'bar', { press: key }]])] };

// A saved file is never written again, so what it holds is read and laid out once.
let read = {};
function preview(data, name, w) {
  if (read.name !== name || read.w !== w || read.from !== data.artifacts) {
    const text = data.artifacts.read(name);
    read = { name, w, from: data.artifacts, lines: isMarkdown(name) ? markdown(text, w) : text.split('\n').slice(0, 2000).map((line) => highlight(clean(line), 'x.js')) };
  }
  return read.lines;
}

export function artifactColumns(data, art, widths, height) {
  const names = data.artifacts.list();
  art.file = placeIn(names, art);
  const name = names[art.file];
  const list = shownArtifacts(names, art.find);
  const at = list.indexOf(art.file);
  const head = [
    [['MAKE', 'brand']], ...BUTTONS.map(([key, text]) => [[` ${key} `, 'bar', { press: key }], [` ${text} `, '', { press: key }]]),
    [], [['SAVED', 'brand']],
  ];
  const rows = Math.max(1, height - head.length);
  const top = (art.top = at < 0 ? 0 : inView(art.top, at, at + 1, rows, list.length));
  const left = Object.assign([...head, ...list.slice(top, top + rows).map((i) => {
    const on = i === art.file;
    const { what, when } = describeArtifact(names[i]);
    return spread([[on ? '▌' : ' ', 'teal'], [tail(what, widths[0] - 4 - when.length), on ? 'bold' : '']], [[when, 'dim']], widths[0] - 2).map(([text, look]) => [text, look, { artifact: names[i] }]);
  })], { above: top, below: Math.max(0, list.length - top - rows), found: [list.length, names.length] });
  if (!list.length) left.push([[names.length ? ' Nothing matches the filter.' : ' nothing yet', 'dim']]);

  const titles = [{ name: 'ARTIFACTS', more: at < 0 ? '' : `${at + 1} of ${list.length}` }, { name: 'PREVIEW', more: name ?? '' }];
  if (!name) return { titles, blocks: [left, emptyPage(NOTHING, widths[1] - 2, height)] };
  let right;
  try { right = preview(data, name, widths[1] - 2); } catch (err) { right = [[[err.message, 'critical']]]; }
  art.scroll = Math.min(art.scroll, Math.max(0, right.length - height));
  return { titles, blocks: [left, part(right, art.scroll, height)] };
}
