// Scans a repository and builds everything the tabs show.
import { ACTORS, ASSETS, THREATS, matchRules, redact, scannable } from './rules.js';
import { hashOf } from './code-review.js';

const MAX_FINDINGS = 300;

// Identifies a finding across scans, even when lines above it move.
export const keyOf = (f) => `${f.rule}|${f.file}|${f.evidence}`;

function findingFrom({ rule, line, text }, file, lines) {
  const from = Math.max(1, line - 4);
  const shown = redact(text.trim()).slice(0, 200);
  return {
    threatId: rule.cat, rule: rule.id, title: rule.title, severity: rule.severity, file, startLine: line, endLine: line,
    why: rule.why, flow: [], evidence: `Line ${line}: ${shown}`, fix: rule.fix,
    remediation: { title: rule.fix, before: shown, after: '', effort: '', test: '' },
    code: { start: from, lines: lines.slice(from - 1, line + 4).map(redact) },
    decision: null, fixStatus: 'todo',
  };
}

// `data` is what is on screen now. Your decisions, fix status and edits are carried over.
export function scan(data, files, readLines) {
  const found = [];
  const codeResults = {};
  const unread = new Set();
  let scanned = 0;
  for (const file of files.filter(scannable)) {
    let lines;
    try { lines = readLines(file); } catch { unread.add(file); continue; }
    scanned++;
    const hits = matchRules(file, lines);
    found.push(...hits.map((h) => findingFrom(h, file, lines)));
    codeResults[file] = { ...data.codeResults?.[file], summary: hits.length ? '' : 'No rule matched. Rules catch common mistakes only.', findings: data.codeResults?.[file]?.findings?.filter((f) => !f.rule) ?? [], hash: hashOf(lines) };
  }
  const dropped = Math.max(0, found.length - MAX_FINDINGS);
  found.splice(MAX_FINDINGS);

  // Evidence holds the line number, so match on the code itself.
  const same = (a, b) => a.rule === b.rule && a.file === b.file && a.remediation.before === b.remediation.before;
  const old = data.findings.filter((f) => f.rule);
  const taken = new Set();
  const fresh = found.map((f) => {
    const before = old.find((o) => !taken.has(o) && same(o, f));
    if (!before) return f;
    taken.add(before);
    const reopened = before.fixStatus === 'done';
    return { ...f, decision: before.decision, fixStatus: reopened ? 'todo' : before.fixStatus, reopened, note: before.note };
  });
  // A fix marked done whose line no longer matches is confirmed. Unreadable files are left as they were.
  const gone = old.filter((o) => !taken.has(o));
  const confirmed = gone.filter((o) => o.fixStatus === 'done' && !unread.has(o.file)).map((o) => ({ ...o, confirmed: true }));
  const findings = [...data.findings.filter((f) => !f.rule), ...fresh, ...gone.filter((o) => unread.has(o.file)), ...confirmed];

  // Threats you edited or added are kept. A generated one stays only while something supports it.
  const used = new Set(findings.map((f) => f.threatId));
  const generated = Object.entries(THREATS).filter(([id]) => used.has(id)).map(([id, t]) => ({ id, ...t, files: [...new Set(findings.filter((f) => f.threatId === id).map((f) => f.file))] }));
  const mine = (data.threats ?? []).filter((t) => !(t.id in THREATS));
  const threats = [...generated.map((g) => ({ ...g, ...(data.threats ?? []).find((t) => t.id === g.id), files: g.files })), ...mine];
  const catalog = (saved, all, field) => [...saved, ...all.filter((a) => threats.some((t) => t[field]?.includes(a.id)) && !saved.some((s) => s.id === a.id))];
  const reviewed = Object.fromEntries(generated.map((t) => [t.id, `Rule scan of ${scanned} file(s).`]));

  return {
    data: {
      ...data,
      boundaries: data.boundaries?.length ? data.boundaries : ['outside input > this code > its data and server'],
      actors: catalog(data.actors ?? [], ACTORS, 'actors'),
      assets: catalog(data.assets ?? [], ASSETS, 'assets'),
      threats, findings, codeResults, files,
      reviewed: { ...data.reviewed, ...reviewed },
    },
    scanned, dropped, unread: unread.size, found: fresh.length,
  };
}

// The findings the model has not yet commented on, worst first.
export const needingNotes = (findings, limit = 20) => ['critical', 'high', 'medium', 'low']
  .flatMap((s) => findings.filter((f) => f.severity === s && f.rule && !f.note && !f.confirmed)).slice(0, limit);
