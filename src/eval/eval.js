// Eval harness: measure how good the review is against known outcomes, so a change to a prompt, a class
// rule or a threshold can be judged by numbers instead of a hunch. This is the ground truth any
// self-improvement must answer to — without it, tuning optimises toward confident-but-wrong, which for a
// security tool means quietly dropping real findings.
//
// Labels come from two places:
//   - This project's own memory. Every finding you accepted is a label that says "a real issue is here";
//     every finding you rejected says "this place is safe, flagging it is a false positive." Free, and
//     specific to your codebase. Matched by file + the cited line of code (memory keeps the code, not a
//     number), so it is robust to the model rewording a title between runs.
//   - An on-disk corpus of cases: folders of code each with a labels file naming the lines that are
//     vulnerable (and, optionally, lines known to be safe). Matched by file + line.
import fs from 'node:fs';
import path from 'node:path';
import { counted } from '../shared/words.js';

const clean = (s) => String(s ?? '').replace(/\s+/g, ' ').trim();
const startOf = (f) => f.startLine ?? f.line ?? 1;
const endOf = (f) => f.endLine ?? startOf(f);
const codeOf = (f) => clean(f.remediation?.before ?? f.evidence ?? f.code ?? '');

// Every finding in a scan result, whether raised by the model (data.findings) or CodeQL (codeResults).
export const allFindings = (data) => [
  ...(data.findings ?? []),
  ...Object.entries(data.codeResults ?? {}).flatMap(([file, r]) => (r.findings ?? []).map((f) => ({ ...f, file }))),
];

// Turn the decisions kept in memory into labels. accepted -> a real issue should be found here; rejected
// -> this place is safe, so a finding here is a false positive.
export function labelsFromMemory(decisions = []) {
  return decisions
    .filter((d) => d.decision === 'accepted' || d.decision === 'rejected')
    .map((d) => ({ file: d.file, line: null, code: clean(d.line), title: clean(d.title), verdict: d.decision === 'accepted' ? 'vuln' : 'safe', source: 'memory' }));
}

// Does a finding sit at the place a label marks? By line when the label gives one (a corpus), otherwise
// by the cited code appearing in the finding (memory). The file must always match.
export function matches(finding, label, { tolerance = 3 } = {}) {
  if (!finding.file || finding.file !== label.file) return false;
  if (typeof label.line === 'number') return startOf(finding) - tolerance <= label.line && label.line <= endOf(finding) + tolerance;
  if (label.code) { const fc = codeOf(finding); return Boolean(fc) && (fc.includes(label.code) || label.code.includes(fc)); }
  return false;
}

const ratio = (num, den) => (den ? num / den : null);

// Score a scan's findings against a set of labels.
//   TP = a vuln label a finding matched.   FN = a vuln label nothing matched (a miss).
//   FP = a safe label a finding matched.    TN = a safe label nothing matched (correctly quiet).
// Findings that match no label are "extra" — new or simply unlabelled; a partial corpus cannot call them
// wrong, so they are reported, not scored. precision/recall use only the labelled places.
export function score(findings, labels, options = {}) {
  const rows = labels.map((label) => {
    const hit = findings.find((f) => matches(f, label, options));
    const kind = label.verdict === 'vuln' ? (hit ? 'TP' : 'FN') : (hit ? 'FP' : 'TN');
    return { label, kind, finding: hit ?? null };
  });
  const count = (k) => rows.filter((r) => r.kind === k).length;
  const [tp, fn, fp, tn] = ['TP', 'FN', 'FP', 'TN'].map(count);
  const matched = new Set(rows.map((r) => r.finding).filter(Boolean));
  const extra = findings.filter((f) => !matched.has(f) && !labels.some((l) => matches(f, l, options)));
  const precision = ratio(tp, tp + fp);
  const recall = ratio(tp, tp + fn);
  return {
    tp, fn, fp, tn,
    precision, recall,
    f1: precision != null && recall != null && precision + recall ? (2 * precision * recall) / (precision + recall) : null,
    fpRate: ratio(fp, fp + tn),
    labels: labels.length, extra: extra.length, extraFindings: extra, rows,
  };
}

// Add two scores together, for aggregating across corpus cases.
export function addScores(a, b) {
  const s = { tp: a.tp + b.tp, fn: a.fn + b.fn, fp: a.fp + b.fp, tn: a.tn + b.tn, labels: a.labels + b.labels, extra: a.extra + b.extra };
  s.precision = ratio(s.tp, s.tp + s.fp);
  s.recall = ratio(s.tp, s.tp + s.fn);
  s.f1 = s.precision != null && s.recall != null && s.precision + s.recall ? (2 * s.precision * s.recall) / (s.precision + s.recall) : null;
  s.fpRate = ratio(s.fp, s.fp + s.tn);
  return s;
}

const ZERO = { tp: 0, fn: 0, fp: 0, tn: 0, labels: 0, extra: 0 };
export const emptyScore = () => ({ ...ZERO, precision: null, recall: null, f1: null, fpRate: null });

const pct = (x) => (x == null ? 'n/a' : `${Math.round(x * 100)}%`);

// A short human report of a score.
export function scoreReport(s, { title = 'Eval', verbose = false } = {}) {
  const head = `**${title}**: ${counted(s.labels, 'label')} — recall ${pct(s.recall)} (${s.tp}/${s.tp + s.fn} real issues found), precision ${pct(s.precision)}, F1 ${pct(s.f1)}, false-positive rate ${pct(s.fpRate)} (${s.fp}/${s.fp + s.tn} safe places flagged). ${counted(s.extra, 'unlabelled finding')}.`;
  if (!verbose || !s.rows) return head;
  const misses = s.rows.filter((r) => r.kind === 'FN').map((r) => `  - MISS ${r.label.file}: ${r.label.title || r.label.code || r.label.line}`);
  const fps = s.rows.filter((r) => r.kind === 'FP').map((r) => `  - FALSE POSITIVE ${r.label.file}: ${r.label.title || r.label.code || r.label.line}`);
  const lines = [...misses, ...fps];
  return [head, ...(lines.length ? ['', ...lines] : [])].join('\n');
}

// --- on-disk corpus ----------------------------------------------------------------------------
// A corpus is a folder of case folders. Each case holds the code to scan plus one labels file,
// minutes-eval.json (or labels.json), shaped:
//   { "name": "sqli-basic", "labels": [ { "file": "app.py", "line": 42, "class": "sqli", "verdict": "vuln" },
//                                        { "file": "app.py", "line": 9, "verdict": "safe" } ] }
const LABEL_FILES = ['minutes-eval.json', 'labels.json'];

function readCase(root) {
  const named = LABEL_FILES.map((f) => path.join(root, f)).find((p) => fs.existsSync(p));
  if (!named) return null;
  let parsed;
  try { parsed = JSON.parse(fs.readFileSync(named, 'utf8')); } catch (err) { throw new Error(`${named}: ${err.message}`); }
  const labels = (parsed.labels ?? []).map((l) => ({
    file: String(l.file ?? ''),
    line: typeof l.line === 'number' ? l.line : null,
    code: clean(l.code ?? ''),
    class: l.class ? String(l.class) : undefined,
    title: clean(l.title ?? ''),
    verdict: l.verdict === 'safe' ? 'safe' : 'vuln',
    source: 'corpus',
  })).filter((l) => l.file && (l.line != null || l.code));
  return { name: String(parsed.name ?? path.basename(root)), root, labels };
}

// Load every case under a corpus directory (a case is a subfolder with a labels file; the top folder may
// itself be a single case).
export function loadCorpus(dir) {
  if (!fs.existsSync(dir)) throw new Error(`no such corpus directory: ${dir}`);
  const top = readCase(dir);
  if (top) return [top];
  const cases = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    const one = readCase(path.join(dir, entry.name));
    if (one) cases.push(one);
  }
  if (!cases.length) throw new Error(`no cases found in ${dir} (each case needs a ${LABEL_FILES[0]}).`);
  return cases.sort((a, b) => a.name.localeCompare(b.name));
}
