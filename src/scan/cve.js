// Known-CVE lookup for the project's dependencies, backed by OSV.dev (https://osv.dev), which is free
// and needs no key. We read the repository's lock files, ask OSV which of those exact versions have
// advisories, and report each with its severity and the version that fixes it.
//
// minutes is built to run locally, so the network may be absent. Every call degrades gracefully: if
// OSV cannot be reached, we say so rather than throw, and nothing else in the app depends on it.
import { counted } from '../shared/words.js';

const OSV = 'https://api.osv.dev';

// --- reading lock files -----------------------------------------------------------------------
// Each entry turns a file into a list of { name, version, ecosystem } using only what is pinned in
// the lock file, so every version we send to OSV is one that is actually installed.

const clean = (s) => String(s ?? '').trim();
const dedupe = (pkgs) => {
  const seen = new Map();
  for (const p of pkgs) if (p.name && p.version) seen.set(`${p.ecosystem}\u0000${p.name}\u0000${p.version}`, p);
  return [...seen.values()];
};

function npmLock(text) {
  let json;
  try { json = JSON.parse(text); } catch { return []; }
  const out = [];
  // lockfileVersion 2/3: a "packages" map keyed by node_modules path.
  for (const [where, info] of Object.entries(json.packages ?? {})) {
    if (!where || !info?.version) continue;
    const name = info.name ?? where.split('node_modules/').pop();
    if (name) out.push({ name, version: clean(info.version), ecosystem: 'npm' });
  }
  // lockfileVersion 1: a nested "dependencies" tree.
  const walk = (deps) => {
    for (const [name, info] of Object.entries(deps ?? {})) {
      if (info?.version) out.push({ name, version: clean(info.version), ecosystem: 'npm' });
      if (info?.dependencies) walk(info.dependencies);
    }
  };
  walk(json.dependencies);
  return out;
}

function yarnLock(text) {
  // yarn.lock is not JSON: blocks of "name@range:" headers followed by an indented "version".
  const out = [];
  let names = [];
  for (const raw of text.split('\n')) {
    const line = raw.replace(/\r$/, '');
    if (line && !/^\s/.test(line) && line.endsWith(':')) {
      names = line.slice(0, -1).split(',').map((s) => {
        const spec = clean(s).replace(/^"|"$/g, '');
        const at = spec.lastIndexOf('@');
        return at > 0 ? spec.slice(0, at) : spec;
      });
    } else {
      const m = line.match(/^\s+version:?\s+"?([^"]+)"?\s*$/);
      if (m) for (const name of names) if (name) out.push({ name, version: clean(m[1]), ecosystem: 'npm' });
    }
  }
  return out;
}

function pnpmLock(text) {
  // pnpm-lock.yaml keys look like "/lodash@4.17.21:" or "  /lodash/4.17.21:".
  const out = [];
  for (const raw of text.split('\n')) {
    const m = raw.match(/^\s+\/?(@?[^\s:/]+(?:\/[^\s:/]+)?)[@/](\d[^\s:(]*)[:(]/);
    if (m) out.push({ name: m[1], version: clean(m[2]), ecosystem: 'npm' });
  }
  return out;
}

function requirementsTxt(text) {
  // Only fully pinned "pkg==1.2.3" lines; ranges cannot be checked against a single version.
  const out = [];
  for (const raw of text.split('\n')) {
    const line = raw.replace(/#.*/, '').trim();
    const m = line.match(/^([A-Za-z0-9._-]+)\s*==\s*([A-Za-z0-9._!+-]+)/);
    if (m) out.push({ name: m[1], version: clean(m[2]), ecosystem: 'PyPI' });
  }
  return out;
}

function pipfileLock(text) {
  let json;
  try { json = JSON.parse(text); } catch { return []; }
  const out = [];
  for (const section of ['default', 'develop']) {
    for (const [name, info] of Object.entries(json[section] ?? {})) {
      const v = clean(info?.version).replace(/^==/, '');
      if (v) out.push({ name, version: v, ecosystem: 'PyPI' });
    }
  }
  return out;
}

function poetryLock(text) {
  // poetry.lock is TOML with repeated [[package]] name=/version= pairs.
  const out = [];
  let name = '';
  for (const raw of text.split('\n')) {
    const line = raw.trim();
    if (line === '[[package]]') { name = ''; continue; }
    const n = line.match(/^name\s*=\s*"([^"]+)"/);
    if (n) { name = n[1]; continue; }
    const v = line.match(/^version\s*=\s*"([^"]+)"/);
    if (v && name) { out.push({ name, version: clean(v[1]), ecosystem: 'PyPI' }); name = ''; }
  }
  return out;
}

function goSum(text) {
  // go.sum has "module version/go.mod hash" lines; take the module versions (drop the /go.mod rows).
  const out = [];
  for (const raw of text.split('\n')) {
    const m = raw.match(/^(\S+)\s+v(\S+?)(?:\/go\.mod)?\s+h1:/);
    if (m && !raw.includes('/go.mod')) out.push({ name: m[1], version: `v${clean(m[2])}`, ecosystem: 'Go' });
  }
  return out;
}

function cargoLock(text) {
  const out = [];
  let name = '';
  for (const raw of text.split('\n')) {
    const line = raw.trim();
    if (line === '[[package]]') { name = ''; continue; }
    const n = line.match(/^name\s*=\s*"([^"]+)"/);
    if (n) { name = n[1]; continue; }
    const v = line.match(/^version\s*=\s*"([^"]+)"/);
    if (v && name) { out.push({ name, version: clean(v[1]), ecosystem: 'crates.io' }); name = ''; }
  }
  return out;
}

function gemfileLock(text) {
  // Gemfile.lock lists "    name (1.2.3)" under specs:.
  const out = [];
  let inSpecs = false;
  for (const raw of text.split('\n')) {
    if (/^\s{2}specs:/.test(raw)) { inSpecs = true; continue; }
    if (inSpecs && /^\S/.test(raw)) inSpecs = false;
    const m = raw.match(/^\s{4}([A-Za-z0-9._-]+) \(([^)]+)\)/);
    if (inSpecs && m) out.push({ name: m[1], version: clean(m[2]), ecosystem: 'RubyGems' });
  }
  return out;
}

function composerLock(text) {
  let json;
  try { json = JSON.parse(text); } catch { return []; }
  const out = [];
  for (const section of ['packages', 'packages-dev']) {
    for (const p of json[section] ?? []) if (p?.name && p?.version) out.push({ name: p.name, version: clean(p.version).replace(/^v/, ''), ecosystem: 'Packagist' });
  }
  return out;
}

// Which file name maps to which parser. The base name is matched case-sensitively.
const LOCK_FILES = [
  ['package-lock.json', npmLock], ['npm-shrinkwrap.json', npmLock], ['yarn.lock', yarnLock], ['pnpm-lock.yaml', pnpmLock],
  ['requirements.txt', requirementsTxt], ['Pipfile.lock', pipfileLock], ['poetry.lock', poetryLock],
  ['go.sum', goSum], ['Cargo.lock', cargoLock], ['Gemfile.lock', gemfileLock], ['composer.lock', composerLock],
];

const baseName = (file) => file.split('/').pop();

// Find every lock file minutes can read and return the packages they pin, noting which files were used.
export function readDependencies(files, readLines) {
  const parsers = new Map(LOCK_FILES);
  const used = [];
  let pkgs = [];
  for (const file of files) {
    const parse = parsers.get(baseName(file));
    if (!parse) continue;
    let text;
    try { text = readLines(file).join('\n'); } catch { continue; }
    const found = parse(text);
    if (found.length) { used.push({ file, count: found.length }); pkgs = pkgs.concat(found); }
  }
  return { packages: dedupe(pkgs), lockfiles: used };
}

// --- asking OSV -------------------------------------------------------------------------------

const band = (score) => (score >= 9 ? 'critical' : score >= 7 ? 'high' : score >= 4 ? 'medium' : score > 0 ? 'low' : 'unknown');

// A bare numeric CVSS base score if OSV hands one over directly (some sources do); else null. The
// common case is a CVSS vector string in `score`, which we do not try to recompute here.
function numericScore(vuln) {
  let worst = null;
  for (const s of vuln.severity ?? []) {
    const m = String(s.score ?? '').match(/^(\d+(?:\.\d+)?)$/);
    if (m) worst = Math.max(worst ?? 0, Number(m[1]));
  }
  return worst;
}

// A short word for how bad it is: OSV's own label when present (GHSA advisories carry one), else a
// bare numeric score if given, else "unknown". We do not parse CVSS vectors.
export function severityOf(vuln) {
  const label = clean(vuln.database_specific?.severity).toLowerCase();
  if (['critical', 'high', 'medium', 'moderate', 'low'].includes(label)) return label === 'moderate' ? 'medium' : label;
  const score = numericScore(vuln);
  return score != null ? band(score) : 'unknown';
}

const RANK = { critical: 4, high: 3, medium: 2, low: 1, unknown: 0 };

// A plain version number, not a git commit hash (OSV sometimes records the fixing commit instead).
const looksLikeVersion = (s) => /^v?\d/.test(s) && !/^[0-9a-f]{40}$/.test(s);

// The first fixed version OSV lists for this package — a real version if one is given, else null.
function fixedVersion(vuln, name) {
  let fallback = null;
  for (const aff of vuln.affected ?? []) {
    if (aff.package?.name && name && aff.package.name !== name) continue;
    for (const range of aff.ranges ?? []) for (const e of range.events ?? []) if (e.fixed) {
      if (looksLikeVersion(e.fixed)) return e.fixed;
      fallback ??= null; // a commit hash is no use to a reader; keep looking for a version
    }
  }
  return fallback;
}

// Prefer the CVE alias as the headline id when OSV's own id is a GHSA/other.
function headlineId(vuln) {
  const cve = (vuln.aliases ?? []).find((a) => /^CVE-/i.test(a));
  return cve ?? vuln.id;
}

// Somewhere OSV links a working exploit or proof of concept: a reference marked as evidence, or whose
// URL is one of the usual exploit hosts. Not proof one exists, but a strong hint one is public.
const POC_HOST = /exploit-db\.com|packetstorm|metasploit|github\.com\/[^/]+\/(?:poc|cve-|exploit)|\/poc\b|\bexploit\b/i;
function hasPoc(vuln) {
  return (vuln.references ?? []).some((r) => r?.type === 'EVIDENCE' || (r?.url && POC_HOST.test(r.url)));
}

function tidyVuln(vuln, name) {
  return {
    id: headlineId(vuln),
    osvId: vuln.id,
    aliases: (vuln.aliases ?? []).filter((a) => a !== headlineId(vuln)),
    severity: severityOf(vuln),
    summary: clean(vuln.summary) || clean(vuln.details).slice(0, 200) || '(no summary)',
    fixed: fixedVersion(vuln, name),
    cve: /^CVE-/i.test(headlineId(vuln)) ? headlineId(vuln) : null,
    poc: hasPoc(vuln),
    kev: false, // set by enrich(): the CVE is in CISA's Known Exploited Vulnerabilities catalog
    epss: null, // set by enrich(): { score, percentile } from FIRST's EPSS model
  };
}

// OSV often has several advisory records for one CVE (a PYSEC and a GHSA, say). Fold tidied vulns that
// share a headline id into one, keeping the worst severity, a real fixed version, and the fullest summary.
function mergeById(vulns) {
  const by = new Map();
  for (const v of vulns) {
    const prev = by.get(v.id);
    if (!prev) { by.set(v.id, { ...v }); continue; }
    if (RANK[v.severity] > RANK[prev.severity]) prev.severity = v.severity;
    if (!prev.fixed && v.fixed) prev.fixed = v.fixed;
    if (v.summary.length > prev.summary.length) prev.summary = v.summary;
    prev.poc = prev.poc || v.poc;
    prev.aliases = [...new Set([...prev.aliases, ...v.aliases])].filter((a) => a !== v.id);
  }
  return [...by.values()].sort((a, b) => RANK[b.severity] - RANK[a.severity]);
}

const httpError = (status) => new Error(`OSV returned HTTP ${status}.`);

// POST a JSON body to an OSV endpoint. `fetch` defaults to the global one so tests can pass their own.
async function post(path, body, { fetch = globalThis.fetch, signal } = {}) {
  if (typeof fetch !== 'function') throw new Error('No network (fetch) is available to reach OSV.');
  const res = await fetch(`${OSV}${path}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body), signal });
  if (!res.ok) throw httpError(res.status);
  return res.json();
}

async function get(path, { fetch = globalThis.fetch, signal } = {}) {
  if (typeof fetch !== 'function') throw new Error('No network (fetch) is available to reach OSV.');
  const res = await fetch(`${OSV}${path}`, { signal });
  if (!res.ok) throw httpError(res.status);
  return res.json();
}

// Split a list into chunks of n, so the batch endpoint is not handed thousands of queries at once.
const chunk = (items, n) => { const out = []; for (let i = 0; i < items.length; i += n) out.push(items.slice(i, i + n)); return out; };

// Ask OSV which of these packages have advisories. Returns findings worst-first plus any error text
// (never throws for a network problem; throws only if the caller's own code is wrong).
export async function queryPackages(packages, options = {}) {
  const onStep = options.onStep ?? (() => {});
  if (!packages.length) return { findings: [], audited: 0, error: '' };
  const queries = packages.map((p) => ({ package: { name: p.name, ecosystem: p.ecosystem }, version: p.version }));
  const groups = chunk(queries, 900);
  let results = [];
  try {
    for (const [i, group] of groups.entries()) {
      onStep({ phase: 'query', n: i, total: groups.length, packages: packages.length });
      const data = await post('/v1/querybatch', { queries: group }, options);
      results = results.concat(data.results ?? []);
    }
  } catch (err) {
    if (err?.name === 'AbortError') throw err;
    return { findings: [], audited: 0, error: reach(err) };
  }
  // Gather the unique vuln ids, fetch each one's details once, then attach to the packages that had it.
  const ids = new Set();
  results.forEach((r) => (r?.vulns ?? []).forEach((v) => ids.add(v.id)));
  const details = new Map();
  try {
    let done = 0;
    for (const id of ids) {
      onStep({ phase: 'details', n: done++, total: ids.size });
      details.set(id, await get(`/v1/vulns/${encodeURIComponent(id)}`, options));
    }
  } catch (err) {
    if (err?.name === 'AbortError') throw err;
    return { findings: [], audited: packages.length, error: reach(err) };
  }
  const findings = [];
  results.forEach((r, i) => {
    const vulns = mergeById((r?.vulns ?? []).map((v) => tidyVuln(details.get(v.id) ?? v, packages[i].name)));
    if (vulns.length) findings.push({ ...packages[i], vulns });
  });
  // Add real-world exploit intelligence (which CVEs are actively exploited, and how likely each is to be),
  // best-effort: a failure here leaves the findings as they are rather than losing the whole audit.
  if (options.enrich !== false) {
    try { await enrich(findings, { ...options, onStep }); } catch (err) { if (err?.name === 'AbortError') throw err; }
  }
  findings.sort((a, b) => priority(b) - priority(a) || RANK[worst(b)] - RANK[worst(a)] || a.name.localeCompare(b.name));
  return { findings, audited: packages.length, error: '' };
}

const worst = (finding) => finding.vulns.reduce((w, v) => (RANK[v.severity] > RANK[w] ? v.severity : w), 'unknown');

// --- exploit intelligence (CISA KEV + FIRST EPSS) ---------------------------------------------
const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const EPSS_URL = 'https://api.first.org/data/v1/epss';

// The CISA Known Exploited Vulnerabilities catalog as a Set of CVE ids. Downloaded once per audit.
async function knownExploited({ fetch = globalThis.fetch, signal } = {}) {
  const res = await fetch(KEV_URL, { signal });
  if (!res.ok) throw httpError(res.status);
  const data = await res.json();
  return new Set((data.vulnerabilities ?? []).map((v) => v.cveID));
}

// EPSS is the probability a CVE will be exploited in the next 30 days (0-1), with its percentile rank.
async function epssScores(cves, { fetch = globalThis.fetch, signal } = {}) {
  const scores = new Map();
  for (const group of chunk([...new Set(cves)], 100)) {
    const res = await fetch(`${EPSS_URL}?cve=${group.join(',')}`, { signal });
    if (!res.ok) throw httpError(res.status);
    const data = await res.json();
    for (const row of data.data ?? []) scores.set(row.cve, { score: Number(row.epss), percentile: Number(row.percentile) });
  }
  return scores;
}

// Attach KEV membership and EPSS to every CVE in the findings, in place. KEV and EPSS are fetched
// independently, so one being down does not cost the other.
export async function enrich(findings, options = {}) {
  const cves = findings.flatMap((f) => f.vulns.map((v) => v.cve).filter(Boolean));
  if (!cves.length) return findings;
  options.onStep?.({ phase: 'intel', total: cves.length });
  const [kev, epss] = await Promise.all([
    knownExploited(options).catch((e) => { if (e?.name === 'AbortError') throw e; return null; }),
    epssScores(cves, options).catch((e) => { if (e?.name === 'AbortError') throw e; return null; }),
  ]);
  for (const f of findings) for (const v of f.vulns) if (v.cve) {
    if (kev) v.kev = kev.has(v.cve);
    if (epss && epss.has(v.cve)) v.epss = epss.get(v.cve);
  }
  return findings;
}

// How loudly a package demands attention: actively exploited first, then likely-to-be, then severity,
// nudged up when a fix exists (easy to act on) or a public exploit is linked.
export function priority(finding) {
  return Math.max(0, ...finding.vulns.map((v) => {
    let p = RANK[v.severity];
    if (v.kev) p += 100;                       // in CISA KEV: known exploited in the wild
    if (v.epss?.score >= 0.5) p += 20;          // better-than-even chance of exploitation
    else if (v.epss?.score >= 0.1) p += 8;
    if (v.poc) p += 4;                          // a proof of concept is linked
    if (v.fixed) p += 1;
    return p;
  }));
}

// A one-line reason this package is urgent, or '' if it is ordinary.
export function actNow(finding) {
  const kev = finding.vulns.filter((v) => v.kev);
  if (kev.length) return `actively exploited (CISA KEV): ${kev.map((v) => v.id).join(', ')}`;
  const likely = finding.vulns.filter((v) => v.epss?.score >= 0.5).sort((a, b) => b.epss.score - a.epss.score);
  if (likely.length) return `high exploitation likelihood (EPSS ${pct(likely[0].epss.score)}): ${likely[0].id}`;
  return '';
}

const pct = (x) => `${Math.round(x * 100)}%`;
const reach = (err) => `Could not reach OSV (${err.message}). A CVE check needs network access; the rest of minutes works offline.`;

// Look a CVE or advisory up by id, or search OSV for a package by name.
export async function lookup(query, options = {}) {
  const q = clean(query);
  if (/^(CVE-|GHSA-|[A-Z]+-)\d|^(GHSA|PYSEC|RUSTSEC|GO)-/i.test(q)) {
    try {
      const vuln = await get(`/v1/vulns/${encodeURIComponent(q)}`, options);
      const tidy = tidyVuln(vuln, '');
      if (options.enrich !== false) try { await enrich([{ vulns: [tidy] }], options); } catch (e) { if (e?.name === 'AbortError') throw e; }
      return { kind: 'id', vuln: tidy, raw: vuln, error: '' };
    } catch (err) {
      if (err?.name === 'AbortError') throw err;
      return { kind: 'id', vuln: null, error: /HTTP 404/.test(err.message) ? `No advisory with id ${q} was found.` : reach(err) };
    }
  }
  try {
    const data = await post('/v1/query', { package: { name: q } }, options);
    const vulns = mergeById((data.vulns ?? []).map((v) => tidyVuln(v, q)));
    if (options.enrich !== false) try { await enrich([{ vulns }], options); } catch (e) { if (e?.name === 'AbortError') throw e; }
    return { kind: 'package', name: q, vulns, error: '' };
  } catch (err) {
    if (err?.name === 'AbortError') throw err;
    return { kind: 'package', name: q, vulns: [], error: reach(err) };
  }
}

// --- reports ----------------------------------------------------------------------------------

const badge = (s) => (s === 'unknown' ? '' : `${s} `);
const fixNote = (v) => (v.fixed ? `fixed in ${v.fixed}` : 'no fix listed');
const aliasNote = (v) => (v.aliases.length ? ` (${v.aliases.slice(0, 3).join(', ')})` : '');
// The exploit-intelligence tags shown after a CVE id: actively exploited, how likely, public PoC.
const intel = (v) => [v.kev ? '⚠ KEV' : '', v.epss ? `EPSS ${pct(v.epss.score)}` : '', v.poc ? 'PoC' : ''].filter(Boolean).join(', ');
const intelNote = (v) => { const t = intel(v); return t ? ` [${t}]` : ''; };

// The markdown shown in chat after a dependency audit.
export function auditReport({ findings, audited, error, lockfiles }) {
  if (error) return `**Dependency CVE check**: ${error}`;
  if (!audited) return '**Dependency CVE check**: found no lock file to read. Add one (package-lock.json, requirements.txt, go.sum, Cargo.lock, Gemfile.lock, poetry.lock, Pipfile.lock, yarn.lock, pnpm-lock.yaml or composer.lock) so versions can be pinned and checked.';
  const where = lockfiles.map((l) => `${l.file} (${l.count})`).join(', ');
  const counts = findings.reduce((n, f) => { f.vulns.forEach((v) => (n[v.severity] = (n[v.severity] ?? 0) + 1)); return n; }, {});
  const order = ['critical', 'high', 'medium', 'low', 'unknown'];
  const tally = order.filter((s) => counts[s]).map((s) => `${counts[s]} ${s}`).join(', ') || 'none';
  const head = `**Dependency CVE check** (OSV): read ${counted(audited, 'package')} from ${where}. ${counted(findings.length, 'package')} with advisories — ${tally}.`;
  if (!findings.length) return `${head}\n\nNo known CVEs in the pinned versions. Advisories cover only what is published, so this is not proof the dependencies are safe.`;
  // Packages with exploit intelligence go first, so "fix these now" is not buried under low-risk noise.
  const urgent = findings.map((f) => [f, actNow(f)]).filter(([, why]) => why);
  const act = urgent.length
    ? ['', `**Act now (${urgent.length}):**`, ...urgent.map(([f, why]) => `- \`${f.name}@${f.version}\`${f.vulns[0].fixed ? ` → ${f.vulns[0].fixed}` : ''}: ${why}`)]
    : [];
  const lines = findings.slice(0, 40).map((f) => {
    const vulns = f.vulns.map((v) => `  - ${badge(v.severity)}\`${v.id}\`${aliasNote(v)}${intelNote(v)}: ${v.summary.replace(/\s+/g, ' ').slice(0, 160)} — ${fixNote(v)}`);
    return [`- \`${f.name}@${f.version}\` (${f.ecosystem})`, ...vulns].join('\n');
  });
  return [head, ...act, '', ...lines, ...(findings.length > 40 ? [`\n…and ${counted(findings.length - 40, 'more package')}.`] : []),
    '\n⚠ KEV = in CISA\u2019s actively-exploited catalog. EPSS = chance of exploitation in the next 30 days. PoC = a public exploit is linked.',
    'OSV reports published advisories only; a clean result is not proof of safety. Upgrade to the fixed version where one is listed.'].join('\n');
}

// The markdown shown in chat for a /cve lookup.
export function lookupReport(result, query) {
  if (result.error) return `**CVE lookup** (${query}): ${result.error}`;
  if (result.kind === 'id') {
    const v = result.vuln;
    const tag = intel(v);
    return [`**${v.id}**${aliasNote(v)} — ${badge(v.severity).trim() || 'severity unknown'}${tag ? ` · ${tag}` : ''}`, '', v.summary, '',
      ...(v.kev ? ['This CVE is in CISA\u2019s Known Exploited Vulnerabilities catalog — it is being exploited in the wild.'] : []),
      ...(v.epss ? [`EPSS: ${pct(v.epss.score)} chance of exploitation in the next 30 days (${pct(v.epss.percentile)} percentile).`] : []),
      `Fix: ${v.fixed ? `upgrade to ${v.fixed}` : 'no fixed version listed'}.`,
      `Details: https://osv.dev/vulnerability/${encodeURIComponent(v.osvId)}`].join('\n');
  }
  const { name, vulns } = result;
  if (!vulns.length) return `**CVE lookup** (${name}): OSV lists no advisories for this package. Check the spelling and ecosystem, or give a version to audit with /cve.`;
  const lines = vulns.slice(0, 20).map((v) => `- ${badge(v.severity)}\`${v.id}\`${aliasNote(v)}${intelNote(v)}: ${v.summary.replace(/\s+/g, ' ').slice(0, 160)} — ${fixNote(v)}`);
  return [`**CVE lookup** (${name}): ${counted(vulns.length, 'advisory', 'advisories')} across all versions. Give a version to see which apply: \`/cve\` audits the pinned versions in your lock files.`, '', ...lines,
    ...(vulns.length > 20 ? [`\n…and ${vulns.length - 20} more.`] : [])].join('\n');
}

// Run a full dependency audit: read lock files, ask OSV, return the report text and the raw findings.
export async function auditDependencies(files, readLines, options = {}) {
  const onStep = options.onStep ?? (() => {});
  onStep({ phase: 'read' });
  const { packages, lockfiles } = readDependencies(files, readLines);
  onStep({ phase: 'found', packages: packages.length, lockfiles });
  const { findings, audited, error } = await queryPackages(packages, options);
  const result = { findings, audited, error, lockfiles };
  return { ...result, text: auditReport(result) };
}
