// How a scan did against the answer key: bugs found, safe code wrongly raised, and findings the key does
// not cover, which are neither.
const NEAR = 2;

export function score(data, key, readLines) {
  const at = (file, text) => readLines(file).findIndex((l) => l.includes(text)) + 1;
  const places = (x) => [[x.file, x.at], ...(x.also ?? [])].map(([file, text]) => ({ file, line: at(file, text) }));
  const found = [
    ...Object.entries(data.codeResults ?? {}).flatMap(([file, r]) => r.findings.map((f) => ({ ...f, file }))),
    ...(data.findings ?? []),
  ].filter((f) => f.verdict !== 'rejected' && f.decision !== 'false_positive');
  const near = (f, spots) => spots.some((p) => f.file === p.file && Math.abs(f.startLine - p.line) <= NEAR);
  const bugs = key.bugs.map((b) => ({ id: b.id, spots: places(b) }));
  const safe = key.safe.map((s) => ({ id: s.id, spots: places(s) }));
  const hit = bugs.filter((b) => found.some((f) => near(f, b.spots))).map((b) => b.id);
  // A finding next to a real bug counts for the bug, not against the safe line beside it.
  const wrong = found.filter((f) => !bugs.some((b) => near(f, b.spots)));
  const fooled = safe.filter((s) => wrong.some((f) => near(f, s.spots))).map((s) => s.id);
  const other = wrong.filter((f) => !safe.some((s) => near(f, s.spots))).map((f) => `${f.file}:${f.startLine} ${f.title}`);
  return { bugs: bugs.length, hit, missed: bugs.map((b) => b.id).filter((id) => !hit.includes(id)), safe: safe.length, fooled, other,
    confirmed: found.filter((f) => f.verdict === 'confirmed').length, raised: found.length };
}

export const report = (r) => [
  `${r.label} · ${r.model}${r.codeql ? ' · CodeQL on' : ''}`,
  `  bugs found      ${r.hit.length} of ${r.bugs}${r.missed.length ? `   missed: ${r.missed.join(', ')}` : ''}`,
  `  safe code raised ${r.fooled.length} of ${r.safe}${r.fooled.length ? `   ${r.fooled.join(', ')}` : ''}`,
  `  other findings  ${r.other.length}${r.other.length ? `   ${r.other.slice(0, 8).join(' | ')}` : ''}`,
  `  threats ${r.threats} · prompts ${r.prompts} · tokens ${r.tokens.toLocaleString('en-US')} · ${r.seconds}s`,
].join('\n');
