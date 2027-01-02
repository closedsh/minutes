// The OVERVIEW tab: the project's risk on one screen, as a security leader would read it, and what to do next.
// No terminal access here.
import { fit, wrap, width } from './text.js';
import { SEVERITIES, rank, severe, short, bySeverity, waits, remember, counted, dated, tail } from './parts.js';
import { TICKETS, THREATS, CODE, ARTIFACTS, REDTEAM } from './tabs.js';
import { STRIDE } from '../project/schema.js';
import { buildTickets } from './tickets.js';

const HEAT = { critical: 'heatCritical', high: 'heatHigh', medium: 'heatMedium', low: 'heatLow' };
const worst = (list) => (list.length ? SEVERITIES[Math.min(...list.map((x) => rank(x.severity)))] : undefined);
// Where a cell of the heat map falls, from likelihood x impact.
export const zoneOf = (likelihood, impact) => (likelihood * impact >= 12 ? 'critical' : likelihood * impact >= 8 ? 'high' : likelihood * impact >= 4 ? 'medium' : 'low');

// What the charts count. A finding is unfixed until its fix is done, and a false positive is not one.
export const summary = remember(['findings', 'codeResults', 'threats', 'assets'], (data) => {
  const found = [...data.findings, ...Object.entries(data.codeResults ?? {}).flatMap(([file, r]) => r.findings.map((f) => ({ ...f, file })))];
  const real = found.filter((f) => f.decision !== 'false_positive');
  const unfixed = real.filter((f) => f.fixStatus !== 'done');
  const byFile = new Map();
  for (const f of unfixed) byFile.set(f.file, [...(byFile.get(f.file) ?? []), f]);
  const worstFirst = (a, b) => bySeverity(a, b) || b.n - a.n;
  const files = [...byFile].map(([file, list]) => ({ file, n: list.length, severity: worst(list) })).sort(worstFirst);
  const assets = (data.assets ?? []).map((a) => {
    const threats = data.threats.filter((t) => t.assets?.includes(a.id));
    return { id: a.id, name: a.name, n: threats.length, severity: worst(threats) };
  }).filter((a) => a.n).sort(worstFirst);
  // With no findings, the threats say how much is at stake.
  return { found, real, unfixed, files, assets, rating: worst(unfixed) ?? null };
});

// Nothing to show until something has been found or read.
export const notAssessed = (data) => !data.threats.length && !data.findings.length && !Object.keys(data.codeResults ?? {}).length;

// What is left to do, the most useful first. There is always something.
export function nextSteps(data) {
  const { found, real } = summary(data);
  const tickets = (status) => buildTickets(data).filter((t) => t.status === status).length;
  const scenarios = data.redteam?.scenarios ?? [];
  const steps = [
    [found.filter(waits).length, (n) => `Decide on ${counted(n, 'finding')}`, { tab: CODE, filter: 'is:open' }],
    [data.threats.filter(waits).length, (n) => `Decide on ${counted(n, 'threat')}`, { tab: THREATS, section: 2, filter: 'is:open' }],
    [tickets('todo'), (n) => `Fix ${counted(n, 'ticket')}`, { tab: TICKETS, filter: 'is:todo' }],
    [tickets('doing'), (n) => `Finish ${counted(n, 'ticket')}`, { tab: TICKETS, filter: 'is:doing' }],
    [real.length && !scenarios.length, () => 'Build a pentest plan', { tab: REDTEAM }],
    [scenarios.filter((s) => s.status !== 'yes' && s.status !== 'no').length, (n) => `Test ${counted(n, 'scenario')}`, { tab: REDTEAM }],
    [1, () => 'Save a report', { tab: ARTIFACTS }],
  ];
  return steps.filter(([n]) => n).slice(0, 4).map(([n, say, target]) => ({ text: say(n), target }));
}

const title = (text, more = '') => [[text, 'brand'], [more, 'dim']];
const count = (list, key, value) => list.filter((x) => x[key] === value).length;
const rated = (list, severity) => list.filter((x) => severe(x.severity) === severity).length;

// One bar of a chart: a name, a bar as long as the number against the largest, and the number.
function bar(name, n, largest, w, style, label = 12, target) {
  const size = Math.max(4, w - label - 5);
  const filled = n ? Math.max(1, Math.round((n / largest) * size)) : 0;
  return [[tail(name, label - 1).padEnd(label), n ? '' : 'dim'], ['▆'.repeat(filled), style], ['·'.repeat(size - filled), 'frame'], [` ${String(n).padStart(3)}`, n ? 'bold' : 'dim']].map(([text, look]) => [text, look, n ? target : undefined]);
}

// When the project was last scanned to the end, and what that scan changed.
function scanned(last) {
  const { added, gone, same } = last?.change ?? {};
  return dated(last?.at) && `Last scan ${dated(last.at)}${last.change ? `: ${added} new, ${gone} gone, ${same} unchanged since the one before` : ''}.`;
}

function posture(data, s, w, last) {
  const serious = s.unfixed.filter((f) => rank(f.severity) < 2).length;
  const open = s.found.filter(waits).length + data.threats.filter(waits).length;
  const banner = s.rating ? [` ${s.rating.toUpperCase()} RISK `, `${s.rating}Bar`] : [' NO UNFIXED FINDINGS ', 'bar'];
  const tile = (n, name, style, target) => [[String(n).padStart(5), style, target], [`  ${name}`, 'dim', target]];
  const largest = Math.max(1, ...SEVERITIES.map((v) => rated(s.unfixed, v)));
  const reviewed = Object.keys(data.codeResults ?? {}).length;
  return [title('RISK POSTURE'), [], [banner],
    ...[s.rating ? 'Set by the worst unfixed finding.' : 'This does not mean the code is safe.', scanned(last)].filter(Boolean).flatMap((text) => wrap(text, w)).map((t) => [[t, 'dim']]), [],
    title('NEXT STEPS'), ...nextSteps(data).map((step, i) => [[` ${i ? ' ' : '▸'} ${i + 1}. `, 'teal', step.target], [step.text, i ? '' : 'bold', step.target]]), [],
    title('NUMBERS'),
    tile(serious, 'crit/high unfixed', serious ? 'critical' : 'bold', { tab: CODE, filter: '' }),
    tile(open, 'wait for a decision', open ? 'medium' : 'bold', { tab: TICKETS, judge: true }),
    tile(data.threats.length, 'threats in the model', 'bold', { tab: THREATS, section: 2, filter: '' }),
    tile(s.assets.length, 'assets under threat', 'bold', { tab: THREATS, section: 6, filter: '' }),
    ...(data.files?.length ? [tile(`${reviewed}/${data.files.length}`, 'files reviewed', 'bold', { tab: CODE, filter: '' })] : []), [],
    title('UNFIXED BY SEVERITY'), [],
    ...SEVERITIES.flatMap((v) => [bar(short(v), rated(s.unfixed, v), largest, w, v, 6, { tab: CODE, filter: `is:${v}` }), []])];
}

function heatMap(data, w) {
  const cell = Math.max(5, Math.min(12, Math.floor((w - 9) / 4)));
  const centre = (text) => text.padStart(Math.floor((cell - 1 + text.length) / 2)).padEnd(cell - 1);
  const known = data.threats.filter((t) => t.likelihood >= 1 && t.impact >= 1);
  const rows = [4, 3, 2, 1].flatMap((likelihood) => {
    const cells = [1, 2, 3, 4].map((impact) => {
      const n = known.filter((t) => Math.min(4, t.likelihood) === likelihood && Math.min(4, t.impact) === impact).length;
      const zone = zoneOf(likelihood, impact);
      // The zone is written as well as coloured, so the map reads without colour.
      return { style: n ? `${zone}Bar` : HEAT[zone], number: n ? String(n) : '·', name: short(zone), target: n ? { tab: THREATS, section: 2, filter: `is:likelihood-${likelihood} is:impact-${impact}` } : undefined };
    });
    const line = (label, key) => [[label.padEnd(9), 'dim'], ...cells.flatMap((c) => [[centre(c[key]), c.style, c.target], [' ', '']])];
    return [line(['', 'rare', 'possible', 'likely', 'v.likely'][likelihood], 'number'), line('', 'name'), []];
  });
  const largest = Math.max(1, ...STRIDE.map((name) => count(data.threats, 'stride', name)));
  return [title('RISK HEAT MAP', w < 48 ? '' : '  threats by likelihood and impact'), [], ...rows,
    [[' '.repeat(9), ''], ...(cell < 9 ? ['minor', 'mid', 'major', 'max'] : ['minor', 'moderate', 'major', 'severe']).map((name) => [`${centre(name)} `, 'dim'])],
    [[' '.repeat(9), ''], [centre('IMPACT →'), 'dim']], [],
    title('THREATS BY STRIDE'), [],
    ...STRIDE.map((name) => bar(name, count(data.threats, 'stride', name), largest, Math.min(w, 64), 'blue', 24, { tab: THREATS, section: 2, filter: name.toLowerCase() }))];
}

// One bar split into parts, with what each colour means below it.
function split(parts, w) {
  const total = parts.reduce((n, p) => n + p.n, 0);
  const size = Math.max(8, w - 2);
  let used = 0;
  let seen = 0;
  const bars = total ? parts.map((p) => {
    seen += p.n;
    const length = Math.round((seen / total) * size) - used;
    used += length;
    return [p.mark.repeat(length), p.style];
  }) : [['·'.repeat(size), 'frame']];
  return [bars, ...parts.map((p) => [[`${p.mark} `, p.style], [p.name.padEnd(16), ''], [String(p.n).padStart(3), p.n ? 'bold' : 'dim']])];
}

function hotspots(data, s, w) {
  const label = Math.max(12, Math.floor(w * 0.55));
  const size = Math.max(3, w - label - 10);
  const top = (list, name, link) => (list.length ? list.slice(0, 5).map((x) => {
    const target = { link: link(x) };
    const filled = Math.max(1, Math.round((x.n / Math.max(...list.map((i) => i.n))) * size));
    const text = tail(x[name], label - 1);
    return [[short(x.severity).padEnd(5), x.severity, target], [text + ' '.repeat(label - width(text)), '', target], ['▆'.repeat(filled).padEnd(size), x.severity, target], [String(x.n).padStart(3), 'bold', target]];
  }) : [[['none', 'dim']]]);
  const status = (value) => s.real.filter((f) => (f.fixStatus ?? 'todo') === value).length;
  const checked = (value) => s.real.filter((f) => f.verdict === value).length;
  return [title('FILES WITH UNFIXED FINDINGS'), ...top(s.files, 'file', (x) => ({ type: 'code', id: x.file })), [],
    title('ASSETS UNDER THREAT'), ...top(s.assets, 'name', (x) => ({ type: 'asset', id: x.id })), [],
    title('REMEDIATION'), ...split([{ name: 'done', n: status('done'), style: 'green', mark: '█' }, { name: 'in progress', n: status('doing'), style: 'blue', mark: '▓' },
      { name: 'to do', n: status('todo'), style: 'amber', mark: '▒' }, { name: 'risk kept', n: status('accepted'), style: 'dim', mark: '░' }], w), [],
    title('HOW FAR TO TRUST IT'), ...split([{ name: 'confirmed by AI', n: checked('confirmed'), style: 'green', mark: '█' }, { name: 'unproven', n: checked('unproven'), style: 'amber', mark: '▒' },
      { name: 'false positive', n: checked('rejected'), style: 'dim', mark: '▒' },
      { name: 'not validated', n: s.real.filter((f) => !f.verdict).length, style: 'dim', mark: '░' }], w),
    ...wrap('Findings come from reading code. Nothing was run or tested.', w).map((t) => [[t, 'dim']])];
}

export function overviewColumns(data, widths, last) {
  const s = summary(data);
  const [a, b, c] = widths.map((n) => n - 2);
  return [posture(data, s, a, last), heatMap(data, b), hotspots(data, s, c)].map((block, i) => block.map((spans) => fit(spans, [a, b, c][i] + 1)));
}
