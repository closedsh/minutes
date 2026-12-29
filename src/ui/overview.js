// The OVERVIEW tab: the project's risk on one screen, as a security leader would read it. No terminal access here.
import { fit, wrap, width } from './text.js';
import { STRIDE } from '../project/schema.js';

const SEVERITIES = ['critical', 'high', 'medium', 'low'];
const SHORT = { critical: 'CRIT', high: 'HIGH', medium: 'MED', low: 'LOW' };
const HEAT = { critical: 'heatCritical', high: 'heatHigh', medium: 'heatMedium', low: 'heatLow' };
const worst = (list) => SEVERITIES.find((s) => list.some((x) => x.severity === s));
// Where a cell of the heat map falls, from likelihood x impact.
export const zoneOf = (likelihood, impact) => (likelihood * impact >= 12 ? 'critical' : likelihood * impact >= 8 ? 'high' : likelihood * impact >= 4 ? 'medium' : 'low');

// What the charts count. A finding is unfixed until its fix is done, and a false positive is not one.
export function summary(data) {
  const found = [...data.findings, ...Object.entries(data.codeResults ?? {}).flatMap(([file, r]) => r.findings.map((f) => ({ ...f, file })))];
  const real = found.filter((f) => f.decision !== 'false_positive');
  const unfixed = real.filter((f) => f.fixStatus !== 'done');
  const files = [...unfixed.reduce((by, f) => by.set(f.file, [...(by.get(f.file) ?? []), f]), new Map())]
    .map(([file, list]) => ({ file, n: list.length, severity: worst(list) }))
    .sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) || b.n - a.n);
  const assets = (data.assets ?? []).map((a) => {
    const threats = data.threats.filter((t) => t.assets?.includes(a.id));
    return { name: a.name, n: threats.length, severity: worst(threats) };
  }).filter((a) => a.n).sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) || b.n - a.n);
  // With no findings, the threats say how much is at stake.
  const rating = worst(unfixed) ?? null;
  return { found, real, unfixed, files, assets, rating };
}

const title = (text) => [[text, 'brand']];
const count = (list, key, value) => list.filter((x) => x[key] === value).length;

// One bar of a chart: a name, a bar as long as the number against the largest, and the number.
function bar(name, n, largest, w, style, label = 12, target) {
  const size = Math.max(4, w - label - 5);
  const filled = n ? Math.max(1, Math.round((n / largest) * size)) : 0;
  const shown = width(name) > label - 1 ? `…${[...name].slice(-(label - 2)).join('')}` : name;
  return [[shown.padEnd(label), n ? '' : 'dim', target], ['▆'.repeat(filled), style, target], ['·'.repeat(size - filled), 'frame', target], [` ${String(n).padStart(3)}`, n ? 'bold' : 'dim', target]];
}

function posture(data, s, w) {
  const open = s.unfixed.filter((f) => !f.decision).length;
  const serious = s.unfixed.filter((f) => f.severity === 'critical' || f.severity === 'high').length;
  const scanned = s.found.length || data.threats.length;
  const banner = s.rating ? [` ${s.rating.toUpperCase()} RISK `, `${s.rating}Bar`] : scanned ? [' NO UNFIXED FINDINGS ', 'bar'] : [' NOT ASSESSED ', 'bar'];
  const tile = (n, name, style) => [[String(n).padStart(4), style], [`  ${name}`, 'dim']];
  const largest = Math.max(1, ...SEVERITIES.map((v) => count(s.unfixed, 'severity', v)));
  return [title('RISK POSTURE'), [], [banner],
    ...wrap(s.rating ? 'Set by the worst unfixed finding.' : scanned ? 'This does not mean the code is safe.' : 'Type /scan in Chat to assess this project.', w).map((t) => [[t, 'dim']]), [],
    tile(serious, 'critical/high unfixed', serious ? 'critical' : 'bold'),
    tile(open, 'findings not yet triaged', open ? 'medium' : 'bold'),
    tile(data.threats.length, 'threats in the model', 'bold'),
    tile(s.assets.length, 'assets under threat', 'bold'), [],
    title('UNFIXED BY SEVERITY'), [],
    ...SEVERITIES.flatMap((v) => [bar(SHORT[v], count(s.unfixed, 'severity', v), largest, w, v, 6), []])];
}

function heatMap(data, w) {
  const cell = Math.max(5, Math.min(12, Math.floor((w - 9) / 4)));
  const centre = (text) => text.padStart(Math.floor((cell - 1 + text.length) / 2)).padEnd(cell - 1);
  const rated = data.threats.filter((t) => t.likelihood >= 1 && t.impact >= 1);
  const rows = [4, 3, 2, 1].flatMap((likelihood) => {
    const cells = [1, 2, 3, 4].map((impact) => {
      const n = rated.filter((t) => Math.min(4, t.likelihood) === likelihood && Math.min(4, t.impact) === impact).length;
      const zone = zoneOf(likelihood, impact);
      // The zone is written as well as coloured, so the map reads without colour.
      return { style: n ? `${zone}Bar` : HEAT[zone], number: n ? String(n) : '·', name: SHORT[zone] };
    });
    const line = (label, key) => [[label.padEnd(9), 'dim'], ...cells.flatMap((c) => [[centre(c[key]), c.style], [' ', '']])];
    return [line(['', 'rare', 'possible', 'likely', 'v.likely'][likelihood], 'number'), line('', 'name'), []];
  });
  const largest = Math.max(1, ...STRIDE.map((name) => count(data.threats, 'stride', name)));
  return [title('RISK HEAT MAP  threats by likelihood and impact'), [], ...rows,
    [[' '.repeat(9), ''], ...['minor', 'moderate', 'major', 'severe'].map((name) => [`${centre(name.slice(0, cell - 1))} `, 'dim'])],
    [[' '.repeat(9), ''], [centre('IMPACT →'), 'dim']], [],
    title('THREATS BY STRIDE'), [],
    ...STRIDE.map((name) => bar(name, count(data.threats, 'stride', name), largest, Math.min(w, 64), 'blue', 24))];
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
  const top = (list, name, target) => (list.length ? list.slice(0, 5).map((x) => {
    const size = Math.max(3, w - label - 10);
    const filled = Math.max(1, Math.round((x.n / Math.max(...list.map((i) => i.n))) * size));
    const text = width(x[name]) > label - 1 ? `…${[...x[name]].slice(-(label - 2)).join('')}` : x[name];
    return [[SHORT[x.severity].padEnd(5), x.severity, target?.(x)], [text.padEnd(label), '', target?.(x)], ['▆'.repeat(filled).padEnd(size), x.severity, target?.(x)], [String(x.n).padStart(3), 'bold', target?.(x)]];
  }) : [[['none', 'dim']]]);
  const status = (value) => s.real.filter((f) => (f.fixStatus ?? 'todo') === value).length;
  const checked = (value) => s.real.filter((f) => f.verdict === value).length;
  return [title('FILES WITH UNFIXED FINDINGS'), ...top(s.files, 'file', (x) => ({ link: { type: 'code', id: x.file } })), [],
    title('ASSETS UNDER THREAT'), ...top(s.assets, 'name'), [],
    title('REMEDIATION'), ...split([{ name: 'done', n: status('done'), style: 'green', mark: '█' }, { name: 'in progress', n: status('doing'), style: 'blue', mark: '▓' },
      { name: 'to do', n: status('todo'), style: 'amber', mark: '▒' }, { name: 'risk kept', n: status('accepted'), style: 'dim', mark: '░' }], w), [],
    title('HOW FAR TO TRUST IT'), ...split([{ name: 'confirmed by AI', n: checked('confirmed'), style: 'green', mark: '█' }, { name: 'unproven', n: checked('unproven'), style: 'amber', mark: '▒' },
      { name: 'false positive', n: checked('rejected'), style: 'dim', mark: '▒' },
      { name: 'not validated', n: s.real.filter((f) => !f.verdict).length, style: 'dim', mark: '░' }], w),
    ...wrap('Findings come from reading code. Nothing was run or tested.', w).map((t) => [[t, 'dim']])];
}

export function overviewColumns(data, widths) {
  const s = summary(data);
  const [a, b, c] = widths.map((n) => n - 2);
  return [posture(data, s, a), heatMap(data, b), hotspots(data, s, c)].map((block, i) => block.map((spans) => fit(spans, [a, b, c][i] + 1)));
}
