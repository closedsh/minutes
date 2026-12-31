// Scans the planted bugs in bench/fixture with your model and counts what was found, what was wrongly
// raised and what it cost. It uses the model in SETTINGS, so with a proxy each run costs money.
//   node scripts/bench.mjs [label] [--codeql] [--no-deep] [--no-explore]
// --no-deep reads 50 lines at a time; --no-explore judges findings without looking anything up.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { openScreenData } from '../src/project/screen.js';
import { loadSettings } from '../src/project/settings.js';
import { runPipeline } from '../src/scan/pipeline.js';
import * as model from '../src/model/model.js';
import { buildKnowledge } from '../src/analysis/knowledge.js';
import { analyzeCodeql, runQuery, probeQuery } from '../src/analysis/codeql.js';
import { findPoints } from '../src/analysis/endpoints.js';
import { score, report } from './score.mjs';

const { values, positionals } = parseArgs({ allowPositionals: true, options: { 'no-deep': { type: 'boolean' }, 'no-explore': { type: 'boolean' }, codeql: { type: 'boolean' }, keep: { type: 'boolean' } } });
const label = (positionals[0] ?? 'run').replace(/[^\w.-]/g, '-');
const bench = new URL('../bench/', import.meta.url);
// A copy, so nothing is written into the repository and no earlier result is read.
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'minutes-bench-'));
fs.cpSync(new URL('fixture', bench), dir, { recursive: true });
const { data, repo } = openScreenData(dir, { needModel: false });
const prefs = loadSettings();
let latest = { ...data, files: repo.list() };
const count = { prompts: 0 };
const started = Date.now();
const ask = (prompt, schema) => (count.prompts++, model.ask(prompt, schema, undefined, undefined, prefs));
const investigate = values['no-explore'] ? undefined : model.investigator?.({ repo, prefs, onCall: () => count.prompts++ });
const options = { signal: undefined };
await runPipeline({
  ask, investigate, deep: Boolean(prefs.apiUrl) && !values['no-deep'], model: model.idOf(prefs), agents: model.agentsOf(prefs), knowledge: buildKnowledge,
  files: repo.list(), readLines: repo.readLines, current: () => latest, apply: (next) => { latest = next; },
  ...(values.codeql && {
    codeql: (files, readLines, o = options) => analyzeCodeql(repo.root, files, readLines, o),
    query: (language, ql, files, readLines, o = options) => runQuery(repo.root, language, ql, files, readLines, o),
    probe: probeQuery,
    points: (files, readLines, o = options) => findPoints(repo.root, files, readLines, o),
  }),
  onEvent: (e) => e.type === 'step' && console.error(`  ${String(e.text).slice(0, 200)}`),
});
const key = JSON.parse(fs.readFileSync(new URL('answers.json', bench), 'utf8'));
const result = { label, model: model.labelOf(prefs), codeql: Boolean(values.codeql), ...score(latest, key, repo.readLines),
  threats: latest.threats.length, prompts: count.prompts, tokens: model.usage.tokens, seconds: Math.round((Date.now() - started) / 1000) };
fs.mkdirSync(new URL('results', bench), { recursive: true });
fs.writeFileSync(new URL(`results/${label}.json`, bench), `${JSON.stringify({ ...result, findings: latest.codeResults, alerts: latest.findings, model_threats: latest.threats }, null, 1)}\n`);
console.log(report(result));
if (values.keep) console.log(`Scanned copy kept in ${dir}`);
else fs.rmSync(dir, { recursive: true, force: true });
