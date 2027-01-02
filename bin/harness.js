#!/usr/bin/env node
import os from 'node:os';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { counted } from '../src/shared/words.js';

const HELP = `Usage: minutes [folder]        open the app on a folder (default: this one); /scan scans it
       minutes scan [folder]   scan and write the reports, without opening the app
       minutes eval [folder]   score the last scan against your accepted/rejected decisions
       minutes eval --corpus <dir>   scan each labelled case in a corpus and score it
       minutes demo            the app on made-up sample data
       minutes mcp             list, add or remove MCP servers for chat
       minutes skills          list, add or remove skills for chat
       minutes claude [folder] open Claude Code wired to minutes (channel + last scan's findings), no extra flags
       minutes notify [folder] send the last scan's findings to a running Claude Code channel
       minutes login           sign in with your browser and set up the hosted model (--yes replaces a proxy already set)
       minutes update          get the latest version (--force installs it again)
       minutes --version       show the version

The model is local (qwen2.5-coder 7B through Ollama) unless SETTINGS has a proxy URL; then code is sent to that proxy.
Results are saved in <folder>/.harness/`;

async function main() {
  // These take their own options, so they are read before the rest.
  const [word, ...rest] = process.argv.slice(2);
  if (word === 'mcp' || word === 'skills') {
    const { mcpCommand, skillsCommand } = await import('../src/model/extensions.js');
    return console.log((word === 'mcp' ? mcpCommand : skillsCommand)(rest));
  }
  const { values, positionals } = parseArgs({ allowPositionals: true, options: { name: { type: 'string' }, force: { type: 'boolean' }, yes: { type: 'boolean', short: 'y' }, version: { type: 'boolean', short: 'v' }, help: { type: 'boolean', short: 'h' }, corpus: { type: 'string' }, verbose: { type: 'boolean' } } });
  if (values.help) return console.log(HELP);
  const [first = '.', second] = positionals;
  // A folder with one of these names is opened as ./update or ./login.
  if (values.version) return console.log(JSON.parse((await import('node:fs')).readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version);
  if (first === 'login') return (await import('../src/project/login.js')).loginCommand({ yes: values.yes });
  if (first === 'update') return (await import('../src/project/update.js')).update({ force: values.force });
  const { runTui } = await import('../src/ui/tui.js');

  if (first === 'demo') {
    const { demo, demoFiles, demoPlan } = await import('../src/ui/demo.js');
    const contents = demoFiles();
    const { demoCode } = await import('../src/ui/code-review.js');
    const { buildGraph } = await import('../src/analysis/graph.js');
    const { memoryArtifacts } = await import('../src/ui/artifacts.js');
    return runTui({ ...demo, redteam: demoPlan, artifacts: memoryArtifacts(), buildGraph: () => buildGraph(Object.keys(demoCode.graphSources), (f) => demoCode.graphSources[f]), files: Object.keys(contents).sort(), readFile: (file) => contents[file], codeResults: {} });
  }

  if (first === 'eval') {
    const { clean } = await import('../src/ui/text.js');
    const { loadCorpus, labelsFromMemory, score, scoreReport, addScores, emptyScore, allFindings } = await import('../src/eval/eval.js');
    const verbose = values.verbose ?? true;

    const { openScreenData } = await import('../src/project/screen.js');

    if (values.corpus) {
      // Run a fresh scan over each labelled case, then score it. Needs a model.
      const { ask, idOf, agentsOf, investigator } = await import('../src/model/model.js');
      const { loadSettings } = await import('../src/project/settings.js');
      const { runPipeline } = await import('../src/scan/pipeline.js');
      const prefs = loadSettings();
      const cases = loadCorpus(values.corpus);
      console.error(clean(`Scoring ${counted(cases.length, 'case')} from ${values.corpus}. This runs a scan per case and costs model time.`));
      let total = emptyScore();
      for (const c of cases) {
        const { data: start, repo } = openScreenData(c.root, { needModel: false });
        let latest = start;
        try {
          await runPipeline({ ask: (p, s) => ask(p, s, undefined, undefined, prefs), deep: Boolean(prefs.apiUrl), investigate: investigator({ repo, prefs }), model: idOf(prefs), agents: agentsOf(prefs), files: repo.list(), readLines: repo.readLines, current: () => latest, apply: (next) => { latest = next; }, onStep: () => {}, onEvent: () => {} });
        } catch (err) { console.error(clean(`  ${c.name}: scan failed (${err.message}); scoring what was produced.`)); }
        const s = score(allFindings(latest), c.labels, { tolerance: 3 });
        console.log(scoreReport(s, { title: c.name, verbose }).replaceAll('**', ''));
        total = addScores(total, s);
      }
      if (cases.length > 1) { console.log(''); console.log(scoreReport(total, { title: 'TOTAL' }).replaceAll('**', '')); }
      return;
    }

    // Default: score this project's last saved scan against its own memory decisions. No model needed.
    const { openMemory } = await import('../src/scan/memory.js');
    const { data, repo } = openScreenData(second ?? '.', { needModel: false });
    const labels = labelsFromMemory(openMemory(repo.root).decisions());
    if (!labels.length) { console.log('No labels yet. Accept or reject findings in SECURE CODE REVIEW (they are remembered), then eval scores the scan against them.'); return; }
    const s = score(allFindings(data), labels, { tolerance: 3 });
    console.log(scoreReport(s, { title: `Eval against ${counted(labels.length, 'decision')}`, verbose }).replaceAll('**', ''));
    return;
  }

  if (first === 'claude') {
    const { startClaude } = await import('../src/project/claude.js');
    process.exitCode = await startClaude({ dir: second ?? '.' });
    return;
  }

  if (first === 'notify') {
    const { notify } = await import('../src/project/notify.js');
    const { clean } = await import('../src/ui/text.js');
    const res = await notify({ dir: second ?? '.' });
    return console.log(clean(res.text));
  }

  const headless = first === 'scan';
  const { clean } = await import('../src/ui/text.js');
  const dir = (headless ? second : first) ?? '.';
  const { openScreenData } = await import('../src/project/screen.js');
  const { data, repo, persist, persistCode, persistModel } = openScreenData(dir, { needModel: false });
  // A home folder or the disk root is rarely meant: it would read far more than one project.
  const tooBroad = repo.root === os.homedir() || repo.root === path.parse(repo.root).root;

  if (headless) {
    if (tooBroad) throw new Error('that is your whole home folder or disk; name a project folder');
    const { writeReports } = await import('../src/ui/artifacts.js');
    const { runPipeline } = await import('../src/scan/pipeline.js');
    const { ask, idOf, agentsOf, investigator } = await import('../src/model/model.js');
    const { loadSettings } = await import('../src/project/settings.js');
    const prefs = loadSettings();
    if (prefs.apiUrl) console.error(clean(`Sending code to the proxy at ${prefs.apiUrl}.`));
    const { buildKnowledge } = await import('../src/analysis/knowledge.js');
    const { analyzeCodeql, runQuery, probeQuery } = await import('../src/analysis/codeql.js');
    const { findPoints } = await import('../src/analysis/endpoints.js');
    const { openMemory } = await import('../src/scan/memory.js');
    let latest = { ...data, files: repo.list() };
    const save = () => { persistModel(latest); persist(latest); persistCode(latest); };
    const memory = openMemory(repo.root);
    // Turn earlier decisions into lessons the scan can use.
    try {
      const made = await memory.reflect((prompt, schema) => ask(prompt, schema, undefined, undefined, prefs), (f) => { try { return repo.readLines(f).join('\n'); } catch { return ''; } });
      if (made) console.error(clean(`Learned ${counted(made, 'lesson')} from earlier decisions.`));
    } catch { /* lessons never stop a scan */ }
    const stats = await runPipeline({ ask: (prompt, schema) => ask(prompt, schema, undefined, undefined, prefs), deep: Boolean(prefs.apiUrl), investigate: investigator({ repo, prefs }), model: idOf(prefs), agents: agentsOf(prefs), knowledge: buildKnowledge, memory, codeql: prefs.codeql ? (files, readLines, options) => analyzeCodeql(repo.root, files, readLines, options) : undefined, query: prefs.codeql ? (language, ql, files, readLines, options) => runQuery(repo.root, language, ql, files, readLines, options) : undefined, points: prefs.codeql ? (files, readLines, options) => findPoints(repo.root, files, readLines, options) : undefined, probe: prefs.codeql ? probeQuery : undefined, files: repo.list(), readLines: repo.readLines, current: () => latest, apply: (next) => { latest = next; save(); }, onStep: (s) => s.done || s.end || console.error(clean(`  step ${s.stage}/10 ${s.pass} ${s.agent ? `[agent ${s.agent}] ${s.file} ` : ''}· ${s.doing}`)), onEvent: (e) => e.type === 'step' && console.error(clean(e.text)) });
    if (stats.files && prefs.swarm) {
      const { swarm, summary } = await import('../src/scan/swarm.js');
      const board = await swarm({ ask: (prompt, schema) => ask(prompt, schema, undefined, undefined, prefs), investigate: investigator({ repo, prefs }), files: latest.files, readLines: repo.readLines, agents: agentsOf(prefs), chain: true, current: () => latest, apply: (next) => { latest = next; save(); }, onEvent: (text) => console.error(clean(text)) });
      console.error(clean(summary(board).replaceAll('**', '')));
    }
    if (stats.files) {
      const { auditDependencies } = await import('../src/scan/cve.js');
      const { text } = await auditDependencies(repo.list(), repo.readLines);
      console.error(clean(text.replaceAll('**', '').replaceAll('`', '')));
    }
    writeReports(latest);
    console.log(`${counted(stats.files, 'file')}. CodeQL alerts ${stats.alerts}, AI review ${stats.review.proposed} raised, ${stats.review.confirmed} confirmed, ${stats.review.rejected} rejected, threats ${stats.threats}. Reports are in .harness/artifacts.`);
    if (!stats.analysed.length) console.log('CodeQL did not run, so the review is the model’s alone.');
    return;
  }

  const { createModelChat, ask, labelOf, idOf, agentsOf, testConnection, listModels, investigator } = await import('../src/model/model.js');
  const { buildKnowledge } = await import('../src/analysis/knowledge.js');
  const { inGit } = await import('../src/project/repo.js');
  const { buildCodeql, analyzeCodeql, runQuery, probeQuery } = await import('../src/analysis/codeql.js');
  const { openMemory } = await import('../src/scan/memory.js');
  const { findPoints } = await import('../src/analysis/endpoints.js');
  const memory = openMemory(repo.root);
  let live = data;
  const { createMcp } = await import('../src/model/mcp.js');
  const mcp = createMcp();
  const always = new Set(); // MCP tools allowed until you quit, whichever chat you were asked in
  return runTui(data, {
    mcp,
    onChange: persist, onCodeChange: persistCode, onModelChange: persistModel, newTalk: () => createModelChat({ repo, getData: () => live, memory, mcp, always }), modelName: labelOf, testModel: testConnection, listModels, session: values.name ?? repo.name,
    onData: (next) => { live = next; },
    scanner: { memory, files: () => repo.list(), readLines: repo.readLines, ask, investigator: (prefs, onCall) => investigator({ repo, prefs, onCall }), model: idOf, agents: agentsOf, knowledge: buildKnowledge, git: inGit(repo.root), analyze: (files, readLines, options) => analyzeCodeql(repo.root, files, readLines, options), query: (language, ql, files, readLines, options) => runQuery(repo.root, language, ql, files, readLines, options), probe: probeQuery, points: (files, readLines, options) => findPoints(repo.root, files, readLines, options), codeql: (files, readLines, options) => buildCodeql(repo.root, files, readLines, options), blocked: tooBroad ? 'This is your whole home folder or disk. Start minutes inside a project to scan it.' : '' },
  }).finally(() => mcp.close());
}

main().catch(async (err) => {
  const { clean } = await import('../src/ui/text.js');
  console.error('minutes: ' + String(err.message).split('\n').map(clean).join('\n'));
  process.exitCode = 1;
});
