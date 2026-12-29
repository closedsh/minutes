#!/usr/bin/env node
import os from 'node:os';
import path from 'node:path';
import { parseArgs } from 'node:util';

const HELP = `Usage: minutes [folder]        open the app on a folder (default: this one); /scan scans it
       minutes scan [folder]   scan and write the reports, without opening the app
       minutes demo            the app on made-up sample data

The model is local (qwen2.5-coder 7B through Ollama) unless SETTINGS has a proxy URL; then code is sent to that proxy.
Results are saved in <folder>/.harness/`;

async function main() {
  const { values, positionals } = parseArgs({ allowPositionals: true, options: { name: { type: 'string' }, help: { type: 'boolean', short: 'h' } } });
  if (values.help) return console.log(HELP);
  const [first = '.', second] = positionals;
  const { runTui } = await import('../src/tui.js');

  if (first === 'demo') {
    const { demo, demoFiles } = await import('../src/demo.js');
    const contents = demoFiles();
    const { demoCode } = await import('../src/code-review.js');
    const { buildGraph } = await import('../src/graph.js');
    const { memoryArtifacts } = await import('../src/artifacts.js');
    return runTui({ ...demo, artifacts: memoryArtifacts(), buildGraph: () => buildGraph(Object.keys(demoCode.graphSources), (f) => demoCode.graphSources[f]), files: Object.keys(contents).sort(), readFile: (file) => contents[file], codeResults: {} });
  }

  const headless = first === 'scan';
  const { clean } = await import('../src/text.js');
  const dir = (headless ? second : first) ?? '.';
  const { openScreenData } = await import('../src/screen.js');
  const { data, repo, persist, persistCode, persistModel } = openScreenData(dir, { needModel: false });
  // A home folder or the disk root is rarely meant: it would read far more than one project.
  const tooBroad = repo.root === os.homedir() || repo.root === path.parse(repo.root).root;

  if (headless) {
    if (tooBroad) throw new Error('that is your whole home folder or disk; name a project folder');
    const { writeReports } = await import('../src/artifacts.js');
    const { runPipeline } = await import('../src/pipeline.js');
    const { ask, idOf, agentsOf } = await import('../src/model.js');
    const { loadSettings } = await import('../src/settings.js');
    const prefs = loadSettings();
    if (prefs.apiUrl) console.error(clean(`Sending code to the proxy at ${prefs.apiUrl}.`));
    const { buildKnowledge } = await import('../src/knowledge.js');
    const { analyzeCodeql } = await import('../src/codeql.js');
    const { openMemory } = await import('../src/memory.js');
    let latest = { ...data, files: repo.list() };
    const save = () => { persistModel(latest); persist(latest); persistCode(latest); };
    const stats = await runPipeline({ ask: (prompt, schema) => ask(prompt, schema, undefined, undefined, prefs), model: idOf(prefs), agents: agentsOf(prefs), knowledge: buildKnowledge, memory: openMemory(repo.root), codeql: prefs.codeql ? (files, readLines, options) => analyzeCodeql(repo.root, files, readLines, options) : undefined, files: repo.list(), readLines: repo.readLines, current: () => latest, apply: (next) => { latest = next; save(); }, onStep: (s) => s.done || console.error(clean(`  step ${s.stage}/8 ${s.pass} ${s.agent ? `[agent ${s.agent}] ${s.file} ` : ''}· ${s.doing}`)), onEvent: (e) => e.type === 'step' && console.error(clean(e.text)) });
    writeReports(latest);
    console.log(`${stats.files} file(s). CodeQL alerts ${stats.alerts}, model review ${stats.review.kept}/${stats.review.proposed}, threats ${stats.threats}. Reports are in .harness/artifacts.`);
    if (!stats.analysed.length) console.log('CodeQL did not run, so the review is the model’s alone.');
    return;
  }

  const { createModelChat, ask, labelOf, idOf, agentsOf, testConnection } = await import('../src/model.js');
  const { buildKnowledge } = await import('../src/knowledge.js');
  const { inGit } = await import('../src/repo.js');
  const { buildCodeql, analyzeCodeql } = await import('../src/codeql.js');
  const { openMemory } = await import('../src/memory.js');
  const memory = openMemory(repo.root);
  let live = data;
  const chat = createModelChat({ repo, getData: () => live, memory });
  return runTui(data, {
    onChange: persist, onCodeChange: persistCode, onModelChange: persistModel, chat, modelName: labelOf, testModel: testConnection, session: values.name ?? repo.name,
    onData: (next) => { live = next; },
    scanner: { memory, files: () => repo.list(), readLines: repo.readLines, ask, model: idOf, agents: agentsOf, knowledge: buildKnowledge, git: inGit(repo.root), analyze: (files, readLines, options) => analyzeCodeql(repo.root, files, readLines, options), codeql: (files, readLines, options) => buildCodeql(repo.root, files, readLines, options), blocked: tooBroad ? 'This is your whole home folder or disk. Start minutes inside a project to scan it.' : '' },
  });
}

main().catch(async (err) => {
  const { clean } = await import('../src/text.js');
  console.error('minutes: ' + String(err.message).split('\n').map(clean).join('\n'));
  process.exitCode = 1;
});
