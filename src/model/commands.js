import { openRepo } from '../project/repo.js';
import { load, save } from '../project/store.js';
import { StoredModel } from '../project/schema.js';
import { mergeReview } from '../scan/merge.js';
import { createClient, buildThreatModel, reviewThreat } from './ai.js';
import { clean } from '../ui/text.js';

const progress = (name, input) => console.error(clean(`  ${name} ${input.path ?? input.text ?? ''}`));

export async function model(dir, { model, effort, apiKey, apiUrl, client }) {
  client ??= createClient({ apiKey, apiUrl });
  const repo = openRepo(dir);
  console.error(`Sending code from ${repo.root} to ${apiUrl || 'the Anthropic API'} (${model}).`);
  const result = await buildThreatModel({ client, model, effort, apiUrl, repo, onTool: progress });
  save(repo.root, 'threats.json', result);
  console.log(`${result.threats.length} threats written to .harness/threats.json. Edit it, then run: harness review`);
}

export async function review(dir, { model, effort, apiKey, apiUrl, client }) {
  client ??= createClient({ apiKey, apiUrl });
  const repo = openRepo(dir);
  const saved = load(repo.root, 'threats.json');
  if (!saved) throw new Error('no threat model yet: run "harness model" first');
  const { threats } = StoredModel.parse(saved);
  console.error(`Sending code from ${repo.root} to ${apiUrl || 'the Anthropic API'} (${model}).`);
  let data = load(repo.root, 'findings.json') ?? { reviewed: {}, findings: [] };
  let failed = 0;
  for (const threat of threats) {
    console.error(clean(`${threat.id} ${threat.title}`));
    try {
      const result = await reviewThreat({ client, model, effort, apiUrl, repo, threat, onTool: progress });
      data = mergeReview(data, threat.id, result, (file) => repo.readLines(file));
      save(repo.root, 'findings.json', data); // after each threat, so an interrupted run keeps its work
    } catch (err) {
      failed++;
      console.error(clean(`  failed: ${err.message}`));
      if (err.status === 401 || err.status === 403) throw err;
    }
  }
  console.log(`${data.findings.length} findings saved. ${failed} threats failed. Next: harness tui`);
  if (failed) process.exitCode = 1;
}
