import { openRepo } from './repo.js';
import { load, save, artifactStore } from './store.js';
import { artifactName } from '../ui/artifacts.js';
import { buildGraph } from '../analysis/graph.js';
import { StoredModel } from './schema.js';

export function openScreenData(dir, { needModel = true } = {}) {
  const repo = openRepo(dir);
  const saved = load(repo.root, 'threats.json');
  if (!saved && needModel) throw new Error('no threat model yet: run "harness model" first');
  const model = StoredModel.parse(saved ?? { boundaries: [], threats: [] });
  const results = load(repo.root, 'findings.json') ?? { reviewed: {}, findings: [] };
  const data = {
    repo: repo.name, ...model, ...results,
    files: repo.list(),
    buildGraph: () => buildGraph(repo.list(), (file) => repo.readLines(file)),
    artifacts: artifactStore(repo.root, artifactName),
    readFile: (file) => repo.readLines(file),
    codeResults: load(repo.root, 'code-review.json')?.files ?? {},
  };
  return {
    repo,
    data,
    persistCode: (next) => save(repo.root, 'code-review.json', { files: next.codeResults }),
    persistModel: ({ hld, dfd, components, boundaries, entries, exits, actors, assets, threats, redteam }) => save(repo.root, 'threats.json', { hld, dfd, components, boundaries, entries, exits, actors, assets, threats, redteam }),
    persist: (data) => save(repo.root, 'findings.json', { reviewed: data.reviewed, findings: data.findings }),
  };
}
