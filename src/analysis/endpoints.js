// Where the outside gets in and where data leaves, as CodeQL models it, over every file: routes and their
// handlers, request inputs, commands, database, file, network and response calls. Only known libraries are
// covered, so the model's own reading still adds to this.
import { buildCodeql, runQuery } from './codeql.js';

const header = (language) => `/**
 * @name Ways in and out
 * @description Entry and exit points for the threat model.
 * @kind problem
 * @problem.severity recommendation
 * @id minutes/points-${language}
 */`;

export const QUERIES = {
  python: `${header('python')}
import python
import semmle.python.Concepts
import semmle.python.dataflow.new.DataFlow
private import semmle.python.Frameworks

from DataFlow::Node node, string what
where
  exists(Http::Server::RouteSetup route, Function handler | node = route and handler = route.getARequestHandler() |
    what = "entry|endpoint|" + handler.getName() + "|" + concat(string url | url = route.getUrlPattern() | url, " ")
  )
  or
  exists(ActiveThreatModelSource source | node = source | what = "entry|input|" + source.getSourceType() + "|")
  or
  node instanceof SystemCommandExecution and what = "exit|command||"
  or
  node instanceof CodeExecution and what = "exit|code||"
  or
  node instanceof SqlExecution and what = "exit|database||"
  or
  node instanceof FileSystemAccess and what = "exit|file||"
  or
  node instanceof Http::Client::Request and what = "exit|network||"
  or
  node instanceof Http::Server::HttpResponse and what = "exit|response||"
select node, what`,
  javascript: `${header('javascript')}
import javascript

from DataFlow::Node node, string what
where
  exists(Http::RouteSetup route | node = route |
    what = "entry|endpoint|route|" + concat(string url | url = route.(Express::RouteSetup).getPath() | url, " ")
  )
  or
  exists(ActiveThreatModelSource source | node = source | what = "entry|input|" + source.getSourceType() + "|")
  or
  node = any(SystemCommandExecution c) and what = "exit|command||"
  or
  node = any(DatabaseAccess d) and what = "exit|database||"
  or
  node = any(FileSystemAccess f) and what = "exit|file||"
  or
  node = any(ClientRequest r) and what = "exit|network||"
  or
  node instanceof Http::ResponseSendArgument and what = "exit|response||"
select node, what`,
};

// Returns { points, missing }: one point for each line, the most telling kind first.
export async function findPoints(root, files, readLines, { signal } = {}) {
  const made = await buildCodeql(root, files, readLines, { signal });
  const points = new Map();
  const failed = [];
  for (const language of [...made.built, ...made.reused]) {
    try {
      for (const found of await runQuery(root, language, QUERIES[language], files, readLines, { signal })) {
        const [side, kind, detail = '', url = ''] = found.message.split('|');
        if (!['entry', 'exit'].includes(side)) continue;
        const key = `${side} ${found.file}:${found.line}`;
        if (!points.has(key) || kind === 'endpoint') points.set(key, { side, kind, detail, url, file: found.file, line: found.line });
      }
    } catch (err) {
      signal?.throwIfAborted();
      failed.push(`${language}: ${err.compile ?? err.message}`);
    }
  }
  return { points: [...points.values()], missing: made.missing, failed };
}
