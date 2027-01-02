// CodeQL queries the model writes for this project, on top of the published ones. It first says what is
// worth checking here, naming this project's own sources and sinks (IRIS), then writes one query for each,
// and corrects it from the compiler's errors. A query that reports nothing is tried on a small program with
// the flaw, because silence alone does not say whether the code is safe or the query is wrong (ARQ).
// A query can only read the database: the language has no way to run anything or to write files.
import { languageOf } from '../analysis/codeql.js';
import { object, oneOf, text, shape } from './model-review.js';
import { pool } from '../shared/pool.js';
import { counted } from '../shared/words.js';

const CHECKS = 4; // per language
const TRIES = 3;
const PER_QUERY = 25; // a query that reports more than this is matching far too much
const SEVERITY = { critical: '9.5', high: '8.0', medium: '5.5', low: '3.0' };
// Other ways to name a sink. Each compiles; models often guess these wrong.
export const FORMS = {
  python: [
    'exists(DataFlow::CallCfgNode c | c.getFunction().asCfgNode().(NameNode).getId() = "my_function" and node = c.getArg(0))',
    'exists(DataFlow::MethodCallNode c | c.getMethodName() = "execute" and node = c.getArg(0))',
    'node = API::moduleImport("subprocess").getMember(["run", "check_output"]).getACall().getArg(0)',
  ],
  javascript: [
    'exists(DataFlow::CallNode c | c.getCalleeName() = "myFunction" and node = c.getArgument(0))',
    'exists(DataFlow::MethodCallNode c | c.getMethodName() = "query" and node = c.getArgument(0))',
    'node = DataFlow::moduleMember("fs", ["readFile", "writeFile"]).getACall().getArgument(0)',
  ],
};

// The same for a source of this project's own, added to the outside requests.
export const SOURCES = {
  python: [
    'exists(DataFlow::CallCfgNode c | c.getFunction().asCfgNode().(NameNode).getId() = "read_message" and node = c)',
    'exists(DataFlow::MethodCallNode c | c.getMethodName() = "receive" and node = c)',
  ],
  javascript: [
    'exists(DataFlow::CallNode c | c.getCalleeName() = "readMessage" and node = c)',
    'exists(DataFlow::MethodCallNode c | c.getMethodName() = "receive" and node = c)',
  ],
};

const short = (s, n = 200) => String(s ?? '').replace(/\s+/g, ' ').trim().slice(0, n);

const body = (imports, sink) => `${imports}

module Config implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) { node instanceof RemoteFlowSource }
  predicate isSink(DataFlow::Node node) {
    ${sink}
  }
}

module Flow = TaintTracking::Global<Config>;
import Flow::PathGraph

from Flow::PathNode source, Flow::PathNode sink
where Flow::flowPath(source, sink)
select sink.getNode(), source, sink, "Outside input from $@ reaches this.", source.getNode(), "here"`;

export const EXAMPLES = {
  python: body(`import python
import semmle.python.dataflow.new.DataFlow
import semmle.python.dataflow.new.TaintTracking
import semmle.python.dataflow.new.RemoteFlowSources
import semmle.python.ApiGraphs`, 'node = API::moduleImport("os").getMember("system").getACall().getArg(0)'),
  javascript: body('import javascript', 'node = DataFlow::moduleMember("child_process", "exec").getACall().getArgument(0)'),
};

// What the query is filed as is set here, not by the model.
export function withHeader(check, ql) {
  const slug = check.name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 50) || 'check';
  const cwe = /\d{1,4}/.exec(check.cwe)?.[0] ?? '20';
  const header = `/**\n * @name ${check.name.replace(/[^\w ,.()'-]/g, ' ').trim()}\n * @description Written by the AI for this project.\n * @kind path-problem\n * @problem.severity warning\n * @security-severity ${SEVERITY[check.severity] ?? SEVERITY.medium}\n * @id ai/${slug}\n * @tags security external/cwe/cwe-${cwe.padStart(3, '0')}\n */\n`;
  return header + String(ql).replace(/^\s*```\w*\n?|```\s*$/g, '').replace(/^\s*\/\*\*[\s\S]*?\*\//, '').trim() + '\n';
}

function about(data, language) {
  const here = (list) => (list ?? []).filter((x) => languageOf(x.file) === language).slice(0, 25).map((x) => `- ${x.file}:${x.line} ${x.name}: ${short(x.code, 120)}`).join('\n');
  const missing = Object.entries(data.hld?.lld ?? {}).filter(([file]) => languageOf(file) === language).flatMap(([file, d]) => d.missing.map((m) => `- ${file}: ${m}`)).slice(0, 15).join('\n');
  return [data.hld && `The project: ${short(data.hld.overview, 500)}`, `Where outside input comes in:\n${here(data.entries) || '(not listed)'}`, `Where data leaves or is used:\n${here(data.exits) || '(not listed)'}`, missing && `Controls that seem to be missing:\n${missing}`].filter(Boolean).join('\n\n');
}

// `run(language, ql)` compiles and runs one query and returns its alerts, or throws with the compiler's errors.
// `probe(language, ql, code)` says how many alerts it has on a program of its own.
export async function writeQueries({ ask, data, languages, run, probe, signal, agents = 1, onStep = () => {}, onEvent = () => {} }) {
  const result = { alerts: [], tried: 0, ran: 0 };
  for (const language of languages.filter((l) => EXAMPLES[l])) {
    const facts = about(data, language);
    let checks = [];
    try {
      onStep({ doing: `choosing what else to check in ${language}` });
      const answer = await ask(shape(`${facts}\n\nCodeQL's published queries for every common weakness have already run. Name up to ${CHECKS} taint checks of ${language} code worth writing for this project in particular: a dangerous function of its own, a library the published queries may not know, or data that reaches something sensitive. Each needs a source of untrusted data and a function call as its sink. The source is "request" for web input, or else the function or method of this project or its libraries that returns data someone else controls, such as a queue, an uploaded or shared file, a third party's answer or a stored value users set.`,
        { checks: [{ name: '<short name>', cwe: 'CWE-<number>', severity: 'critical | high | medium | low', source: 'request | <the function or method that returns untrusted data>', sink: '<the exact function or method called, and which argument>' }] }),
      object({ checks: { type: 'array', maxItems: CHECKS, items: object({ name: text, cwe: text, severity: oneOf(Object.keys(SEVERITY)), source: text, sink: text }) } }));
      checks = (answer.checks ?? []).filter((c) => short(c.name) && short(c.sink)).slice(0, CHECKS);
    } catch (err) {
      if (!(err instanceof SyntaxError)) throw err;
    }
    let finished = 0;
    await pool(checks, agents, async (check, n, agent) => {
      signal?.throwIfAborted();
      result.tried++;
      const name = short(check.name, 80);
      let wrong = '';
      const own = short(check.source, 200);
      const from = own && !/^request\b/i.test(own) ? `\n\nOutside requests are not its only source: data returned by ${own} is untrusted too. Add it to isSource with "or", in one of these forms:\n${SOURCES[language].join('\n')}` : '';
      for (let attempt = 1; attempt <= TRIES; attempt++) {
        onStep({ agent, doing: `${attempt > 1 ? 'correcting' : 'writing'} "${name.slice(0, 40)}"`, n: finished, total: checks.length });
        try {
          const answer = await ask(shape(`${facts}\n\nWrite a CodeQL query for ${language} that finds outside input reaching: ${short(check.sink, 300)} (${name}).\n\nThis query compiles and shows the form to keep. Change the sink, and add a source or an isBarrier predicate if this project needs one:\n\n${EXAMPLES[language]}\n\nOther forms of the sink line that compile:\n${FORMS[language].join('\n')}${from}${wrong}\n\nAnswer with the whole query, and a test: a small ${language} program with this flaw, in one file, where a web request handler passes the untrusted value to the sink.`, { query: '<the whole query>', test: '<the whole program>' }),
            { ...object({ query: text, test: text }), maxTokens: 3500 });
          onStep({ agent, doing: `running "${name.slice(0, 40)}"`, n: finished, total: checks.length });
          const ql = withHeader({ ...check, name }, answer.query);
          const alerts = await run(language, ql, { signal });
          if (!alerts.length && probe && short(answer.test)) {
            onStep({ agent, doing: `testing "${name.slice(0, 40)}"`, n: finished, total: checks.length });
            // A program CodeQL cannot read says nothing about the query, so that is not held against it.
            const hits = await probe(language, ql, String(answer.test), { signal }).catch(() => null);
            if (hits === 0 && attempt < TRIES) throw Object.assign(new Error('silent'), { silent: String(answer.test).slice(0, 2000) });
            if (hits === 0) onEvent({ type: 'step', text: `AI query "${name}" found nothing, even in a program with the flaw, so its silence means nothing.` });
          }
          result.ran++;
          if (alerts.length > PER_QUERY) onEvent({ type: 'step', text: `AI query "${name}" matched ${alerts.length} places, so it was left out as too broad.` });
          else result.alerts.push(...alerts);
          onEvent({ type: 'step', text: `AI query "${name}": ${counted(alerts.length, 'alert')}.` });
          break;
        } catch (err) {
          signal?.throwIfAborted();
          if (!(err instanceof SyntaxError) && !err.compile && !err.silent) throw err;
          wrong = err.compile ? `\n\nYour last query did not compile:\n${err.compile}\nCorrect it.` : err.silent ? `\n\nYour last query compiled but found nothing in this program, which has the flaw:\n${err.silent}\nCorrect the source or the sink.` : '';
          if (attempt === TRIES) onEvent({ type: 'step', text: `AI query "${name}" did not compile after ${TRIES} tries.` });
        }
      }
      onStep({ agent, done: true, n: ++finished, total: checks.length });
    });
  }
  return result;
}
