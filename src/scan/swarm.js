// The agent swarm. Agents take jobs from one board, and what they find puts more jobs on it:
//   hunters   judge the places for one kind of bug
//   tracer    reads across files to settle what a hunter was unsure of
//   merge     joins a finding with the one in the function it calls (code, not a model)
//   skeptic   tries to disprove each new finding
//   chainer   shows how what stands could be chained into an attack
// The coordinator is ordinary code, not a model: it orders the jobs. Every agent only reads, and there is no
// token limit, so a swarm can run for a long time and cost accordingly on a large project.
import { buildGraph, isSource } from '../analysis/graph.js';
import { object, shape } from './model-review.js';
import { CLASSES, classOf } from './classes.js';
import { places, judge, record, MAX_PLACES } from './hunt.js';
import { validate } from './validate.js';
import { redteam } from './redteam.js';
import { carry } from '../ui/redteam.js';
import { counted } from '../shared/words.js';

export const ROLES = { hunt: 'HUNTERS', trace: 'TRACER', check: 'SKEPTIC', chain: 'CHAINER' };
const MAX_TRACES = 12;
const PER_QUESTION = 15;
// Where one kind of bug is, these are worth a look in the same file.
const RELATED = { sqli: ['idor'], cmdi: ['rce'], rce: ['deser'], ssrf: ['redirect'], path: ['upload'], upload: ['path'], idor: ['authz'], authz: ['idor', 'csrf'], auth: ['crypto', 'secrets'], deser: ['rce'], xss: ['csrf'] };
const SEVERITY = ['critical', 'high', 'medium', 'low'];
const many = (list) => `${list.slice(0, 12).join(', ')}${list.length > 12 ? ', …' : ''}`;
const key = (file, line) => `${file}:${line}`;

// The name of the function a line is in, and whether a line calls it.
function functionAt(lines, n) {
  for (let i = n - 1; i >= 0; i--) {
    const name = lines[i].slice(0, 300).match(/^\s{0,20}(?:export\s+)?(?:async\s+)?(?:def|function)\s+(\w+)|^(?:export\s+)?(?:const|let)\s+(\w+)\s{0,3}=\s{0,3}(?:async\s*)?\(/);
    if (name) return name[1] ?? name[2];
  }
  return '';
}
const calls = (line, name) => Boolean(name) && new RegExp(`\\b${name}\\s{0,3}\\(`).test(line.slice(0, 500));

// Works through the queue with `size` agents. A job may add more while it runs.
async function work(queue, size, run) {
  const busy = new Set();
  const free = Array.from({ length: Math.max(1, size) }, (_, i) => i + 1);
  let failure = null;
  while ((queue.length && !failure) || busy.size) {
    while (!failure && queue.length && free.length) {
      const job = queue.shift();
      const agent = free.shift();
      const running = run(job, agent).catch((err) => { failure ??= err; }).finally(() => { busy.delete(running); free.unshift(agent); });
      busy.add(running);
    }
    // Every agent is waited for, so none is still writing results after the swarm has ended.
    if (busy.size) await Promise.race(busy);
  }
  if (failure) throw failure;
}

export async function swarm({ ask, investigate, kinds = CLASSES, path = '', files, readLines, current, apply, context = () => '', agents = 1, follow = false, chain = false, signal, onStep = () => {}, onEvent = () => {} }) {
  const graph = buildGraph(files.filter(isSource), readLines);
  const board = { stats: {}, merged: 0, followed: [], scenarios: 0 };
  const covered = new Set(); // class and file already on the board
  const counts = {};
  const phase = (role, queue, size, run) => work(queue, size, async (job, agent) => {
    signal?.throwIfAborted();
    const count = (counts[role] ??= { n: 0, total: 0 });
    onStep({ lane: role, agent, file: job.file ?? '', doing: job.doing, n: count.n, total: count.total });
    await run(job, agent);
    onStep({ lane: role, agent, done: true, n: ++count.n, total: count.total });
  });
  const queued = (role, queue, job) => {
    queue.push(job);
    (counts[role] ??= { n: 0, total: 0 }).total++;
  };

  // The scout: a pattern search, which costs nothing, decides which hunters are worth starting.
  const hunting = [];
  const scout = (kind, within, why = '') => {
    const found = places(kind, files, readLines, within).filter((f) => !covered.has(`${kind.id} ${f.file}`));
    const total = found.reduce((n, f) => n + f.at.length, 0);
    if (!total) return;
    const stats = (board.stats[kind.id] ??= { places: 0, skipped: 0, files: 0, known: [], safe: 0, unsure: [], raised: [] });
    onEvent(why || `Pattern search matched ${counted(total, 'place')} in ${counted(found.length, 'file')}: ${many(found.map((f) => `${f.file} line ${many(f.at)}`))}`);
    for (const { file, lines, at } of found) {
      covered.add(`${kind.id} ${file}`);
      const taken = at.slice(0, Math.max(0, MAX_PLACES - stats.places));
      stats.skipped += at.length - taken.length;
      stats.places += taken.length;
      if (taken.length) stats.files++;
      for (let i = 0; i < taken.length; i += PER_QUESTION) {
        const lineNumbers = taken.slice(i, i + PER_QUESTION);
        queued('hunt', hunting, { kind, file, lines, at: lineNumbers, depth: why ? 1 : 0, doing: `@${kind.id}: judging line${lineNumbers.length === 1 ? '' : 's'} ${many(lineNumbers)}` });
      }
    }
  };
  for (const kind of kinds) scout(kind, path);

  const unsure = [];
  const found = (job, added) => {
    // One step only, so related hunts do not set off more of their own.
    if (!follow || job.depth || !added.length) return;
    for (const id of RELATED[job.kind.id] ?? []) {
      if (covered.has(`${id} ${job.file}`)) continue;
      const before = hunting.length;
      scout(classOf(id), job.file, `A @${job.kind.id} bug in ${job.file}, so a @${id} hunter is started there too.`);
      if (hunting.length > before) board.followed.push(id);
    }
  };
  await phase('hunt', hunting, agents, async (job) => {
    const answers = await judge({ ask, ...job, graph, readLines, context, signal });
    const stats = board.stats[job.kind.id];
    const before = { raised: stats.raised.length, known: stats.known.length, safe: stats.safe, unsure: stats.unsure.length };
    const added = record({ ...job, answers, stats, current, apply });
    const known = stats.known.length - before.known;
    onEvent(`${job.file}: ${added.length} vulnerable, ${stats.safe - before.safe} safe, ${stats.unsure.length - before.unsure} unsure${known ? `, ${known} already listed` : ''}`);
    unsure.push(...answers.filter((a) => a.verdict === 'unsure').map((a) => ({ ...job, at: [a.line], doing: `@${job.kind.id}: following line ${a.line} across files` })));
    found(job, added);
  });
  // The tracer: reads callers and helpers for what a hunter could not settle.
  if (investigate && unsure.length) {
    const tracing = [];
    for (const job of unsure.slice(0, MAX_TRACES)) queued('trace', tracing, job);
    onEvent(`Tracing ${counted(tracing.length, 'unsure place')} across files.`);
    await phase('trace', tracing, agents, async (job) => {
      const answers = await judge({ ask: investigate, ...job, graph, readLines, context, signal });
      const [answer] = answers;
      if (answer.verdict === 'unsure') return;
      const stats = board.stats[job.kind.id];
      stats.unsure = stats.unsure.filter((u) => key(u.file, u.line) !== key(job.file, answer.line));
      record({ ...job, answers, stats, current, apply });
      onEvent(`Traced ${job.file}:${answer.line}: ${answer.verdict}.`);
    });
  }

  // Merge: a line that calls the very function another finding of its kind is in is the same weakness, so
  // the two are one finding, kept where the harm happens. A model was tried for this and joined separate
  // bugs, which hides them, so only what the code itself shows is joined.
  const raised = Object.entries(board.stats).flatMap(([id, s]) => s.raised.map((r) => ({ ...r, kind: id })));
  const stored = (r) => current().codeResults[r.file]?.findings.find((f) => f.startLine === r.line && f.tag === r.kind);
  const gone = new Set();
  for (const caller of raised) {
    const line = readLines(caller.file)[caller.line - 1] ?? '';
    const helper = raised.find((r) => r.kind === caller.kind && r.file !== caller.file && graph.nodes.get(caller.file)?.imports.includes(r.file)
      && calls(line, functionAt(readLines(r.file), r.line)) && stored(r));
    if (!helper || !stored(caller)) continue;
    const [keep, drop] = [stored(helper), stored(caller)];
    const note = `Also reached at ${key(caller.file, caller.line)}.`;
    const data = current();
    apply({ ...data, codeResults: Object.fromEntries(Object.entries(data.codeResults).map(([file, r]) => [file, { ...r, findings: r.findings.filter((f) => f !== drop).map((f) => (f === keep ? { ...f, why: `${f.why} ${note}` } : f)) }])) });
    gone.add(key(caller.file, caller.line) + caller.kind);
    board.merged++;
    onEvent(`Merged ${key(caller.file, caller.line)} into "${helper.title}" at ${key(helper.file, helper.line)}: that line calls it.`);
  }

  // The skeptic: each finding that is left is judged again by an agent that tries to disprove it.
  const standing = raised.filter((r) => !gone.has(key(r.file, r.line) + r.kind));
  if (standing.length) {
    const checking = [];
    for (const r of standing) queued('check', checking, { ...r, doing: `disproving "${r.title.slice(0, 50)}"` });
    onEvent(`Validating ${counted(standing.length, 'finding')}: reading more code to try to disprove ${standing.length === 1 ? 'it' : 'them'}.`);
    await phase('check', checking, agents, async (job) => {
      await validate({ ask, investigate, current, apply, readLines, context, signal, only: (file, f) => file === job.file && f.startLine === job.line && f.tag === job.kind,
        onEvent: (e) => { if (e.type === 'step') onEvent(e.text); else if (e.kept) onEvent(`Kept "${e.title}" at ${e.file}:${e.line} after validation.`); } });
    });
  }
  for (const [id, stats] of Object.entries(board.stats)) {
    stats.vulnerable = standing.filter((r) => r.kind === id).flatMap((r) => {
      const kept = stored(r);
      if (!kept) { stats.safe++; return []; } // validation disproved it
      return [{ ...r, verdict: kept.verdict ?? 'unproven' }];
    });
  }

  // The chainer: the attacker's view of everything that now stands, shown on PENTEST.
  if (chain) {
    const chaining = [];
    queued('chain', chaining, { doing: 'chaining what stands into attack scenarios' });
    await phase('chain', chaining, 1, async () => {
      try {
        const scenarios = await redteam({ ask, data: current(), signal });
        if (!scenarios.length) return;
        apply({ ...current(), redteam: { at: new Date().toISOString(), scenarios: carry(current().redteam?.scenarios, scenarios) } });
        board.scenarios = scenarios.length;
        onEvent(`PENTEST has ${counted(scenarios.length, 'attack scenario')}.`);
      } catch (err) {
        signal?.throwIfAborted();
        onEvent(`No attack scenarios: ${err.message}`);
      }
    });
  }
  return board;
}

// One paragraph on how the swarm ended.
export function summary(board) {
  const sum = (pick) => Object.values(board.stats).reduce((n, s) => n + pick(s), 0);
  return `**Swarm**: ${counted(Object.keys(board.stats).length, 'kind')} of bug, ${counted(sum((s) => s.places), 'place')}: ${sum((s) => s.vulnerable?.length ?? 0)} vulnerable, ${sum((s) => s.safe)} safe, ${sum((s) => s.unsure.length)} unsure, ${board.merged} merged.`;
}
