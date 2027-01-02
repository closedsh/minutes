import { usage, metered } from '../model/model.js';
import readline from 'node:readline';
import { TICKETS, sizesByName, sizesByTab, initialState, update, render, redraw, click, wheel, selectedFinding, fixTarget, editKey, selectedText, PREFS, dividerAt, dragDivider, sizeKey, closes, rescans, noted, finderKey, openFinder, CHAT, CODE, THREATS, GRAPHS, REDTEAM } from './view.js';
import { redteam } from '../scan/redteam.js';
import { formKey, threatFor } from './threat-model.js';
import { mergeReview } from '../scan/merge.js';
import { remediationPlan } from './artifacts.js';
import { hashOf } from '../shared/hash.js';
import { chatKey, chatEvent, ending, submit } from './chat-view.js';
import { openChat, closeChat, reopenChat, rowKey, titleOf } from './chat-tabs.js';
import { CLASSES, classOf } from '../scan/classes.js';
import { places, report } from '../scan/hunt.js';
import { auditDependencies, lookup, lookupReport } from '../scan/cve.js';
import { analyzeReach, reachReport } from '../scan/reach.js';
import { swarm, summary, ROLES } from '../scan/swarm.js';
import { taggable } from './code-review.js';
import { words, mcpCommand, skillsCommand } from '../model/extensions.js';
import { readServers, describeServer } from '../model/mcp.js';
import { listSkills } from '../model/skills.js';
import { prefFormKey, MCP } from './integrations.js';
import { keyOf } from './parts.js';
import { waiting } from './waiting.js';
import { notAssessed } from './overview.js';
import { runPipeline, STEPS } from '../scan/pipeline.js';
import { LANES } from './chat-view.js';
import { INSTALL } from '../analysis/knowledge.js';
import { codeqlSummary } from '../analysis/codeql.js';
import { writeReports } from './artifacts.js';
import { newCodeReview } from './code-review.js';
import { newTickets, ticketFormKey } from './tickets.js';
import { newRedteam, carry, pentestReport } from './redteam.js';
import { newGraphs } from './graph-view.js';
import { createMouse, MOUSE_ON, MOUSE_OFF } from './mouse.js';
import { copyText } from './clipboard.js';
import { pickerKey, openList } from './model-picker.js';
import { loadSettings, saveSetting, loadColumns, saveColumns, modelOf, SETTINGS } from '../project/settings.js';
import { counted } from '../shared/words.js';

export function runTui(data, { mcp, onChange = () => {}, onCodeChange = () => {}, onModelChange = () => {}, reviewer, threatReviewer, newTalk, model, session, modelName, scanner, testModel, listModels, onData = () => {} } = {}) {
  const { stdin, stdout } = process;
  if (!stdin.isTTY || !stdout.isTTY) throw new Error('the screen needs an interactive terminal');
  const mouse = createMouse();
  const settings = loadSettings();
  if (model) Object.assign(settings, { model, customModel: '' });
  if (session) settings.session = session.slice(0, 30);
  let state = { ...initialState(data), settings, sizes: sizesByTab(loadColumns()), usage };
  let dragging = null; // the column line held by the mouse
  let twice = ''; // the key that has to be pressed once more
  let ignoring = false; // a paste, where nothing can be typed
  const nameOf = (prefs) => modelName?.(prefs) ?? modelOf(prefs);
  if (newTalk) state.model = nameOf(settings);
  state.local = !!modelName;
  state.lastScan = () => scanner?.memory?.lastScan();
  const talks = new WeakMap(); // chat on the screen -> its conversation with the model
  const jobs = new Map(); // chat on the screen -> AbortController of what it is doing
  let timer;
  let reviewing = null;
  let reviewTimer;
  let attacking = null; // AbortController of the attack scenarios being built
  let attackTimer;
  let stopScan = () => {};
  let stopGraph = () => {};
  let stopDatabase = () => {};
  // Drawing is grouped: straight away if the screen has been still, otherwise once after a short wait.
  const FRAME = 30;
  const exact = stdout.getColorDepth?.() === 24; // can show any colour
  let shown = null; // the lines on the screen; null draws all of them
  let drawnAt = 0;
  let due = null;
  let closed = false;
  let fail = () => {};
  const paintNow = () => {
    clearTimeout(due);
    due = null;
    if (closed) return;
    drawnAt = Date.now();
    const lines = render(state, stdout.columns, stdout.rows, { color: state.settings.color && !process.env.NO_COLOR, exact });
    stdout.write(redraw(lines, stdout.rows, lines.length <= stdout.rows ? shown : null));
    shown = lines;
  };
  const draw = () => {
    if (due) return;
    const wait = FRAME - (Date.now() - drawnAt);
    if (wait <= 0) return paintNow();
    due = setTimeout(() => { try { paintNow(); } catch (err) { fail(err); } }, wait);
  };
  const redrawAll = () => { shown = null; draw(); };

  return new Promise((resolve, reject) => {
    let restored = false;
    // What has changed and is not yet on disk.
    const unsaved = new Set();
    let saving = null;
    const write = (data) => {
      clearTimeout(saving);
      saving = null;
      if (unsaved.has('memory')) scanner?.memory?.note(data);
      if (unsaved.has('findings')) onChange(data);
      if (unsaved.has('code')) onCodeChange(data);
      if (unsaved.has('model')) onModelChange(data);
      unsaved.clear();
    };
    // What could not be saved stays in `unsaved`, and the next change tries it again. Returns what went wrong.
    const store = (data) => {
      try {
        write(data);
        return '';
      } catch (err) {
        const text = `Could not save: ${err.message}`;
        if (!restored) tell(text, 'error');
        return `✗ ${text}`;
      }
    };
    const flush = () => store(state.data);
    const restore = () => {
      if (restored) return;
      restored = true;
      closed = true;
      clearTimeout(due);
      flush();
      clearInterval(timer);
      for (const job of jobs.values()) job.abort();
      stopScan();
      stopGraph();
      stopDatabase();
      clearInterval(reviewTimer);
      reviewing?.abort();
      clearInterval(attackTimer);
      attacking?.abort();
      stdin.setRawMode(false);
      stdin.pause();
      stdout.write(MOUSE_OFF + '\x1b[?2004l' + '\x1b[?7h\x1b[?25h\x1b[?1049l');
      if (unsaved.size) process.stderr.write(`minutes could not save your last changes (${[...unsaved].join(', ')}). Check that .harness can be written to.\n`);
    };
    const close = (err) => {
      stdin.off('keypress', onKey);
      stdout.off('resize', redrawAll);
      restore();
      err ? reject(err) : resolve();
    };
    // Saves whatever changed and applies it straight away.
    const apply = (next) => {
      for (const { key } of SETTINGS) {
        const value = next.settings[key];
        if (value === state.settings[key]) continue;
        saveSetting(key, value);
        if (key === 'mouse') stdout.write(value ? MOUSE_ON : MOUSE_OFF);
        if (newTalk) next = { ...next, model: nameOf(next.settings) };
        // Turning CodeQL off also stops a database that is being built.
        if (key === 'codeql' && !value) stopDatabase();
        // A different model or address starts over.
        if (['apiKey', 'apiUrl', 'customModel', 'model'].includes(key)) next = { ...next, test: null };
        // A newly typed key is for the address beside it, so its models are offered straight away. A new
        // address is not asked by itself: that would send it the key of the old one.
        if (key === 'apiKey' && value && next.settings.apiUrl && listModels) {
          next = { ...next, picker: { loading: true } };
          queueMicrotask(loadModels);
        }
        if ((key === 'apiKey' || key === 'apiUrl') && newTalk) {
          stopScan();
          for (const job of jobs.values()) job.abort();
          for (const view of [...next.chats, ...next.closed.map((c) => c.chat)]) {
            if (!talks.has(view)) continue;
            talks.get(view).clear();
            log('API settings changed, so the model has forgotten the earlier conversation.', 'note', view);
          }
        }
      }
      state = next;
      stopClosed();
    };
    const log = (text, kind = 'note', view = state.chat) => view.log.push({ kind, text });
    // The same, and at the bottom of the screen for when you are on another tab.
    const tell = (text, kind, view) => {
      log(text, kind, view);
      if (state.tab !== CHAT || (view && view !== state.chat)) state = { ...state, flash: `${kind === 'error' ? '✗ ' : ''}${text}` };
    };
    // Closing a chat stops what it was doing.
    const stopClosed = () => {
      for (const [view, job] of jobs) if (!state.chats.includes(view)) job.abort();
      if (scanning && !state.chats.includes(state.scanIn)) scanning.abort();
    };
    // One piece of work in a chat: a reply, a hunt or a check. Each chat can have one, and they run side by side.
    const work = (view, task, { stopped = 'Stopped.', explain = (err) => err.message, after = () => {} } = {}) => metered(async (used) => {
      const controller = new AbortController();
      const began = Date.now();
      let how = 'Finished';
      if (!jobs.size) timer = setInterval(() => { state.tick++; draw(); }, 100);
      jobs.set(view, controller);
      view.busy = began;
      try {
        await task(controller.signal, used);
      } catch (err) {
        how = controller.signal.aborted ? 'Stopped' : 'Failed';
        if (controller.signal.aborted) log(stopped, 'note', view);
        else log(explain(err), 'error', view);
      }
      log(ending(how, Date.now() - began, used.tokens), 'done', view);
      jobs.delete(view);
      if (!jobs.size) clearInterval(timer);
      view.busy = false;
      view.unread = true; // until it is drawn
      after(used);
      if (view.ask) { view.input = view.ask.draft; view.ask = null; }
      if (!restored) draw();
    });
    const send = (text) => {
      const view = state.chat;
      if (!newTalk) return log('This is the demo, so no model is connected. Run "minutes" inside a project.');
      if (!talks.has(view)) talks.set(view, newTalk());
      return work(view, async (signal) => {
        onData(state.data);
        await talks.get(view).send(text, (event) => {
          if (event.type !== 'data') return chatEvent(view, event);
          // Made from the results as they are now, so a scan in progress is not undone.
          const next = event.change(state.data);
          keep(next);
          state = { ...state, data: next };
          onData(next);
        }, signal, state.settings);
      }, { stopped: 'Stopped. That turn was not kept.', explain: (err) => (err.status === 401 || /authentication method/i.test(err.message) ? 'Not signed in. Sign in with "ant auth login", set ANTHROPIC_API_KEY, or add a key on Settings.' : err.message) });
    };
    // A line in a live panel for each role of the swarm, as its jobs start.
    const roleStep = (lanes, { lane: role, agent, done, file, doing, n, total }) => {
      const lane = (lanes[role] ??= { state: 'waiting', pass: '', doing: '', n: 0, total: 0, agents: {} });
      if (done) delete lane.agents[agent];
      else lane.agents[agent] = { file, doing, since: Date.now() };
      Object.assign(lane, { state: 'running', n, total, started: lane.started ?? Date.now() });
      // The roles run in this order, so one that has no agents left is over when a later one starts.
      const order = Object.keys(ROLES);
      for (const earlier of order.slice(0, order.indexOf(role))) {
        const l = lanes[earlier];
        if (l && l.state === 'running' && !Object.keys(l.agents).length) Object.assign(l, { state: 'done', ended: Date.now() });
      }
    };
    // What every swarm needs, whichever workflow started it.
    const runSwarm = (prefs, signal, asked, options) => {
      const ask = (prompt, schema, more) => scanner.ask(prompt, schema, more?.signal ?? signal, undefined, prefs);
      const remembered = scanner.memory ? scanner.memory.remember(ask, scanner.model(prefs)) : ask;
      const lessons = scanner.memory?.playbook?.() ?? '';
      return swarm({ ask: (prompt, schema, more) => { asked(); return remembered(prompt, schema, more); }, investigate: scanner.investigator?.(prefs, asked),
        files: state.data.files, readLines: scanner.readLines, agents: scanner.agents(prefs), signal, context: () => lessons,
        current: () => state.data, apply: (next) => { keep(next); state = { ...state, data: next }; onData?.(next); draw(); }, ...options });
    };
    // /code and /swarm: hunters for the kinds named, or for every kind that applies.
    const startHunt = ({ ids, path }) => {
      const view = state.chat;
      if (!scanner || scanner.blocked) return log(scanner?.blocked ?? 'This is the demo, so no model is connected.');
      const prefs = state.settings;
      return work(view, async (signal, used) => {
        const files = scanner.files();
        state = { ...state, data: { ...state.data, files } };
        // What is going on, above the input: a lane for each role and a line for each agent.
        const hunting = { label: ids ? 'CODE HUNT' : 'SWARM', titles: ROLES, lanes: {}, started: Date.now(), prompts: 0, tally: [] };
        const tally = () => { hunting.tally = [['   ', ''], [`${used.tokens.toLocaleString('en-US')} tokens so far`, 'dim']]; };
        tally();
        view.hunting = hunting;
        view.log.push({ kind: 'tool', text: ids ? `code(${ids.map((id) => `@${id}`).join(' ')}${path ? ` ${path}` : ''})` : `swarm(${path})` });
        draw();
        await new Promise((r) => setImmediate(r));
        const board = await runSwarm(prefs, signal, () => { hunting.prompts++; tally(); }, {
          ...(ids && { kinds: ids.map(classOf), follow: true }), chain: !ids, path,
          onEvent: (text) => { view.log.push({ kind: 'result', text }); draw(); },
          onStep: (s) => { roleStep(hunting.lanes, s); tally(); draw(); },
        });
        const nothing = { places: 0 };
        for (const id of ids ?? Object.keys(board.stats)) {
          const stats = board.stats[id] ?? nothing;
          if (ids || stats.vulnerable.length || stats.unsure.length) view.log.push({ kind: 'assistant', text: report(classOf(id), stats, path) });
        }
        for (const id of board.followed) view.log.push({ kind: 'assistant', text: report(classOf(id), board.stats[id], path) });
        view.log.push({ kind: 'assistant', text: summary(board) });
      }, { stopped: 'Stopped. What it had found is kept.', after: (used) => { view.hunting = null; view.tokens += used.tokens; } });
    };
    // "Fix in Claude" button (key c, or click): send the selected threat, finding or ticket to a
    // running Claude Code session through the minutes channel, so Claude Code fixes that one issue.
    const fixInClaude = async () => {
      const target = fixTarget(state);
      if (!target) return;
      state = { ...state, flash: 'Sending to Claude Code…' };
      draw();
      try {
        const { sendToClaude } = await import('../project/notify.js');
        const { text } = await sendToClaude(target);
        state = { ...state, flash: text };
      } catch (err) {
        state = { ...state, flash: `✗ Claude Code: ${err.message}` };
      }
      if (!restored) draw();
    };
    // /cve: with no argument, audit the dependencies in the project's lock files against OSV; with a
    // CVE id or package name, look that up. Needs network; offline it says so instead of failing.
    const startCve = ({ query }) => {
      const view = state.chat;
      if (!scanner || scanner.blocked) return log(scanner?.blocked ?? 'This is the demo, so no project is loaded.');
      view.log.push({ kind: 'tool', text: query ? `cve(${query})` : 'cve()' });
      // One status line that is rewritten as the check moves through its phases.
      const status = { kind: 'result', text: query ? `Looking up ${query} on OSV…` : 'Reading lock files…' };
      view.log.push(status);
      const say = (text) => { status.text = text; draw(); };
      const onStep = (s) => {
        if (s.phase === 'found') say(s.packages ? `Found ${counted(s.packages, 'package')} in ${counted(s.lockfiles.length, 'lock file')}. Asking OSV…` : 'No lock files found.');
        else if (s.phase === 'query') say(`Asking OSV about ${counted(s.packages, 'package')}${s.total > 1 ? ` (batch ${s.n + 1}/${s.total})` : ''}…`);
        else if (s.phase === 'details') say(`Reading advisory details (${s.n + 1}/${s.total})…`);
        else if (s.phase === 'intel') say(`Checking CISA KEV and EPSS for ${counted(s.total, 'CVE')}…`);
      };
      return work(view, async (signal) => {
        const opts = { signal, onStep };
        if (query) {
          const result = await lookup(query, opts);
          view.log.push({ kind: 'assistant', text: lookupReport(result, query) });
        } else {
          const { text } = await auditDependencies(scanner.files(), scanner.readLines, opts);
          view.log.push({ kind: 'assistant', text });
        }
      });
    };
    // /reach: build the call graph, then trace every finding back to an entry point. Reachable findings
    // are the ones to open first; "no path" ones are likelier to be dead code or false positives.
    const startReach = () => {
      const view = state.chat;
      if (!scanner || scanner.blocked) return log(scanner?.blocked ?? 'This is the demo, so no project is loaded.');
      view.log.push({ kind: 'tool', text: 'reach()' });
      const status = { kind: 'result', text: 'Building the call graph (Graphify)…' };
      view.log.push(status);
      return work(view, async (signal) => {
        let knowledge = null;
        try { knowledge = await scanner.knowledge(scanner.files(), scanner.readLines, { signal }); }
        catch (err) { if (signal.aborted) throw err; /* no graph: analyzeReach reports how to get one */ }
        status.text = 'Tracing findings to entry points…';
        draw();
        const analysis = analyzeReach(state.data, knowledge);
        view.log.push({ kind: 'assistant', text: reachReport(analysis, knowledge) });
      });
    };
    // /lessons: the playbook minutes has built from the findings you accepted or rejected. It is the
    // memory that makes repeat reviews faster — false positives it need not raise again, real patterns to watch.
    const showLessons = () => {
      if (!scanner?.memory) return log('This is the demo, so there is no project memory.');
      const book = scanner.memory.playbook(30);
      const decided = scanner.memory.decisions().length;
      log(book
        ? `${book}\n\nThese are written from the ${counted(decided, 'finding')} you have accepted or rejected. They are given to the model on every scan and swarm, so it repeats fewer mistakes here. /forget keeps them; only deleting a decision drops its lesson.`
        : `No lessons yet. As you accept or reject findings on SECURE CODE REVIEW, minutes writes one short lesson from each and feeds them back on the next scan, so it gets faster on this codebase. ${counted(decided, 'decision')} recorded so far.`);
    };
    // Turn the decisions made since the last scan into lessons, so this scan and its swarm benefit from them.
    const reflectLessons = async (signal, prefs, say) => {
      if (!scanner?.memory?.reflect) return;
      try {
        const look = (f) => { try { return scanner.readLines(f).join('\n'); } catch { return ''; } };
        const made = await scanner.memory.reflect((text, schema) => scanner.ask(text, schema, signal, undefined, prefs), look);
        if (made) say(`Learned ${counted(made, 'lesson')} from your earlier decisions. See /lessons.`, 'tool');
      } catch { /* lessons are a convenience; never let them stop a scan */ }
    };
    // How many places each kind of bug has here, shown while /code is being typed.
    const countPlaces = () => {
      if (!/^\/code\s/.test(state.chat.input)) state.chat.classes = null;
      else if (!state.chat.classes && scanner && !scanner.blocked) {
        const files = scanner.files();
        const read = new Map();
        const readLines = (file) => { if (!read.has(file)) read.set(file, scanner.readLines(file)); return read.get(file); };
        state.chat.classes = Object.fromEntries(CLASSES.map((c) => [c.id, places(c, files, readLines).reduce((n, f) => n + f.at.length, 0)]));
      }
    };
    let scanning = null; // AbortController of the scan in progress
    // Rules run first, so every tab fills at once. The model's notes then arrive one by one.
    const startScan = (force = false) => metered(async (used) => {
      if (!scanner) {
        tell('This is the demo, so no model is connected.');
        return draw();
      }
      if (scanning) {
        state = { ...state, flash: `A scan is already running in “${titleOf(state.scanIn)}”.` };
        return draw();
      }
      if (scanner.blocked) {
        tell(scanner.blocked, 'error');
        return draw();
      }
      const controller = (scanning = new AbortController());
      const prefs = state.settings; // one scan talks to one model
      const began = Date.now();
      const view = state.chat; // its lines stay in the chat it was started from
      const say = (text, kind) => log(text, kind, view);
      let how = 'Scan finished';
      let news = 'Scan stopped. What it had found is kept.';
      view.name ||= 'Scan';
      state = { ...state, scanning: 'scanning…', scanIn: view, flash: state.tab === CHAT ? '' : 'The scan has started. CHAT shows how far it is.' };
      draw();
      await new Promise((r) => setImmediate(r));
      try {
        // First fold the decisions you have made since the last scan into the playbook this scan will use.
        await reflectLessons(controller.signal, prefs, say);
        const files = scanner.files();
        state = { ...state, data: { ...state.data, files }, code: newCodeReview(), graphs: newGraphs(), tickets: newTickets(), redteam: newRedteam() };
        // Progress: a lane of work for each part of the scan, each with its own agents.
        const progress = { steps: STEPS.length, prompts: 0, tokens: 0, started: Date.now(), limit: scanner.agents(prefs), found: {}, lanes: {} };
        for (const id of ['design', 'components', 'threats', 'review', ...(prefs.codeql ? ['codeql'] : [])]) progress.lanes[id] = { state: 'waiting', pass: '', doing: '', n: 0, total: 0, agents: {} };
        state = { ...state, scanning: 'model: loading…', progress };
        reviewTimer = setInterval(() => { state.tick++; draw(); }, 500);
        // Each agent keeps its own line until it finishes its file.
        const step = ({ lane: id, agent, done, end, ...next }) => {
          const lane = progress.lanes[id];
          if (!lane) return;
          if (end) {
            // A lane with nothing to do ends without having started.
            Object.assign(lane, { state: 'done', agents: {}, started: lane.started ?? Date.now(), ended: Date.now() });
          } else {
            if (done) delete lane.agents[agent];
            else if (agent) lane.agents[agent] = { ...next, since: Date.now() };
            else lane.agents = {};
            Object.assign(lane, next, { idle: next.idle ?? false, state: 'running', started: lane.started ?? Date.now() });
          }
          const running = Object.entries(progress.lanes).filter(([, l]) => l.state === 'running').map(([name, l]) => `${LANES[name].toLowerCase()}${l.total ? ` ${l.n}/${l.total}` : ''}`);
          state = { ...state, scanning: `scanning · ${running.join(' · ') || 'finishing'}` };
          draw();
        };
        const count = (data) => ({
          threats: data.threats.length,
          review: Object.values(data.codeResults ?? {}).reduce((n, r) => n + r.findings.length, 0),
          codeql: data.findings.filter((f) => f.by === 'codeql').length,
        });
        progress.found = count(state.data);
        const prompt = () => Object.assign(progress, { prompts: progress.prompts + 1, tokens: 0 });
        const token = () => { progress.tokens++; };
        draw();
        const stats = await runPipeline({
          ask: (text, schema) => { prompt(); return scanner.ask(text, schema, controller.signal, token, prefs); },
          deep: Boolean(prefs.apiUrl), investigate: scanner.investigator?.(prefs, prompt),
          files, readLines: scanner.readLines, knowledge: scanner.knowledge, memory: scanner.memory, codeql: prefs.codeql ? scanner.analyze : undefined, query: prefs.codeql ? scanner.query : undefined, probe: prefs.codeql ? scanner.probe : undefined, points: prefs.codeql ? scanner.points : undefined, force, signal: controller.signal, model: scanner.model(prefs), agents: progress.limit,
          current: () => state.data,
          apply: (next) => { keep(next); progress.found = count(next); state = { ...state, data: next }; onData(next); draw(); },
          onStep: step,
          onEvent: (e) => {
            // What each agent raises and judges shows in the panel's counts, not as a line each.
            if (e.type === 'step') say(e.text, 'tool');
          },
        });
        if (stats.files && prefs.swarm) {
          say('Scan done. Sending the swarm over what it found.', 'tool');
          const board = await runSwarm(prefs, controller.signal, prompt, { chain: true,
            onEvent: (text) => say(text, 'result'),
            onStep: (s) => { roleStep(progress.lanes, s); state = { ...state, scanning: `swarm · ${ROLES[s.lane].toLowerCase()}` }; draw(); } });
          say(summary(board).replaceAll('**', ''), 'tool');
        }
        if (stats.files) say('Mark real issues with a in SECURE CODE REVIEW or THREATS. They are listed in TICKETS.');
        say(stats.files ? `Scan finished. CodeQL alerts: ${stats.alerts}. AI review: ${stats.review.proposed} raised; validation confirmed ${stats.review.confirmed}, left ${stats.review.unproven} unproven, rejected ${stats.review.rejected}. Threats: ${stats.threats}.${stats.left ? ` ${counted(stats.left, 'file')} wait${stats.left === 1 ? 's' : ''} for the next scan.` : ''}` : 'No source files to scan.');
        if (!stats.analysed.length) say('CodeQL did not run, so the review is the model’s alone. Turn it on in SETTINGS and check it is installed.', 'error');
        if (scanner.memory) {
          const { reused, asked } = scanner.memory.counts;
          const { change } = stats;
          say(`Memory: ${counted(reused, 'answer')} reused, ${asked} asked.${change ? ` Since the last scan: ${change.added} new, ${change.gone} gone, ${change.same} unchanged.` : ''}`);
          Object.assign(scanner.memory.counts, { reused: 0, asked: 0 });
        }
        writeReports(state.data);
        say('CodeQL misses bugs, and a small local model can explain them wrongly. No findings does not mean the code is safe.');
        const open = waiting(state.data).length;
        news = stats.files ? `Scan finished. ${open ? `${open} issue${open === 1 ? ' waits' : 's wait'} for your decision.` : 'Nothing waits for your decision.'}` : 'No source files to scan.';
      } catch (err) {
        how = controller.signal.aborted ? 'Scan stopped' : 'Scan failed';
        if (!controller.signal.aborted) news = `✗ Scan failed: ${err.message}`;
        say(controller.signal.aborted ? 'Model scan stopped. What it had found is kept.' : `${err.message}`, controller.signal.aborted ? 'note' : 'error');
      }
      clearInterval(reviewTimer);
      scanning = null;
      say(ending(how, Date.now() - began, used.tokens), 'done');
      flush(); // what the last second of the scan found
      // The chat of the scan has said it all. Anywhere else it is said at the bottom.
      state = { ...state, scanning: '', progress: null, scanIn: null, ...((state.tab !== CHAT || state.chat !== view) && { flash: news }) };
      view.unread = true;
      if (!restored) draw();
    });
    stopScan = () => scanning?.abort();
    const startReview = async () => {
      const file = state.data.files?.[state.code.file];
      if (!file || state.code.busy) return;
      state = { ...state, code: { ...state.code, column: 3 } };
      const note = (text) => { state = { ...state, code: { ...state.code, busy: null, note: text } }; };
      if (!reviewer) {
        note('✗ This is the demo, so no model is connected.');
        return draw();
      }
      const controller = (reviewing = new AbortController());
      state = { ...state, code: { ...state.code, busy: file, note: '' } };
      reviewTimer = setInterval(() => { state.tick++; draw(); }, 100);
      try {
        const hash = hashOf(state.data.readFile(file)); // of the code as it was sent
        const result = await reviewer(file, state.settings, controller.signal);
        // Decisions carry over to findings with the same title.
        const before = state.data.codeResults[file]?.findings ?? [];
        const findings = result.findings.filter((f) => f.file === file).map((f) => {
          const old = before.find((o) => o.title === f.title);
          return { ...f, decision: old?.decision ?? null, fixStatus: old?.fixStatus === 'done' ? 'todo' : old?.fixStatus ?? 'todo', reopened: old?.fixStatus === 'done' };
        });
        state = { ...state, data: { ...state.data, codeResults: { ...state.data.codeResults, [file]: { summary: result.summary, findings, hash } } } };
        onCodeChange(state.data);
        note('');
      } catch (err) {
        const hint = err.status === 401 || /authentication method/i.test(err.message) ? 'Not signed in. Add a key on SETTINGS, or use "ant auth login".' : err.message;
        note(controller.signal.aborted ? 'Review stopped.' : `✗ ${hint}`);
      }
      clearInterval(reviewTimer);
      reviewing = null;
      if (!restored) draw();
    };
    // Saves whichever files the change touched. Returns what went wrong, if it was written now.
    const keep = (data) => {
      if (data === state.data) return '';
      const changed = (...keys) => keys.some((k) => data[k] !== state.data[k]);
      if (changed('findings', 'codeResults')) unsaved.add('memory'); // decisions are remembered
      if (changed('findings', 'reviewed')) unsaved.add('findings');
      if (changed('codeResults')) unsaved.add('code');
      if (changed('hld', 'dfd', 'boundaries', 'entries', 'exits', 'threats', 'actors', 'assets', 'redteam')) unsaved.add('model');
      // A scan changes the results many times a second, so then they are written once a second.
      if (!scanning) return store(data);
      saving ??= setTimeout(flush, 1000);
      return '';
    };
    const note = (text) => { state = { ...state, tm: { ...state.tm, busy: null, note: text } }; };
    const reviewThreatNow = async () => {
      if (reviewing) return;
      const threat = threatFor(state.data, state.tm);
      if (!threat || !threatReviewer) {
        note(threat ? '✗ This is the demo, so no model is connected.' : '✗ Pick a threat or fix first.');
        return draw();
      }
      const controller = (reviewing = new AbortController());
      state = { ...state, tm: { ...state.tm, busy: threat.id, note: '' } };
      reviewTimer = setInterval(() => { state.tick++; draw(); }, 100);
      try {
        const result = await threatReviewer(threat, state.settings, controller.signal);
        const data = mergeReview(state.data, threat.id, result, state.data.readFile);
        keep(data);
        state = { ...state, data };
        note(`Reviewed ${threat.id}: ${counted(result.findings.length, 'finding')}.`);
      } catch (err) {
        note(controller.signal.aborted ? 'Review stopped.' : `✗ ${err.status === 401 || /authentication method/i.test(err.message) ? 'Not signed in. Add a key on SETTINGS.' : err.message}`);
      }
      clearInterval(reviewTimer);
      reviewing = null;
      if (!restored) draw();
    };
    // PENTEST: scenarios from the results already saved.
    const buildAttacks = () => metered(async (used) => {
      if (attacking) return;
      const show = (more) => { state = { ...state, redteam: { ...state.redteam, ...more } }; };
      if (!scanner || scanner.blocked) {
        show({ note: `✗ ${scanner?.blocked ?? 'This is the demo, so no model is connected.'}` });
        return draw();
      }
      const controller = (attacking = new AbortController());
      const prefs = state.settings;
      const began = Date.now();
      show({ busy: { doing: 'the model is chaining the findings, entry points and threats', since: began }, note: '' });
      attackTimer = setInterval(() => { state.tick++; draw(); }, 100);
      draw();
      let how = 'Finished';
      let why = '';
      try {
        const ask = (prompt, schema) => scanner.ask(prompt, schema, controller.signal, undefined, prefs);
        const scenarios = await redteam({ ask, data: state.data, signal: controller.signal });
        if (scenarios.length) {
          const next = { ...state.data, redteam: { at: new Date().toISOString(), scenarios: carry(state.data.redteam?.scenarios, scenarios) } };
          keep(next);
          state = { ...state, data: next, redteam: { ...state.redteam, pick: 0, scroll: 0 } };
        } else why = 'The model gave no scenario tied to the code, so nothing was changed. Press r to try again.';
      } catch (err) {
        how = controller.signal.aborted ? 'Stopped' : 'Failed';
        why = controller.signal.aborted ? '' : err.message;
      }
      clearInterval(attackTimer);
      attacking = null;
      show({ busy: null, note: `${why ? `✗ ${why} ` : ''}${ending(how, Date.now() - began, used.tokens)}` });
      if (state.tab !== REDTEAM) state = { ...state, flash: how === 'Finished' && !why ? 'The attack scenarios are ready. See PENTEST.' : `✗ PENTEST: ${why || 'stopped.'}` };
      if (!restored) draw();
    });
    const runTest = async () => {
      if (state.test && state.test.ok === undefined) return;
      const settings = state.settings;
      const show = (test) => { state = { ...state, test }; if (!restored) draw(); };
      if (!testModel) return show({ ok: false, text: 'This is the demo, so there is nothing to connect to.' });
      show({ text: 'asking…' });
      const result = await testModel(settings);
      // A result for settings you have since changed would mislead.
      if (state.test) show(result);
    };
    const loadModels = async () => {
      const settings = state.settings;
      const waiting = state.picker;
      // Closed or asked again in the meantime: this answer is no longer wanted.
      const show = (picker) => { if (state.picker === waiting && !restored) { state = { ...state, picker }; draw(); } };
      if (!listModels) return show({ ...openList([], ''), error: 'This is the demo, so there is no proxy to ask.' });
      try {
        show(openList(await listModels(settings), settings.customModel));
      } catch (err) {
        show({ ...openList([], ''), error: err.message });
      }
    };
    // Saves the choice, then tries it: a proxy can list models that it will not serve.
    const choose = (name) => {
      apply({ ...state, picker: null, settings: { ...state.settings, customModel: name } });
      runTest();
    };
    // Saves a report, and says so or why not.
    const saveReport = (kind, build) => {
      let flash;
      try { flash = `Saved ${state.data.artifacts.write(kind, 'md', build(state.data))} (see ARTIFACTS).`; } catch (err) { flash = `✗ ${err.message}`; }
      state = { ...state, flash };
    };
    const run = (action) => {
      if (action.type === 'integration') integrate(action);
      if (action.type === 'models') loadModels();
      if (action.type === 'pick') choose(action.name);
      if (action.type === 'test') runTest();
      if (action.type === 'redteam') buildAttacks();
      if (action.type === 'pentest-report') saveReport('pentest-report', pentestReport);
      if (action.type === 'fix') fixInClaude();
      if (action.type === 'scan') startScan(true);
      if (action.type === 'stop') stopScan();
      if (action.type === 'quit') close();
      // A key named on the screen was clicked.
      if (action.type === 'press' && keyOf(action.key)) onKey(...keyOf(action.key));
      if (action.type === 'command') {
        // It runs in the open chat, or in a new one if that is busy. What you were typing stays.
        if (state.chat.busy || state.chat.ask) state = openChat(state);
        const { chat } = state;
        const draft = chat.input;
        chat.input = action.text;
        const next = submit(chat, selectedFinding(state));
        chat.input = draft;
        act(next);
      }
      if (action.type === 'copy') copyText(action.text, (s) => stdout.write(s));
      if (action.type === 'export') saveReport('remediation-plan', remediationPlan);
    };
    // The knowledge graph is built at start in a git project, and otherwise when GRAPHS is opened.
    let graphing = null;
    const showKnowledge = async (atStart = false) => {
      if (!scanner?.knowledge || scanner.blocked || graphing || (!atStart && state.tab !== GRAPHS) || state.data.knowledge || state.data.knowledgeNote) return;
      // At start it also says so on Chat, in one line that is updated when it is done.
      const entry = atStart ? { kind: 'note', text: 'Git project: building the knowledge graph…' } : null;
      if (entry) state.chat.log.push(entry);
      graphing = new AbortController();
      const set = (change) => { state = { ...state, data: { ...state.data, ...change } }; if (!restored) draw(); };
      set({ knowledgeNote: 'Building the knowledge graph…' });
      try {
        const knowledge = await scanner.knowledge(scanner.files(), scanner.readLines, { signal: graphing.signal });
        const missing = `For a knowledge graph, install Graphify: ${INSTALL}`;
        if (entry) entry.text = knowledge ? `Knowledge graph ready: ${counted(knowledge.symbols.size, 'function or class', 'functions and classes')}, ${counted(knowledge.calls, 'call')}. See GRAPHS.` : missing;
        set({ knowledge, knowledgeNote: knowledge ? '' : missing });
      } catch (err) {
        if (entry) entry.text = err.message;
        set({ knowledgeNote: err.message });
      }
      graphing = null;
    };
    stopGraph = () => graphing?.abort();
    // In a git project the CodeQL database is made at start too, and remade only when code changed.
    const database = new AbortController();
    stopDatabase = () => database.abort();
    const startCodeql = async () => {
      const entry = { kind: 'note', text: 'Git project: building the CodeQL database…' };
      state.chat.log.push(entry);
      draw();
      try {
        const made = await scanner.codeql(scanner.files(), scanner.readLines, { signal: database.signal });
        entry.text = codeqlSummary(made);
      } catch (err) {
        entry.text = database.signal.aborted ? 'CodeQL is off.' : err.message;
      }
      if (!restored) draw();
    };
    const extension = async (kind, rest) => {
      const view = state.chat;
      const say = (text, kind) => log(text, kind, view);
      try {
        const args = words(rest);
        say((kind === 'mcp' ? mcpCommand : skillsCommand)(args), 'note');
        // Listing also starts the servers, to show what each one offers.
        if (kind === 'mcp' && mcp?.configured && (!args.length || args[0] === 'list' || args[0] === 'add')) {
          draw();
          const found = await mcp.tools();
          for (const s of found.servers) say(`${s.name}: ${counted(s.tools.length, 'tool')}: ${s.tools.slice(0, 20).join(', ')}${s.tools.length > 20 ? ', …' : ''}`);
          for (const failure of found.failures) say(`MCP ${failure}`, 'error');
        }
      } catch (err) {
        say(err.message, 'error');
      }
      if (!restored) draw();
    };
    // What SETTINGS lists. Read again each time, as the shell commands change it too.
    const integrations = () => {
      if (!mcp) return { servers: [], skills: [], error: 'This is the demo, so nothing can be added here.' };
      let servers = [];
      let error = '';
      try { servers = Object.entries(readServers()).map(([name, server]) => ({ name, what: describeServer(server) })); } catch (err) { error = err.message; }
      return { servers, skills: listSkills(), error };
    };
    const integrate = async ({ op, section, name, values }) => {
      const set = (change) => { state = { ...state, pref: { ...state.pref, ...change } }; };
      const status = (said) => { set({ status: { ...state.pref.status, [name]: said } }); if (!restored) draw(); };
      try {
        if (!mcp) throw new Error('This is the demo, so nothing can be changed.');
        if (op === 'add') {
          let said;
          if (section === MCP) {
            const target = words(values.target ?? '');
            const extra = (values.extra ?? '').trim();
            said = mcpCommand(['add', (values.name ?? '').trim(), ...(extra ? [/^https?:/.test(target[0] ?? '') ? '--header' : '--env', extra] : []), '--', ...target]);
          } else said = skillsCommand(['add', (values.folder ?? '').trim()]);
          set({ form: null, note: said });
        } else if (op === 'remove') {
          if (section === MCP) { mcpCommand(['remove', name]); mcp.forget(name); } else skillsCommand(['remove', name]);
          set({ row: 0, note: `Removed ${name}.` });
        } else if (op === 'test') {
          status({ text: 'starting…' });
          const found = await mcp.tools();
          const server = found.servers.find((s) => s.name === name);
          const failed = found.failures.find((f) => f.startsWith(`${name}: `));
          status(server ? { ok: true, text: `✓ ${counted(server.tools.length, 'tool')}: ${server.tools.slice(0, 20).join(', ')}${server.tools.length > 20 ? ', …' : ''}` } : { ok: false, text: `✗ ${failed?.slice(name.length + 2) ?? 'no answer'}` });
        }
      } catch (err) {
        if (state.pref.form) set({ form: { ...state.pref.form, error: err.message } });
        else set({ note: err.message });
      }
      state = { ...state, integrations: integrations() };
      if (!restored) draw();
    };
    const onChatKey = (ch, key) => {
      const moved = rowKey(state, key);
      if (moved) {
        state = moved;
        stopClosed();
        return draw();
      }
      // Read when a command is started, so the names offered are current.
      if (ch === '/' && mcp) state.chat.skills = listSkills();
      if (ch === '@' || state.chat.input.includes('@')) state.chat.finds = taggable(state.data);
      act(chatKey(state.chat, ch, key, selectedFinding(state)));
      if (!state.chat.pasting) draw();
    };
    const act = (action) => {
      countPlaces();
      if (action?.open !== undefined) {
        state = openChat(state, action.open);
        act(submit(state.chat, selectedFinding(state))); // what follows /new is asked there straight away
      } else if (action?.close || action?.reopen) {
        state = action.close ? closeChat(state) : reopenChat(state);
        stopClosed();
      } else if (action?.hunt) startHunt(action.hunt);
      else if (action?.cve) startCve(action.cve);
      else if (action?.reach) startReach();
      else if (action?.lessons) showLessons();
      else if (action?.scan) startScan(true);
      else if (action === 'stop') jobs.get(state.chat)?.abort();
      else if (action === 'leave' && state.scanIn === state.chat) stopScan();
      else if (action === 'leave') state = update(state, 'escape');
      else if (action?.clear) talks.get(state.chat)?.clear();
      else if (action?.forget) log(scanner?.memory ? `Forgot ${counted(scanner.memory.forget(), 'remembered answer')}. Your decisions are kept; /scan asks the model again.` : 'There is no memory to forget here.');
      else if (action?.extension) extension(action.extension, action.rest);
      else if (action?.send) send(action.send);
      else if (action?.rename) state = { ...state, settings: { ...state.settings, session: action.rename } };
    };
    fail = close;
    const inForm = () => !!((state.tab === PREFS && state.pref.form) || (state.tab === TICKETS && state.tickets.form) || (state.tab === THREATS && state.tm.form));
    // Whether keys are text here, rather than commands.
    const typing = () => state.tab === CHAT || inForm() || !!(state.palette || state.typing || state.edit || state.picker);
    // Shows what a key or a click has led to, and does the part that only the app can.
    const settle = (next) => {
      if (next.tab === PREFS && state.tab !== PREFS) next = { ...next, integrations: integrations() };
      const failed = keep(next.data);
      const { pending } = next;
      // That a change could not be saved matters more than what else there is to say about it.
      apply({ ...next, pending: null, ...(failed && { flash: failed }) });
      if (pending) run(pending);
      if (restored) return;
      draw();
      showKnowledge();
    };
    // Some keys would end work that took minutes, so they have to be pressed twice.
    const sure = (name, before, text) => {
      if (before === name) return true;
      twice = name;
      state = { ...state, flash: `? ${text}` };
      draw();
      return false;
    };
    const onKey = (ch, key = {}) => {
      try {
        const report = mouse(ch, key);
        if (!report && key.ctrl && key.name === 'c') return close();
        // Draws everything again, should something else have written over the screen.
        if (!report && key.ctrl && key.name === 'l') return redrawAll();
        // Pasted where nothing can be typed, a text is not a row of commands.
        if (!report && (ignoring || (key.name === 'paste-start' && !typing()))) {
          ignoring = key.name !== 'paste-end';
          return;
        }
        const before = twice;
        if (!report || report.press) twice = '';
        // A new press or key ends the last selection.
        if ((!report || report.press) && (state.selection || state.flash)) {
          state = { ...state, selection: null, flash: '' };
          draw();
        }
        if (report?.press) {
          dragging = dividerAt(state, report.press, stdout.columns, stdout.rows);
          return;
        }
        if (report?.select && dragging !== null) {
          state = dragDivider(state, dragging, report.select.to.x, stdout.columns);
          if (report.done) {
            dragging = null;
            saveColumns(sizesByName(state.sizes));
          }
          return draw();
        }
        if (report?.select) {
          state = { ...state, selection: report.select };
          if (report.done) {
            const text = selectedText(state, report.select, stdout.columns, stdout.rows);
            if (text) {
              copyText(text, (s) => stdout.write(s));
              state = { ...state, flash: `Copied ${[...text].length} characters to the clipboard` };
            }
          }
          return draw();
        }
        if (state.palette && !report) return settle(finderKey(state, ch, key));
        if (state.picker && state.tab === PREFS && !(key.name === 'tab' && key.shift) && !report?.click) {
          const typed = report ? { name: report.wheel } : key;
          if (report && !report.wheel) return;
          const result = pickerKey(state.picker, report ? '' : ch, typed);
          if (result.choose) choose(result.choose);
          else state = { ...state, picker: result.close ? null : result.picker };
          return draw();
        }
        if (!report && key.name === 'tab' && key.shift) return settle(update({ ...state, edit: null }, 'shift-tab'));
        if (state.edit && !report) {
          apply(editKey(state, ch, key));
          return state.edit?.pasting ? undefined : draw();
        }
        if (report && !report.click && !report.wheel) return;
        if (report?.wheel && (state.edit || inForm()) && !state.palette) return;
        if (state.tab === PREFS && state.pref.form && !report) {
          const { pref, action } = prefFormKey(state.pref, ch, key);
          state = { ...state, pref };
          if (action) integrate(action);
          return pref.form?.pasting ? undefined : draw();
        }
        if (state.tab === TICKETS && state.tickets.form && !report) {
          const { data, view } = ticketFormKey(state.data, state.tickets, ch, key);
          const failed = keep(data);
          state = { ...noted(state, { ...state, data, tickets: view }, 'tickets'), ...(failed && { flash: failed }) };
          return view.form?.pasting ? undefined : draw();
        }
        if (state.tab === THREATS && state.tm.form && !report) {
          const { data, model } = formKey(state.data, state.tm, ch, key);
          const failed = keep(data);
          state = { ...noted(state, { ...state, data, tm: model }, 'tm'), ...(failed && { flash: failed }) };
          return model.form?.pasting ? undefined : draw();
        }
        const pasting = state.tab === CHAT && state.chat.pasting;
        if (!report && !pasting && ((key.ctrl && key.name === 'k') || (ch === ':' && !typing()))) {
          state = openFinder(state);
          return draw();
        }
        if (!report && !pasting && key.ctrl && key.name === 't') return settle(update(state, 'new-chat'));
        if (state.typing && !report) return settle(finderKey(state, ch, key));
        if (state.tab === CHAT && !report) return onChatKey(ch, key);
        if (report?.wheel && state.tab === CHAT && !state.palette) {
          for (let i = 0; i < 3; i++) chatKey(state.chat, '', { name: report.wheel });
          return draw();
        }
        if (report) return settle(report.wheel ? wheel(state, report, stdout.columns, stdout.rows) : click(state, report.click, stdout.columns, stdout.rows));
        // Only letters alone are commands: Ctrl+F, say, must not mark a finding as a false alarm.
        if ((key.ctrl || key.meta) && key.name?.length === 1) return;
        if (ch === 'q') return !(scanning || jobs.size || attacking || reviewing) || sure('q', before, 'minutes is still working. Press q again to stop it and quit.') ? close() : undefined;
        if (['<', '>', '='].includes(ch)) {
          state = sizeKey(state, ch, stdout.columns);
          saveColumns(sizesByName(state.sizes));
          return draw();
        }
        if (key.name === 'escape' && !closes(state)) { // what is open is closed first
          if (attacking && state.tab === REDTEAM) return attacking.abort();
          if (reviewing && (state.tab === CODE || state.tab === THREATS)) return reviewing.abort();
          if (scanning) return sure('escape', before, 'Press Esc again to stop the scan.') ? scanning.abort() : undefined;
        }
        if (key.name === 'r' && rescans(state)) return scanner ? startScan(true) : state.tab === CODE ? startReview() : reviewThreatNow();
        let next = update(state, /^[0-9?/[\]+-]$/.test(ch) ? ch : key.name);
        // Rebuilding the imports rebuilds the knowledge graph too.
        if (state.tab === GRAPHS && ch === 'r') next = { ...next, data: { ...next.data, knowledge: null, knowledgeNote: '' } };
        settle(next);
      } catch (err) {
        close(err);
      }
    };
    process.once('exit', restore);
    for (const signal of ['SIGTERM', 'SIGHUP']) process.once(signal, () => process.exit(0));
    readline.emitKeypressEvents(stdin);
    stdin.setRawMode(true);
    // Alternate screen, hidden cursor, no auto-wrap.
    stdout.write('\x1b[?1049h\x1b[?25l\x1b[?7l\x1b[?2004h' + (state.settings.mouse ? MOUSE_ON : ''));
    stdin.on('keypress', onKey);
    stdout.on('resize', redrawAll);
    stdin.resume();
    if (scanner) log(scanner.blocked || (notAssessed(state.data) ? 'Type /scan to scan this folder.' : 'The results are from your last scan. /scan looks again.'));
    draw();
    if (scanner?.git && !scanner.blocked) {
      showKnowledge(true);
      if (scanner.codeql && state.settings.codeql) startCodeql();
    }
  });
}
