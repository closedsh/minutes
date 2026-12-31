import { usage } from '../model/model.js';
import readline from 'node:readline';
import { TICKETS, sizesByName, sizesByTab, initialState, update, render, redraw, click, selectedFinding, editKey, selectedText, PREFS, dividerAt, dragDivider, sizeKey, CHAT, CODE, THREATS, GRAPHS } from './view.js';
import { formKey, threatFor } from './threat-model.js';
import { mergeReview } from '../scan/merge.js';
import { remediationPlan } from './artifacts.js';
import { hashOf } from '../shared/hash.js';
import { chatKey, chatEvent, ending } from './chat-view.js';
import { CLASSES, classOf } from '../scan/classes.js';
import { hunt, places, report } from '../scan/hunt.js';
import { taggable } from './code-review.js';
import { words, mcpCommand, skillsCommand } from '../model/extensions.js';
import { readServers, describeServer } from '../model/mcp.js';
import { listSkills } from '../model/skills.js';
import { prefFormKey, MCP } from './integrations.js';
import { isWide } from './threat-model.js';
import { runPipeline, STEPS } from '../scan/pipeline.js';
import { LANES } from './chat-view.js';
import { INSTALL } from '../analysis/knowledge.js';
import { codeqlSummary } from '../analysis/codeql.js';
import { writeReports } from './artifacts.js';
import { newCodeReview } from './code-review.js';
import { newTickets, ticketFormKey } from './tickets.js';
import { newGraphs } from './graph-view.js';
import { createMouse, MOUSE_ON, MOUSE_OFF } from './mouse.js';
import { copyText } from './clipboard.js';
import { pickerKey, openList } from './model-picker.js';
import { loadSettings, saveSetting, loadColumns, saveColumns, modelOf, SETTINGS } from '../project/settings.js';

export function runTui(data, { mcp, onChange = () => {}, onCodeChange = () => {}, onModelChange = () => {}, reviewer, threatReviewer, chat, model, session, modelName, scanner, testModel, listModels, onData = () => {} } = {}) {
  const { stdin, stdout } = process;
  if (!stdin.isTTY || !stdout.isTTY) throw new Error('the screen needs an interactive terminal');
  const mouse = createMouse();
  const settings = loadSettings();
  if (model) Object.assign(settings, { model, customModel: '' });
  if (session) settings.session = session.slice(0, 30);
  let state = { ...initialState(data), settings, sizes: sizesByTab(loadColumns()) };
  let dragging = null; // the column line held by the mouse
  const nameOf = (prefs) => modelName?.(prefs) ?? modelOf(prefs);
  if (chat) state.model = nameOf(settings);
  state.local = !!modelName;
  let running = null; // AbortController of the reply in progress
  let timer;
  let reviewing = null;
  let reviewTimer;
  let stopScan = () => {};
  let stopGraph = () => {};
  let stopDatabase = () => {};
  // Drawing is grouped: straight away if the screen has been still, otherwise once after a short wait.
  const FRAME = 30;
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
    const lines = render({ ...state, usage }, stdout.columns, stdout.rows, { color: state.settings.color && !process.env.NO_COLOR });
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
    // Runs from a timer and on the way out, where an error has no one to catch it.
    const flush = () => {
      try { write(state.data); } catch (err) { state.chat.log.push({ kind: 'error', text: `Could not save: ${err.message}` }); }
    };
    const restore = () => {
      if (restored) return;
      restored = true;
      closed = true;
      clearTimeout(due);
      flush();
      clearInterval(timer);
      running?.abort();
      stopScan();
      stopGraph();
      stopDatabase();
      clearInterval(reviewTimer);
      reviewing?.abort();
      stdin.setRawMode(false);
      stdin.pause();
      stdout.write(MOUSE_OFF + '\x1b[?2004l' + '\x1b[?7h\x1b[?25h\x1b[?1049l');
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
        if (chat) next = { ...next, model: nameOf(next.settings) };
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
        if ((key === 'apiKey' || key === 'apiUrl') && chat) {
          stopScan();
          running?.abort();
          chat.clear();
          next.chat.log.push({ kind: 'note', text: 'API settings changed, so the model has forgotten the earlier conversation.' });
        }
      }
      state = next;
    };
    const send = async (text) => {
      const view = state.chat;
      if (!chat) {
        view.log.push({ kind: 'note', text: 'This is the demo, so no model is connected. Run "minutes" inside a project.' });
        return;
      }
      view.busy = true;
      const controller = (running = new AbortController());
      timer = setInterval(() => { state.tick++; draw(); }, 100);
      const [began, before, scanned] = [Date.now(), usage.tokens, Boolean(scanning)];
      let how = 'Finished';
      try {
        onData(state.data);
        await chat.send(text, (event) => {
          if (event.type !== 'data') return chatEvent(view, event);
          // Made from the results as they are now, so a scan in progress is not undone.
          const next = event.change(state.data);
          keep(next);
          state = { ...state, data: next };
          onData(next);
        }, controller.signal, state.settings);
      } catch (err) {
        const hint = err.status === 401 || /authentication method/i.test(err.message) ? ' Sign in with "ant auth login", set ANTHROPIC_API_KEY, or add a key on Settings.' : '';
        how = controller.signal.aborted ? 'Stopped' : 'Failed';
        view.log.push(controller.signal.aborted ? { kind: 'note', text: 'Stopped. That turn was not kept.' } : { kind: 'error', text: (hint ? 'Not signed in.' : err.message) + hint });
      }
      view.log.push({ kind: 'done', text: ending(how, Date.now() - began, usage.tokens - before, scanned || Boolean(scanning)) });
      clearInterval(timer);
      view.busy = false;
      if (view.ask) { view.input = view.ask.draft; view.ask = null; }
      running = null;
      if (!restored) draw();
    };
    const log = (text, kind = 'note') => state.chat.log.push({ kind, text });
    // /code: looks for one kind of bug at a time, and says what it looked at.
    const startHunt = async ({ ids, path }) => {
      const view = state.chat;
      if (!scanner || scanner.blocked) {
        log(scanner?.blocked ?? 'This is the demo, so no model is connected.');
        return draw();
      }
      view.busy = true;
      const controller = (running = new AbortController());
      const prefs = state.settings;
      timer = setInterval(() => { state.tick++; draw(); }, 100);
      const [began, before, scanned] = [Date.now(), usage.tokens, Boolean(scanning)];
      let how = 'Finished';
      await new Promise((r) => setImmediate(r));
      try {
        const files = scanner.files();
        state = { ...state, data: { ...state.data, files } };
        const ask = (prompt, schema, options) => scanner.ask(prompt, schema, options?.signal ?? controller.signal, undefined, prefs);
        const remembered = scanner.memory ? scanner.memory.remember(ask, scanner.model(prefs)) : ask;
        const lessons = scanner.memory?.playbook?.() ?? '';
        // What is going on, above the input: a lane for each kind of bug and a line for each agent.
        const lanes = Object.fromEntries(ids.map((id) => [id, { state: 'waiting', pass: '', doing: '', n: 0, total: 0, agents: {} }]));
        const sum = { places: 0, vulnerable: 0, safe: 0, unsure: 0 };
        const hunting = { label: 'CODE HUNT', titles: Object.fromEntries(ids.map((id) => [id, `@${id}`])), lanes, started: began, prompts: 0, tally: [] };
        const tally = () => { hunting.tally = [['   so far  ', 'dim'], [`${sum.places} places`, 'tealBold'], [`  ${sum.vulnerable} vulnerable`, 'high'], [`  ${sum.safe} safe`, 'green'], [`  ${sum.unsure} unsure`, 'amber']]; };
        tally();
        state = { ...state, hunting };
        const asked = () => { hunting.prompts++; };
        for (const id of ids) {
          const kind = classOf(id);
          const lane = lanes[id];
          Object.assign(lane, { state: 'running', started: Date.now(), doing: 'searching the code' });
          view.log.push({ kind: 'tool', text: `code(@${id}${path ? ` ${path}` : ''})` });
          draw();
          await new Promise((r) => setImmediate(r));
          const stats = await hunt({ ask: (prompt, schema, options) => { asked(); return remembered(prompt, schema, options); }, investigate: scanner.investigator?.(prefs, asked), kind, path, files, readLines: scanner.readLines, agents: scanner.agents(prefs), signal: controller.signal,
            context: () => lessons, current: () => state.data,
            apply: (next) => { keep(next); state = { ...state, data: next }; onData?.(next); draw(); },
            onEvent: (text) => { view.log.push({ kind: 'result', text }); draw(); },
            onStep: ({ stage, agent, done, file, doing, n, total }) => {
              if (done) delete lane.agents[agent];
              else lane.agents[agent] = { file, doing, since: Date.now() };
              Object.assign(lane, { pass: stage, n, total });
              draw();
            } });
          Object.assign(lane, { state: 'done', agents: {}, ended: Date.now() });
          sum.places += stats.places; sum.vulnerable += stats.vulnerable?.length ?? 0; sum.safe += stats.safe; sum.unsure += stats.unsure.length;
          tally();
          view.log.push({ kind: 'assistant', text: report(kind, stats, path) });
          draw();
        }
      } catch (err) {
        how = controller.signal.aborted ? 'Stopped' : 'Failed';
        view.log.push(controller.signal.aborted ? { kind: 'note', text: 'Stopped. What it had found is kept.' } : { kind: 'error', text: err.message });
      }
      view.tokens += Math.max(0, usage.tokens - before);
      view.log.push({ kind: 'done', text: ending(how, Date.now() - began, usage.tokens - before, scanned || Boolean(scanning)) });
      clearInterval(timer);
      state = { ...state, hunting: null };
      view.busy = false;
      running = null;
      if (!restored) draw();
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
    const startScan = async (force = false) => {
      if (!scanner || scanning) return;
      if (scanner.blocked) {
        log(scanner.blocked);
        return draw();
      }
      const controller = (scanning = new AbortController());
      const prefs = state.settings; // one scan talks to one model
      const [began, before, talking] = [Date.now(), usage.tokens, Boolean(running && state.chat.busy)];
      let how = 'Scan finished';
      state = { ...state, scanning: 'scanning…' };
      draw();
      await new Promise((r) => setImmediate(r));
      try {
        const files = scanner.files();
        state = { ...state, data: { ...state.data, files }, code: newCodeReview(), graphs: newGraphs(), tickets: newTickets() };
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
            if (e.type === 'step') log(e.text, 'tool');
          },
        });
        if (stats.files) log('Mark real issues with a in SECURE CODE REVIEW or THREATS. They are listed in TICKETS.');
        log(stats.files ? `Scan finished. CodeQL alerts: ${stats.alerts}. AI review: ${stats.review.proposed} raised; validation confirmed ${stats.review.confirmed}, left ${stats.review.unproven} unproven, rejected ${stats.review.rejected}. Threats: ${stats.threats}.${stats.left ? ` ${stats.left} file(s) wait for the next scan.` : ''}` : 'No source files to scan.');
        if (!stats.analysed.length) log('CodeQL did not run, so the review is the model’s alone. Turn it on in SETTINGS and check it is installed.', 'error');
        if (scanner.memory) {
          const { reused, asked } = scanner.memory.counts;
          const { change } = stats;
          log(`Memory: ${reused} answer(s) reused, ${asked} asked.${change ? ` Since the last scan: ${change.added} new, ${change.gone} gone, ${change.same} unchanged.` : ''}`);
          Object.assign(scanner.memory.counts, { reused: 0, asked: 0 });
        }
        writeReports(state.data);
        log('CodeQL misses bugs, and a small local model can explain them wrongly. No findings does not mean the code is safe.');
      } catch (err) {
        how = controller.signal.aborted ? 'Scan stopped' : 'Scan failed';
        log(controller.signal.aborted ? 'Model scan stopped. What it had found is kept.' : `${err.message}`, controller.signal.aborted ? 'note' : 'error');
      }
      clearInterval(reviewTimer);
      scanning = null;
      log(ending(how, Date.now() - began, usage.tokens - before, talking || state.chat.busy), 'done');
      flush(); // what the last second of the scan found
      state = { ...state, scanning: '', progress: null };
      if (!restored) draw();
    };
    stopScan = () => scanning?.abort();
    const startReview = async () => {
      const file = state.data.files?.[state.code.file];
      if (!file || state.code.busy) return;
      state = { ...state, code: { ...state.code, column: 3 } };
      const note = (text) => { state = { ...state, code: { ...state.code, busy: null, note: text } }; };
      if (!reviewer) {
        note('This is the demo, so no model is connected.');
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
        note(controller.signal.aborted ? 'Review stopped.' : hint);
      }
      clearInterval(reviewTimer);
      reviewing = null;
      if (!restored) draw();
    };
    // Saves whichever files the change touched.
    const keep = (data) => {
      if (data === state.data) return;
      const changed = (...keys) => keys.some((k) => data[k] !== state.data[k]);
      if (changed('findings', 'codeResults')) unsaved.add('memory'); // decisions are remembered
      if (changed('findings', 'reviewed')) unsaved.add('findings');
      if (changed('codeResults')) unsaved.add('code');
      if (changed('hld', 'dfd', 'boundaries', 'entries', 'exits', 'threats', 'actors', 'assets')) unsaved.add('model');
      // A scan changes the results many times a second, so then they are written once a second.
      if (!scanning) write(data);
      else saving ??= setTimeout(flush, 1000);
    };
    const note = (text) => { state = { ...state, tm: { ...state.tm, busy: null, note: text } }; };
    const reviewThreatNow = async () => {
      if (reviewing) return;
      const threat = threatFor(state.data, state.tm);
      if (!threat || !threatReviewer) {
        note(threat ? 'This is the demo, so no model is connected.' : 'Pick a threat or fix first.');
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
        note(`Reviewed ${threat.id}: ${result.findings.length} finding(s).`);
      } catch (err) {
        note(controller.signal.aborted ? 'Review stopped.' : err.status === 401 || /authentication method/i.test(err.message) ? 'Not signed in. Add a key on SETTINGS.' : err.message);
      }
      clearInterval(reviewTimer);
      reviewing = null;
      if (!restored) draw();
    };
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
    const run = (action) => {
      if (action.type === 'integration') integrate(action);
      if (action.type === 'models') loadModels();
      if (action.type === 'pick') choose(action.name);
      if (action.type === 'test') runTest();
      if (action.type === 'copy') copyText(action.text, (s) => stdout.write(s));
      if (action.type === 'export') {
        try {
          note(`Saved ${state.data.artifacts.write('remediation-plan', 'md', remediationPlan(state.data))} (see ARTIFACTS).`);
        } catch (err) {
          note(err.message);
        }
      }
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
        if (entry) entry.text = knowledge ? `Knowledge graph ready: ${knowledge.symbols.size} functions and classes, ${knowledge.calls} calls. See GRAPHS.` : missing;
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
      try {
        const args = words(rest);
        log((kind === 'mcp' ? mcpCommand : skillsCommand)(args), 'note');
        // Listing also starts the servers, to show what each one offers.
        if (kind === 'mcp' && mcp?.configured && (!args.length || args[0] === 'list' || args[0] === 'add')) {
          draw();
          const found = await mcp.tools();
          for (const s of found.servers) log(`${s.name}: ${s.tools.length} tool(s): ${s.tools.slice(0, 20).join(', ')}${s.tools.length > 20 ? ', …' : ''}`);
          for (const failure of found.failures) log(`MCP ${failure}`, 'error');
        }
      } catch (err) {
        log(err.message, 'error');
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
          status(server ? { ok: true, text: `✓ ${server.tools.length} tool(s): ${server.tools.slice(0, 20).join(', ')}${server.tools.length > 20 ? ', …' : ''}` } : { ok: false, text: `✗ ${failed?.slice(name.length + 2) ?? 'no answer'}` });
        }
      } catch (err) {
        if (state.pref.form) set({ form: { ...state.pref.form, error: err.message } });
        else set({ note: err.message });
      }
      state = { ...state, integrations: integrations() };
      if (!restored) draw();
    };
    const onChatKey = (ch, key) => {
      // Read when a command is started, so the names offered are current.
      if (ch === '/' && mcp) state.chat.skills = listSkills();
      if (ch === '@' || state.chat.input.includes('@')) state.chat.finds = taggable(state.data);
      const action = chatKey(state.chat, ch, key, selectedFinding(state));
      countPlaces();
      if (action?.hunt) startHunt(action.hunt);
      else if (action?.scan) startScan(true);
      else if (action === 'stop') running?.abort();
      else if (action === 'leave' && scanning) scanning.abort();
      else if (action === 'leave') state = update(state, 'escape');
      else if (action?.clear) chat?.clear();
      else if (action?.forget) log(scanner?.memory ? `Forgot ${scanner.memory.forget()} remembered answer(s). Your decisions are kept; /scan asks the model again.` : 'There is no memory to forget here.');
      else if (action?.extension) extension(action.extension, action.rest);
      else if (action?.send) send(action.send);
      else if (action?.rename) state = { ...state, settings: { ...state.settings, session: action.rename } };
      if (!state.chat.pasting) draw();
    };
    fail = close;
    const onKey = (ch, key = {}) => {
      try {
        const report = mouse(ch, key);
        if (!report && key.ctrl && key.name === 'c') return close();
        // Draws everything again, should something else have written over the screen.
        if (!report && key.ctrl && key.name === 'l') return redrawAll();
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
            const text = selectedText({ ...state, usage }, report.select, stdout.columns, stdout.rows);
            if (text) {
              copyText(text, (s) => stdout.write(s));
              state = { ...state, flash: `Copied ${[...text].length} characters to the clipboard` };
            }
          }
          return draw();
        }
        if (state.picker && state.tab === PREFS && !(key.name === 'tab' && key.shift) && !report?.click) {
          const typed = report ? { name: report.wheel } : key;
          if (report && !report.wheel) return;
          const result = pickerKey(state.picker, report ? '' : ch, typed);
          if (result.choose) choose(result.choose);
          else state = { ...state, picker: result.close ? null : result.picker };
          return draw();
        }
        if (!report && key.name === 'tab' && key.shift) {
          state = update({ ...state, edit: null }, 'shift-tab');
          if (state.tab === PREFS) state = { ...state, integrations: integrations() };
          draw();
          return showKnowledge();
        }
        if (state.edit && !report) {
          apply(editKey(state, ch, key));
          return state.edit?.pasting ? undefined : draw();
        }
        if (state.edit && report.wheel) return;
        if (state.tab === PREFS && state.pref.form && !(report?.click)) {
          if (report) return;
          const { pref, action } = prefFormKey(state.pref, ch, key);
          state = { ...state, pref };
          if (action) integrate(action);
          return pref.form?.pasting ? undefined : draw();
        }
        if (state.tab === TICKETS && state.tickets.form && !report?.click) {
          if (report) return;
          const { data, view } = ticketFormKey(state.data, state.tickets, ch, key);
          keep(data);
          state = { ...state, data, tickets: view };
          return view.form?.pasting ? undefined : draw();
        }
        if (state.tab === THREATS && state.tm.form) {
          if (report) return;
          const { data, model } = formKey(state.data, state.tm, ch, key);
          keep(data);
          state = { ...state, data, tm: model };
          return model.form?.pasting ? undefined : draw();
        }
        if (state.tab === CHAT && !report) return onChatKey(ch, key);
        if (state.tab === CHAT && report.wheel) {
          for (let i = 0; i < 3; i++) chatKey(state.chat, '', { name: report.wheel });
          return draw();
        }
        if (!report && ch === 'q') return close();
        if (!report && ['<', '>', '='].includes(ch)) {
          state = sizeKey(state, ch, stdout.columns);
          saveColumns(sizesByName(state.sizes));
          return draw();
        }
        if (scanner && !report && key.name === 'r' && (state.tab === CODE || state.tab === THREATS)) return startScan(true);
        const closing = !report && key.name === 'escape' && ((state.tab === THREATS && isWide(state.tm)) || (state.tab === CODE && state.code.open)); // only what is open
        if (!report && key.name === 'escape' && scanning && state.tab !== CHAT && !closing) return scanning.abort();
        if (state.tab === CODE && !report && key.name === 'r') return startReview();
        if (state.tab === THREATS && !report && key.name === 'r') return reviewThreatNow();
        if ((state.tab === CODE || state.tab === THREATS) && !report && key.name === 'escape' && reviewing && !closing) return reviewing.abort();
        let next = state;
        if (!report) next = update(state, /^[0-9?[\]+-]$/.test(ch) ? ch : key.name);
        else if (report.wheel) next = update(state, report.wheel);
        else if (report.click) next = click(state, report.click, stdout.columns, stdout.rows);
        else return;
        // Rebuilding the imports rebuilds the knowledge graph too.
        if (next.tab === PREFS && state.tab !== PREFS) next = { ...next, integrations: integrations() };
        if (state.tab === GRAPHS && !report && ch === 'r') next = { ...next, data: { ...next.data, knowledge: null, knowledgeNote: '' } };
        keep(next.data);
        const { pending } = next;
        apply({ ...next, pending: null });
        if (pending) run(pending);
        draw();
        showKnowledge();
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
    if (scanner) log(scanner.blocked || `Type /scan to scan this folder.${state.data.findings.length ? ' The results shown are from your last scan.' : ''}`);
    draw();
    if (scanner?.git && !scanner.blocked) {
      showKnowledge(true);
      if (scanner.codeql && state.settings.codeql) startCodeql();
    }
  });
}
