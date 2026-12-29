import readline from 'node:readline';
import { initialState, update, render, click, selectedFinding, editKey, CHAT, CODE, THREATS } from './view.js';
import { formKey, threatFor } from './threat-model.js';
import { mergeReview } from './merge.js';
import { remediationPlan } from './artifacts.js';
import { hashOf } from './code-review.js';
import { chatKey, chatEvent } from './chat-view.js';
import { scan, needingNotes } from './scan.js';
import { runPipeline, STEPS } from './pipeline.js';
import { writeReports } from './artifacts.js';
import { newCodeReview } from './code-review.js';
import { newGraphs } from './graph-view.js';
import { createMouse, MOUSE_ON, MOUSE_OFF } from './mouse.js';
import { loadSettings, saveSetting, modelOf, SETTINGS } from './settings.js';

export function runTui(data, { onChange = () => {}, onCodeChange = () => {}, onModelChange = () => {}, reviewer, threatReviewer, chat, model, session, modelName, scanner, onData = () => {} } = {}) {
  const { stdin, stdout } = process;
  if (!stdin.isTTY || !stdout.isTTY) throw new Error('the screen needs an interactive terminal');
  const mouse = createMouse();
  const settings = loadSettings();
  if (model) Object.assign(settings, { model, customModel: '' });
  if (session) settings.session = session.slice(0, 30);
  let state = { ...initialState(data), settings };
  if (chat) state.model = modelName ?? modelOf(settings);
  state.local = !!modelName;
  let running = null; // AbortController of the reply in progress
  let timer;
  let reviewing = null;
  let reviewTimer;
  let stopScan = () => {};
  // Synchronized update, redrawn from home, so there is no flicker.
  const draw = () => stdout.write(`\x1b[?2026h\x1b[H${render(state, stdout.columns, stdout.rows, { color: state.settings.color && !process.env.NO_COLOR }).join('\x1b[K\r\n')}\x1b[K\x1b[J\x1b[?2026l`);

  return new Promise((resolve, reject) => {
    let restored = false;
    const restore = () => {
      if (restored) return;
      restored = true;
      clearInterval(timer);
      running?.abort();
      stopScan();
      clearInterval(reviewTimer);
      reviewing?.abort();
      stdin.setRawMode(false);
      stdin.pause();
      stdout.write(MOUSE_OFF + '\x1b[?2004l' + '\x1b[?7h\x1b[?25h\x1b[?1049l');
    };
    const close = (err) => {
      stdin.off('keypress', onKey);
      stdout.off('resize', draw);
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
        if (chat) next = { ...next, model: modelName ?? modelOf(next.settings) };
        // Saved thinking belongs to one account, so a new key or address starts over.
        if ((key === 'apiKey' || key === 'apiUrl') && chat) {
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
      try {
        onData(state.data);
        await chat.send(text, (event) => chatEvent(view, event), controller.signal, state.settings);
      } catch (err) {
        const hint = err.status === 401 || /authentication method/i.test(err.message) ? ' Sign in with "ant auth login", set ANTHROPIC_API_KEY, or add a key on Settings.' : '';
        view.log.push(controller.signal.aborted ? { kind: 'note', text: 'Stopped. That turn was not kept.' } : { kind: 'error', text: (hint ? 'Not signed in.' : err.message) + hint });
      }
      clearInterval(timer);
      view.busy = false;
      running = null;
      if (!restored) draw();
    };
    const log = (text, kind = 'note') => state.chat.log.push({ kind, text });
    let scanning = null; // AbortController of the scan in progress
    // Rules run first, so every tab fills at once. The model's notes then arrive one by one.
    const startScan = async (force = false) => {
      if (!scanner || scanning) return;
      if (scanner.blocked) {
        log(scanner.blocked);
        return draw();
      }
      const controller = (scanning = new AbortController());
      state = { ...state, scanning: 'scanning…' };
      draw();
      await new Promise((r) => setImmediate(r));
      try {
        const result = scan(state.data, scanner.files(), scanner.readLines);
        keep(result.data);
        state = { ...state, data: result.data, code: newCodeReview(), graphs: newGraphs() };
        onData(state.data);
        const skipped = [result.unread && `${result.unread} file(s) could not be read`, result.dropped && `${result.dropped} more finding(s) not shown`].filter(Boolean);
        log(`Scanned ${result.scanned} file(s): ${result.found} finding(s). THREAT MODEL, SECURE CODE REVIEW, GRAPHS, ARTIFACTS and OVERVIEW are filled in.${skipped.length ? ` Note: ${skipped.join(', ')}.` : ''}`);
        log('Findings come from code rules, which catch common mistakes only. A clean result does not mean the code is safe.');
        // Progress: what is being worked on, and how the current prompt is going.
        const progress = { n: 0, total: 0, file: '', pass: '', doing: 'loading the model', prompts: 0, tokens: 0, since: Date.now(), started: Date.now() };
        state = { ...state, scanning: 'model: loading…', progress };
        reviewTimer = setInterval(() => { state.tick++; draw(); }, 500);
        const step = (next) => {
          Object.assign(progress, next);
          state = { ...state, scanning: `step ${progress.stage}/${STEPS.length} · ${progress.pass}` };
          draw();
        };
        const prompt = () => Object.assign(progress, { prompts: progress.prompts + 1, tokens: 0, since: Date.now() });
        const token = () => { progress.tokens++; };
        draw();
        const stats = await runPipeline({
          ask: (text, schema) => { prompt(); return scanner.ask(text, schema, controller.signal, token); },
          files: scanner.files(), readLines: scanner.readLines, force, signal: controller.signal, model: scanner.model,
          current: () => state.data,
          apply: (next) => { keep(next); state = { ...state, data: next }; onData(next); draw(); },
          onStep: step,
          onEvent: (e) => {
            if (e.type === 'step') log(e.text, 'tool');
            else if (e.type === 'raised') log(`${e.file} · ${e.pass} round ${e.round}: ${e.count} to check`, 'tool');
            else log(`${e.kept ? '✓ kept' : '✗ dropped'} line ${e.line}: ${e.title}`, 'result');
          },
        });
        log(stats.files ? `Model loop finished after ${stats.rounds} round(s) on ${stats.files} file(s). Threats: ${stats.threat.kept} of ${stats.threat.proposed} passed the second check. Code review: ${stats.review.kept} of ${stats.review.proposed}.${stats.failed ? ` ${stats.failed} answer(s) were unreadable.` : ''}${stats.left ? ` ${stats.left} file(s) wait for the next scan.` : ''}` : 'No file changed since the model last read it.');
        writeReports(state.data);
        const pending = needingNotes(state.data.findings);
        for (const [i, finding] of pending.entries()) {
          Object.assign(progress, { stage: 0, n: i + 1, total: pending.length, file: finding.file, pass: 'notes', round: 0, doing: `explaining "${finding.title}"` });
          state = { ...state, scanning: `model notes ${i + 1}/${pending.length}` };
          prompt();
          draw();
          const note = await scanner.explain(finding, controller.signal, token);
          // You may have decided on it meanwhile, so find it again.
          const findings = state.data.findings.map((f) => (f.rule === finding.rule && f.file === finding.file && f.startLine === finding.startLine ? { ...f, note } : f));
          const next = { ...state.data, findings };
          keep(next);
          state = { ...state, data: next };
          onData(next);
        }
      } catch (err) {
        log(controller.signal.aborted ? 'Model scan stopped. What it had found is kept.' : `${err.message}`, controller.signal.aborted ? 'note' : 'error');
      }
      clearInterval(reviewTimer);
      scanning = null;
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
      if (data.findings !== state.data.findings || data.reviewed !== state.data.reviewed) onChange(data);
      if (data.codeResults !== state.data.codeResults) onCodeChange(data);
      if (['hld', 'boundaries', 'threats', 'actors', 'assets'].some((k) => data[k] !== state.data[k])) onModelChange(data);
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
    const run = (action) => {
      // OSC 52 asks the terminal to set the clipboard. Base64 keeps the text from being read as commands.
      if (action.type === 'copy') stdout.write(`\x1b]52;c;${Buffer.from(action.text).toString('base64')}\x07`);
      if (action.type === 'export') {
        try {
          note(`Saved ${state.data.artifacts.write('remediation-plan', 'md', remediationPlan(state.data))} (see ARTIFACTS).`);
        } catch (err) {
          note(err.message);
        }
      }
    };
    const onChatKey = (ch, key) => {
      const action = chatKey(state.chat, ch, key, selectedFinding(state));
      if (action?.scan) startScan(true);
      else if (action === 'stop') running?.abort();
      else if (action === 'leave' && scanning) scanning.abort();
      else if (action === 'leave') state = update(state, 'escape');
      else if (action?.clear) chat?.clear();
      else if (action?.send) send(action.send);
      else if (action?.rename) state = { ...state, settings: { ...state.settings, session: action.rename } };
      if (!state.chat.pasting) draw();
    };
    const onKey = (ch, key = {}) => {
      try {
        const report = mouse(ch, key);
        if (!report && key.ctrl && key.name === 'c') return close();
        if (!report && key.name === 'tab' && key.shift) {
          state = update({ ...state, edit: null }, 'shift-tab');
          return draw();
        }
        if (state.edit && !report) {
          apply(editKey(state, ch, key));
          return state.edit?.pasting ? undefined : draw();
        }
        if (state.edit && report.wheel) return;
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
        if (scanner && !report && key.name === 'r' && (state.tab === CODE || state.tab === THREATS)) return startScan(true);
        if (!report && key.name === 'escape' && scanning && state.tab !== CHAT) return scanning.abort();
        if (state.tab === CODE && !report && key.name === 'r') return startReview();
        if (state.tab === THREATS && !report && key.name === 'r') return reviewThreatNow();
        if ((state.tab === CODE || state.tab === THREATS) && !report && key.name === 'escape' && reviewing) return reviewing.abort();
        let next = state;
        if (!report) next = update(state, /^[0-9?[\]]$/.test(ch) ? ch : key.name);
        else if (report.wheel) next = update(state, report.wheel);
        else if (report.click) next = click(state, report.click, stdout.columns, stdout.rows);
        else return;
        keep(next.data);
        const { pending } = next;
        apply({ ...next, pending: null });
        if (pending) run(pending);
        draw();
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
    stdout.on('resize', draw);
    stdin.resume();
    if (scanner) log(scanner.blocked || `Type /scan to scan this folder.${state.data.findings.length ? ' The results shown are from your last scan.' : ''}`);
    draw();
  });
}
