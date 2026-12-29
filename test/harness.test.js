import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import Anthropic from '@anthropic-ai/sdk';
import { openRepo, inGit } from '../src/repo.js';
import { load, save } from '../src/store.js';
import { clean } from '../src/text.js';
import { render, update, initialState, click, frame } from '../src/view.js';
import { createMouse } from '../src/mouse.js';
import { redact } from '../src/redact.js';
import http from 'node:http';
import { SETTINGS, DEFAULTS } from '../src/settings.js';
import { ask as askModel, testConnection, agentsOf } from '../src/model.js';
import { pool } from '../src/pool.js';
import { llmScan } from '../src/llm-scan.js';
import { runPipeline } from '../src/pipeline.js';
import { demo, demoFiles } from '../src/demo.js';
import { loadSettings, saveSetting } from '../src/settings.js';
import { fallbackParams, createClient } from '../src/ai.js';
import { checkValue, configDir } from '../src/settings.js';
import { editKey } from '../src/view.js';
import { demoCode, hashOf } from '../src/code-review.js';
import { reviewFile } from '../src/ai.js';
import { buildGraph, mermaid } from '../src/graph.js';
import { statement } from '../src/statement.js';
import { openSandbox } from '../src/sandbox.js';
import { testThreat } from '../src/threats.js';
import { buildCodeql, codeqlSummary, readSarif } from '../src/codeql.js';
import { applyAlerts, triage } from '../src/alerts.js';
import { buildKnowledge, readGraph, callsOf, findGraphify } from '../src/knowledge.js';
import { memoryArtifacts, artifactName, sarif, codeReport } from '../src/artifacts.js';
import { artifactStore } from '../src/store.js';
import { items, links, follow, formKey, newModel } from '../src/threat-model.js';
import { mergeReview } from '../src/merge.js';
import { StoredModel } from '../src/schema.js';
import { remediationPlan } from '../src/artifacts.js';
import { model, review } from '../src/commands.js';
import { createChat } from '../src/chat.js';
import { newChat, chatKey, chatEvent } from '../src/chat-view.js';
import { openScreenData } from '../src/screen.js';

process.env.XDG_CONFIG_HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'harness-config-')); // never touch real settings
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'harness-'));

test('repo reads stay inside the root and skip secrets', () => {
  const root = tmp();
  const outside = tmp();
  fs.writeFileSync(path.join(outside, 'x.txt'), 'outside');
  fs.writeFileSync(path.join(root, 'app.js'), 'const a = 1;');
  fs.writeFileSync(path.join(root, '.env'), 'TOKEN=abc');
  fs.symlinkSync(path.join(outside, 'x.txt'), path.join(root, 'link.txt'));
  fs.symlinkSync(path.join(root, '.env'), path.join(root, 'innocent.txt'));
  const repo = openRepo(root);
  assert.deepEqual(repo.list(), ['app.js']);
  assert.throws(() => repo.readLines('link.txt'), /outside/);
  assert.throws(() => repo.readLines('../' + path.basename(outside) + '/x.txt'), /outside/);
  assert.throws(() => repo.readLines('.env'), /excluded/);
  assert.throws(() => repo.readLines('innocent.txt'), /excluded/);
  assert.deepEqual(repo.search('TOKEN'), []);
});

test('store refuses a symlinked .harness', () => {
  const root = tmp();
  fs.symlinkSync(tmp(), path.join(root, '.harness'));
  assert.throws(() => save(root, 'threats.json', {}), /symlink/);
});

test('terminal control characters are removed', () => {
  assert.ok(!/[\x1b\x07\u202e]/.test(clean('a\x1b[2J\x07\u202eb')));
});

test('every screen line has the terminal width', () => {
  for (const width of [40, 80, 100, 160]) {
    for (const tab of ['1', '2', '3', '4', '5', '6', '7', '8']) {
      for (const color of [false, true]) {
        const lines = render(update(initialState(graphData()), tab), width, 30, { color });
        assert.equal(lines.length, 30);
        for (const line of lines) assert.equal([...line.replace(/\x1b\[[0-9;]*m/g, '')].length, width, `${width}/${tab}: ${line}`);
      }
    }
  }
});

test('keys select, decide and undo', () => {
  let state = update(initialState(demo), '2');
  state = update(state, 'a'); // T1's finding
  assert.equal(state.data.findings[0].decision, 'accepted');
  assert.equal(demo.findings[0].decision, null);
  state = update(update(state, 'down'), 'f');
  assert.equal(state.data.findings[1].decision, 'false_positive');
  state = update(update(state, 'down'), 'a'); // the unreviewed threat has nothing to decide
  assert.equal(state.data.findings.filter((f) => f.decision).length, 2);
});

test('mouse clicks open tabs and pick findings', () => {
  const state = update(initialState(demo), '2');
  const lines = frame(state, 120, 36);
  const at = (match) => {
    for (const [y, line] of lines.entries()) {
      let x = 1;
      for (const [text, , target] of line) {
        if (target && match(target)) return { x, y: y + 1 };
        x += [...text].length;
      }
    }
  };
  assert.equal(click(state, at((t) => t.tab === 5), 120, 36).tab, 5);
  assert.equal(click(state, at((t) => t.item === 1), 120, 36).tm.pos[0], 1);
  assert.equal(click(state, at((t) => t.section === 3), 120, 36).tm.section, 3);
  assert.equal(click(state, at((t) => t.section === 5), 120, 36).tm.section, 5);
  assert.equal(click(state, at((t) => t.link?.type === 'asset'), 120, 36).tm.section, 4);
  const mouse = createMouse();
  mouse(undefined, { sequence: '\x1b[<' });
  for (const ch of '0;5;7') mouse(ch, {});
  assert.deepEqual(mouse('M', {}), { click: { x: 5, y: 7 } });
  assert.equal(mouse('q', {}), null);
});

// Runs model and review through the real SDK, with a fake network.
test('model, review and reload work end to end without a network', async () => {
  const root = tmp();
  fs.writeFileSync(path.join(root, 'app.py'), 'def run(q):\n    db.execute(f"SELECT {q}")\n');
  const answers = [
    { boundaries: ['internet > app'], actors: [], assets: [], threats: [{ actors: [], assets: [], likelihood: 2, impact: 3, preconditions: [], id: 'T1', stride: 'Tampering', severity: 'high', title: 'SQL injection', description: 'd', files: ['app.py'] }] },
    { summary: 'one', findings: [{ title: 'f-string SQL', severity: 'high', file: 'app.py', startLine: 2, endLine: 2, why: 'w', flow: ['q', 'execute'], evidence: 'line 2', fix: 'bind', remediation: { title: 'Bind it', before: 'a', after: 'b', effort: 'small', test: 't' } }] },
  ];
  const requests = [];
  let turn = 0;
  const fetch = async (_url, init) => {
    requests.push(JSON.parse(init.body));
    const first = turn++ % 2 === 0;
    const content = first
      ? [{ type: 'tool_use', id: `toolu_${turn}`, name: 'read_file', input: { path: 'app.py' } }]
      : [{ type: 'text', text: JSON.stringify(answers.shift()) }];
    return new Response(JSON.stringify({ id: `msg_${turn}`, type: 'message', role: 'assistant', model: 'm', content,
      stop_reason: first ? 'tool_use' : 'end_turn', usage: { input_tokens: 1, output_tokens: 1 } }), { headers: { 'content-type': 'application/json' } });
  };
  const client = new Anthropic({ apiKey: 'test-only', fetch, maxRetries: 0 });
  const quiet = [console.log, console.error];
  console.log = console.error = () => {};
  try {
    await model(root, { model: 'claude-opus-5-6', client });
    await review(root, { model: 'claude-opus-5-6', client });
  } finally {
    [console.log, console.error] = quiet;
  }
  assert.match(JSON.stringify(requests[1].messages.at(-1)), /SELECT/); // the tool really ran
  const { data, persist } = openScreenData(root);
  assert.equal(data.findings[0].code.lines[1], '    db.execute(f"SELECT {q}")');
  persist(update(update(initialState(data), '2'), 'a').data);
  assert.equal(load(root, 'findings.json').findings[0].decision, 'accepted');
});

test('chat typing, commands and pasted newlines', () => {
  const chat = newChat();
  for (const ch of 'hi q1') chatKey(chat, ch, { name: ch });
  chatKey(chat, undefined, { name: 'paste-start' });
  assert.equal(chatKey(chat, '\r', { name: 'return' }), null);
  chatKey(chat, undefined, { name: 'paste-end' });
  assert.deepEqual(chatKey(chat, '\r', { name: 'return' }), { send: 'hi q1' });
  chat.input = '/finding is it real?';
  assert.match(chatKey(chat, '\r', { name: 'return' }, demo.findings[0]).send, /No ownership check[\s\S]*is it real\?$/);
  chat.busy = true;
  assert.equal(chatKey(chat, undefined, { name: 'escape' }), 'stop');
});

test('chat streams a reply, runs tools and drops a failed turn', async () => {
  const root = tmp();
  fs.writeFileSync(path.join(root, 'app.py'), 'print(1)\n');
  const sse = (content, stop_reason) => {
    const usage = { input_tokens: 1, output_tokens: 1 };
    const events = [{ type: 'message_start', message: { id: 'msg', type: 'message', role: 'assistant', model: 'm', content: [], stop_reason: null, usage } }];
    content.forEach((block, index) => {
      const tool = block.type === 'tool_use';
      events.push({ type: 'content_block_start', index, content_block: tool ? { ...block, input: {} } : { type: 'text', text: '' } },
        { type: 'content_block_delta', index, delta: tool ? { type: 'input_json_delta', partial_json: JSON.stringify(block.input) } : { type: 'text_delta', text: block.text } },
        { type: 'content_block_stop', index });
    });
    events.push({ type: 'message_delta', delta: { stop_reason }, usage }, { type: 'message_stop' });
    return new Response(events.map((e) => `event: ${e.type}\ndata: ${JSON.stringify(e)}\n\n`).join(''), { headers: { 'content-type': 'text/event-stream' } });
  };
  const replies = [
    sse([{ type: 'tool_use', id: 'toolu_1', name: 'read_file', input: { path: 'app.py' } }], 'tool_use'),
    sse([{ type: 'text', text: 'It prints 1.' }], 'end_turn'),
    sse([{ type: 'text', text: 'partial' }], 'max_tokens'),
  ];
  const client = new Anthropic({ apiKey: 'test-only', fetch: async () => replies.shift(), maxRetries: 0 });
  const chat = createChat({ repo: openRepo(root), model: 'claude-opus-5-6', client });
  const view = newChat();
  await chat.send('what does it do?', (e) => chatEvent(view, e));
  assert.deepEqual(view.log.map((l) => l.kind), ['tool', 'result', 'assistant']);
  assert.equal(view.log.at(-1).text, 'It prints 1.');
  assert.match(chat.history[2].content[0].content, /print\(1\)/);
  await assert.rejects(chat.send('more', () => {}), /stopped early/);
  assert.equal(chat.history.length, 4);
});

test('chat is the default tab and Esc toggles to Review', () => {
  const state = initialState(demo);
  assert.equal(state.tab, 0);
  assert.equal(update(state, 'escape').tab, 1);
  assert.equal(update(update(state, '6'), 'escape').tab, 0);
});

test('Shift+Tab cycles through every tab and back to Chat', () => {
  let state = initialState(demo);
  const seen = [1, 2, 3, 4, 5, 6, 7, 8].map(() => (state = update(state, 'shift-tab')).tab);
  assert.deepEqual(seen, [1, 2, 3, 4, 5, 6, 7, 0]);
});

test('settings change, save one key at a time and ignore bad values', () => {
  let state = update(initialState(demo), '7');
  state = update(state, 'return');
  assert.equal(state.settings.model, 'claude-sonnet-5-6');
  assert.equal(update(state, 'left').settings.model, 'claude-opus-5-6');
  saveSetting('effort', 'low');
  assert.deepEqual([loadSettings().effort, loadSettings().model], ['low', 'claude-opus-5-6']);
  saveSetting('model', 'something-else');
  assert.equal(loadSettings().model, 'claude-opus-5-6');
  assert.deepEqual(fallbackParams('claude-haiku-5-5'), {});
  assert.deepEqual(fallbackParams('claude-opus-5-6', 'https://gateway.example'), {});
});

test('API key is masked, private, unreadable by the model and never follows env to a custom URL', () => {
  let state = update(initialState(demo), '7');
  for (let i = 0; i < 3; i++) state = update(state, 'down');
  state = update(state, 'return');
  for (const ch of 'sk-secret-ABCD1234') state = editKey(state, ch, {});
  const screen = () => render(state, 100, 30).join('\n');
  assert.ok(!screen().includes('secret'));
  state = editKey(state, '\r', { name: 'return' });
  assert.equal(state.settings.apiKey, 'sk-secret-ABCD1234');
  assert.ok(!screen().includes('secret') && screen().includes('••••1234'));
  saveSetting('apiKey', state.settings.apiKey);
  assert.equal(fs.statSync(path.join(configDir(), 'settings.json')).mode & 0o777, 0o600);
  const repo = openRepo(process.env.XDG_CONFIG_HOME);
  assert.throws(() => repo.readLines('threat-review-harness/settings.json'), /excluded/);
  assert.throws(() => createClient({ apiUrl: 'https://gateway.example' }), /own API key/);
  assert.equal(createClient({ apiUrl: 'https://gateway.example', apiKey: 'k' }).authToken, null);
  assert.throws(() => checkValue('apiUrl', 'http://gateway.example'), /https/);
  assert.equal(checkValue('apiUrl', 'http://localhost:4000/'), 'http://localhost:4000');
  saveSetting('session', 'x');
  assert.equal(loadSettings().session, 'untitled');
});

test('subagents run side by side and report back in order', async () => {
  const sse = (content, stop_reason) => {
    const usage = { input_tokens: 1, output_tokens: 1 };
    const events = [{ type: 'message_start', message: { id: 'msg', type: 'message', role: 'assistant', model: 'm', content: [], stop_reason: null, usage } }];
    content.forEach((block, index) => {
      const tool = block.type === 'tool_use';
      events.push({ type: 'content_block_start', index, content_block: tool ? { ...block, input: {} } : { type: 'text', text: '' } },
        { type: 'content_block_delta', index, delta: tool ? { type: 'input_json_delta', partial_json: JSON.stringify(block.input) } : { type: 'text_delta', text: block.text } },
        { type: 'content_block_stop', index });
    });
    events.push({ type: 'message_delta', delta: { stop_reason }, usage }, { type: 'message_stop' });
    return new Response(events.map((e) => `event: ${e.type}\ndata: ${JSON.stringify(e)}\n\n`).join(''), { headers: { 'content-type': 'text/event-stream' } });
  };
  const call = (id, name) => ({ type: 'tool_use', id, name: 'run_subagent', input: { name, task: `look at ${name}` } });
  let active = 0;
  let most = 0;
  const bodies = [];
  const fetch = async (_url, init) => {
    const body = JSON.parse(init.body);
    bodies.push(body);
    const first = body.messages[0].content;
    if (first.startsWith('look at')) {
      most = Math.max(most, ++active);
      await new Promise((r) => setTimeout(r, 20));
      active--;
      return sse([{ type: 'text', text: `report on ${first.slice(8)}` }], 'end_turn');
    }
    return body.messages.length === 1 ? sse([call('a', 'auth'), call('b', 'sql')], 'tool_use') : sse([{ type: 'text', text: 'done' }], 'end_turn');
  };
  const chat = createChat({ repo: openRepo(tmp()), client: new Anthropic({ apiKey: 'test-only', fetch, maxRetries: 0 }) });
  const view = newChat();
  await chat.send('check both', (e) => chatEvent(view, e));
  assert.equal(most, 2);
  assert.deepEqual(chat.history[2].content.map((r) => r.content), ['report on auth', 'report on sql']);
  const helper = bodies.find((b) => b.messages[0].content === 'look at auth');
  assert.ok(!helper.tools.some((t) => t.name === 'run_subagent'));
  assert.equal(view.log.at(-1).text, 'done');
});

test('SECURE CODE REVIEW: findings first, then files and code, then details', () => {
  const file = 'api/orders.py';
  const data = { ...demo, findings: [], files: demoCode.files, readFile: (f) => demoCode.contents[f], codeResults: { [file]: { summary: '', findings: demoCode.results[file], hash: hashOf(demoCode.contents[file]) } } };
  let state = update(initialState(data), '3');
  const screen = () => render(state, 140, 36).join('\n');
  assert.match(screen(), /FINDINGS.*FILES.*DETAILS/);
  assert.match(screen(), /▶ +3 │/); // starts on the worst finding
  state = update(state, 'a');
  assert.equal(state.data.codeResults[file].findings[0].decision, 'accepted');
  state = update(update(state, 'tab'), 'up'); // the files
  assert.match(screen(), /Not reviewed yet/);
  state = update(update(state, 'left'), 'down'); // back to findings
  assert.match(screen(), /▶ +3 │/);
  state.data = { ...state.data, readFile: () => ['changed'] };
  assert.match(screen(), /file changed since this review/);
  for (const width of [40, 80, 140]) for (let column = 0; column < 4; column++) for (const line of render({ ...state, code: { ...state.code, column } }, width, 20)) assert.equal([...line].length, width);
});

test('reviewFile can be stopped', async () => {
  const controller = new AbortController();
  controller.abort();
  const client = new Anthropic({ apiKey: 'test-only', maxRetries: 0, fetch: async () => { throw new Error('should not be called'); } });
  await assert.rejects(reviewFile({ client, model: 'claude-opus-5-6', repo: openRepo(tmp()), file: 'a.py', signal: controller.signal }), /abort/i);
});

const graphData = () => {
  const src = {
    'src/a.ts': ["import { b } from './b.js';", "import fs from 'node:fs';", "// import x from './c'"],
    'src/b.ts': ["export * from './c';", "const z = require('@scope/pkg/x');"],
    'src/c/index.ts': ["await import('../a')"],
    'py/main.py': ['from . import util', 'import os, py.util'],
    'py/util.py': [],
  };
  return { ...demo, artifacts: memoryArtifacts(), buildGraph: () => buildGraph(Object.keys(src), (f) => src[f]) };
};

test('import graph resolves files, packages and cycles', () => {
  const graph = graphData().buildGraph();
  assert.deepEqual(graph.nodes.get('src/a.ts').imports, ['src/b.ts']);
  assert.deepEqual(graph.nodes.get('src/b.ts').imports, ['src/c/index.ts']);
  assert.deepEqual(graph.nodes.get('src/b.ts').external, ['@scope/pkg']);
  assert.deepEqual(graph.nodes.get('py/main.py').imports, ['py/util.py']);
  assert.deepEqual(graph.cycles, [['src/a.ts', 'src/b.ts', 'src/c/index.ts']]);
  assert.match(mermaid(graph, 'py/util.py'), /n\d --> n\d/);
});

test('GRAPHS draws and exports, ARTIFACTS previews', () => {
  let state = update(initialState(graphData()), '4');
  const screen = () => render(state, 140, 36).join('\n');
  assert.match(screen(), /IMPORTED BY[\s\S]*IMPORTS/);
  state = update(state, 'e');
  state = update(state, '5');
  assert.match(screen(), /graph-file-[\s\S]*flowchart LR/);
  state = update(state, 't');
  assert.match(screen(), /# Threat model/);
  for (const tab of ['4', '5']) for (const width of [40, 80, 140]) for (const line of render(update(state, tab), width, 24)) assert.equal([...line].length, width);
});

test('reports leave out false positives, and artifacts never overwrite or follow links', () => {
  const data = { ...demo, findings: demo.findings.map((f, i) => (i ? f : { ...f, decision: 'false_positive' })) };
  const out = JSON.parse(sarif(data));
  assert.equal(out.runs[0].results.length, demo.findings.length - 1);
  assert.match(codeReport(data), /Files reviewed: 0/);
  const root = tmp();
  const store = artifactStore(root, artifactName);
  assert.notEqual(store.write('r', 'md', 'one'), store.write('r', 'md', 'two'));
  assert.equal(store.list().length, 2);
  fs.symlinkSync('/etc/hostname', path.join(root, '.harness', 'artifacts', 'link.md'));
  assert.throws(() => store.read('link.md'), /symlink/);
});

test('six sections are linked, and links lead there and back', () => {
  let state = update(initialState(demo), '2');
  assert.deepEqual([0, 1, 2, 3, 4, 5].map((n) => items(state.data, n).length), [4, 3, 2, 3, 3, 3]);
  assert.deepEqual(links(state.data, state.tm).map((l) => l.type), ['entry', 'exit', 'actor', 'asset', 'code', 'fix']);
  assert.match(render(state, 130, 40).join('\n'), /FINDINGS \(1\)[\s\S]*No ownership check/);
  assert.ok(!render(state, 130, 40).join('\n').includes('db.get('));
  state = update(update(update(state, 'tab'), 'tab'), 'return'); // follow the first link, the actor
  assert.equal(state.tm.section, 1); // the first link is an entry point
  assert.equal(update(state, 'backspace').tm.section, 0);
  for (const key of ['[', ']']) assert.ok(update(state, key).tm.section !== 1);
  for (let section = 0; section < 6; section++) {
    for (const width of [40, 80, 130]) for (const line of render({ ...state, tm: { ...newModel(), section } }, width, 30)) assert.equal([...line].length, width, `${section}/${width}`);
  }
});

test('fix status, export plan, and re-review only confirms what it can', () => {
  let state = update(initialState(demo), '2');
  state = { ...state, tm: { ...state.tm, section: 5 } };
  state = update(update(state, 's'), 's'); // to do → doing → done
  const done = state.data.findings.find((f) => f.fixStatus === 'done');
  assert.match(remediationPlan(state.data), /Status: done/);
  assert.equal(update(state, 'x').pending.type, 'export');
  assert.equal(update(state, 'p').pending.text, done.remediation.after);
  const read = () => ['x'];
  const gone = mergeReview(state.data, done.threatId, { summary: '', findings: [] }, read);
  assert.ok(gone.findings.find((f) => f.title === done.title).confirmed);
  const same = mergeReview(state.data, done.threatId, { summary: '', findings: [done] }, read).findings.find((f) => f.title === done.title);
  assert.deepEqual([same.fixStatus, same.reopened], ['todo', true]);
  const reworded = mergeReview(state.data, done.threatId, { summary: '', findings: [{ ...done, title: 'other words' }] }, read);
  assert.ok(!reworded.findings.some((f) => f.confirmed));
});

test('typing a new threat validates it, and old saved models still load', () => {
  let { data, model: m } = { data: demo, model: update(update(initialState(demo), '2'), 'n').tm };
  const type = (text) => { for (const ch of text) ({ data, model: m } = formKey(data, m, ch, {})); };
  const enter = () => ({ data, model: m } = formKey(data, m, '\r', { name: 'return' }));
  type('Log tampering');
  for (let i = 0; i < 4; i++) enter();
  type('A9');
  for (let i = 0; i < 5; i++) enter();
  assert.match(m.form.error, /no such id "A9"/);
  ({ data, model: m } = formKey(data, m, undefined, { name: 'u', ctrl: true }));
  type('A2');
  ({ data, model: m } = formKey(data, m, undefined, { name: 's', ctrl: true }));
  assert.equal(data.threats.at(-1).id, 'T5');
  assert.equal(demo.threats.length, 4);
  const old = StoredModel.parse({ boundaries: [], threats: [{ id: 'T1', stride: 'Tampering', severity: 'low', title: 't', description: 'd', files: [] }] });
  assert.deepEqual([old.actors, old.threats[0].assets], [[], []]);
});

test('o opens the code of a threat on CODE REVIEW, where decisions reach the threat finding', () => {
  const files = demoFiles();
  const data = { ...demo, files: Object.keys(files).sort(), readFile: (f) => files[f], codeResults: {} };
  let state = update(update(initialState(data), '2'), 'o');
  assert.equal(state.tab, 2);
  assert.match(render(state, 140, 40).join('\n'), /▶ +44 │ +inv = db\.get[\s\S]*\[T1\]|\[T1\][\s\S]*▶ +44 │/);
  state = update(state, 'a');
  assert.equal(state.data.findings[0].decision, 'accepted');
  assert.deepEqual(state.data.codeResults, {});
  assert.ok(!render(state, 140, 40).join('\n').includes('file changed'));
  state.data = { ...state.data, readFile: () => ['edited'] };
  assert.match(render(state, 140, 40).join('\n'), /file changed since this review/);
});

test('a threat whose file cannot be read still opens without crashing', () => {
  let state = update(initialState({ ...demo, files: ['api/refunds.py'], readFile: () => { throw new Error('gone'); } }), '2');
  state = { ...state, tm: { ...state.tm, pos: [items(state.data, 0).indexOf('T3'), 0, 0, 0, 0, 0] } };
  assert.match(render(update(state, 'o'), 120, 30).join('\n'), /gone/);
});

test('file review findings are listed under their threat, and none are lost', () => {
  const finding = (title) => ({ title, severity: 'low', startLine: 1, endLine: 1, why: 'w', flow: [], evidence: 'e', fix: 'x', decision: null });
  const data = { ...demo, codeResults: { 'api/invoices.py': { findings: [finding('Verbose error')] }, 'lib/other.py': { findings: [finding('Weak hash')] } } };
  let state = update(initialState(data), '2');
  assert.match(render(state, 140, 45).join('\n'), /FINDINGS \(2\)[\s\S]*Verbose error[\s\S]*file review/);
  state = update(update(update(state, 'tab'), 'down'), 'a'); // the second finding of T1
  assert.equal(state.data.codeResults['api/invoices.py'].findings[0].decision, 'accepted');
  assert.equal(state.data.findings[0].decision, null);
  assert.equal(items(state.data, 0).at(-1), '_unmapped');
  state = { ...state, tm: { ...newModel(), pos: [4, 0, 0, 0, 0, 0] } };
  assert.match(render(state, 140, 40).join('\n'), /Findings with no threat[\s\S]*Weak hash/);
  assert.match(update(state, 'e').tm.note, /typed in/);
  assert.equal(items(state.data, 5).length, 5);
});

test('secret values are hidden, placeholders are not', () => {
  assert.equal(redact('API_KEY = "sk-live-9f8a7b6c5d4e3f2a1b0c"'), 'API_KEY = "[hidden]"');
  assert.equal(redact('PASSWORD = os.environ["PASSWORD"]'), 'PASSWORD = os.environ["PASSWORD"]');
});

test('the model loop goes on until nothing is left, keeping only confirmed claims on real lines', async () => {
  const files = { 'a.py': ['def ping(host):', ...Array.from({ length: 7 }, (_, i) => `    run_step_${i}(host)`)] };
  let data = { threats: [], actors: [], assets: [], findings: [], reviewed: {}, codeResults: {} };
  let asked = 0;
  // Proposes two of whatever is still open, plus a line that does not exist.
  const ask = async (prompt, schema) => {
    if (!schema.properties.items) return { reason: 'r', true_claim: !/run_step_6\(host\)\n\nIs/.test(prompt) };
    asked++;
    const open = schema.properties.items.items.properties.line.enum;
    return { items: [...open.slice(0, 2), 'made_up_line()'].map((line) => ({ line, title: line, attack: 'a', why: 'w', fix: 'f', stride: 'Tampering', severity: 'high', actor: 'Outside attacker', asset: 'The server' })) };
  };
  const run = () => llmScan({ ask, files: Object.keys(files), readLines: (f) => files[f], current: () => data, apply: (next) => { data = next; }, rounds: 'all' });
  const stats = await run();
  assert.deepEqual(stats.threat, { proposed: 7, kept: 6 });
  assert.equal(asked, 4 + 1); // four threat rounds, then one review round for the line that is left
  assert.deepEqual(stats.review, { proposed: 1, kept: 0 });
  assert.deepEqual(data.findings.map((f) => f.startLine), [2, 3, 4, 5, 6, 7]);
  assert.equal((await run()).files, 0);
});

test('scan progress shows the file, step and prompt on the chat tab', () => {
  const progress = { steps: 8, n: 2, total: 4, file: 'api/run.js', stage: 7, pass: 'threats', round: 3, doing: 'checking "SQL injection"', limit: 4, agents: { 1: { stage: 7, pass: 'threats', round: 3, file: 'api/run.js', doing: 'checking "SQL injection"', since: Date.now() }, 2: { stage: 7, pass: 'threats', round: 1, file: 'api/users.py', doing: 'looking for more', since: Date.now() } }, prompts: 7, tokens: 42, since: Date.now(), started: Date.now() };
  const state = { ...initialState(demo), progress };
  const out = render(state, 100, 30);
  assert.match(out.join('\n'), /step 7\/8 threats[\s\S]*2\/4 done[\s\S]*2 agents running of 4[\s\S]*#1 api\/run\.js threats · round 3 · checking "SQL injection"[\s\S]*#2 api\/users\.py[\s\S]*prompt 7 · 42 tokens/);
  for (const line of out) assert.equal([...line].length, 100);
});

test('the pipeline goes design, graph, assets, actors, then threats that use them', async () => {
  const files = { 'a.js': ['const b = require("./b");', 'run(req.query.cmd);'], 'b.js': ['module.exports = (x) => eval(x);'] };
  const old = { id: 'T-SQL', title: 'old pattern result', actors: ['A1'], assets: ['D1'], files: ['a.js'] };
  let data = { threats: [old], actors: [], assets: [], boundaries: [], reviewed: {}, codeResults: {}, findings: [{ rule: 'sql', threatId: 'T-SQL', file: 'a.js', startLine: 1, decision: null }] };
  const seen = [];
  const ask = async (prompt, schema, ...extra) => {
    assert.equal(extra.length, 0); // the real client reads a third argument as an abort signal
    const p = schema.properties;
    if (p.purpose) {
      const line = p.entry_points.items.properties.line.enum[0];
      return { purpose: 'runs things', inputs: 'web', data: 'none', entry_points: [{ line, name: 'Way in', data: 'x' }, { line: 'not there', name: 'Fake', data: 'x' }], exit_points: [] };
    }
    if (p.overview) return { overview: 'A command runner.', components: [], entry_points: ['web'], data_stores: [], external_services: [], trust_boundaries: ['web > app'] };
    if (p.assets) return { assets: [{ name: 'The host', sensitivity: 'high', location: 'server' }] };
    if (p.actors) return { actors: [{ name: 'Web user', goal: 'run code', access: 'the site', skill: 'Low' }] };
    if (p.functions) return { functions: [{ name: 'run', input: 'a command', checks: 'none', danger: 'runs it' }], data_flows: ['web > run'], missing_controls: ['validation'] };
    if (!p.items) return { reason: 'r', true_claim: true };
    const f = p.items.items.properties;
    if (f.kind) {
      assert.ok(!prompt.includes('eval(x)'), 'threats are written without the code');
      return { items: [{ title: 'Run a command', entry: f.entry.enum[0], kind: 'code', stride: 'Tampering', severity: 'high', actor: 'Web user', asset: 'The host', prerequisites: 'with web access', action: 'send code', impact: 'code running', goal: 'integrity', fix: 'f' }] };
    }
    assert.match(prompt, /^Project: A command runner\./);
    if (f.actor) assert.deepEqual([f.actor.enum, f.asset.enum], [['Web user'], ['The host']]);
    return { items: [{ line: f.line.enum[0], title: 'Bad', attack: 'a', why: 'w', fix: 'f', stride: 'Tampering', severity: 'high', actor: 'Web user', asset: 'The host' }] };
  };
  const stages = [];
  const run = () => runPipeline({ ask, sandbox: () => null, files: Object.keys(files), readLines: (f) => files[f], current: () => data, apply: (next) => { data = next; }, onStep: (s) => !s.done && stages.at(-1) !== s.stage && stages.push(s.stage), onEvent: (e) => seen.push(e) });
  await run();
  assert.ok([3, 4, 5, 6, 7, 8, 9].every((n) => stages.includes(n)));
  assert.equal(data.hld.lld['a.js'].functions[0].name, 'run');
  assert.equal(data.hld.overview, 'A command runner.');
  assert.match(data.hld.graph, /-->/);
  assert.deepEqual(data.entries.map((e) => [e.id, e.file, e.name]), [['EN1', 'a.js', 'Way in'], ['EN2', 'b.js', 'Way in']]);
  assert.deepEqual(data.exits, []);
  assert.deepEqual([data.actors.map((a) => a.name), data.assets.map((a) => a.name)], [['Web user'], ['The host']]);
  assert.ok(data.threats.length && data.threats.every((t) => t.id.startsWith('D-') && t.actors[0] === 'MA1' && t.assets[0] === 'MD1' && t.test.status === 'unproven'));
  stages.length = 0;
  await run();
  assert.deepEqual(stages, [8]); // nothing changed, so nothing is asked again; threats are only tested again
});

test('with a URL the model is that proxy, the key goes only there, and answers are forced into shape', async () => {
  const seen = [];
  const server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      seen.push([req.url, req.headers.authorization, body && JSON.parse(body)]);
      if (req.url === '/v1/models') return res.end(JSON.stringify({ data: [{ id: 'good-model' }] }));
      const sent = JSON.parse(body);
      if (sent.model !== 'good-model') { res.statusCode = 404; return res.end('unknown model, key k-123'); }
      if (sent.response_format) { res.statusCode = 400; return res.end('response_format not supported'); }
      res.end(`data: ${JSON.stringify({ choices: [{ delta: { content: 'Sure:\\n```json\\n{"items": [{"severity": "HIGH"}]}\\n```' } }] })}\n\ndata: [DONE]\n\n`);
    });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const prefs = { apiUrl: `http://127.0.0.1:${server.address().port}/v1`, apiKey: 'k-123', customModel: 'good-model', model: 'x' };
  const schema = { type: 'object', properties: { items: { type: 'array', items: { type: 'object', properties: { severity: { type: 'string', enum: ['high'] }, title: { type: 'string' } } } } } };
  assert.deepEqual(await askModel('q', schema, undefined, undefined, prefs), { items: [{ severity: 'high', title: '' }] });
  assert.ok(seen.every(([url, auth]) => url === '/v1/chat/completions' && auth === 'Bearer k-123'));
  assert.equal((await testConnection(prefs)).ok, true);
  const bad = await testConnection({ ...prefs, customModel: 'nope' });
  assert.match(bad.text, /404.*\[key\].*good-model/);
  server.close();
  const state = update({ ...initialState(demo), tab: 6, setting: SETTINGS.findIndex((s) => s.key === 'test') }, 'return');
  assert.deepEqual(state.pending, { type: 'test' });
  assert.match(render({ ...state, test: { ok: true, text: 'Proxy works' } }, 100, 30).join('\n'), /run test[\s\S]*✓ Proxy works/);
});

test('agents work on files at the same time, up to the limit, and a failure stops the rest', async () => {
  const files = Object.fromEntries(Array.from({ length: 6 }, (_, i) => [`f${i}.js`, [`run_step_${i}(input);`]]));
  let data = { threats: [], actors: [], assets: [], findings: [], reviewed: {}, codeResults: {} };
  let active = 0;
  let most = 0;
  const running = new Set();
  const counts = [];
  const ask = async (prompt, schema) => {
    most = Math.max(most, ++active);
    await new Promise((r) => setTimeout(r, 5));
    active--;
    if (!schema.properties.items) return { reason: 'r', true_claim: true };
    const line = schema.properties.items.items.properties.line.enum[0];
    return { items: [{ line, title: line, attack: 'a', why: 'w', fix: 'f', stride: 'Tampering', severity: 'high', actor: 'Outside attacker', asset: 'Application data' }] };
  };
  const onStep = (s) => { if (s.done) running.delete(s.agent); else running.add(s.agent); counts.push(running.size); };
  await llmScan({ ask, files: Object.keys(files), readLines: (f) => files[f], current: () => data, apply: (next) => { data = next; }, agents: 3, onStep });
  assert.equal(most, 3);
  assert.equal(Math.max(...counts), 3);
  assert.equal(running.size, 0);
  assert.equal(data.findings.length, 6); // no agent overwrote another's results
  assert.equal(Object.keys(data.codeResults).length, 6);
  let started = 0;
  await assert.rejects(pool([1, 2, 3, 4, 5, 6], 2, async (n) => { started++; if (n === 1) throw new Error('down'); await new Promise((r) => setTimeout(r, 5)); }), /down/);
  assert.equal(started, 2);
  assert.deepEqual([agentsOf({ agents: 'auto' }), agentsOf({ agents: 'auto', apiUrl: 'https://p' }), agentsOf({ agents: 8 })], [1, 4, 8]);
});

test('by default an agent asks about a file once and moves on', async () => {
  const files = { 'a.js': Array.from({ length: 9 }, (_, i) => `run_step_${i}(input);`) };
  let data = { threats: [], actors: [], assets: [], findings: [], reviewed: {}, codeResults: {} };
  let asked = 0;
  const ask = async (prompt, schema) => {
    if (!schema.properties.items) return { reason: 'r', true_claim: true };
    asked++;
    const line = schema.properties.items.items.properties.line.enum[0];
    return { items: [{ line, title: line, attack: 'a', why: 'w', fix: 'f', stride: 'Tampering', severity: 'high', actor: 'Outside attacker', asset: 'Application data' }] };
  };
  await llmScan({ ask, files: Object.keys(files), readLines: (f) => files[f], current: () => data, apply: (next) => { data = next; } });
  assert.equal(asked, 2); // one for threats, one for code review
});

test('the opening screen shows the clock until you start, and drops it when there is no room', () => {
  const state = initialState(demo);
  state.chat.log.push({ kind: 'note', text: 'Type /scan to scan this folder.' });
  for (const [w, h] of [[40, 14], [80, 24], [140, 40]]) {
    const out = render(state, w, h);
    for (const line of out) assert.equal([...line].length, w);
    assert.equal(out.join('\n').includes('minutes_'), h >= 24);
  }
  assert.match(render(state, 100, 30).join('\n'), /▄[\s\S]*minutes_[\s\S]*Type \/scan/);
  state.chat.log.push({ kind: 'user', text: 'hello' });
  assert.ok(!render(state, 100, 30).join('\n').includes('minutes_'));
});

test('the knowledge graph keeps known files only, shows calls and reaches the model', async () => {
  const fn = (id, file, label) => ({ id, label, source_file: file, source_location: 'L3' });
  const raw = {
    nodes: [fn('a', 'api.js', 'handler()'), fn('b', 'db.js', 'query\u001b[31m()'), fn('x', '../outside.js', 'no()')],
    links: [{ source: 'f', target: 'a', relation: 'contains' }, { source: 'g', target: 'b', relation: 'contains' }, { source: 'g', target: 'x', relation: 'contains' },
      { source: 'a', target: 'b', relation: 'calls' }, { source: 'a', target: 'x', relation: 'calls' }],
  };
  const knowledge = readGraph(raw, ['api.js', 'db.js']);
  assert.equal(knowledge.symbols.size, 2);
  assert.equal(knowledge.calls, 1);
  assert.ok(!knowledge.symbols.get('b').name.includes('\u001b'));
  assert.match(callsOf(knowledge, 'db.js'), /is called by handler\(\) in api\.js/);

  const data = { ...graphData(), knowledge: readGraph({ nodes: [fn('a', 'src/a.ts', 'handler()'), fn('b', 'src/b.ts', 'query()')], links: [{ source: 'f', target: 'a', relation: 'contains' }, { source: 'g', target: 'b', relation: 'contains' }, { source: 'a', target: 'b', relation: 'calls' }] }, ['src/a.ts', 'src/b.ts']) };
  const out = render(update(initialState(data), '4'), 130, 30).join('\n');
  assert.match(out, /KNOWLEDGE[\s\S]*MOST CALLED/);
  assert.equal(await buildKnowledge(['a.js'], () => [], { bin: null }), null);
});

test('Graphify is run on a copy, without keys, and the copy is removed', async (t) => {
  if (!findGraphify()) return t.skip('Graphify is not installed');
  process.env.OPENAI_API_KEY ??= 'not-a-real-key';
  const sources = { 'db.py': ['def query(q):', '    return q'], 'api.py': ['from db import query', '', 'def handler(q):', '    return query(q)'] };
  const knowledge = await buildKnowledge(Object.keys(sources), (f) => sources[f]);
  assert.equal(knowledge.calls, 1);
  assert.match(callsOf(knowledge, 'db.py'), /called by handler\(\) in api\.py/);
});

test('a git project is found from any folder inside it, but not through the home folder', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'git-'));
  fs.mkdirSync(path.join(root, 'a', 'b'), { recursive: true });
  assert.equal(inGit(path.join(root, 'a', 'b'), '/nowhere'), false);
  fs.mkdirSync(path.join(root, '.git'));
  assert.equal(inGit(path.join(root, 'a', 'b'), '/nowhere'), true);
  assert.equal(inGit(path.join(root, 'a'), root), false);
  fs.rmSync(root, { recursive: true });
});

test('CodeQL databases are built from a copy, reused until code changes, and skipped without the CLI', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'ql-'));
  // Stands in for CodeQL: makes the database folder and notes the arguments.
  const bin = path.join(root, 'codeql');
  fs.writeFileSync(bin, '#!/bin/sh\nmkdir -p "$3" && echo "$@" > "$3/codeql-database.yml"\n', { mode: 0o755 });
  const sources = { 'a.py': ['x = 1'], 'b.ts': ['let y = 2'] };
  const options = { dir: path.join(root, 'db'), find: (language) => (language === 'python' ? bin : null) };
  const run = () => buildCodeql(root, Object.keys(sources), (f) => sources[f], options);
  assert.deepEqual(await run(), { dir: options.dir, built: ['python'], reused: [], missing: ['javascript'] });
  assert.match(fs.readFileSync(path.join(options.dir, 'python', 'codeql-database.yml'), 'utf8'), /--language=python .*--build-mode=none/);
  assert.deepEqual((await run()).reused, ['python']);
  sources['a.py'] = ['x = 3'];
  assert.deepEqual((await run()).built, ['python']);
  assert.match(codeqlSummary(await run()), /up to date \(python\)/);
  fs.rmSync(root, { recursive: true });
});

test('CodeQL alerts become findings that the model explains but cannot hide', async () => {
  const sources = { 'app.py': ['import os', 'def run(request):', '    os.system(request.args["c"])'] };
  const readLines = (f) => sources[f];
  const at = (uri, line) => ({ physicalLocation: { artifactLocation: { uri }, region: { startLine: line } } });
  const sarif = { runs: [{ tool: { driver: {}, extensions: [{ rules: [{ id: 'py/command-line-injection', shortDescription: { text: 'Command line injection' }, properties: { 'security-severity': '9.8', tags: ['external/cwe/cwe-078'] } }] }] },
    results: [{ ruleId: 'py/command-line-injection', message: { text: 'This command depends on a [user value](1).' }, locations: [at('app.py', 3)], codeFlows: [{ threadFlows: [{ locations: [{ location: at('app.py', 2) }, { location: at('app.py', 3) }] }] }] },
      { ruleId: 'x', message: { text: 'elsewhere' }, locations: [at('../outside.py', 1)] }] }] };
  const alerts = readSarif(sarif, ['app.py'], readLines);
  assert.equal(alerts.length, 1);
  assert.deepEqual([alerts[0].severity, alerts[0].message, alerts[0].flow.length], ['critical', 'This command depends on a user value.', 2]);

  let data = { threats: [], actors: [], assets: [], findings: [], reviewed: {}, codeResults: {} };
  data = applyAlerts(data, { alerts, languages: ['python'] }, readLines);
  assert.deepEqual([data.findings.length, data.threats.length], [1, 0]);
  const ask = async () => ({ reason: 'looks safe', exploitable: false, fix: 'do not use a shell' });
  const options = { ask, current: () => data, apply: (next) => { data = next; }, context: () => '' };
  assert.equal(await triage(options), 1);
  assert.match(data.findings[0].note, /doubts/);
  assert.equal(await triage(options), 0);
  // A decision is kept when the alert goes away; an untouched alert is dropped.
  assert.equal(applyAlerts(data, { alerts: [], languages: ['python'] }, readLines).findings.length, 0);
  assert.equal(applyAlerts(data, { alerts: [], languages: [] }, readLines).findings.length, 1);
  data.findings[0].decision = 'accepted';
  assert.equal(applyAlerts(data, { alerts: [], languages: ['python'] }, readLines).findings.length, 1);
});

test('threat descriptions follow the AWS grammar, and CodeQL can be turned off', () => {
  assert.equal(statement({ source: 'An Outside attacker', prerequisites: 'Network access to the API.', action: 'Can send a crafted name', impact: 'which leads to SQL being run', goal: 'confidentiality', asset: 'the User data' }),
    'An outside attacker with network access to the API can send a crafted name, which leads to SQL being run, resulting in reduced confidentiality of user data.');
  assert.match(statement({ source: 'Web user', stride: 'Denial of service' }), /^A web user with access to the application can .+, which leads to .+, resulting in reduced availability of .+\.$/);
  assert.equal(DEFAULTS.codeql, true);
  assert.ok(SETTINGS.some((s) => s.key === 'codeql' && s.values.includes(false)));
});

const PLANTED = {
  'db.py': ['import sqlite3', '', 'def bad(name):', '    sqlite3.connect("a").cursor().execute("SELECT * FROM u WHERE n = \'" + name + "\'")', '',
    'def good(name):', '    sqlite3.connect("a").cursor().execute("SELECT * FROM u WHERE n = ?", (name,))'],
  'app.py': ['import os, shlex, subprocess', 'from flask import Flask, request', 'from db import bad, good', 'app = Flask(__name__)', '',
    '@app.route("/u")', 'def u():', '    return str(bad(request.args.get("name")))', '',
    '@app.route("/s")', 'def s():', '    return str(good(request.args["name"]))', '',
    '@app.route("/p")', 'def p():', '    os.system("ping " + request.args.get("host"))', '',
    '@app.route("/q")', 'def q():', '    os.system("ping " + shlex.quote(request.args.get("host")))', '',
    '@app.route("/f")', 'def f():', '    return open(os.path.join("/srv/files", request.args["n"])).read()', '',
    '@app.route("/g")', 'def g():', '    return open(os.path.join("/srv/files", os.path.basename(request.args["n"]))).read()'],
  'web.js': ['const express = require("express");', 'const app = express();',
    'app.get("/hello", (req, res) => {', '  res.send("<h1>" + req.query.who + "</h1>");', '});',
    'app.get("/safe", (req, res) => {', '  res.send("<h1>" + String(req.query.who).replace(/</g, "&lt;") + "</h1>");', '});'],
};

test('a test proves a threat only when the payload arrives unchanged', async (t) => {
  const sandbox = openSandbox(Object.keys(PLANTED), (f) => PLANTED[f]);
  if (!sandbox) return t.skip('bubblewrap is not installed');
  t.after(() => sandbox.close());
  const lineOf = (file, part) => PLANTED[file].findIndex((l) => l.includes(part)) + 1;
  const tried = async (kind, file, part) => {
    const entry = { file, line: lineOf(file, part), name: 'way' };
    return (await testThreat({ sandbox, entries: [], knowledge: null, threat: { title: 't', files: [file], test: { kind, entry } } })).status;
  };
  assert.equal(await tried('sql', 'app.py', 'str(bad('), 'confirmed');
  assert.equal(await tried('sql', 'app.py', 'str(good('), 'blocked');
  assert.equal(await tried('command', 'app.py', 'os.system("ping " + request'), 'confirmed');
  assert.equal(await tried('command', 'app.py', 'shlex.quote'), 'blocked');
  assert.equal(await tried('path', 'app.py', 'request.args["n"])).read'), 'confirmed');
  assert.equal(await tried('path', 'app.py', 'os.path.basename'), 'blocked');
  assert.equal(await tried('xss', 'web.js', '"<h1>" + req.query.who'), 'confirmed');
  assert.notEqual(await tried('xss', 'web.js', '.replace('), 'confirmed');
  assert.equal(await tried('other', 'app.py', 'str(bad('), 'unproven');
});

test('the sandbox has no network and no home folder, and nothing is run without it', async (t) => {
  assert.equal(openSandbox([], () => [], { bwrap: null }), null);
  const source = ['import os, socket', 'def look(x):', '    try:', '        socket.create_connection(("1.1.1.1", 80), 1)', '        net = "network"', '    except OSError:', '        net = "none"',
    '    seen = os.path.exists(' + JSON.stringify(os.homedir()) + ')', '    os.system(x + net + str(seen))'];
  const sandbox = openSandbox(['p.py'], () => source);
  if (!sandbox) return t.skip('bubblewrap is not installed');
  const result = await sandbox.probe({ file: 'p.py', line: 3, kind: 'command', mark: 'zqmark', payload: 'x;zqmark' });
  sandbox.close();
  assert.equal(result.value, 'x;zqmarknoneFalse');
});
