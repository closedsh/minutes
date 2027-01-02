// Draws every screen of the app with made-up sample data, as ANSI text, for screenshots.py to turn into PNGs.
import { initialState, update, render, openFinder, finderKey, CHAT, TICKETS, CODE, THREATS, GRAPHS, ARTIFACTS, OVERVIEW, PREFS, REDTEAM, HELP } from '../src/ui/view.js';
import { openChat, showChat } from '../src/ui/chat-tabs.js';
import { demo, demoFiles, demoPlan } from '../src/ui/demo.js';
import { threatReport, codeReport, dfdReport, sarif, remediationPlan } from '../src/ui/artifacts.js';
import { statement } from '../src/scan/statement.js';
import { flowLine } from '../src/scan/dfd.js';
import { buildGraph } from '../src/analysis/graph.js';
import { readGraph } from '../src/analysis/knowledge.js';
import { hashOf } from '../src/shared/hash.js';
import { DEFAULTS } from '../src/project/settings.js';

const COLS = 140;
const ROWS = 42;

const files = {
  ...demoFiles(),
  'app.py': ['from api import invoices, orders, refunds', 'from webhooks import verify', 'app = FastAPI()'],
  'db.py': ['from sqlalchemy import create_engine', 'def query(sql, **values):', '    return engine.execute(sql, values)'],
};
files['api/invoices.py'][0] = 'from db import query';
files['api/orders.py'][0] = 'from db import query';
files['webhooks/verify.py'][0] = 'from db import query';
const names = Object.keys(files).sort();
const readFile = (f) => files[f];

const flows = [
  ['Customer', 'Invoice API', 'invoice_id from the URL', 'api/invoices.py', 40, true],
  ['Invoice API', 'Customer', 'the whole invoice', 'api/invoices.py', 47, true],
  ['Customer', 'Order API', 'search text from the query string', 'api/orders.py', 19, true],
  ['Order API', 'Order database', 'SQL statement', 'api/orders.py', 22, false],
  ['Payment provider', 'Webhook handler', 'body and signature header', 'webhooks/verify.py', 7, true],
  ['Support agent', 'Refund API', 'order_id to refund', 'api/refunds.py', 1, true],
  ['Refund API', 'Payment provider', 'refund request', 'api/refunds.py', 2, true],
  ['Invoice API', 'Data access', 'call to query()', 'db.py', 2, false],
].map(([from, to, data, file, line, crosses], i) => ({ id: `F${i + 1}`, from, to, data, file, line, crosses }));
const dfd = {
  externals: ['Customer', 'Support agent', 'Payment provider'],
  stores: ['Order database'],
  processes: [['Invoice API', 'api/invoices.py'], ['Order API', 'api/orders.py'], ['Refund API', 'api/refunds.py'], ['Webhook handler', 'webhooks/verify.py'], ['Data access', 'db.py']]
    .map(([name, file], i) => ({ id: `P${i + 1}`, name, files: [file] })),
  flows,
};

const threat = (id, flow, stride, severity, title, file, actor, asset, parts, mitigation) => ({
  id, stride, severity, title, files: [file], actors: [actor], assets: [asset], likelihood: { critical: 4, high: 3, medium: 2 }[severity] ?? 1, impact: severity === 'critical' ? 4 : 3,
  preconditions: [parts.prerequisites], mitigation, flow: flowLine(flows[flow]),
  why: `The flow carries ${flows[flow].data} into ${flows[flow].to}, and the design shows no check of it.`, rating: `${severity === 'critical' ? 'Any signed-in user can do it, and it exposes other customers.' : 'It needs some knowledge of the app, and the harm is limited.'}`,
  description: statement({ ...parts, stride, source: demo.actors.find((a) => a.id === actor).name, asset: demo.assets.find((a) => a.id === asset).name }),
});
const threats = [
  threat('D-4f1a2c', 0, 'Elevation of privilege', 'critical', "Read another user's invoice", 'api/invoices.py', 'A1', 'D1',
    { prerequisites: 'with a normal account', action: 'request an invoice by another ID', impact: "reading another customer's invoice", goal: 'confidentiality' }, 'Return 404 unless the invoice belongs to the signed-in user.'),
  threat('D-9b07de', 2, 'Tampering', 'high', 'SQL injection in order search', 'api/orders.py', 'A1', 'D2',
    { prerequisites: 'with access to the search box', action: 'send SQL in the search text', impact: 'changed or leaked order records', goal: 'integrity' }, 'Use bound parameters for every query.'),
  threat('D-13c8a0', 5, 'Repudiation', 'medium', 'Deny issuing a refund', 'api/refunds.py', 'A2', 'D3',
    { prerequisites: 'who has access to the support console', action: 'issue a refund and deny it', impact: 'money leaving with no record of who sent it', goal: 'integrity' }, 'Write an audit log entry for every refund.'),
  threat('D-77e5b1', 4, 'Spoofing', 'medium', 'Forge a payment webhook', 'webhooks/verify.py', 'A3', 'D3',
    { prerequisites: 'who can reach the webhook URL', action: 'send a forged payment event', impact: 'an unpaid order being marked paid', goal: 'integrity' }, 'Verify the signature with a constant-time comparison.'),
];

// Two alerts as CodeQL reports them, and one finding from the AI review.
const [owner, sql, timing] = demo.findings;
const findings = [sql, timing].map((f, i) => ({ ...f, threatId: `Q-5a1e90c${i}`, by: 'codeql', query: ['py/sql-injection', 'py/timing-attack'][i], verdict: i ? 'unproven' : 'confirmed',
  note: `CodeQL rule ${['py/sql-injection', 'py/timing-attack'][i]}. The model ${i ? 'doubts it can be exploited (it may be wrong): the gain to an attacker is very small.' : 'agrees it can be exploited: q reaches the statement unchanged.'}`,
  also: i ? '' : 'the AI review', reach: i ? '' : 'Reached through: search() in api/orders.py > query() in db.py' }));
const { threatId, ...found } = owner;
const codeResults = Object.fromEntries(names.map((file) => [file, { findings: [], hash: hashOf(files[file]), summary: 'The AI review has nothing that passed validation here. That does not mean the file is safe.' }]));
codeResults['api/invoices.py'].findings = [{ ...found, by: 'model', verdict: 'confirmed', also: '', note: 'The ID comes straight from the URL and nothing compares the owner with the signed-in user.' }];

const fn = (id, file, label, line) => ({ id, label, source_file: file, source_location: `L${line}` });
const calls = [fn('a', 'api/invoices.py', 'get_invoice()', 42), fn('b', 'api/orders.py', 'search()', 19), fn('c', 'db.py', 'query()', 2), fn('d', 'webhooks/verify.py', 'verify()', 7)];
const knowledge = readGraph({ nodes: calls, links: [...calls.map((n) => ({ source: 'file', target: n.id, relation: 'contains' })), ...['a', 'b', 'd'].map((source) => ({ source, target: 'c', relation: 'calls' }))] }, names);

const reports = new Map();
const data = {
  ...demo, repo: 'payments-api', files: names, readFile, knowledge, dfd, threats, findings, codeResults,
  hld: { overview: 'A small payments API: customers read invoices and search orders, support staff issue refunds, and the payment provider reports payments by webhook.', graph: '', summaries: {}, lld: {} },
  boundaries: ['internet > API', 'API > order database', 'API > payment provider'],
  reviewed: Object.fromEntries(threats.map((t) => [t.id, 'Written from the data flow diagram.'])),
  buildGraph: () => buildGraph(names, readFile),
  artifacts: { list: () => [...reports.keys()].reverse(), read: (n) => reports.get(n), write: (kind, ext, text) => { const n = `${kind}-20261229-0945${10 + reports.size}.${ext}`; reports.set(n, text); return n; } },
};
for (const [kind, ext, build] of [['threat-report', 'md', threatReport], ['code-report', 'md', codeReport], ['dfd', 'md', dfdReport], ['remediation-plan', 'md', remediationPlan], ['findings', 'sarif', sarif]]) data.artifacts.write(kind, ext, build(data));

function start(tab, change = {}) {
  let state = initialState(data);
  state = { ...state, local: true, model: 'example-model via proxy', usage: { context: 6400, window: 0, tokens: 184_000 },
    settings: { ...DEFAULTS, apiUrl: 'https://llm-proxy.example.com/v1', customModel: 'example-model', apiKey: 'made-up-key-0000', session: 'payments-review' } };
  state.chat.log.push({ kind: 'note', text: 'The results are from your last scan. /scan looks again.' });
  return { ...(tab ? update(state, String((tab + 1) % 10)) : state), ...change };
}
const press = (state, ...keys) => keys.reduce((s, k) => update(s, k), state);
const section = (n) => press(start(THREATS), ...Array(n).fill(']'));

const talk = start(CHAT);
talk.chat.log.push(
  { kind: 'note', text: 'Context loaded: README.md, requirements.txt; 2 earlier decisions.' },
  { kind: 'note', text: 'Data flow diagram: 3 external, 5 processes, 1 store, 8 flows.' },
  { kind: 'note', text: 'Scan finished. CodeQL alerts: 2. AI review: 3 raised; validation confirmed 1, left 0 unproven, rejected 2. Threats: 4.' },
  { kind: 'user', text: 'which finding should I fix first?' },
  { kind: 'assistant', text: 'Fix the missing ownership check in api/invoices.py first.\n\n- Any signed-in user can read any invoice by changing the ID.\n- The fix is one line:\n\n```\nif inv is None or inv.owner_id != user.id:\n    raise HTTPException(404)\n```\n\nThen bind the SQL parameters in api/orders.py.' },
);

// Two more chats beside it: one still answering, and one that finished out of sight.
function chats() {
  let state = openChat(talk);
  state.chat.log.push({ kind: 'user', text: 'is the webhook signature checked safely?' });
  state.chat.busy = true;
  state = openChat(state);
  state.chat.log.push({ kind: 'user', text: '/cve' });
  state.chat.unread = true;
  return showChat(state, 0);
}

const agent = (file, doing, seconds) => ({ file, doing, since: Date.now() - seconds * 1000 });
const ago = (seconds) => Date.now() - seconds * 1000;
const scanning = start(CHAT, {
  scanning: 'scanning · threat model 3/6 · code review 3/7 · codeql',
  progress: { prompts: 41, started: ago(96), found: { threats: 3, review: 2, codeql: 0 }, lanes: {
    design: { state: 'done', agents: {}, started: ago(96), ended: ago(40) },
    threats: { state: 'running', pass: 'writing threats', n: 3, total: 6, agents: { 1: agent('api/refunds.py', 'writing threats for Refund API', 6), 2: agent('db.py', 'writing threats for Data access', 3) } },
    review: { state: 'running', pass: 'AI code review', n: 3, total: 7, agents: { 1: agent('api/orders.py', 'looking for more', 7), 2: agent('api/refunds.py', 'looking for more', 4), 3: agent('db.py', 'looking for more', 3), 4: agent('webhooks/verify.py', 'looking for more', 9) } },
    codeql: { state: 'running', pass: 'CodeQL code review', n: 0, total: 2, agents: { 1: agent('python', 'running the published queries', 21), 2: agent('javascript', 'running the published queries', 21) } },
  } },
});

const graphs = press(start(GRAPHS), 'j', 'j');
// Two issues marked as real, one from each side.
function ticketsScreen() {
  const state = start(TICKETS);
  const findings = state.data.findings.map((f, i) => (i === 0 ? { ...f, decision: 'accepted', fixStatus: 'doing' } : f));
  const threats = state.data.threats.map((t, i) => (i < 2 ? { ...t, decision: 'accepted' } : t));
  return { ...state, data: { ...state.data, findings, threats } };
}
const SCANNED = '2026-12-29T09:45:10.000Z';
const typed = (state, text) => [...text].reduce((s, ch) => finderKey(s, ch, { name: ch }), state);

const screens = {
  '01-welcome': start(CHAT),
  '02-chat': chats(),
  '03-scan-progress': scanning,
  '04-threats': section(2),
  '05-entry-points': section(3),
  '06-exit-points': section(4),
  '07-threat-actors': section(5),
  '08-assets': section(6),
  '09-remediations': section(7),
  '18-threat-dfd': section(0),
  '19-components': section(1),
  '10-secure-code-review': start(CODE),
  '11-graph-calls': graphs,
  '12-graph-imports': press(graphs, 'v'),
  '13-graph-data-flow': press(graphs, 'v', 'v'),
  '14-artifacts': press(start(ARTIFACTS), 'j', 'j', 'j'),
  '15-overview': start(OVERVIEW, { lastScan: () => ({ at: SCANNED, change: { added: 1, gone: 2, same: 6 } }) }),
  '16-settings': start(PREFS, { setting: 1 }),
  '17-help': start(HELP),
  '21-tickets': ticketsScreen(),
  '22-pentest': start(REDTEAM, { data: { ...data, redteam: { ...demoPlan, at: SCANNED } } }),
  '23-search': typed(openFinder(start(CODE)), 'invoice'),
  '24-first-ticket': start(TICKETS),
  '20-mcp-servers': start(PREFS, { pref: { section: 1, row: 0, form: null, confirm: null, note: null, status: { files: { ok: true, text: '✓ 3 tools: read_file, list_directory, search_files' } } }, integrations: { servers: [{ name: 'files', what: 'npx -y @modelcontextprotocol/server-filesystem ./docs' }, { name: 'tickets', what: 'https://mcp.example.com/mcp' }], skills: [{ name: 'pci-check', description: 'Check how card data is handled.' }] } }),
};
process.stdout.write(JSON.stringify({ cols: COLS, rows: ROWS, screens: Object.fromEntries(Object.entries(screens).map(([name, state]) => [name, render(state, COLS, ROWS, { color: true, exact: true })])) }));
