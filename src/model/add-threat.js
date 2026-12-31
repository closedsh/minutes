// The one thing chat may write: a threat you ask it to add, and its finding when it has a place in the code.
// It only adds. Nothing that is already there is changed or removed, except that a threat added without a
// place gets one when it is added again with a file and line.
import { STRIDE } from '../project/schema.js';
import { statement, problems, GOALS, PARTS } from '../scan/statement.js';
import { redact } from '../shared/redact.js';
import { hashOf } from '../shared/hash.js';
import { clean } from '../ui/text.js';

const SEVERITY = ['critical', 'high', 'medium', 'low'];
export const MAX_ADDS = 5; // in one reply

// Offered only when your own message asks for it, so text planted in the project cannot start it.
export const asksToAdd = (message) => /\b(add|record|log|save|create|put|track|register|include)\b/i.test(message)
  && /\b(threat|finding|review|issue|bug|risk|vulnerability|it|this|that|these|those|them)\b/i.test(message);

const str = (description) => ({ type: 'string', description });
export const ADD_TOOL = { type: 'function', function: {
  name: 'add_threat',
  description: `Add a threat to THREAT MODEL, and to SECURE CODE REVIEW when file and line are given. Take the details from the conversation. Find the file and line with search and read_file first. ${PARTS}`,
  parameters: { type: 'object',
    properties: {
      title: str('short name of the threat'), stride: { type: 'string', enum: STRIDE }, severity: { type: 'string', enum: SEVERITY }, likelihood: { type: 'integer', description: '1 rare to 4 very likely' },
      source: str('who does it, such as "outside user"'), prerequisites: str('"with ..." or "who ..."'), action: str('starts with a plain verb'), impact: str('the direct result'), goal: { type: 'string', enum: GOALS }, asset: str('what is harmed, such as "invoice data"'),
      why: str('what in the code or design makes it possible'), mitigation: str('how to fix it'), file: str('path inside the project'), line: { type: 'integer', description: 'the line with the problem' },
    },
    required: ['title', 'stride', 'severity', 'source', 'prerequisites', 'action', 'impact', 'asset'] },
} };

const short = (s, n = 300) => clean(redact(String(s ?? ''))).replace(/\s+/g, ' ').trim().slice(0, n);
const among = (list, value, name) => {
  const found = list.find((x) => x.toLowerCase() === String(value ?? '').trim().toLowerCase());
  if (!found) throw new Error(`${name} must be one of: ${list.join(', ')}`);
  return found;
};
// The actor or asset of that name, or a new one.
const named = (list, name, prefix, fields) => list.find((x) => x.name.toLowerCase() === name.toLowerCase())
  ?? { id: `${prefix}${Math.max(0, ...list.map((x) => (x.id.startsWith(prefix) ? Number(x.id.slice(prefix.length)) || 0 : 0))) + 1}`, name, ...fields };
const include = (list, item) => (list.includes(item) ? list : [...list, item]);

// Checks what the model gave. Returns { change, text }: `change` makes the new results from the latest ones.
// An error says what is wrong, so the model can call again.
export function addThreat(args, { data, repo }) {
  const title = short(args.title, 80);
  const source = short(args.source, 80);
  const assetName = short(args.asset, 80);
  if (!title || !source || !assetName) throw new Error('title, source and asset are required');
  const stride = among(STRIDE, args.stride, 'stride');
  const severity = among(SEVERITY, args.severity, 'severity');
  const wrong = problems(args);
  if (wrong.length) throw new Error(wrong.join('; '));

  let file = String(args.file ?? '').trim();
  let line = 0;
  let code = '';
  if (file) {
    const files = data.files ?? [];
    const same = files.filter((f) => f === file || f.endsWith(`/${file}`));
    if (!files.includes(file) && same.length !== 1) throw new Error(`there is no file "${short(file, 100)}" in the project; find it with list_files`);
    file = files.includes(file) ? file : same[0];
    if (args.line !== undefined && args.line !== '') {
      const lines = repo.readLines(file);
      line = Number(args.line);
      if (!Number.isInteger(line) || line < 1 || line > lines.length) throw new Error(`${file} has ${lines.length} lines; give one of them`);
      code = redact(lines[line - 1]).slice(0, 200).trim();
    }
  }

  const id = `C-${hashOf([title.toLowerCase()]).slice(0, 6)}`;
  const known = (data.threats ?? []).find((t) => t.id === id);
  const placed = (data.findings ?? []).some((f) => f.threatId === id);
  if (known && (placed || !line)) throw new Error(`a threat called "${title}" was already added from chat (${id})`);
  const rank = 4 - SEVERITY.indexOf(severity);
  const likelihood = Number.isInteger(Number(args.likelihood)) && args.likelihood >= 1 && args.likelihood <= 4 ? Number(args.likelihood) : Math.max(1, rank - 1);
  const why = short(args.why, 400);
  const mitigation = short(args.mitigation);

  const change = (now) => {
    const actor = named(now.actors ?? [], source, 'CA', { goal: '', access: '', skill: '' });
    const asset = named(now.assets ?? [], assetName, 'CD', { sensitivity: '', location: file });
    const old = (now.threats ?? []).find((t) => t.id === id);
    const threat = old ? { ...old, files: [...new Set([...old.files, file])] } : {
      id, stride, severity, title, description: statement({ source, prerequisites: short(args.prerequisites), action: short(args.action), impact: short(args.impact), goal: args.goal, stride, asset: assetName }),
      files: file ? [file] : [], actors: [actor.id], assets: [asset.id], likelihood, impact: rank, preconditions: [short(args.prerequisites)], mitigation, why,
    };
    const next = { ...now, threats: old ? now.threats.map((t) => (t.id === id ? threat : t)) : [...(now.threats ?? []), threat], reviewed: { ...now.reviewed, [id]: 'Added from chat.' } };
    if (!old) Object.assign(next, { actors: include(now.actors ?? [], actor), assets: include(now.assets ?? [], asset) });
    if (line && !(now.findings ?? []).some((f) => f.threatId === id)) {
      next.findings = [...(now.findings ?? []), {
        threatId: id, by: 'chat', file, title: threat.title, severity: threat.severity, startLine: line, endLine: line, why: why || threat.description, flow: [],
        evidence: `Line ${line}: ${code}`, fix: mitigation, note: '', remediation: { title: mitigation, before: code, after: '', effort: '', test: '' }, decision: null, fixStatus: 'todo',
      }];
    }
    return next;
  };
  const where = line ? `THREAT MODEL and SECURE CODE REVIEW (${file}:${line})` : 'THREAT MODEL only. For SECURE CODE REVIEW too, call add_threat again with the same title, the file and the line';
  return { change, text: `Added ${id} "${title}" to ${where}.` };
}
