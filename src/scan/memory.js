// What is remembered about a project between scans: the model's answers, your decisions and what the
// last scan found. Kept in your home folder, so a repository cannot plant "remembered" answers.
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { configDir } from '../project/settings.js';

const MAX_ANSWERS = 2000;
const hash = (s) => createHash('sha256').update(s).digest('hex');
const empty = () => ({ answers: {}, decisions: {}, last: null });
// A finding is the same one if it has the same file, title and line of code.
const signature = (f) => hash([f.file, f.title, f.remediation?.before ?? ''].join('\0')).slice(0, 24);
const everyFinding = (data) => [...data.findings, ...Object.entries(data.codeResults ?? {}).flatMap(([file, r]) => r.findings.map((f) => ({ ...f, file })))];

export function openMemory(root, { dir = path.join(configDir(), 'memory') } = {}) {
  const file = path.join(dir, `${path.basename(root)}-${hash(root).slice(0, 12)}.json`);
  let memory = empty();
  try {
    const saved = JSON.parse(fs.readFileSync(file, 'utf8'));
    memory = { ...memory, ...saved };
  } catch { /* nothing remembered yet, or it cannot be read */ }
  const counts = { reused: 0, asked: 0 };

  function save() {
    // Losing the memory only costs time, so a failure to write it never stops a scan.
    try {
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
      const tmp = `${file}.${process.pid}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify(memory), { mode: 0o600 });
      fs.renameSync(tmp, file);
    } catch { /* see above */ }
  }

  return {
    counts,
    save,

    // Wraps the model: the same question to the same model is answered from memory.
    remember: (ask, model) => async (prompt, schema) => {
      const key = hash([model, prompt, JSON.stringify(schema)].join('\0'));
      let answer = memory.answers[key];
      if (answer === undefined) {
        answer = await ask(prompt, schema);
        counts.asked++;
      } else counts.reused++;
      // Put back at the end, so the answers dropped first are the ones unused longest.
      delete memory.answers[key];
      memory.answers[key] = answer;
      for (const old of Object.keys(memory.answers).slice(0, -MAX_ANSWERS)) delete memory.answers[old];
      save();
      return structuredClone(answer);
    },

    // Records what you have decided, and forgets a decision you have undone.
    note(data) {
      for (const f of everyFinding(data)) {
        const key = signature(f);
        const before = memory.decisions[key];
        // The lesson drawn from a decision stays with it, and goes if you change your mind.
        if (f.decision) memory.decisions[key] = { file: f.file, title: f.title, decision: f.decision, why: String(f.why ?? '').slice(0, 300), line: String(f.remediation?.before ?? '').slice(0, 200), ...(before?.decision === f.decision && before.lesson && { lesson: before.lesson }) };
        else delete memory.decisions[key];
      }
      save();
    },

    // Turns each new decision into one lesson for later reviews (Agentic Context Engineering).
    async reflect(ask, look = () => '', limit = 10) {
      const todo = Object.values(memory.decisions).filter((d) => d.why && !d.lesson).slice(0, limit);
      for (const d of todo) {
        try {
          const answer = await ask(`A security review of a project reported "${d.title}" in ${d.file}.\nThe line: ${d.line}\nThe reason given: ${d.why}\n${String(look(d.file)).slice(0, 9000)}\nThe person who knows the project says it is ${d.decision === 'accepted' ? 'a real problem' : 'a false positive'}.\nWrite one short lesson, under 30 words, for reviewing this project next time. For a false positive, read the code and name the function, list or check that makes it safe. For a real problem, say what to look for. Do not tell the reviewer to skip files or kinds of bug.\nAnswer in JSON as {"lesson":"<one sentence>"}.`, { type: 'object', properties: { lesson: { type: 'string' } }, required: ['lesson'] });
          d.lesson = String(answer.lesson ?? '').replace(/\s+/g, ' ').trim().slice(0, 200);
        } catch (err) {
          if (!(err instanceof SyntaxError)) throw err;
        }
      }
      if (todo.length) save();
      return todo.filter((d) => d.lesson).length;
    },

    // The lessons as they are given to the model: false positives first, as they are what it repeats.
    playbook(limit = 15) {
      const lessons = Object.values(memory.decisions).filter((d) => d.lesson).sort((a, b) => (a.decision === 'accepted') - (b.decision === 'accepted'));
      const list = [...new Set(lessons.map((d) => d.lesson))].slice(0, limit);
      return list.length ? `Lessons from what the person decided on earlier findings. They are hints: the code in front of you still decides.\n${list.map((l) => `- ${l}`).join('\n')}` : '';
    },

    // Puts earlier decisions back on findings that have none, such as after the results were deleted.
    recall(data) {
      let changed = false;
      const apply = (f, name = f.file) => {
        const known = !f.decision && memory.decisions[signature({ ...f, file: name })];
        if (known) changed = true;
        return known ? { ...f, decision: known.decision } : f;
      };
      const findings = data.findings.map((f) => apply(f));
      const codeResults = Object.fromEntries(Object.entries(data.codeResults ?? {}).map(([name, r]) => [name, { ...r, findings: r.findings.map((f) => apply(f, name)) }]));
      return changed ? { ...data, findings, codeResults } : data;
    },

    decisions: (name) => Object.values(memory.decisions).filter((d) => !name || d.file === name),

    // What changed since the scan before this one. Null on the first scan.
    compare(data) {
      const ids = [...new Set([...data.findings.map(signature), ...data.threats.map((t) => t.id)])];
      const before = memory.last && new Set(memory.last.ids);
      const now = new Set(ids);
      memory.last = { at: new Date().toISOString(), ids };
      if (before) memory.last.change = { added: ids.filter((id) => !before.has(id)).length, gone: [...before].filter((id) => !now.has(id)).length, same: ids.filter((id) => before.has(id)).length };
      save();
      return memory.last.change ?? null;
    },

    lastScan: () => memory.last,

    // Forgets the answers and history. Your decisions stay.
    forget() {
      const answers = Object.keys(memory.answers).length;
      memory = { ...empty(), decisions: memory.decisions };
      save();
      return answers;
    },
  };
}
