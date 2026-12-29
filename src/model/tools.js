// What the chat model can do with a project. All of it only reads: nothing is run or changed, so text
// planted in a repository can at worst make an answer wrong.
import { redact } from '../shared/redact.js';

const str = (description) => ({ type: 'string', description });
const int = (description) => ({ type: 'integer', description });
const tool = (name, description, properties = {}, required = []) => ({ type: 'function', function: { name, description, parameters: { type: 'object', properties, required } } });

export const TOOLS = [
  tool('count_lines', 'Count lines of code. Use it for any question about size: largest files, lines per language or per folder, totals.', { by: { type: 'string', enum: ['file', 'language', 'folder'] }, top: int('how many rows, default 10'), match: str('only paths containing this text, or ending like *.py') }),
  tool('list_files', 'List the files of the project.', { match: str('only paths containing this text, or ending like *.py') }),
  tool('read_file', 'Read part of a file, with line numbers.', { path: str('path inside the project'), from: int('first line, default 1'), lines: int('how many lines, default 150') }, ['path']),
  tool('search', 'Find a piece of text in the files. Plain text, not a pattern; case is ignored.', { text: str('text to find'), match: str('only paths containing this text, or ending like *.py') }, ['text']),
  tool('scan_results', 'The findings and threats from the last scan of this project.', { kind: { type: 'string', enum: ['findings', 'threats'] } }),
];

const LANGUAGES = { js: 'JavaScript', mjs: 'JavaScript', cjs: 'JavaScript', jsx: 'JavaScript', ts: 'TypeScript', tsx: 'TypeScript', py: 'Python', go: 'Go', rs: 'Rust', java: 'Java', kt: 'Kotlin', c: 'C', h: 'C header', cpp: 'C++', cc: 'C++', hpp: 'C++ header', cs: 'C#', rb: 'Ruby', php: 'PHP', swift: 'Swift', sh: 'Shell', sql: 'SQL', html: 'HTML', css: 'CSS', md: 'Markdown', json: 'JSON', yaml: 'YAML', yml: 'YAML', toml: 'TOML', tf: 'Terraform' };
const FILES = 20_000;

// "*.py" means the ending; anything else is looked for in the path. No pattern from the model is run.
const wanted = (match) => {
  const m = String(match ?? '').trim().toLowerCase();
  if (!m) return () => true;
  return m.startsWith('*') ? (file) => file.toLowerCase().endsWith(m.replace(/^\*+/, '')) : (file) => file.toLowerCase().includes(m);
};
const within = (n, low, high, usual) => (Number.isFinite(Number(n)) ? Math.max(low, Math.min(high, Math.floor(Number(n)))) : usual);

export function runTool(name, args, { repo, data }) {
  const all = repo.list(FILES);
  const cut = all.length >= FILES ? `\n(Only the first ${FILES} files were looked at.)` : '';
  const files = all.filter(wanted(args.match));
  if (name === 'list_files') return `${files.length} file(s)\n${files.slice(0, 500).join('\n')}${files.length > 500 ? `\n… ${files.length - 500} more: narrow with "match"` : ''}${cut}`;
  if (name === 'count_lines') {
    const counted = files.flatMap((file) => {
      const lines = repo.countLines(file);
      return lines === null ? [] : [{ file, lines }];
    });
    const key = { language: (f) => LANGUAGES[f.split('.').at(-1).toLowerCase()] ?? 'other', folder: (f) => (f.includes('/') ? f.split('/')[0] : '.'), file: (f) => f }[args.by] ?? ((f) => f);
    const rows = [...counted.reduce((by, f) => by.set(key(f.file), (by.get(key(f.file)) ?? 0) + f.lines), new Map())].sort((a, b) => b[1] - a[1]);
    const total = counted.reduce((n, f) => n + f.lines, 0);
    return `${total} lines in ${counted.length} text file(s)${files.length > counted.length ? `; ${files.length - counted.length} binary or very large file(s) left out` : ''}\n${rows.slice(0, within(args.top, 1, 200, 10)).map(([k, n]) => `${n}\t${k}`).join('\n')}${cut}`;
  }
  if (name === 'read_file') {
    const lines = repo.readLines(String(args.path));
    const from = within(args.from, 1, Math.max(1, lines.length), 1);
    const shown = lines.slice(from - 1, from - 1 + within(args.lines, 1, 400, 150));
    return `${args.path}: lines ${from}-${from + shown.length - 1} of ${lines.length}\n${shown.map((l, i) => `${from + i}\t${redact(l)}`).join('\n')}`;
  }
  if (name === 'search') {
    const needle = String(args.text ?? '').toLowerCase();
    if (!needle) throw new Error('text is required');
    const hits = [];
    for (const file of files) {
      let lines;
      try { lines = repo.readLines(file); } catch { continue; }
      for (let i = 0; i < lines.length && hits.length < 100; i++) {
        // Matched after hiding secrets, so a search cannot be used to guess one.
        const line = redact(lines[i]);
        if (line.toLowerCase().includes(needle)) hits.push(`${file}:${i + 1}: ${line.trim().slice(0, 160)}`);
      }
      if (hits.length >= 100) break;
    }
    return hits.length ? `${hits.length === 100 ? 'first 100 matches' : `${hits.length} match(es)`}\n${hits.join('\n')}` : 'no matches';
  }
  if (name === 'scan_results') {
    if (args.kind === 'threats') return (data.threats ?? []).map((t) => `${t.id} ${t.severity}: ${t.title} (${t.files.join(', ')})`).join('\n') || 'no threats recorded';
    const found = [...(data.findings ?? []), ...Object.entries(data.codeResults ?? {}).flatMap(([file, r]) => r.findings.map((f) => ({ ...f, file })))];
    return found.filter((f) => f.decision !== 'false_positive').map((f) => `${f.severity}: ${f.title} (${f.file}:${f.startLine})`).join('\n') || 'no findings recorded';
  }
  throw new Error(`there is no tool called ${name}`);
}
