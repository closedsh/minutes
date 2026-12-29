// What the scan looks for. Detection is by these rules, not by the model: they give exact
// lines and the same answer every time. Every pattern is bounded, as the input is untrusted.

const JS = /\.([mc]?[jt]s|[jt]sx)$/i;
const PY = /\.py$/i;
const CODE = /\.([mc]?[jt]s|[jt]sx|py)$/i;
const ANY = /\.([mc]?[jt]s|[jt]sx|py|json|ya?ml|toml|ini|cfg|conf|properties|sh)$/i;
export const scannable = (file) => ANY.test(file) && !/(^|\/)(package-lock\.json|[^/]{0,100}\.min\.js)$/.test(file);

// Each category is one threat, with the actor who would carry it out and what they would get.
export const ACTORS = [
  { id: 'A1', name: 'Outside attacker', goal: 'Run code or read data through input the app accepts', access: 'The public interface', skill: 'Medium' },
  { id: 'A2', name: 'Network eavesdropper', goal: 'Read or change traffic and tokens', access: 'The network path', skill: 'Medium' },
  { id: 'A3', name: 'Someone with the code', goal: 'Use secrets found in the source', access: 'The repository or a copy of it', skill: 'Low' },
];
export const ASSETS = [
  { id: 'D1', name: 'Application data', sensitivity: 'Private', location: 'database and files' },
  { id: 'D2', name: 'The server', sensitivity: 'Critical', location: 'where this code runs' },
  { id: 'D3', name: 'Credentials and keys', sensitivity: 'Secret', location: 'source and configuration' },
  { id: 'D4', name: 'User sessions', sensitivity: 'Private', location: 'browsers and tokens' },
];

const category = (stride, severity, title, description, actor, asset, likelihood, impact) => ({ stride, severity, title, description, actors: [actor], assets: [asset], likelihood, impact, preconditions: [] });
export const THREATS = {
  'T-SQL': category('Tampering', 'critical', 'SQL injection', 'Input changes what a database query does.', 'A1', 'D1', 3, 4),
  'T-CMD': category('Elevation of privilege', 'critical', 'Command injection', 'Input reaches a shell and runs commands on the server.', 'A1', 'D2', 3, 4),
  'T-EXEC': category('Elevation of privilege', 'critical', 'Code execution from data', 'Data is turned into code and run.', 'A1', 'D2', 2, 4),
  'T-SECRET': category('Information disclosure', 'high', 'Secrets in the source', 'Anyone who can read the code can use these keys.', 'A3', 'D3', 3, 3),
  'T-CRYPTO': category('Spoofing', 'medium', 'Weak cryptography', 'Hashes or random values can be guessed or forged.', 'A2', 'D4', 2, 3),
  'T-TLS': category('Information disclosure', 'high', 'Unverified connections', 'A machine in the middle can pose as the other side.', 'A2', 'D1', 2, 3),
  'T-XSS': category('Tampering', 'high', 'Cross-site scripting', "Input is run as script in another user's browser.", 'A1', 'D4', 3, 3),
  'T-PATH': category('Information disclosure', 'high', 'Path traversal', 'Input chooses which file on the server is opened.', 'A1', 'D2', 2, 3),
  'T-REQ': category('Information disclosure', 'high', 'Requests or redirects chosen by input', 'Input chooses where the server or the user is sent.', 'A1', 'D1', 2, 3),
  'T-CONFIG': category('Information disclosure', 'medium', 'Unsafe settings', 'A debug or open setting gives away more than intended.', 'A1', 'D1', 2, 2),
};

const SQL = /\b(SELECT\s[^;]{0,300}?\sFROM\s|INSERT\s+INTO\s|UPDATE\s+\w{1,60}\s+SET\s|DELETE\s+FROM\s)/i;
const BUILT = /\bf["'][^"']{0,300}\{|\$\{|["']\s{0,10}\+|\+\s{0,10}["']|["']\s{0,10}%\s{0,10}[\w(]|\.format\(/;
const INPUT = String.raw`(req\.(params|query|body)|request\.(args|form|values|GET|POST|json))`;

// [id, category, files, test, title, why, fix, severity?]
const rule = (id, cat, files, test, title, why, fix, severity) => ({ id, cat, files, title, why, fix, severity: severity ?? THREATS[cat].severity, test: typeof test === 'function' ? test : (l) => test.test(l) });
export const RULES = [
  rule('sql-built', 'T-SQL', CODE, (l) => SQL.test(l) && BUILT.test(l), 'SQL built from text', 'A value is joined into the SQL statement, so it can change the query.', 'Use bound parameters: pass values separately from the SQL text.'),
  rule('py-shell', 'T-CMD', PY, /\bos\.(system|popen)\s{0,5}\((?!\s{0,5}["'][^"']{0,300}["']\s{0,5}\))|\bshell\s{0,5}=\s{0,5}True\b/, 'Command run through a shell', 'A shell reads special characters, so input can add its own commands.', 'Use subprocess.run with a list of arguments and no shell.'),
  rule('js-shell', 'T-CMD', JS, /(?<![.\w])exec(Sync)?\s{0,5}\(\s{0,5}(`[^`]{0,300}\$\{|[^)]{0,300}["'`]\s{0,5}\+)|\bshell\s{0,5}:\s{0,5}true\b/, 'Command built from text', 'A shell reads special characters, so input can add its own commands.', 'Use execFile or spawn with a list of arguments.'),
  rule('eval', 'T-EXEC', CODE, /(?<![.\w])eval\s{0,5}\((?!\s{0,5}["'][^"'+]{0,300}["']\s{0,5}\))|\bnew\s+Function\s{0,5}\(/, 'eval runs text as code', 'Whoever controls the text controls the program.', 'Parse the data instead (JSON.parse, ast.literal_eval).'),
  rule('py-exec', 'T-EXEC', PY, /(?<![.\w])exec\s{0,5}\(/, 'exec runs text as code', 'Whoever controls the text controls the program.', 'Call the function you need directly.'),
  rule('deserialize', 'T-EXEC', PY, (l) => /\b(pickle|marshal|dill)\.loads?\s{0,5}\(|\byaml\.load\s{0,5}\(/.test(l) && !/SafeLoader/.test(l), 'Unsafe deserialization', 'Loading crafted data can run code.', 'Use JSON, or yaml.safe_load.'),
  rule('hardcoded-secret', 'T-SECRET', ANY, (l) => redact(l) !== l, 'Secret written into the source', 'The value is visible to everyone who has the code, and stays in its history.', 'Change the secret, then load it from the environment or a secret store.'),
  rule('weak-hash', 'T-CRYPTO', CODE, /\bhashlib\.(md5|sha1)\s{0,5}\(|\bcreateHash\s{0,5}\(\s{0,5}["'](md5|sha1)["']/i, 'MD5 or SHA-1 in use', 'Both are broken for signatures and far too fast for passwords.', 'Use SHA-256, or bcrypt, scrypt or argon2 for passwords.'),
  rule('weak-random', 'T-CRYPTO', CODE, (l) => /Math\.random\s{0,5}\(|\brandom\.(random|randint|choice|randrange)\s{0,5}\(/.test(l) && /token|secret|passw|session|nonce|otp|api_?key/i.test(l), 'Guessable random value used as a secret', 'These generators can be predicted.', 'Use crypto.randomBytes or the secrets module.'),
  rule('tls-off', 'T-TLS', CODE, /\bverify\s{0,5}=\s{0,5}False\b|\brejectUnauthorized\s{0,5}:\s{0,5}false\b|NODE_TLS_REJECT_UNAUTHORIZED/, 'Certificate checking is off', 'Anyone on the network path can pose as the server.', 'Remove the override and trust the right certificate authority.'),
  rule('inner-html', 'T-XSS', JS, /\.(inner|outer)HTML\s{0,5}\+?=(?!\s{0,5}(""|''|``|["'][^"'+]{0,300}["']\s{0,5};?\s{0,5}$))|dangerouslySetInnerHTML|\bdocument\.write\s{0,5}\(/, 'Raw HTML written to the page', 'If the value holds user input, it runs as script.', 'Use textContent, or sanitise the HTML first.'),
  rule('path-input', 'T-PATH', CODE, new RegExp(String.raw`\b(readFile|readFileSync|createReadStream|sendFile|send_file|open)\s{0,5}\([^)]{0,200}${INPUT}`), 'File path taken from the request', 'A path such as ../../ reaches files outside the folder.', 'Resolve the path and check it stays inside the allowed folder.'),
  rule('ssrf', 'T-REQ', CODE, new RegExp(String.raw`\b(fetch|axios(\.\w{1,10})?|requests\.\w{1,10}|urlopen)\s{0,5}\([^)]{0,200}${INPUT}`), 'Server fetches a URL from the request', 'The server can be made to call internal services.', 'Allow only known hosts.'),
  rule('open-redirect', 'T-REQ', CODE, new RegExp(String.raw`\bredirect\s{0,5}\([^)]{0,100}${INPUT}`), 'Redirect target from the request', 'A link to your site can send users to another one.', 'Redirect only to known paths.', 'medium'),
  rule('cors-any', 'T-CONFIG', CODE, /Access-Control-Allow-Origin["']?\s{0,5}[,:]\s{0,5}["']\*|\b(origin|allow_origins)\s{0,5}[:=]\s{0,5}\[?\s{0,5}["']\*["']/, 'Any website may call this', 'Other sites can read responses from the browser.', 'List the origins you trust.'),
  rule('debug-on', 'T-CONFIG', PY, /\.run\s{0,5}\([^)]{0,200}\bdebug\s{0,5}=\s{0,5}True\b/, 'Debug mode is on', 'The debugger can show internals and run code.', 'Turn debug off outside your own machine.', 'high'),
];

const SECRET_NAME = /((?:api[_-]?key|secret|passwd|password|token|private[_-]?key)\w{0,30}["']?\s{0,5}[:=]\s{0,5}["'])([^"'\s]{8,200})(["'])/gi;
const SECRET_SHAPE = /\b(AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{16,200}|ghp_[A-Za-z0-9]{30,100}|xox[abp]-[A-Za-z0-9-]{10,100})/g;
const PLACEHOLDER = /^(\$\{|<|process\.|os\.)|change.?me|example|xxxx|\*\*\*|your[_-]|placeholder|dummy/i;

// Hides secret values, so findings and reports never repeat them.
export function redact(line) {
  if (line.length > 2000) return line;
  return line
    .replace(SECRET_NAME, (all, head, value, quote) => (PLACEHOLDER.test(value) ? all : `${head}[hidden]${quote}`))
    .replace(SECRET_SHAPE, '[hidden]')
    .replace(/-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----/, '[hidden private key]');
}

export function matchRules(file, lines) {
  const out = [];
  const rules = RULES.filter((r) => r.files.test(file));
  lines.forEach((line, i) => {
    if (line.length > 2000 || /^\s{0,200}(\/\/|#|\*|\/\*)/.test(line)) return;
    for (const r of rules) if (r.test(line)) out.push({ rule: r, line: i + 1, text: line });
  });
  return out;
}
