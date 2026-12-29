// Hides secret values before code is sent to the model or written into results and reports.
const SECRET_NAME = /((?:api[_-]?key|secret|passwd|password|token|private[_-]?key)\w{0,30}["']?\s{0,5}[:=]\s{0,5}["'])([^"'\s]{8,200})(["'])/gi;
const SECRET_SHAPE = /\b(AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{16,200}|ghp_[A-Za-z0-9]{30,100}|xox[abp]-[A-Za-z0-9-]{10,100})/g;
const PLACEHOLDER = /^(\$\{|<|process\.|os\.)|change.?me|example|xxxx|\*\*\*|your[_-]|placeholder|dummy/i;

export function redact(line) {
  if (line.length > 2000) return line.slice(0, 200);
  return line
    .replace(SECRET_NAME, (all, head, value, quote) => (PLACEHOLDER.test(value) ? all : `${head}[hidden]${quote}`))
    .replace(SECRET_SHAPE, '[hidden]')
    .replace(/-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----/, '[hidden private key]');
}
