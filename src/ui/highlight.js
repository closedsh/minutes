// Small generic highlighter: comments, strings, keywords and numbers.
const KEYWORDS = 'and|async|await|break|case|catch|class|const|continue|def|del|elif|else|except|export|extends|false|False|finally|for|from|func|function|if|import|in|is|let|new|nil|None|not|null|or|package|pass|public|private|raise|return|self|static|struct|switch|this|throw|true|True|try|type|var|while|with|yield';
const HASH = /\.(py|rb|sh|ya?ml|toml|tf)$/i;

export function highlight(line, file, hot = false) {
  const comment = HASH.test(file) ? '#.*' : '\\/\\/.*';
  const re = new RegExp(`(${comment})|("(?:\\\\.|[^"\\\\])*"?|'(?:\\\\.|[^'\\\\])*'?|\`(?:\\\\.|[^\`\\\\])*\`?)|\\b(${KEYWORDS})\\b|\\b(\\d+)\\b`, 'g');
  const prefix = hot ? 'hot' : '';
  const out = [];
  let at = 0;
  for (const m of line.matchAll(re)) {
    if (m.index > at) out.push([line.slice(at, m.index), prefix]);
    out.push([m[0], prefix + (m[1] ? 'com' : m[2] ? 'str' : m[3] ? 'kw' : 'num')]);
    at = m.index + m[0].length;
  }
  if (at < line.length) out.push([line.slice(at), prefix]);
  return out;
}
