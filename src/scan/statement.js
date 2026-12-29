// Threats are written in the grammar AWS gives for threat statements, and in no other:
// "[threat source] [prerequisites] can [threat action], which leads to [threat impact], resulting in reduced
// [impacted goal] of [impacted asset]." With no known goal it ends ", negatively impacting [impacted assets]."
// The sentence is put together here; the model only gives the parts, and parts that break it are refused.
export const GOALS = ['confidentiality', 'integrity', 'availability'];

// What the model is told about each part.
export const PARTS = `give the parts of this exact sentence: "A [threat source] [prerequisites] can [threat action], which leads to [threat impact], resulting in reduced [impacted goal] of [impacted asset]." Plain words, no code, no examples in brackets, each part under 140 characters and not repeating the words around it.
"prerequisites": the conditions for the action to be viable, starting with "with" or "who", such as "with access to another user's token" or "who has administrator access".
"action": what the source does, starting with a plain verb, such as "spoof another user", "tamper with data stored in the database" or "make thousands of concurrent requests".
"impact": the direct result, such as "viewing the user's bank account information" or "the application being unable to handle other requests".
"goal": the security objective that is reduced.`;

const GOAL_OF = {
  Spoofing: 'confidentiality', Tampering: 'integrity', Repudiation: 'integrity',
  'Information disclosure': 'confidentiality', 'Denial of service': 'availability', 'Elevation of privilege': 'confidentiality and integrity',
};

// One part of the sentence: no line breaks, final full stop or leading capital (acronyms keep theirs).
const part = (value, lead) => {
  let s = String(value ?? '').replace(/\s*\((e\.g\.|i\.e\.|such as|for example)[^)]*\)/gi, '').replace(/`/g, '').replace(/\s+/g, ' ').trim().replace(/[.;,]+$/, '');
  if (lead) s = s.replace(lead, '');
  return /^[A-Z][a-z]/.test(s) ? s[0].toLowerCase() + s.slice(1) : s;
};

// Names arrive in Title Case. Acronyms such as SQL keep their capitals.
const name = (value, lead) => part(value, lead).replace(/\b[A-Z][a-z]+\b/g, (word) => word.toLowerCase());

export function statement({ source, prerequisites, action, impact, goal, stride, asset }) {
  const who = name(source, /^(an?|the)\s+/i) || 'threat actor';
  let needs = part(prerequisites);
  if (needs && !/^(with|that|having|who (can|has|is|knows|controls))\b/i.test(needs)) needs = `with ${needs}`;
  const goals = GOALS.includes(goal) ? goal : GOAL_OF[stride];
  const what = name(asset, /^(the)\s+/i) || 'application data';
  return `${/^[aeio]/i.test(who) ? 'An' : 'A'} ${who} ${needs || 'with access to the application'} can ${part(action, /^((the\s+)?attacker\s+)?((can|could|may)\s+)?/i) || 'abuse this code'}, `
    + `which leads to ${part(impact, /^((which\s+)?(leads?|leading)\s+to\s+)?((can|could|may)\s+)?/i) || 'harm to the application'}, ${goals ? `resulting in reduced ${goals} of` : 'negatively impacting'} ${what}.`;
}

const LIMIT = 140;
// Why the parts do not fit the sentence; empty when they do.
export function problems({ prerequisites, action, impact }) {
  const out = [];
  const parts = { prerequisites: part(prerequisites), action: part(action, /^((the\s+)?attacker\s+)?((can|could|may)\s+)?/i), impact: part(impact, /^((which\s+)?(leads?|leading)\s+to\s+)?/i) };
  for (const [key, value] of Object.entries(parts)) {
    if (!value) out.push(`"${key}" is empty`);
    else if (value.length > LIMIT) out.push(`"${key}" is longer than ${LIMIT} characters`);
    else if (/\b(which leads? to|resulting in|negatively impacting)\b/i.test(value) || /[.!?]\s/.test(value)) out.push(`"${key}" holds more than its own part`);
  }
  // "provides" and "sending" do not follow "can".
  const verb = parts.action.split(' ')[0].toLowerCase();
  if (/[^s]s$|[a-z]{3}ing$/.test(verb) && !['bring', 'ping', 'string', 'alias', 'focus'].includes(verb)) out.push('"action" must start with a plain verb, such as "send"');
  return out;
}
