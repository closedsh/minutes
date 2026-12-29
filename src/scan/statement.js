// Threat descriptions in the grammar AWS uses in Threat Composer:
// "A [source] [prerequisites] can [action], which leads to [impact], resulting in reduced [goals] of [assets]."
// The sentence is put together here, so it has that form whatever the model writes in the parts.
export const GOALS = ['confidentiality', 'integrity', 'availability'];

// What the model is told about each part.
export const PARTS = 'give the parts of a threat statement in plain words, not code. "prerequisites": what the attacker needs first, starting with "with", such as "with network access to the API". "action": what they do, starting with a plain verb, such as "send a crafted name parameter". "impact": what that leads to, as a noun phrase, such as "disclosure of every user record". "goal": what is reduced.';

const GOAL_OF = {
  Spoofing: 'confidentiality', Tampering: 'integrity', Repudiation: 'integrity',
  'Information disclosure': 'confidentiality', 'Denial of service': 'availability', 'Elevation of privilege': 'confidentiality and integrity',
};

// One part of the sentence: no line breaks, final full stop or leading capital (acronyms keep theirs).
const part = (value, lead) => {
  let s = String(value ?? '').replace(/\s+/g, ' ').trim().replace(/[.;,]+$/, '');
  if (lead) s = s.replace(lead, '');
  return /^[A-Z][a-z]/.test(s) ? s[0].toLowerCase() + s.slice(1) : s;
};

// Names arrive in Title Case. Acronyms such as SQL keep their capitals.
const name = (value, lead) => part(value, lead).replace(/\b[A-Z][a-z]+\b/g, (word) => word.toLowerCase());

export function statement({ source, prerequisites, action, impact, goal, stride, asset }) {
  const who = name(source, /^(an?|the)\s+/i) || 'threat actor';
  let needs = part(prerequisites);
  if (needs && !/^(with|that|having|who (can|has|is|knows|controls))\b/i.test(needs)) needs = `with ${needs}`;
  const goals = GOALS.includes(goal) ? goal : GOAL_OF[stride] ?? 'integrity';
  return `${/^[aeio]/i.test(who) ? 'An' : 'A'} ${who} ${needs || 'with access to the application'} can ${part(action, /^((the\s+)?attacker\s+)?((can|could|may)\s+)?/i) || 'abuse this code'}, `
    + `which leads to ${part(impact, /^((which\s+)?(leads?|leading)\s+to\s+)?((can|could|may)\s+)?/i) || 'harm to the application'}, resulting in reduced ${goals} of ${name(asset, /^(the)\s+/i) || 'application data'}.`;
}
