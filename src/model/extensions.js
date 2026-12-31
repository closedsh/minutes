// The "mcp" and "skills" commands, the same from the shell and from chat.
import { addServer, removeServer, readServers, describeServer } from './mcp.js';
import { addSkill, removeSkill, listSkills, skillsDir } from './skills.js';

// Words of a typed command; quotes keep spaces together.
export const words = (text) => [...String(text).matchAll(/"([^"]*)"|'([^']*)'|(\S+)/g)].map((m) => m[1] ?? m[2] ?? m[3]);

export const MCP_HELP = `mcp                                   list your servers
mcp add <name> -- <command> [args]    a server that runs on this computer
mcp add <name> <https address>        a server over the network
    --env KEY=value, --header "Name: value"   before the command or address, as often as needed
mcp remove <name>`;

function mcpAdd([name, ...rest]) {
  const env = {};
  const headers = {};
  while (rest[0] === '--env' || rest[0] === '--header' || (rest[1] === '--env' || rest[1] === '--header')) {
    // Options may stand before the command or after an address.
    const at = rest[0].startsWith('--') && rest[0] !== '--' ? 0 : 1;
    const [option, value = ''] = rest.splice(at, 2);
    const [, key, said] = value.match(option === '--env' ? /^([A-Za-z_]\w*)=([\s\S]*)$/ : /^([\w-]+):\s*([\s\S]*)$/) ?? [];
    if (!key) throw new Error(option === '--env' ? 'Write --env KEY=value.' : 'Write --header "Name: value".');
    (option === '--env' ? env : headers)[key] = said;
  }
  if (rest[0] === '--') rest.shift();
  const [first, ...args] = rest;
  if (!name || !first) throw new Error(MCP_HELP);
  addServer(name, /^https?:\/\//.test(first) ? { url: first, ...(Object.keys(headers).length && { headers }) } : { command: first, args, ...(Object.keys(env).length && { env }) });
  return `Added the MCP server ${name}. Chat asks you before it runs one of its tools.`;
}

export function mcpCommand([action = 'list', ...rest]) {
  if (action === 'add') return mcpAdd(rest);
  if (action === 'remove') { removeServer(rest[0]); return `Removed ${rest[0]}.`; }
  if (action !== 'list') throw new Error(MCP_HELP);
  const list = Object.entries(readServers());
  return list.length ? list.map(([name, server]) => `${name}  ${describeServer(server)}`).join('\n') : `No MCP servers yet.\n${MCP_HELP}`;
}

export function skillsCommand([action = 'list', ...rest]) {
  if (action === 'add') return `Added the skill ${addSkill(rest.join(' '))}.`;
  if (action === 'remove') { removeSkill(rest[0]); return `Removed ${rest[0]}.`; }
  if (action !== 'list') throw new Error('skills | skills add <folder> | skills remove <name>');
  const list = listSkills();
  return list.length ? list.map((s) => `${s.name}  ${s.description}`).join('\n') : `No skills yet. Add one with: skills add <folder with a SKILL.md>. They are kept in ${skillsDir()}.`;
}
