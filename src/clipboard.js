// Puts text on the clipboard. The terminal is asked (OSC 52), and where the system has a clipboard
// program that is used too, because many terminals ignore the request.
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const TOOLS = [['clip.exe', []], ['wl-copy', []], ['xclip', ['-selection', 'clipboard']], ['xsel', ['-ib']], ['pbcopy', []]];

export function findClipboard(env = process.env) {
  // Relative entries are skipped, so a program in the project under review is never run.
  const dirs = (env.PATH ?? '').split(path.delimiter).filter(path.isAbsolute);
  for (const [name, args] of TOOLS) {
    const bin = dirs.map((d) => path.join(d, name)).find((p) => { try { fs.accessSync(p, fs.constants.X_OK); return true; } catch { return false; } });
    if (bin) return { name, bin, args };
  }
  return null;
}

// Windows' clip.exe reads UTF-16, and would garble anything but plain ASCII given as UTF-8.
export const encodeFor = (name, text) => (name === 'clip.exe' ? Buffer.from(`\ufeff${text}`, 'utf16le') : Buffer.from(text));

export function copyText(text, write, tool = findClipboard()) {
  // Base64 keeps the text from being read as terminal commands.
  write(`\x1b]52;c;${Buffer.from(text).toString('base64')}\x07`);
  if (!tool) return;
  const child = spawn(tool.bin, tool.args, { stdio: ['pipe', 'ignore', 'ignore'] });
  child.on('error', () => {});
  child.stdin.on('error', () => {});
  child.stdin.end(encodeFor(tool.name, text));
}
