// `minutes claude` — open Claude Code already wired to the minutes channel, so
// the user never installs a plugin or passes a flag. It:
//   1. writes an MCP config that points Claude Code at the bundled channel server,
//   2. spawns `claude` with that config and the research-preview channel flag,
//   3. pushes the last scan's findings into the session as soon as it is up.
//
// The channel is a local bridge only; nothing here touches the network beyond
// 127.0.0.1. See plugins/claude-code-channel/ for the channel server itself.

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { configDir } from './settings.js';
import { counted } from '../shared/words.js';

const CHANNEL_SERVER = fileURLToPath(new URL('../../plugins/claude-code-channel/minutes-channel.mjs', import.meta.url));

function writeMcpConfig({ port, token }) {
  const dir = configDir();
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const file = path.join(dir, 'claude-channel.mcp.json');
  const config = {
    mcpServers: {
      minutes: {
        command: process.execPath, // this same node
        args: [CHANNEL_SERVER],
        env: { MINUTES_CHANNEL_PORT: String(port), MINUTES_CHANNEL_TOKEN: token },
      },
    },
  };
  fs.writeFileSync(file, JSON.stringify(config, null, 2) + '\n', { mode: 0o600 });
  return file;
}

// Wait for the channel's HTTP port, then push the last scan once. Best effort:
// a failure here never interrupts the Claude Code session.
async function pushWhenReady({ dir, port, token }, log) {
  const { notify } = await import('./notify.js');
  await new Promise((r) => setTimeout(r, 2500)); // let the session register the channel
  for (let attempt = 0; attempt < 30; attempt++) {
    try {
      const res = await notify({ dir, url: `http://127.0.0.1:${port}`, token });
      if (res.sent > 0) log(`Pushed ${counted(res.sent, 'finding')} from the last scan into Claude Code.`);
      return; // sent, or nothing to send
    } catch {
      await new Promise((r) => setTimeout(r, 1000)); // channel not up yet; retry
    }
  }
}

export async function startClaude({ dir = '.', push = false } = {}) {
  if (!fs.existsSync(CHANNEL_SERVER)) {
    throw new Error(`channel server not found at ${CHANNEL_SERVER}. Reinstall minutes.`);
  }
  const port = Number(process.env.MINUTES_CHANNEL_PORT || 8790);
  const token = process.env.MINUTES_CHANNEL_TOKEN || crypto.randomBytes(12).toString('hex');
  const config = writeMcpConfig({ port, token });
  const log = (s) => process.stderr.write(`minutes: ${s}\n`);

  log('Opening Claude Code with the minutes channel. Use the \u26a1 Fix in Claude button (or c) in the app to send an issue to this session.');

  const child = spawn('claude', [
    '--mcp-config', config,
    '--strict-mcp-config', // use only this config's server, so nothing else is pulled in
    '--dangerously-load-development-channels', 'server:minutes',
  ], {
    cwd: path.resolve(dir),
    stdio: 'inherit',
    env: { ...process.env, MINUTES_CHANNEL_PORT: String(port), MINUTES_CHANNEL_TOKEN: token },
  });

  if (push) pushWhenReady({ dir, port, token }, log).catch(() => {});

  return new Promise((resolve, reject) => {
    child.on('error', (err) => {
      if (err.code === 'ENOENT') {
        reject(new Error('Claude Code is not installed, or `claude` is not on your PATH. Install it from https://claude.com/claude-code, then run `minutes claude` again.'));
      } else reject(err);
    });
    child.on('exit', (code) => resolve(code ?? 0));
  });
}
