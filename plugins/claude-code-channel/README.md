# minutes → Claude Code channel

A Claude Code [channel](https://code.claude.com/docs/en/channels-reference.md) that
pushes minutes' security findings into a **running Claude Code session**, so Claude
Code can read them and fix the code. It is two-way: Claude Code can call a `reply`
tool to send a short status note back to whoever ran minutes.

It is a single, **zero-dependency** Node file (`minutes-channel.mjs`) — newline
JSON-RPC over stdio, nothing to `npm install`.

## The easy way: `minutes claude`

You don't need to wire anything up by hand. From a project you've scanned:

```sh
minutes            # open the app, /scan, then triage
minutes claude     # opens Claude Code with this channel already enabled
```

`minutes claude` writes a private MCP config and starts `claude` with the channel
turned on — no flags, no install. It does **not** push anything on its own.
(Requires [Claude Code](https://claude.com/claude-code) on your `PATH`.)

## Sending an issue to Claude Code

With that session open, send issues on demand from the minutes app:

- On **THREAT MODEL**, **SECURE CODE REVIEW** or **TICKETS**, select an item and
  press **`c`** or click the **⚡ Fix in Claude** button. Just that one issue goes
  to the session, and Claude Code fixes it and replies.

To send the whole last scan at once instead:

```sh
minutes notify      # send every finding from the last scan to the open session
```

## Security

The channel only ever talks to `127.0.0.1`. Every inbound request must look
plainly local (Host `localhost`/`127.0.0.1`, no `Origin` header) **and** carry a
shared token (`minutes claude` generates a random one per launch), so a web page
open in a browser on the same machine cannot inject text into your session. See
[Gate inbound messages](https://code.claude.com/docs/en/channels-reference.md#gate-inbound-messages).

## Manual / development use

To run it yourself without `minutes claude` (for hacking on the channel):

```sh
# 1. point Claude Code at the server (project-level .mcp.json)
{
  "mcpServers": {
    "minutes": { "command": "node", "args": ["/abs/path/to/minutes-channel.mjs"] }
  }
}

# 2. start a session with the research-preview channel flag
claude --dangerously-load-development-channels server:minutes

# 3. push a finding from another terminal
curl -H "x-minutes-token: minutes" -d '{"content":"test finding","meta":{"severity":"high"}}' 127.0.0.1:8790

# watch replies Claude Code sends back
curl -N 127.0.0.1:8790/events
```

Environment variables: `MINUTES_CHANNEL_PORT` (default `8790`),
`MINUTES_CHANNEL_TOKEN` (default `minutes`), `MINUTES_CHANNEL_LOG` (append
Claude Code's reply notes to this file).

## Packaging as an installable plugin

`.claude-plugin/plugin.json` makes this directory an installable Claude Code
plugin. During the research preview a custom channel still needs the development
flag (it isn't on the approved allowlist) unless your org adds it to
[`allowedChannelPlugins`](https://code.claude.com/docs/en/channels#restrict-which-channel-plugins-can-run).
`minutes claude` uses the development flag for you.
