#!/bin/sh
# Installs the "minutes" command: threat model and secure code review, run by a local model.
#
#   curl -fsSL https://closed.sh/minutes/install.sh | sh
#
# What it does: checks for Node 20 or later and npm, then runs
# "npm install -g" on the source archive from github.com/closedsh/minutes.
# It does not use sudo, edit your shell profile, or install Ollama.
#
# Optional environment:
#   MINUTES_REF   branch, tag or commit to install (default: main)
#   MINUTES_SRC   install from this tarball URL or path instead (for testing)

set -eu

REPO="closedsh/minutes"
REF="${MINUTES_REF:-main}"
SRC="${MINUTES_SRC:-https://codeload.github.com/$REPO/tar.gz/$REF}"
MODEL="qwen2.5-coder:7b"

say() { printf '%s\n' "$*"; }
fail() { printf 'minutes install: %s\n' "$*" >&2; exit 1; }

command -v node >/dev/null 2>&1 || fail "Node.js 20 or later is required. Install it from https://nodejs.org and run this again."
command -v npm >/dev/null 2>&1 || fail "npm is required (it ships with Node.js)."

major="$(node -p 'process.versions.node.split(".")[0]')"
[ "$major" -ge 20 ] 2>/dev/null || fail "Node.js 20 or later is required; found $(node -v)."

say "Installing minutes ($REF) with npm..."
if ! npm install -g "$SRC"; then
  say ""
  say "npm could not write to its global folder. To install without sudo, point npm at a folder you own, then run this again:"
  say "  npm config set prefix \"\$HOME/.local\""
  say "  export PATH=\"\$HOME/.local/bin:\$PATH\""
  exit 1
fi

say ""
bin="$(npm prefix -g)/bin"
if [ -x "$bin/minutes" ]; then
  say "Installed: $bin/minutes"
  case ":$PATH:" in *":$bin:"*) ;; *) say "That folder is not on your PATH yet. Add it:  export PATH=\"$bin:\$PATH\"" ;; esac
else
  say "Installed. If \"minutes\" is not found, add npm's global bin folder to your PATH."
fi

if command -v ollama >/dev/null 2>&1; then
  say "Ollama found. Fetch the model once:  ollama pull $MODEL"
else
  say "Ollama is not installed. minutes needs it to run the model on your machine: https://ollama.com/download"
  say "Then:  ollama pull $MODEL"
fi

say ""
say "Use it:"
say "  cd your-project"
say "  minutes            # open the app, then type /scan"
say "  minutes scan       # scan and write reports only"
say "Nothing leaves your computer unless you set a proxy URL on SETTINGS. Reports go to .harness/ in the project; add it to .gitignore."
