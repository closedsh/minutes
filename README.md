# minutes

Install (needs Node 20 or later and [Ollama](https://ollama.com/download)):

```
curl -fsSL https://closed.sh/minutes/install.sh | sh
```

The script only checks for Node and npm, then runs `npm install -g` on this repository's source archive. It does not use sudo. [Read it first](install.sh) if you like.

From a clone of this repository:

```
npm install -g .     # once, from this folder
minutes              # in any project: open the app, then type /scan
minutes scan         # scan and write reports only
```

The model is fixed for now: `qwen2.5-coder:7b` (`ollama pull qwen2.5-coder:7b`), run by Ollama, which is started for you. No code leaves your computer unless you set a proxy.

To use a **LiteLLM proxy** instead, set `Proxy URL` (e.g. `http://localhost:4000`), `Proxy key` and `Proxy model name` on SETTINGS, then run **Test connection**. Ollama is then not used.

`/scan` runs **agents** that each take a file and work at the same time (SETTINGS → Scan agents: 4 with a proxy, 1 locally by default). It works in steps (`src/pipeline.js`): code graphs, CodeQL security queries, high level design, assets, threat actors, low level design, threats, code review. CodeQL can be turned off with SETTINGS → CodeQL. Threats are described in the grammar of AWS Threat Composer: *A [source] [prerequisites] can [action], which leads to [impact], resulting in reduced [goal] of [assets].* CodeQL alerts become code review findings at once; an agent then explains each one, and may say it doubts it but cannot hide it. Threats are written from the HLD, LLD and call graph only. An agent per threat then tests it until it has a verdict: it calls the entry points with a marked payload in a [bubblewrap](https://github.com/containers/bubblewrap) sandbox (no network, no home folder, shell, SQL and file calls replaced by recorders), and the threat is **confirmed**, **blocked** or **not proven** by what the code did. This runs your project's code, only inside the sandbox; without `bwrap` nothing is run. Tests cover Python and CommonJS JavaScript. Each step is told what the earlier ones found, and the design is saved as `hld-*.md` on ARTIFACTS. For threats (`src/llm-scan.js`) the model proposes threats chunk by chunk, may only point at lines that exist, and checks each claim a second time. Each agent asks about a file once for threats and once for code review, then moves on (SETTINGS → Rounds per file asks more). THREAT MODEL also lists entry points and exit points. There is no pattern scanner: everything comes from the model, which reads only JavaScript, TypeScript and Python. A local model misses bugs and invents others, so treat its findings as leads, and no findings does not mean safe. Results go to `.harness/` in the project; add it to `.gitignore`.

The sections below also describe the earlier Claude setup, which is not used at the moment.

# threat-review-harness

Threat model and secure code review in the terminal, on three columns: threats, code, finding.

## Run it

Needs Node 20 or later.

    npm install
    npm start                  # sample data, no account needed
    npm link                   # makes the "harness" command available

## Review a repository

    ant auth login   # or set ANTHROPIC_API_KEY, ant CLI: https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart
    harness model ./repo       # writes .harness/threats.json, which you can edit
    harness review ./repo
    harness tui ./repo

It opens on **Chat**. Run `harness` with no command to chat about the current folder.

Tabs: **CHAT**, **THREAT MODEL**, **SECURE CODE REVIEW**, **GRAPHS**, **ARTIFACTS**, **OVERVIEW**, **SETTINGS**, **HELP**. Press Shift+Tab for the next tab (works while typing), or click a tab.

**THREAT MODEL** has four linked sections: threats, actors, assets and remediations. Each threat lists its findings, including file review findings matched by file; unmatched ones appear under "Findings with no threat". `o` (or a CODE link) opens the code on the SECURE CODE REVIEW tab. `[` `]` change section, Enter follows a link on the right and Backspace goes back. `e` edits and `n` adds a threat, actor or asset. On a fix, `s` changes its status and `p` copies the new code. `r` reviews the threat again and `x` exports the remediation plan. A done fix is marked confirmed only when a later review reports nothing for that threat in the file; that is not a test.

**GRAPHS** shows which files import which (JavaScript, TypeScript, Python), built locally without a model. With [Graphify](https://github.com/Graphify-Labs/graphify) installed (`uv tool install graphifyy`), it also builds a knowledge graph of functions and classes and who calls whom: `v` switches between calls and imports, and `/scan` tells the model which other files call each file. In a folder that is part of a git project the graph is built as soon as the app opens; elsewhere, when you open GRAPHS. In a git project, if the CodeQL CLI is installed (on PATH, or in `~/.local/share/codeql/`), a CodeQL database for JavaScript/TypeScript and Python is also built at start in `~/.cache/minutes/codeql/`; no project code is run, and it is rebuilt only when code changes. GitHub's [CodeQL terms](https://github.com/github/codeql-cli-binaries/blob/main/LICENSE.md) restrict its use on code that is not open source unless you have GitHub Advanced Security. Graphify runs in code-only mode on a temporary copy, so no model is called and nothing is added to your project. `d` changes depth, `e` exports the selected file's surroundings as Mermaid, `w` exports everything.

**ARTIFACTS** makes and previews files in `.harness/artifacts/`: `t` threat model report, `c` code review report, `s` SARIF, `h` chat transcript.

**SECURE CODE REVIEW** has findings on the left (worst first), files and the selected code in the middle, and details on the right. Tab moves between findings, files, code and details; PgUp/PgDn scroll the code. Press `r` to review the selected file, then `a`, `f` or `u`. Esc stops a review. File review results are saved in `.harness/code-review.json`.

**Subagents:** chat can hand separate tasks to up to 8 helpers per reply. They run side by side, can only read, and cannot start helpers of their own.

**Session name** shows at the bottom (`--name`, `/rename` or Settings).

**Settings** picks the model or a custom model ID, API URL and key, thinking effort, steps per reply, subagents, colours and mouse. It is saved in `~/.config/threat-review-harness/settings.json`; `--model` overrides it for one run. Press Shift+Tab for the next tab (works while typing), or click a tab.

**Chat** works like a coding agent that can only read: ask about the code, watch which files it opens, `/finding <question>` to discuss the selected finding, `/clear` to start over, Esc to stop a reply. `harness chat ./repo` needs no threat model. The conversation is not saved.

Keys: arrows or j/k move, tab changes column, a accepts, f marks a false positive, u undoes, q quits.
Click a finding to open it; the mouse wheel scrolls. Hold Shift to select text. Set `NO_COLOR=1` to turn colors off.

## Know before you use it

- `model`, `review`, `chat` and the `r` key send source code to the Anthropic API and cost money. Each threat is a separate run.
- An API key saved on Settings is plain text in that file (readable only by you). A custom API URL receives your code and that key.
- The default model is `claude-opus-5-6` (change on Settings or with `--model`). It and Fable need 30-day data retention.
- Refused requests may be retried by the API on a fallback model.
- The model can only list, search and read files in the repository. It cannot run or change anything.
- Common secret files (`.env`, keys, credential files) are excluded by name. Secrets written inside source files are still sent.
- Findings come from reading code. Nothing is tested or reproduced yet.
- `.harness/` holds code excerpts. Add it to the reviewed repository's `.gitignore`.

Not in this version: `verify`.
