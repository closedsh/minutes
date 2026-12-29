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

`/scan` runs **agents** that work at the same time (SETTINGS → Scan agents: 4 with a proxy, 1 locally by default). It works in steps (`src/scan/pipeline.js`): code graphs, CodeQL security queries, high level design, assets, threat actors, low level design, code review, threats. Before asking anything it loads the project's README, dependency and deployment files and your earlier decisions. **Secure code review** has two parts. CodeQL's: each alert becomes a finding and a threat, shown with the calls that lead to it from the knowledge graph, and an agent explains it. The model may say it doubts an alert but cannot hide it. Then the model reads the code itself, with the related code from other files, and checks each of its own claims a second time. **Threats** are the CodeQL ones plus those written from the knowledge graph and design, for what no query covers. Threats are described in the grammar of AWS Threat Composer: *A [source] [prerequisites] can [action], which leads to [impact], resulting in reduced [goal] of [assets].* CodeQL can be turned off with SETTINGS → CodeQL. CodeQL and the graphs cover JavaScript, TypeScript and Python; the model's review also reads other common languages, up to 30 files a scan. Treat findings as leads; no findings does not mean safe. The model's answers, your decisions and the last scan are remembered per project in `~/.config/threat-review-harness/memory/`, so the next scan only asks what changed; `/forget` drops the answers and keeps your decisions. Results go to `.harness/` in the project; add it to `.gitignore`.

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

Tabs: **CHAT**, **THREAT MODEL**, **SECURE CODE REVIEW**, **GRAPHS**, **ARTIFACTS**, **OVERVIEW**, **SETTINGS**, **HELP**. Press Shift+Tab for the next tab (works while typing), or click a tab. Drag with the mouse to select text: it is copied when you let go, and stays inside the column you started in. Turn SETTINGS → Mouse off to use your terminal's own selection instead.

**THREAT MODEL** has four linked sections: threats, actors, assets and remediations. Each threat lists its findings, including file review findings matched by file; unmatched ones appear under "Findings with no threat". `o` (or a CODE link) opens the code on the SECURE CODE REVIEW tab. `[` `]` change section, Enter follows a link on the right and Backspace goes back. `e` edits and `n` adds a threat, actor or asset. On a fix, `s` changes its status and `p` copies the new code. `r` reviews the threat again and `x` exports the remediation plan. A done fix is marked confirmed only when a later review reports nothing for that threat in the file; that is not a test.

**GRAPHS** shows which files import which (JavaScript, TypeScript, Python), built locally without a model. With [Graphify](https://github.com/Graphify-Labs/graphify) installed (`uv tool install graphifyy`), it also builds a knowledge graph of functions and classes and who calls whom: `v` switches between calls and imports, and `/scan` tells the model which other files call each file. In a folder that is part of a git project the graph is built as soon as the app opens; elsewhere, when you open GRAPHS. In a git project, if the CodeQL CLI is installed (on PATH, or in `~/.local/share/codeql/`), a CodeQL database for JavaScript/TypeScript and Python is also built at start in `~/.cache/minutes/codeql/`; no project code is run, and it is rebuilt only when code changes. GitHub's [CodeQL terms](https://github.com/github/codeql-cli-binaries/blob/main/LICENSE.md) restrict its use on code that is not open source unless you have GitHub Advanced Security. Graphify runs in code-only mode on a temporary copy, so no model is called and nothing is added to your project. `d` changes depth, `e` exports the selected file's surroundings as Mermaid, `w` exports everything.

**ARTIFACTS** makes and previews files in `.harness/artifacts/`: `t` threat model report, `c` code review report, `s` SARIF, `h` chat transcript.

**SECURE CODE REVIEW** has findings on the left (worst first), files and the selected code in the middle, and details on the right. Tab moves between findings, files, code and details; PgUp/PgDn scroll the code. Press `r` to review the selected file, then `a`, `f` or `u`. Esc stops a review. File review results are saved in `.harness/code-review.json`.

**Subagents:** chat can hand separate tasks to up to 8 helpers per reply. They run side by side, can only read, and cannot start helpers of their own.

**Session name** shows at the bottom (`--name`, `/rename` or Settings).

**Settings** picks the model or a custom model ID, API URL and key, thinking effort, steps per reply, subagents, colours and mouse. It is saved in `~/.config/threat-review-harness/settings.json`; `--model` overrides it for one run. Press Shift+Tab for the next tab (works while typing), or click a tab. Drag with the mouse to select text: it is copied when you let go, and stays inside the column you started in. Turn SETTINGS → Mouse off to use your terminal's own selection instead.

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
