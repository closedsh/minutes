# minutes

minutes is a harness for threat models and secure code review.
It reads your project, asks a language model, and shows the results on one screen.

![Threat model screen](assets/04-threats.png)

*All images show made-up sample data.*

## Install

You need:

- Node.js 20 or later.
- [Ollama](https://ollama.com/download), if you use the local model.

### 1. Install Node.js

Check whether you already have it: `node --version` should print `v20` or later.

If not, install it. The simplest way across platforms is [nvm](https://github.com/nvm-sh/nvm):

```sh
curl -o- https://raw.githubusercontent.com/nvm-sh/nvm/v0.40.1/install.sh | bash
nvm install 20
```

Or use your system's package manager:

```sh
# macOS (Homebrew)
brew install node

# Debian / Ubuntu
curl -fsSL https://deb.nodesource.com/setup_20.x | sudo -E bash - && sudo apt-get install -y nodejs

# Fedora
sudo dnf install nodejs

# Windows
winget install OpenJS.NodeJS.LTS
```

Or download an installer from [nodejs.org](https://nodejs.org/en/download).

### 2. Install the harness

```sh
npm install -g @closedsh/minutes-harness
ollama pull qwen2.5-coder:7b
```

This puts a `minutes` command on your `PATH`. Check it with `minutes --version`.

Or use the install script, which does the same with `npm` and does not use `sudo`:

```sh
curl -fsSL https://closed.sh/minutes/install.sh | sh
```

[Read the script](install.sh) before you run it.

## Use the hosted model

Instead of the local model, you can use a hosted DeepSeek model from closed. Your code and questions are then sent to it.

```sh
minutes login
```

This opens your browser on app.closed.sh. Sign in with Google and press Approve. minutes then makes a new API key and saves the address, the model and the key in SETTINGS. Nothing to copy or paste. New accounts start with no credit; an admin adds some.

How it works: minutes listens on a random port on your own computer (127.0.0.1 only) and sends the browser a one-time code to that port. It trades the code for the key using a secret that never left this computer, so the key is never in a web address. The key is stored in your home folder, readable only by you. If SETTINGS already use a proxy, `minutes login` asks before it replaces it (`--yes` skips the question). Set `MINUTES_ACCOUNT_URL` to use a different account address (https, or http on this computer).

## Update

```sh
minutes update
```

This installs the latest version. In a git checkout it runs `git pull` instead, and stops if you have changes that are not committed.
`minutes --version` shows your version. You can also update with npm directly:

```sh
npm install -g @closedsh/minutes-harness@latest
```

## Start

1. Go to your project folder.
2. Type `minutes`.
3. Type `/scan`.

![Scan progress](assets/03-scan-progress.png)

| Command | Result |
|---|---|
| `minutes` | Opens the harness on the current folder. |
| `minutes <folder>` | Opens the harness on that folder. |
| `minutes scan <folder>` | Scans and writes reports. The harness does not open. |
| `minutes demo` | Opens the harness with sample data. It needs no API key. |

## What a scan does

1. Loads the README, the dependency files and your earlier decisions.
2. Builds the code graphs.
3. Runs CodeQL, if it is installed.
4. Writes the design, the assets and the threat actors.
5. Draws a data flow diagram.
6. Reviews the code.
7. Validates each finding.
8. Writes the threats.

Several agents work at the same time. To change the number, set **Scan agents** in SETTINGS.

## Find your way

**Search everything.** Press `Ctrl+K` on any tab and type a few letters. It finds tabs, actions, findings, threats, tickets, files and settings. `Enter` takes you there.

![Search](assets/23-search.png)

**Filter a list.** Press `/` on any tab but CHAT, and type. Each word must be in the title, place or kind of an item. `Enter` keeps the filter and `Esc` shows everything again. These words ask what an item is:

| Word | Shows |
|---|---|
| `is:open` | What waits for your decision. |
| `is:real` `is:false` | What you decided. |
| `is:fixed` `is:risk` | What is fixed, or has its risk kept. |
| `is:critical` `is:high` `is:medium` `is:low` | One severity. |
| `is:confirmed` `is:unproven` | What the AI thinks. |
| `is:todo` `is:doing` `is:done` | Tickets by status. |
| `is:spoofing` … | Threats of one kind. Any name of STRIDE works. |

**See what waits.** The number beside a tab is how much waits for you there. The counts at the top right are the findings that you have not judged yet. Click one to see them.

**Use the mouse.** Tabs, rows, buttons, counts and the keys at the bottom of the screen can all be clicked. The wheel moves what is under the pointer.

**Ask for help.** Press `?` on any tab but CHAT. The keys of the tab you came from are at the top.

## Tickets

**TICKETS** lists every issue that you marked as real. Press `a` on it in **SECURE CODE REVIEW**, or on a threat in **THREAT MODEL**. Each ticket has the tag **THREAT MODEL**, **CODE REVIEW** or both.

While you have no tickets, the tab lists the issues that wait for your decision, worst first. Press `a` to make the first ticket, `Enter` to see the details, or `r` to scan. Later, `w` shows the issues that still wait.

![No tickets yet](assets/24-first-ticket.png)

![Tickets](assets/21-tickets.png)

| Key | Action |
| --- | --- |
| `e` | Edit the ticket: title, severity, status, owner, description, fix, done when and notes. `Ctrl+S` saves and `Esc` cancels. A rescan keeps your edits. |
| `s` | Change the status: to do, in progress, done, risk kept. |
| `u` | Remove the mark. The issue leaves the list. |
| `f` | It was a false alarm. |
| `o` | Open the code. |
| `w` | Show the issues that wait for your decision, or go back to the tickets. |

## Threat model

minutes applies STRIDE to each process in the data flow diagram.
Each threat is one sentence in the AWS threat grammar:

> A [threat source] [prerequisites] can [threat action], which leads to [threat impact], resulting in reduced [impacted goal] of [impacted asset].

The tab also shows entry points, exit points, actors, assets and remediations.

**COMPONENTS** is the inventory of the system, as a cloud architect writes it: services, databases, queues, secrets, outside services and more. The AI reads the source, configuration and infrastructure files to make it. Press `v`, or click, to show all, stateless or stateful components. The AI can miss components or get them wrong.

![Components](assets/19-components.png)

**DFD** draws the data flow diagram. Click a box to see only the flows of that box.

If the diagram does not fit, use these keys. You can also click the buttons above the diagram.

| Key | Action |
| --- | --- |
| `-` | Zoom out. Each box becomes one line. |
| `+` | Zoom in. The boxes show longer names. |
| `h` `l` | Move left or right when the diagram is wider than the screen. |
| `z` | Show the diagram on the full screen. Press `z` or Esc to close it. |

If the diagram does not show, make the column wider.

![Data flow diagram](assets/18-threat-dfd.png)

![Entry points](assets/05-entry-points.png)

## Secure code review

The model reviews the code without the results of other tools.
CodeQL runs its own queries. minutes then validates all findings:

- **Confirmed:** the model agrees that the problem is real.
- **Unproven:** the model cannot prove the problem.
- **Rejected:** minutes removes a rejected finding of the model. It keeps each CodeQL alert.

![Secure code review](assets/10-secure-code-review.png)

Press `a` if a finding is real: it becomes a ticket. Press `f` if it is a false alarm. Press `u` to undo.

Click a finding, or press `Enter` on it, to see it on the whole screen. It has the tabs **CODE**, **DETAILS**, **DATA FLOW**, **FIX** and **VALIDATION**. Press `[` `]` to change the tab, `n` `p` for the next or previous finding, and `Esc` to go back.

## Fix an issue in Claude Code

minutes can hand an issue straight to a running [Claude Code](https://claude.com/claude-code) session to fix.

```sh
minutes claude      # opens Claude Code in this folder, wired to minutes
```

`minutes claude` starts Claude Code with the minutes channel already enabled — no flags to pass and nothing to install. It does not send anything on its own.

Then, in the minutes app, select a threat, finding or ticket on **THREAT MODEL**, **SECURE CODE REVIEW** or **TICKETS** and press `c`, or click the **⚡ Fix in Claude** button in the top bar. Just that one issue — its file, line, severity, why and suggested fix — goes to the Claude Code session, which investigates, fixes the code, and sends a short note back. Send as many as you like, one at a time.

To hand over the whole last scan at once instead:

```sh
minutes notify      # send every finding from the last scan to the open session
```

This is a local bridge: minutes talks to Claude Code only over `127.0.0.1`, gated by a token and local-only checks so nothing else on the machine can inject into your session. It is built as a Claude Code [channel](https://code.claude.com/docs/en/channels-reference.md); the code is in [`plugins/claude-code-channel`](plugins/claude-code-channel). Claude Code channels are a research preview.

## Hunt one kind of bug

In Chat, type `/code @` and pick a class, then name a folder if you want to narrow it:

```
/code @ssrf
/code @idor @authz src/api
```

`minutes` finds the lines that can be that kind of bug and asks the model to judge each one. It then validates what the model calls vulnerable. The answer gives the number of places that are vulnerable, safe or unsure. The findings go to Secure Code Review.

The places come from a pattern search. Code that is written another way can be missed. The HELP tab lists all the classes.

## Agent swarm

Type `/swarm`, with a folder if you want to narrow it. A swarm also runs after each scan.

The agents take jobs from one board, and what they find adds jobs to it:

| Agent | What it does |
|---|---|
| Hunters | Judge the places for one kind of bug each. Only the kinds that your code can have are started. |
| Tracer | Reads across files to settle what a hunter was unsure of. |
| Merge | Joins a finding with the one in the function that its line calls. This is a rule in code, not a model. |
| Skeptic | Tries to disprove each new finding. |
| Chainer | Builds the attack scenarios on PENTEST. |

The coordinator is ordinary code. There is no token limit, so a swarm runs until every job is done and can use a lot on a large project. Turn it off in SETTINGS if you want to stay on a budget. All agents only read your code.

`/code` uses the same agents for the classes that you name.

## PENTEST

Press `9` for the PENTEST tab, then `r`. Before the first scan, `r` starts that. `minutes` takes up to six of the worst findings, from different files first, and asks the model how each could be used in an attack. It shows the model the code around the finding. Each scenario has a diagram, the finding that each step cites, the fixes that break the chain and a test plan. The model chooses the citations, so read a finding before you rely on the step.

| Key | What it does |
|---|---|
| `t` | Ticks a step of the test plan. You can also click the step. |
| `v` | Records reproduced, not reproduced or to test. |
| `f` | Ranks the findings by how many chains rest on them. |
| `x` | Saves a pentest report to ARTIFACTS. |

![Pentest](assets/22-pentest.png)

Your results are kept when you build the scenarios again. You do the testing, on your own test copy. `minutes` runs nothing and sends nothing to any system.

## Known CVEs in dependencies

In Chat, type `/cve`. `minutes` reads the project's lock files, pins every version, and asks [OSV](https://osv.dev) which of them have published advisories. It reports each vulnerable package with the CVE id, how bad it is, and the version that fixes it.

```
/cve                     check every pinned dependency
/cve CVE-2021-23337      look a CVE up
/cve lodash              list advisories for a package
```

Lock files read: `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`, `requirements.txt` (only `==` pins), `Pipfile.lock`, `poetry.lock`, `go.sum`, `Cargo.lock`, `Gemfile.lock`, `composer.lock`. A headless `minutes scan` runs the check too.

Each CVE is checked against real-world exploit intelligence, so the list tells you what to fix *now* rather than burying it:

- **⚠ KEV** — the CVE is in [CISA's Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) catalog, i.e. being exploited in the wild.
- **EPSS** — the [FIRST](https://www.first.org/epss/) model's probability it will be exploited in the next 30 days.
- **PoC** — the advisory links a public proof of concept.

Packages with this intelligence are pulled into an **Act now** list at the top, and the whole report is ranked by it.

This is the one feature that needs the network: it sends package names and versions (no code) to OSV, CISA and FIRST. Offline, it says so and the rest of `minutes` still works. Advisories cover only what is published, so a clean result is not proof the dependencies are safe.

## Reachability

Type `/reach` in Chat. `minutes` builds the call graph (with [Graphify](#graphs)) and, for every finding, traces whether a chain of calls leads from one of the entry points the scan found to the function the finding sits in.

- **reachable** — a call path exists; the finding shows the entry point and the path. Open these first.
- **no path from a known entry** — likelier to be dead code, internal-only, or a false positive. A second look before you spend time on it.
- **not in the graph** — the function was not in the call graph (large projects keep the graph to the first files).

This is call-graph reachability, a strong proxy for taint — not a data-flow proof. A path shows the function can be reached, not that attacker data arrives there unchecked. It needs Graphify installed and a scan run first.

## What minutes learns about your codebase

Every finding you accept or reject on SECURE CODE REVIEW teaches `minutes` something: why a flagged line was a false positive here, or a real pattern to watch. Before each scan it turns those decisions into short lessons and feeds them back to the model, so it raises fewer of the same false positives and repeats fewer mistakes on *this* codebase over time.

Type `/lessons` to see what it has learned. The lessons live in your home folder, never the repository, so a project cannot plant one. `/forget` clears the remembered answers but keeps the lessons; only deleting a decision drops its lesson.

## Measuring the review (eval)

You cannot improve what you cannot measure, and for a security tool the danger of blind tuning is that it learns to hide real findings to look quiet. `minutes eval` scores a scan against known outcomes, so a change to a prompt or a rule can be judged by numbers.

```
minutes eval [folder]         score the last scan against your accepted/rejected decisions
minutes eval --corpus <dir>   scan each labelled case in a corpus and score it
```

Two sources of ground truth:

- **Your decisions.** Every finding you accept is a label that says "a real issue is here"; every finding you reject says "this place is safe." `minutes eval` with no corpus scores the last scan against them — recall (did it find the real ones), false-positive rate (did it re-raise the rejected ones), precision and F1. No model call; it reads what is already saved.
- **A corpus.** A folder of cases, each a small repo with a `minutes-eval.json` naming the lines that are vulnerable (and, optionally, lines known to be safe):

  ```json
  { "name": "sqli-basic",
    "labels": [ { "file": "app.py", "line": 42, "class": "sqli", "verdict": "vuln" },
                { "file": "app.py", "line": 9, "verdict": "safe" } ] }
  ```

  `minutes eval --corpus <dir>` scans each case and reports per-case and total scores.

This is the ground truth any future self-tuning must answer to: propose a change, run the eval, keep it only if recall holds and the false-positive rate drops.

## How the review checks itself

With a proxy model, minutes uses these methods. The local model has too little room for the first two.

- **Whole files.** The model reads whole files and the files connected to them.
- **Exploring validation.** Before it judges a finding, the model can list, read and search the project.
- **Your own sources.** The CodeQL queries that the model writes can start from your project's own inputs.
- **Query tests.** A query that reports nothing is tried on a small program with the flaw.
- **Lessons.** Each decision that you make becomes one lesson for later reviews.
- **Threat checks.** Serious threats are checked against the code and broken into attack paths.

These methods find more and raise fewer false alarms, but they use more tokens.

To measure them, `node scripts/bench.mjs` scans a small app with planted bugs. It uses your model, so each run can cost money. `--no-deep` and `--no-explore` turn a method off.

## Overview

The overview shows the risk of the project on one screen:

- The risk level, from the worst unfixed finding.
- When the last scan was, and how many issues are new, gone or unchanged since the one before.
- The next steps: what to decide, fix, test and report. `Enter` does the first one.
- A heat map of the threats by likelihood and impact.
- The files and assets with the most risk.
- The progress of the fixes.

Click a number, a bar or a cell of the heat map to see the issues behind it.

![Overview](assets/15-overview.png)

## Graphs

Press `v` to change between calls, imports and data flow. `▲` marks a file with open findings.

![Data flow diagram](assets/13-graph-data-flow.png)

## Chat

Ask questions about the code, for example *Which 5 files have the most lines?* A new chat offers a few questions to start with: press `Tab` to use the first, or click one.
Chat can count lines, list, search and read files, and look up the scan results. It cannot change your files or run them by itself.

Type `@` to tag a finding. A list opens: type part of its title or file to narrow it, choose with `↑` `↓` and press `Enter`, or click it. The message then has a tag such as `@F2`, and the model receives that finding. You can tag up to three.

To keep a risk that you talked about, ask for it: *add this threat*. Chat writes it to **THREAT MODEL** in the AWS threat grammar. If it knows the file and line, it also writes a finding to **SECURE CODE REVIEW**. Chat can add only when your message asks, and it cannot change or remove other results. Check what it adds.

![Chat](assets/02-chat.png)

### More than one chat

Chats open beside each other, like the tabs of a browser. Click `+` or press `Ctrl+T` to open one, click a tab to show it, and click `×` to close it. Each chat is a conversation of its own, and several can work at the same time. The scan results are shared.

The mark on a tab shows what its chat is doing:

| Mark | Meaning |
|---|---|
| `⠹` | It is working. |
| `?` | It waits for you to allow an MCP tool. |
| `●` | It finished while you were in another chat. |

Closing a chat stops what it was doing. `/reopen` brings back the one you closed last. Chats are not saved when you quit.

### MCP servers

Chat can use the tools of [MCP](https://modelcontextprotocol.io) servers. Add MCP servers and skills on the **SETTINGS** tab: press `]` for **MCP SERVERS** or **SKILLS**, then `n` to add, `x` to remove and `t` to test a server.

![MCP servers in settings](assets/20-mcp-servers.png)

You can also add a server from your shell, or in chat with `/mcp`.

```sh
minutes mcp add files -- npx -y @modelcontextprotocol/server-filesystem /path/to/folder
minutes mcp add docs https://example.com/mcp --header "Authorization: Bearer <token>"
minutes mcp              # list
minutes mcp remove files
```

- Chat asks before each tool call and shows what it sends. Type `yes`, `no` or `always`.
- The list is in your home folder (`mcp.json`). A project cannot add a server.
- A server is a program or service that you choose to trust. It runs with your rights.

### Skills

A skill is a folder with a `SKILL.md` file: instructions for one kind of task.

```sh
minutes skills add ~/path/to/my-skill
minutes skills           # list
minutes skills remove my-skill
```

Chat reads a skill when it fits your request. To choose one, type `/skill <name> <request>`. minutes reads the files of a skill and does not run its scripts. Scans do not use skills or MCP servers.

Type `/` in CHAT to see the commands. Use the arrow keys to choose, `Tab` to complete and `Enter` to run.

| Command | Result |
|---|---|
| `/scan` | Scans the folder. |
| `/finding <question>` | Asks about the selected finding. |
| `/rename <name>` | Names the session. |
| `/new [question]` | Opens another chat, and asks the question there. |
| `/close` | Closes this chat. |
| `/reopen` | Brings back the chat you closed last. |
| `/clear` | Empties this chat. |
| `/forget` | Deletes saved model answers. Your decisions stay. |
| `/help` | Shows the commands. |

## Keys

| Key | Result |
|---|---|
| `Ctrl+K` or `:` | Searches everything. `:` works outside Chat. |
| `/` | Filters the list, outside Chat. |
| `?` | Shows the keys, outside Chat. |
| `Shift+Tab` | Opens the next tab. |
| `1` to `9`, `0` | Opens that tab, outside Chat. |
| `Ctrl+T` | Opens a new chat, from any tab. |
| `Ctrl+W` | Closes this chat. With something typed, it deletes the last word. |
| `←` `→` | Shows the chat beside this one, if nothing is typed. `Ctrl+PgUp` and `Ctrl+PgDn` always do. |
| `Alt+1` to `Alt+9` | Shows that chat. |
| `Tab` | Moves to the next column. |
| `<` `>` | Makes the column narrower or wider. |
| `=` | Puts the usual column widths back. |
| `j` `k` or arrows | Moves up and down. `Home` and `End` go all the way. |
| `a` `f` `u` | The issue is real, is a false alarm, or undo that. |
| `Esc` | Goes back, and from there to Chat. In Chat, it stops a reply or a scan. On the other tabs, press it twice to stop a scan. |
| `Ctrl+L` | Draws the screen again. |
| `q` | Quits. In Chat, use `Ctrl+C`. While minutes works, press it twice. |

Some terminals keep a few of these keys for themselves. The mouse and the commands always work.

You can also use the mouse. To copy text, drag across it. To change a column width, drag the line between the columns.

## Models

**Local (default).** minutes uses `qwen2.5-coder:7b` through Ollama. Your code stays on your computer.

**Proxy.** To use a LiteLLM proxy or AWS Bedrock, set these values in SETTINGS:

| Setting | LiteLLM example | AWS Bedrock |
|---|---|---|
| Proxy URL | `http://localhost:4000` | `https://bedrock-runtime.<region>.amazonaws.com/openai/v1` |
| Proxy model name | The name in your proxy | `deepseek.v3.2` |
| Proxy key | Your proxy key | Your Bedrock API key |

When you save the key, minutes shows the models of your proxy. Choose one. Type some letters of the name to search, such as `ds32` for `deepseek.v3.2`. To see the list again, press Enter on **Proxy model name**. minutes then tests the model. For AWS Bedrock, minutes gets the list from `bedrock-mantle.<region>.api.aws` with your key. To go back to the local model, clear **Proxy URL**.

> **Caution:** A proxy receives your code. The provider can charge you for the tokens.

![Settings](assets/16-settings.png)

## Appearance

In SETTINGS you can set **Bold text**, **Selection style**, **Highlight colour**, **List spacing**, **Colours** and **Mouse**.
The font and its size are settings of your terminal, not of minutes.

## Optional tools

| Tool | Purpose | Install |
|---|---|---|
| [CodeQL CLI](https://github.com/github/codeql-cli-binaries) | Security queries | Put `codeql` on your `PATH`. |
| [Graphify](https://github.com/Graphify-Labs/graphify) | Call graph | `uv tool install graphifyy` |

> **Caution:** The [CodeQL terms](https://github.com/github/codeql-cli-binaries/blob/main/LICENSE.md) limit its use on code that is not open source. To turn CodeQL off, use SETTINGS.

## Limits

- CodeQL and the graphs read JavaScript, TypeScript and Python only.
- The model reviews a maximum of 30 files in each scan. It also reads other common languages.
- The model can be wrong. Examine each result.
- No findings does not mean that the code is safe.
- minutes does not run or test your code.

## Your data

| Data | Location |
|---|---|
| Results and reports | `.harness/` in your project |
| Settings and keys | `~/.config/threat-review-harness/settings.json` |
| Saved answers and decisions | `~/.config/threat-review-harness/memory/` |

- Add `.harness/` to your `.gitignore`. It contains parts of your code.
- The settings file keeps your key as plain text. Only your user account can read it.
- minutes skips common secret files, such as `.env`.
- minutes hides the secrets that it recognizes. It can miss some secrets.

## More screens

<details>
<summary>Show the other screens</summary>

![Welcome](assets/01-welcome.png)
![Exit points](assets/06-exit-points.png)
![Threat actors](assets/07-threat-actors.png)
![Assets](assets/08-assets.png)
![Remediations](assets/09-remediations.png)
![Call graph](assets/11-graph-calls.png)
![Import graph](assets/12-graph-imports.png)
![Artifacts](assets/14-artifacts.png)
![Help](assets/17-help.png)

</details>

## Development

```sh
npm install
npm test
npm start                                        # sample data
uv run --with pillow scripts/screenshots.py      # make the images again
```

[src/README.md](src/README.md) shows where the code is.

## CodeQL code review

After the AI review, minutes does a second review with CodeQL:

1. It runs each published security query that has a CWE number, experimental queries included.
2. The model writes more queries for your project. minutes compiles and runs them.
3. The model follows each alert from the source of the data to where it is used. It calls the alert a **true positive**, a **false positive** or **needs review**.

No alert is hidden. A false positive goes to the end of the list. Press `f` to dismiss it.
The model can be wrong. This works for JavaScript, TypeScript and Python.

## Entry and exit points

CodeQL lists API routes, request inputs and data calls in all your JavaScript, TypeScript and Python files.
The model adds points that it sees in your own code. Then it reads the code at each point and checks it.
A point that the model does not confirm shows as **unconfirmed**.
