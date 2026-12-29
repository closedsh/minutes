# minutes

minutes is a terminal app for threat models and secure code review.
It reads your project, asks a language model, and shows the results on one screen.

![Threat model screen](assets/04-threats.png)

*All images show made-up sample data.*

## Install

You need:

- Node.js 20 or later.
- [Ollama](https://ollama.com/download), if you use the local model.

```sh
curl -fsSL https://closed.sh/minutes/install.sh | sh
ollama pull qwen2.5-coder:7b
```

[Read the script](install.sh) before you run it. It installs the package with `npm`. It does not use `sudo`.

## Start

1. Go to your project folder.
2. Type `minutes`.
3. Type `/scan`.

![Scan progress](assets/03-scan-progress.png)

| Command | Result |
|---|---|
| `minutes` | Opens the app on the current folder. |
| `minutes <folder>` | Opens the app on that folder. |
| `minutes scan <folder>` | Scans and writes reports. The app does not open. |
| `minutes demo` | Opens the app with sample data. |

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

## Threat model

minutes applies STRIDE to each process in the data flow diagram.
Each threat is one sentence in the AWS threat grammar:

> A [threat source] [prerequisites] can [threat action], which leads to [threat impact], resulting in reduced [impacted goal] of [impacted asset].

The tab also shows entry points, exit points, actors, assets and remediations.

![Entry points](assets/05-entry-points.png)

## Secure code review

The model reviews the code without the results of other tools.
CodeQL runs its own queries. minutes then validates all findings:

- **Confirmed:** the model agrees that the problem is real.
- **Unproven:** the model cannot prove the problem.
- **Rejected:** minutes removes a rejected finding of the model. It keeps each CodeQL alert.

![Secure code review](assets/10-secure-code-review.png)

Press `a` to accept a finding. Press `f` to mark a false positive. Press `u` to undo.

## Graphs

Press `v` to change between calls, imports and data flow.

![Data flow diagram](assets/13-graph-data-flow.png)

## Chat

Ask questions about the code. Chat can read files. It cannot change them or run them.

![Chat](assets/02-chat.png)

| Command | Result |
|---|---|
| `/scan` | Scans the folder. |
| `/finding <question>` | Asks about the selected finding. |
| `/rename <name>` | Names the session. |
| `/clear` | Starts a new chat. |
| `/forget` | Deletes saved model answers. Your decisions stay. |
| `/help` | Shows the commands. |

## Keys

| Key | Result |
|---|---|
| `Shift+Tab` | Opens the next tab. |
| `Tab` | Moves to the next column. |
| `j` `k` or arrows | Moves up and down. |
| `Esc` | Stops a reply or goes back to Chat. |
| `q` | Quits. In Chat, use `Ctrl+C`. |

You can also use the mouse. To copy text, drag across it.

## Models

**Local (default).** minutes uses `qwen2.5-coder:7b` through Ollama. Your code stays on your computer.

**Proxy.** To use a LiteLLM proxy or AWS Bedrock, set these values in SETTINGS:

| Setting | LiteLLM example | AWS Bedrock |
|---|---|---|
| Proxy URL | `http://localhost:4000` | `https://bedrock-runtime.<region>.amazonaws.com/openai/v1` |
| Proxy model name | The name in your proxy | `deepseek.v3.2` |
| Proxy key | Your proxy key | Your Bedrock API key |

Then run **Test connection**. To go back to the local model, clear **Proxy URL**.

> **Caution:** A proxy receives your code. The provider can charge you for the tokens.

![Settings](assets/16-settings.png)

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
![Overview](assets/15-overview.png)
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
