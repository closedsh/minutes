# Source map

| Folder | What is in it | Start with |
|---|---|---|
| `scan/` | What `/scan` does: the steps, the data flow diagram, the model's review, CodeQL alerts, threats, context and memory | `pipeline.js` |
| `analysis/` | Facts read from the code without a model: CodeQL, the import graph, the knowledge graph | `codeql.js` |
| `model/` | Talking to the model (`model.js`). `ai.js`, `chat.js` and `commands.js` are the older Claude client, now used only by tests | `model.js` |
| `project/` | The project on disk: reading it safely, saved results, data shapes, your settings | `repo.js` |
| `ui/` | The terminal screen: one file per tab, plus drawing, mouse and clipboard | `tui.js`, `view.js` |
| `shared/` | Small helpers used everywhere | |

A scan goes `ui/tui.js` → `scan/pipeline.js` → `analysis/` and `model/` → results in `project/store.js`.
