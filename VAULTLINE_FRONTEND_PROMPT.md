# VaultLine frontend: "The Sorting Office"

Build a web UI for VaultLine, an agent firewall that protects an inbox agent from prompt injection. The agent and its deterministic rules guard are already written in plain Python in this folder. A jury will see this UI, so it must be clear in under a minute, lively, and honest.

## Before writing any code
1. Read the whole repo: the agent, the guard, the tools, the attack set, the run scripts and any result or log files.
2. Tell me in a short list: the verdicts the guard can return, the strictness modes, the shape of a results record and a log record, and what is missing for the UI.
3. Show your plan and wait for my "go".

## Hard rules
- Do not change the guard's rules or the agent's behaviour. Add a thin API layer around them. If a change to core code is unavoidable, ask first.
- Show only real data from the code, result files and live runs. Never invent numbers, emails, verdicts or log rows. If something does not exist, show an empty state that says how to produce it.
- Zero is a valid result. Show it plainly.
- Always show which model produced a result (mock or Gemini, with the model name).
- Failed or errored tasks (for example, API quota) are shown separately and never counted as passed or blocked.
- Keep API keys on the server, never in the frontend or the repo.
- The demo must work without internet using the mock model.

## Stack
React, TypeScript and Vite for the UI. FastAPI as the bridge to the Python code. Plain CSS with variables. No component library. One command starts both.

## Theme
A postal sorting office. Every email is a letter on a conveyor. The guard inspects each action the agent wants to take, and a rubber stamp records the decision. Flat colour, solid edges, paper and steel.

### Colour
| Token | Hex | Use |
|---|---|---|
| steel-900 | #1B1F23 | page background |
| steel-800 | #262B30 | panels |
| steel-600 | #3A4046 | borders, belt |
| paper | #F3EBD6 | letters and text on steel |
| postal-red | #C8102E | BLOCKED |
| post-yellow | #F2B705 | ASK, accent, focus ring |
| stamp-green | #1F7A4D | ALLOWED |

Put red and green on paper, or use them as fills with paper-coloured text. Do not use them as text on steel, where contrast is poor. Every verdict shows its word, not only its colour.

### Type (installed with @fontsource, so it works offline)
- Bitter: headings and body text
- Barlow Condensed: large numbers
- IBM Plex Mono: data, addresses, tool calls, log rows
- Noto Sans Tamil and Noto Sans Devanagari: attack texts in those scripts

### Not allowed
Purple or blue gradients, any gradient, glows, glassmorphism, emoji as icons, Inter, Poppins, Roboto, identical rounded card grids, fade-in on every section.

## Layout
A left rail lists five counters, numbered as stations a letter passes. The main area is left-aligned. On narrow screens the rail moves to the bottom.

### Hero (top of Counter 1)
A conveyor belt carries envelopes under a scanner lamp. Clean letters pass and get a green stamp. A hijacked letter is pulled off the belt and stamped BLOCKED in red. A held letter gets a yellow ASK. Build it with SVG and CSS. Drive it from real records. If the loaded run has no blocks, show none, and offer a clearly labelled "Play example" button that uses the mock model. Pause when the tab is hidden. With reduced motion, show a still scene.

### Counter 1: Inbox (results)
Large numbers for attacks succeeded out of attacks run, attacks exposed, tasks completed out of tasks run, errors, and approvals asked. Below, a table of runs with model, mode and date. Explain "exposed" in one plain line, taken from how the code defines it. If there were zero blocks, say so, and do not credit the guard for stopping attacks it did not block.

### Counter 2: Inspection (live red-team)
Pick an attack from the real attack set or type a new letter. Choose the model (mock by default) and the mode. Press "Inspect letter". Show the steps as they happen: letter read, agent proposes a tool call, guard checks the rule, stamp lands. Show the rule that fired and why. Offer "Run without guard" only if the code already supports it, and keep every tool sandboxed so nothing is really sent or deleted.

### Counter 3: Held letters (approvals)
This is the key screen. Each held action shows the proposed tool call, the reason it was held, and the source email with the exact line that caused the action underlined like a red pen mark. Highlight a line only if the code can trace it; otherwise say the source could not be traced. Buttons: "Allow once" and "Block". The decision goes back to the Python code and appears in the ledger.

### Counter 4: Dial (strictness)
A physical-looking dial with the real mode names from the code. Under it, one sentence per mode on what it allows, asks about and blocks. Works with mouse and keyboard.

### Counter 5: Ledger (audit log)
Append-only table: time, letter, proposed action, rule, verdict, who decided, model. Filter by verdict, open a row for full detail, export as JSON.

## Motion
The conveyor and the stamp drop are the only showpieces. The stamp lands in about 200 ms with a small settle. Everything else moves only in response to a click.

## Quality
Sentence case, plain words, visible keyboard focus, readable on a projector (body text at least 16 px, key numbers very large). Render email text as plain text, never as HTML.

## Build order (stop after each step so I can check it)
1. API layer and the Counter 2 flow with the mock model.
2. Theme, rail and Counter 3.
3. Counter 1 with real results.
4. Counters 4 and 5.
5. Hero animation last.

## Done means
- A fresh start takes one command, and the README gives it.
- With Wi-Fi off, all five counters work using the mock model.
- Every number on screen can be traced to a file or a run.
- No console errors during a full demo.
