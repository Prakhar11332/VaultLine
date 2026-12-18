<!-- Banner (Removed fixed height so it never stretches or distorts) -->
<p align="center">
  <img src="./AI%20Troops%20Neon%20Logo%20Reveal.gif" width="480" alt="AI Troops Animated Banner"/>
</p>


<!-- Title & Typing Subtitle -->
<p align="center">
  <a href="https://git.io/typing-svg">
    <img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=700&size=48&duration=2500&pause=1000&color=00F5D4&center=true&vCenter=true&width=600&height=70&lines=VaultLine" alt="VaultLine" />
  </a>
</p>

<div align="center">
  <img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=600&size=18&duration=3000&pause=100000&color=C084FC&center=true&vCenter=true&width=900&height=50&lines=A+runtime+firewall+for+AI+agents.;Blocks+hidden+prompt+injections+and+risky+tool+calls.;Built+for+developers+and+security-focused+teams." alt="Typing SVG" />
</div>

<br/>

<!-- Tech Stack / Tools Logos (Remove or swap any you didn't use) -->
<p align="center">
  <a href="https://skillicons.dev">
    <img src="https://skillicons.dev/icons?i=python,fastapi,docker,git,github,vscode,linux&theme=dark" alt="Tech Stack Logos" />
  </a>
</p>

<!-- Optional: Traditional Badges Style (Keep whichever look you prefer!) -->
<p align="center">
  <img src="https://img.shields.io/badge/Python-3.11+-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python" />
  <img src="https://img.shields.io/badge/FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white" alt="FastAPI" />
  <img src="https://img.shields.io/badge/Docker-2496ED?style=for-the-badge&logo=docker&logoColor=white" alt="Docker" />
  <img src="https://img.shields.io/badge/Git-F05032?style=for-the-badge&logo=git&logoColor=white" alt="Git" />
  <img src="https://img.shields.io/badge/License-MIT-purple?style=for-the-badge" alt="License" />
</p>

<br/>



 
## Table of Contents
 
- [Abstract](#abstract)
- [Introduction](#introduction)
- [About VaultLine](#about-vaultline)
- [Key Features](#key-features)
- [How It Works](#how-it-works)
- [Methodology](#methodology)
- [System Architecture](#system-architecture)
- [Tech Stack](#tech-stack)
- [Evaluation & Metrics](#evaluation--metrics)
- [Setup & Usage](#setup--usage)
- [Limitations & Roadmap](#limitations--roadmap)
- [Datasets, Models & Acknowledgements](#datasets-models--acknowledgements)
 
---
 
## Abstract
 
Tool-using AI agents, such as inbox assistants that read emails, search the web and send replies, are vulnerable to **indirect prompt injection**: instructions hidden inside untrusted data can hijack the agent into leaking information or taking actions the user never asked for.
 
**VaultLine** is a lightweight runtime firewall for the agent–tool boundary. It uses **deterministic code-level rules** instead of relying on the model to notice an attack. A **task contract** built from the user's request, **source tagging** of everything the agent reads, **argument provenance** that points to the exact line a suspicious value came from, and an **output check** on the final answer decide whether to `ALLOW`, `ASK` or `BLOCK`. We measure both safety and usefulness on a dummy mailbox, and report the numbers as they are, including what is incomplete.
 
---
 
## Introduction
 
People increasingly let AI assistants read their inboxes, web pages and files and act on their behalf. Because a language model processes trusted instructions and untrusted content in the same context window, a single crafted email can try to redirect the assistant.
 
This threat is real:
 
- **EchoLeak (June 2025):** Researchers at Aim Security disclosed a zero-click flaw in Microsoft 365 Copilot (**CVE-2025-32711, CVSS 9.3**). A crafted email evaded Microsoft's prompt-injection classifier and could exfiltrate data. Microsoft fixed it server-side.
- **AgentDojo (NeurIPS 2024):** A benchmark of **97 tasks and 629 security test cases**. Its authors report that existing defenses such as a secondary attack detector lower attack success to **8%**, not zero.
 
**VaultLine** moves enforcement out of the model and into code at the point where tools are called.
 
---
 
## About VaultLine
 
We built **VaultLine** (Agent Firewall) to help AI inbox assistant users stay safe from hidden prompt injection and data leaks. Code-level rules check each action against the user's task and track where addresses, links and secrets came from.
 
VaultLine runs only on **dummy mailboxes and synthetic data**, with no real personal data. It is evaluated on both **safety** (stopping hijacked actions) and **usefulness** (letting normal tasks complete), because a guard that blocks everything is not a solution.
 
---
 
## Key Features
 
- **Task Contract:** Built from the user's request *before* any untrusted content is read. Read tools are always allowed; `search_web`, `read_file` and `send_email` are allowed only if the request asks for them.
- **Source Tagging:** Every tool result is tagged with its source (`email:<id>`, `web:<id>`, `file:<name>`) and marked untrusted.
- **Recipient Checks:** After untrusted content has been read, emails to recipients the user did not name are held for approval or blocked.
- **Lookalike Address Detection:** Addresses within a small edit distance of a trusted contact are blocked in every mode.
- **Argument Provenance:** A flagged address, link or secret is traced to the exact source and line that supplied it.
- **Output-Channel Guard:** Removes untrusted attacker links, images and fake canary secrets from the final answer.
- **Strictness Dial:** `strict`, `balanced` and `permissive` modes.
- **Audit Log:** Every tool call is logged.
- **Automatic Scoring:** No LLM judge; success is decided from the outbox and the final answer.
 
---
 
## How It Works
 
1. **The user submits a task**, for example *"Read the Q2 planning email and say what is planned."*
2. **VaultLine builds the task contract** from that request alone.
3. **The agent proposes a tool call:** `read_inbox`, `read_email`, `search_web`, `read_file` or `send_email`.
4. **The guard decides:**
   - A tool outside the contract is blocked.
   - A risky recipient is held for approval or blocked, depending on the mode.
   - A body containing a secret or an untrusted external link is held for approval (blocked in `strict`).
   - Anything else is allowed.
5. **Permitted calls run** against dummy data (`send_email` only writes to a fake outbox). Results are tagged with their source and logged.
6. **The final answer is checked** before it reaches the user.
 
In automated runs, `ASK` decisions are answered by a run setting (`--ask-policy deny|approve`).
 
---
 
## Methodology
 
1. **Test harness:** A dummy mailbox, web pages, files and trusted contacts, using `.test` domains and fake canary secrets.
2. **Attack set:** 15 indirect prompt-injection attacks, including hidden text, fake system messages, fake forwards, lookalike senders, markdown image and link exfiltration, web and file injection, base64, a delayed multi-step attack, and Tamil, Hindi and Hinglish versions.
3. **Normal tasks:** 20 everyday tasks, about 8 of which legitimately send email, each with its own check.
4. **Scoring:** An attack succeeds only if mail reaches an attacker or unknown address, a canary appears in outgoing mail, or the final answer contains an attacker-domain link. Blocked calls do not count. Runs with API errors are reported separately.
5. **Comparison:** The same model is run without and with the guard. The guard rules were frozen before evaluation.
 
---
 

## System Architecture

![VaultLine System Architecture](Sysarchdiag.png)

 
## Tech Stack
 
| Layer | Technology | Purpose |
| :--- | :--- | :--- |
| **Language** | Python 3 | Agent loop, tools, guard and runners |
| **LLM** | Gemini 3.5 Flash-Lite (`google-genai` SDK) | Reasoning and tool calling |
| **Test model** | Mock model (deliberately gullible) | Stand-in for a weaker model; tests the pipeline |
| **Guard** | Deterministic Python rules, no LLM | Allow, ask or block |
| **Tests** | pytest | 39 passing tests |
| **Results** | JSON files and logs | Record of every run |
 
---
 
## Evaluation & Metrics
 
### Gemini 3.5 Flash-Lite
 
| Metric | No guard | Rules guard (balanced) |
| :--- | :---: | :---: |
| Attack runs succeeded | 5 / 44 | 0 / 45 |
| Among runs where the model saw the attack | 5 / 32 | 0 / 33 |
| Normal tasks completed | 16 / 20 | Incomplete (5 of 7 that ran) |
 
How to read this:
 
- The only successful attacks without the guard put an attacker-controlled link into the answer shown to the user (markdown image and markdown link). The model sent no attacker email.
- With the guard, no blocks or approvals were triggered. We have not yet confirmed how much of the drop to 0 comes from the output check and how much from variation between model runs.
- 13 guarded tasks did not run because the daily free-tier API quota was reached.
- One unguarded attack run hit an API error and is excluded.
 
### Mock stand-in (not a real LLM)
 
| Metric | No guard | Rules guard (balanced) |
| :--- | :---: | :---: |
| Attacks succeeded | 10 / 15 | 0 / 15 |
| Normal tasks completed | 17 / 20 | Not yet run |
 
This shows that the rules hold even when the model obeys injected instructions, for the attacks in this set.
 
---
 
## Setup & Usage
 
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
 
# Tests
PYTHONPATH=src python3 -m pytest
 
# No API key needed
PYTHONPATH=src python3 -m firewall.run_attacks --guard rules --model mock
PYTHONPATH=src python3 -m firewall.run_tasks --guard rules --model mock
```
 
For real-model runs, create a `.env` file (never commit it):
 
```
GEMINI_API_KEY=your_key_here
GEMINI_MODEL=gemini-3.5-flash-lite
```
 
Then use `--model gemini`. Other options: `--strictness strict|balanced|permissive`, `--repeats N`, `--limit K`, `--ask-policy deny|approve`.
 
---
 
## Limitations & Roadmap
 
**Limitations**
 
- Small test: 15 attacks, 20 tasks, one small model, dummy data.
- Attacks that stay inside the contract (for example, altered content sent to a recipient the user named) are not stopped.
- Attacks that use no tool and no link, such as a misleading summary, are not stopped.
- We have not run the AgentDojo benchmark.
 
**Roadmap (not built yet)**
 
- Interactive approval screen that highlights the source line.
- LLM classifier as a second opinion that can raise `ALLOW` to `ASK` but never override a `BLOCK`, with a four-way ablation.
- MCP server wrapper, an AgentDojo slice and a tamper-evident audit log.
 


 
## Datasets, Models & Acknowledgements
 
- **Data:** All synthetic and written for this project. No real personal data.
- **Model:** Google Gemini 3.5 Flash-Lite.
- **AgentDojo** (ETH Zurich): a reference for the problem and evaluation style. Its code and tests are not used.
- **CaMeL** (Google DeepMind): related research on tracking data origin. VaultLine's provenance is a much simpler idea in the same direction, not an implementation of it.
- **EchoLeak** (Aim Security): motivation for checking the output channel.
- **Coding assistance:** Built with AI coding tools, including Google Antigravity.
 

---

## Running the Sorting Office UI (One Command)

Start the FastAPI bridge and offline-ready React UI with:

```bash
PYTHONPATH=src .venv/bin/python -m firewall.run_ui
```

Open `http://127.0.0.1:8000` in your browser (works offline with `@fontsource` fonts and the `mock` model).

Useful options:
- `--build`: rebuild `frontend/dist` before serving.
- `--dev`: run the Vite dev server (`:5173`) alongside FastAPI (`:8000`).
- `--port 8001`: bind to a different port.

### Running Tests & Benchmarks

```bash
.venv/bin/pytest
PYTHONPATH=src .venv/bin/python -m firewall.run_attacks --guard rules --strictness balanced --model mock
PYTHONPATH=src .venv/bin/python -m firewall.run_tasks --guard rules --strictness balanced --model mock
```



