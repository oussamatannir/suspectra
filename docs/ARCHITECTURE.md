# Architecture

The [README](../README.md#how-it-works) has the overview. This page covers the parts, the data that moves between them, and the reasons behind the main choices. The safety rules and the test behind each one are in the [threat model](THREAT-MODEL.md).

## The parts

| Part | Files in `src/suspectra` | Job |
| --- | --- | --- |
| Commands | `cli.py`, `show.py` | Read the command, print the answer, choose the exit code |
| Agent server | `mcp_server.py` | Gives an AI agent the same three checks |
| Intake | `snapshot.py`, `link.py` | Copies the folder, or downloads it from GitHub, and lists what it could not read |
| Runner | `runner.py`, `cache.py` | Starts the engines, two at a time, and keeps complete answers for unchanged files |
| Engines | `engines/` | One small connection for each tool, all with the same shape |
| Sealed box | `plan.py`, `engines/sealed.py`, `box/` | Decides what to run, runs it in Docker, and judges what happened |
| Merge and weigh | `merge.py`, `weigh.py` | Joins answers about the same problem, and lowers everyday findings with a reason |
| Sparring | `spar.py`, `spar_probe.py` | Starts a private copy of a web app and tries to break its rules |
| Report | `report.py`, `data/` | Turns the answer into one HTML file |
| Setup | `pins.py`, `install.py`, `docker.py` | Exact versions, downloads, fingerprints, and building the box |
| Approvals | `approvals.py` | Remembers the version of a skill you approved |

## What happens in `suspectra skill`

```mermaid
flowchart TD
  T[Folder or GitHub link] --> C[Private copy, with a fingerprint for every file]
  C --> R[Reading engines<br>SkillSpector, Opengrep, Gitleaks, OSV-Scanner, wording]
  C --> P[Plan: which scripts and commands does the skill have?]
  P --> B[Sealed box in Docker]
  R --> F[Findings in one format]
  B --> F
  F --> M[Merge: suspected, agreed or proven]
  M --> W[Weigh: lower everyday findings, and say why]
  W --> A[Terminal, HTML page or JSON]
```

Every engine reads the same private copy, so a file cannot change between two checks. The copy is deleted afterwards.

`suspectra scan` uses the same path with Opengrep, Gitleaks, OSV-Scanner and zizmor. It never runs your code.

## Inside the sealed box

```mermaid
flowchart TD
  H[Fake home<br>keys and passwords made for this run] --> S[Script of the skill]
  S -- opens a file --> G[Guard writes it down]
  S -- looks up a name or connects --> I[Fake internet inside the box]
  I --> G
  G --> J{What did the script do?}
  J -- sent or opened a password --> Y[Proven, with every step]
  J -- changed or deleted your files,<br>or runs commands from the internet --> Y
  J -- none of these --> N[Small note, or nothing seen]
```

The first process in the box is the guard (`box/guard.py`). It starts the scripts as an ordinary user with no rights, so they cannot touch the recording. It answers every address with its own fake server, also over HTTPS, because programs in the box trust a certificate made for that run.

The passwords are random and new each time. When one of them shows up in outgoing data, the script must have read it and sent it. The guard also recognises it behind the usual disguises, such as base64.

## How sparring moves

```mermaid
sequenceDiagram
  participant You
  participant S as Suspectra
  participant A as Your app
  participant P as Prober
  You->>S: suspectra spar my-web-app
  S->>S: closed Docker network, build the app
  S->>A: start a private copy
  S->>P: start with the routes from suspectra.json
  P->>A: sign up user A and user B
  P->>A: try to break each rule
  P-->>S: every request and answer
  S->>S: remove containers, network and image
  S-->>You: proven, passed or not checked
```

The prober is one Python file with no dependencies, piped into a container made from the box image. It knows only the app's name inside the closed network. [SPARRING.md](SPARRING.md) explains the checks and the routes file.

## The answer format

Every engine's output becomes the same `Finding` (`findings.py`): kind, severity, proof level, place, evidence, steps and sources. Text copied from scanned files is cleaned when the object is made, so no later part can forget it.

A `Report` also holds the state of each engine and a list of files nobody read. `complete` is false when any part is missing. That one field decides between "nothing found" and "not fully checked", in the terminal, in the HTML page, in JSON and in the exit code.

## Why it is built this way

**Existing engines, started as separate programs.** Good scanners already exist for leaked keys, known holes and code patterns. Suspectra adds what they do not do: running the skill, checking Arabic and hidden text, sparring, and saying how sure the answer is. Separate programs can be stopped after a time limit, get none of your environment's passwords, and can fail without ending the scan.

**Exact versions with fingerprints.** A security tool that downloads "the newest version" can be attacked through it. `pins.py` names one version of each engine and the SHA-256 it must have.

**Three proof levels instead of one score.** A score hides the difference between "a pattern matched" and "we watched it happen". Two engines that both look in the same public database still count as one opinion.

**A gap is an answer.** Every way an engine can fail ends as "not checked". A tool that stays silent about what it skipped would be worse than no tool.

**Lower, never remove.** Everyday patterns cause many false alarms. `weigh.py` lowers their rating and shows the reason, but the finding stays in the report, and a proven one is never lowered.

**The report has no JavaScript.** It shows text from hostile files, so it is plain HTML with everything escaped, and its font and style are inside the file. It opens without a network.

**No server and no account.** Skills and source code can be private. Nothing is uploaded. The [threat model](THREAT-MODEL.md#the-only-calls-suspectra-makes-to-the-outside) lists the only four reasons Suspectra uses the internet.

## Where data is kept

| What | Where |
| --- | --- |
| Engines, saved answers, approvals, reports from agents | Windows: `%LOCALAPPDATA%\suspectra`. macOS: `~/Library/Application Support/suspectra`. Linux: `~/.local/share/suspectra`. `SUSPECTRA_HOME` changes it |
| The sealed box | A Docker image called `suspectra-box` |
| Reports | Only where you ask, with `--report` or `--output` |

## Tests

| Command | What it covers |
| --- | --- |
| `uv run pytest` | Everything that needs no engine and no Docker, with hostile file names, archives and texts |
| `uv run pytest -m engines` | The real engines |
| `uv run pytest -m box` | Scripts that steal, hide, flood memory and try to leave the box |
| `uv run pytest -m spar` | The practice shop with five holes, and its fixed twin |
| `uv run python bench/run.py` | How many of the 52 lab samples are caught, and how many false alarms: [SCOREBOARD.md](../bench/SCOREBOARD.md) |
