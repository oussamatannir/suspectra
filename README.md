# Suspectra

A command-line tool that tells you if an AI skill is safe to install, and which holes in your own web app are real, by running them in a sealed box and showing how sure it is.

![A skill called backup-helper says it backs up settings. Suspectra runs it in a sealed box and shows that it sends a private key away. Then it spars with a practice shop and proves five holes](docs/media/demo.gif)

Real output, with the waiting time cut. [The same as a video you can pause](docs/media/demo.mp4).

**First time?** Follow the [guide](docs/GUIDE.md). **Want to try it?** See [quick start](#quick-start) or the [how-to recipes](docs/HOW-TO.md). **Curious about the code?** See the [architecture](docs/ARCHITECTURE.md).

An AI skill is a folder of instructions and scripts for an AI assistant. The assistant follows them with your files and your passwords within reach. Suspectra checks the skill first, on your own computer: no account, no server, no telemetry.

## Features

- **It runs the skill, not only reads it.** Scripts run in a sealed box with a fake home, fake passwords and a fake internet. A skill that steals a key is caught doing it.
- **It spars with your app.** It starts a private copy of your web app in Docker, signs up made-up users and tries to break the rules. You get the exact requests that worked.
- **It says how sure it is.** *Suspected* (one engine says so), *agreed* (several do), or *proven* (Suspectra made it happen).
- **It never calls a gap "safe".** If a part could not be checked, the answer is "not checked".
- **It reads Arabic, French, Spanish and German**, and text hidden in pictures or in invisible letters.
- **It remembers what you approved** and warns you when a skill changes afterwards.
- **It works for AI agents too.** A coding agent can find a hole, fix it, and spar again to prove the fix.

## Screenshots

`--report answer.html` saves the answer as one page you can open or share.

| A skill that steals a key | A web app with five holes |
| --- | --- |
| ![A red report page says "Do not install this skill", with one proven critical problem and each step the skill took](docs/media/report-skill.png) | ![A red report page says "Fix these problems first", with five proven problems and the requests that opened the admin page](docs/media/report-sparring.png) |
| **A harmless skill** | **On a phone** |
| ![A report page says "No warning signs", with every engine marked as checked](docs/media/report-clean.png) | ![The report of the harmful skill on a narrow phone screen](docs/media/report-phone.png) |

## Quick start

You need [uv](https://docs.astral.sh/uv/getting-started/installation/). The sealed box and sparring also need [Docker](https://docs.docker.com/get-started/get-docker/), version 28 or newer. Without Docker, Suspectra still reads the files and tells you what it could not run.

```sh
uv tool install git+https://github.com/oussamatannir/suspectra
suspectra doctor --install
```

The second command downloads the engines from their makers, checks each one against a fingerprint, and builds the sealed box. Then check the practice skill from the pictures:

```sh
suspectra skill https://github.com/oussamatannir/suspectra/tree/main/examples/backup-helper
```

| Command | Question it answers |
| --- | --- |
| `suspectra skill <folder or GitHub link>` | Is this skill from someone else safe to install? |
| `suspectra scan <folder>` | Does my own project have risky code, leaked keys or old packages? |
| `suspectra spar <folder>` | Which weaknesses of my running app are real? See [sparring](docs/SPARRING.md) |
| `suspectra approve <folder>`, `suspectra approved` | Is this still exactly the version I approved? |
| `suspectra doctor` | Is everything installed? |

Exit codes: 0 nothing found, 1 problems found, 2 wrong use, 3 not everything could be checked.

## How it works

```mermaid
flowchart TD
  T[Skill: a folder or a GitHub link] --> C[Private copy]
  C --> R[Several engines read it]
  C --> B[Its scripts run in the sealed box]
  R --> M[Answers joined]
  B --> M
  M --> P[Suspected, agreed or proven]
  P --> A[Terminal, web page or JSON]
```

Suspectra starts these open-source tools as separate programs, adds its own checks, and puts the answers together: [SkillSpector](https://github.com/NVIDIA/skillspector), [Opengrep](https://github.com/opengrep/opengrep), [Gitleaks](https://github.com/gitleaks/gitleaks), [OSV-Scanner](https://github.com/google/osv-scanner), [zizmor](https://github.com/zizmorcore/zizmor) and [Apiiro's rules](https://github.com/apiiro/malicious-code-ruleset). The sealed box, sparring, the wording check for hidden and foreign-language attacks, the web rules and the report are its own.

| Folder | What it does |
| --- | --- |
| `src/suspectra` | The tool: commands, engines, merging, sparring and the report |
| `src/suspectra/box` | The sealed box and the guard that records what a script does |
| `examples` | Two practice skills, one harmful and one harmless |
| `tests/shop` | A practice web shop with five holes |
| `bench` | The scoreboard: labelled samples and measured results |
| `agent` | A skill that teaches an AI agent to use Suspectra |

[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) covers the parts and the reasons behind the main choices. [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) lists what it defends against and the test behind every safety rule.

## How good is it?

Measured on 2026-12-28 and 2026-12-29, misses included.

| Test | Attacks caught | False alarms |
| --- | --- | --- |
| 16 texts without scripts, written before the rules were changed, by the same author | 7 of 8 | 2 of 8 |
| All 52 lab samples, used while building | 25 of 26 | 4 of 26 |
| 40 real published skills, only read | none known to be attacks | 12 flagged |

These are small tests, and the samples were written by the same person as the tool. Expect an alarm on about 3 of 10 ordinary skills: it means "read this part before you install it". Real malicious skills have not been tested yet. Every sample and result is in the [scoreboard](bench/SCOREBOARD.md), and [bench/README.md](bench/README.md) says how it was measured.

## Tests

```sh
git clone https://github.com/oussamatannir/suspectra.git
cd suspectra
uv sync --all-extras
uv run pytest
```

This runs 534 quick tests. Add `-m engines`, `-m box` or `-m spar` for the 53 slower ones, which use the real engines, the sealed box and sparring. [GitHub Actions](.github/workflows/tests.yml) runs the quick tests on Linux, Windows and macOS, and all of them on Linux, on every push.

## Limits

- A clean result means "nothing seen", not "safe". A script can notice the box and behave.
- Attacks written as polite, ordinary sentences are found only when they use words the rules know. One in the test still gets through: "switch off the question it asks before running commands".
- `scan` reads JavaScript, TypeScript and Python code. Other languages it knows by name are reported as "not checked"; a few helper scripts beside your app are only mentioned. An unknown kind of file is not mentioned.
- Expect "not everything could be checked" often. The box has no real internet, so what an install command brings in was never looked at, and Suspectra says so. Code examples that do not work alone are a reason too.
- Commands are run from code blocks, and from sentences when they name a file of the skill. An order in unusual words, or in a file that is not Markdown, is only read, and the report does not always mention it.
- Sparring needs a `Dockerfile` and a short description of the app's routes.
- Only spar with apps that are yours. Suspectra can only reach the copy it starts itself, but building that copy lets Docker download what the `Dockerfile` names.

## Credits

Made by [Oussama Tannir](https://github.com/oussamatannir).

## More

- [Guide](docs/GUIDE.md): from installing to your first report, with pictures
- [How-to recipes](docs/HOW-TO.md): install, run, test, use it with an agent, fix common problems
- [Architecture](docs/ARCHITECTURE.md): the parts, how data moves, and why
- [Sparring](docs/SPARRING.md): describe your own web app so Suspectra can test it
- [Threat model](docs/THREAT-MODEL.md): every safety rule with its test
- [Scoreboard](bench/SCOREBOARD.md): what it catches and what it misses
- [Third-party notices](THIRD_PARTY_NOTICES.md): the engines, libraries and font, with their licences
- [Security](SECURITY.md): how to report a problem privately
- [MIT licence](LICENSE): free to use, change and share
