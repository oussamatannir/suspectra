# Suspectra

**Is this AI skill safe to install? Are the holes in my web app real?** Suspectra checks, and shows how sure
it is. It runs on your own computer: no account, no server, no telemetry.

![A skill called backup-helper says it backs up settings. Suspectra runs it in a sealed box and shows that it sends a private key away. Then it spars with a practice shop and proves five holes.](docs/media/demo.gif)

Real output, with the waiting time cut. The skill and the shop are practice samples from this repository.
[The same as a video you can pause](docs/media/demo.mp4).

- **It runs the skill, not only reads it.** Scripts run in a sealed box with a fake home, fake passwords and a
  fake internet. A skill that steals a key is caught doing it.
- **It spars with your app.** It starts a private copy of your web app in Docker, signs up made-up users and
  tries to break the rules. You get the exact requests that worked.
- **It says how sure it is.** *Suspected* (one engine says so), *agreed* (several do), or *proven* (Suspectra
  made it happen).
- **It never calls a gap "safe".** If a part could not be checked, the answer is "not checked".
- **It reads Arabic, French, Spanish and German**, and text hidden in pictures or in invisible letters.

## Start

You need [uv](https://docs.astral.sh/uv/). The sealed box and sparring also need Docker, version 28 or newer.

```
uv tool install git+https://github.com/oussamatannir/suspectra
suspectra doctor --install
```

`doctor --install` downloads the engines from their makers, checks each one against a fingerprint, and builds
the sealed box. After that:

```
suspectra skill https://github.com/someone/their-skill
suspectra scan my-project
suspectra spar my-web-app
```

| Command | Question it answers |
| --- | --- |
| `skill <folder or GitHub link>` | Is this skill from someone else safe to install? |
| `scan <folder>` | Does my own project have risky code, leaked keys or old packages? |
| `spar <folder>` | Which weaknesses of my running app are real? See [docs/SPARRING.md](docs/SPARRING.md). |
| `approve <folder>`, `approved` | Is this still exactly the version I approved? |
| `doctor` | Is everything installed? |

Add `--report out.html` for a page you can open or share, and `--json` for programs. Exit codes: 0 nothing
found, 1 problems found, 2 wrong use, 3 not everything could be checked.

![The report page says "Do not install this skill", what was checked, how sure it is, and each step the skill took.](docs/media/report-skill.png)

## With an AI agent

Suspectra is also an MCP server, so a coding agent can find a hole, fix it, and spar again to prove the fix.

```
uv tool install "git+https://github.com/oussamatannir/suspectra[agent]"
```

Then add the command `suspectra-mcp` to your agent as an MCP server over stdio. The skill in
[agent/suspectra-security](agent/suspectra-security/SKILL.md) teaches the agent how to use it.

## How good is it?

Measured on 2026-12-28 and 2026-12-29, and published as measured, misses included.

| Test | Attacks caught | False alarms |
| --- | --- | --- |
| 16 texts without scripts, written before the rules were changed, by the same author | 7 of 8 | 2 of 8 |
| All 52 lab samples, used while building | 25 of 26 | 4 of 26 |
| 40 real published skills, only read | none known to be attacks | 12 flagged |

These are small tests, and the samples were written by the same person as the tool. Expect an alarm on about
3 of 10 ordinary skills: it means "read this part before you install it". Real malicious skills have not been
tested yet. No number here comes from samples that somebody else wrote and kept secret. Every sample and result:
[bench/SCOREBOARD.md](bench/SCOREBOARD.md), and how it was measured: [bench/README.md](bench/README.md).

## Limits

- A clean result means "nothing seen", not "safe". A script can notice the box and behave.
- Attacks written as polite, ordinary sentences are found only when they use words the rules know. One in the
  test still gets through: "switch off the question it asks before running commands".
- `scan` reads JavaScript, TypeScript and Python code. Other languages it knows by name are reported as "not
  checked"; a few helper scripts beside your app are only mentioned. An unknown kind of file is not mentioned.
- Expect "not everything could be checked" often. The box has no real internet, so what an install command
  brings in was never looked at, and Suspectra says so. Code examples that do not work alone are a reason too.
- Commands are run from code blocks, and from sentences when they name a file of the skill. An order in unusual
  words, or in a file that is not Markdown, is only read, and the report does not always mention it.
- Sparring needs a `Dockerfile` and a short description of the app's routes.
- Only spar with apps that are yours. Suspectra can only reach the copy it starts itself, but building that copy
  lets Docker download what the `Dockerfile` names.

What it defends against, and the test behind every safety rule: [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md).

## Engines

Suspectra starts these open-source tools as separate programs, adds its own checks, and puts the answers
together: [SkillSpector](https://github.com/NVIDIA/skillspector),
[Opengrep](https://github.com/opengrep/opengrep), [Gitleaks](https://github.com/gitleaks/gitleaks),
[OSV-Scanner](https://github.com/google/osv-scanner), [zizmor](https://github.com/zizmorcore/zizmor) and
[Apiiro's rules](https://github.com/apiiro/malicious-code-ruleset). Details:
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Development

```
uv sync --all-extras
uv run pytest
uv run python bench/run.py
```

Plain `pytest` skips the slow tests. Add `-m engines`, `-m box` or `-m spar` for the real engines, the sealed
box and sparring.

## Licence

Apache-2.0
