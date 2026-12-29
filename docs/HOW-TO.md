# How-to recipes

New here? The [guide](GUIDE.md) walks through everything once, with pictures.

- [Install](#install)
- [Update or remove](#update-or-remove)
- [Check a skill before you install it](#check-a-skill-before-you-install-it)
- [Read a skill without running it](#read-a-skill-without-running-it)
- [Scan your own project](#scan-your-own-project)
- [Save a report](#save-a-report)
- [Notice when a skill changes](#notice-when-a-skill-changes)
- [Spar with your own app](#spar-with-your-own-app)
- [Use it from an AI agent](#use-it-from-an-ai-agent)
- [Use it in a script](#use-it-in-a-script)
- [Run the tests](#run-the-tests)
- [Measure the scoreboard again](#measure-the-scoreboard-again)
- [Fix common problems](#fix-common-problems)

## Install

You need [uv](https://docs.astral.sh/uv/getting-started/installation/), which also brings the right Python. For the sealed box and sparring, start [Docker](https://docs.docker.com/get-started/get-docker/) first, version 28 or newer.

```sh
uv tool install git+https://github.com/oussamatannir/suspectra
suspectra doctor --install
suspectra doctor
```

The last command lists every engine. All of them should say `ready`. The first install downloads a few hundred megabytes and can take several minutes.

## Update or remove

```sh
uv tool upgrade suspectra
suspectra doctor --install
```

To remove it:

```sh
uv tool uninstall suspectra
```

Then delete Suspectra's own folder, which holds the engines, saved answers and approvals:

| System | Folder |
| --- | --- |
| Windows | `%LOCALAPPDATA%\suspectra` |
| macOS | `~/Library/Application Support/suspectra` |
| Linux | `~/.local/share/suspectra` |

The sealed box is a Docker image. `docker images suspectra-box` shows it, and `docker rmi` with its name and tag removes it.

## Check a skill before you install it

Give the GitHub address of the skill's folder, or a folder on your computer:

```sh
suspectra skill https://github.com/oussamatannir/suspectra/tree/main/examples/backup-helper
suspectra skill path/to/some-skill
```

If a repository holds several skills, Suspectra lists their links so you can pick one. A branch name with a `/` in it does not work in a link: download that version and give the folder.

## Read a skill without running it

```sh
suspectra skill path/to/some-skill --read-only
```

This is faster and needs no Docker. The answer then says that the scripts were not run.

## Scan your own project

```sh
suspectra scan path/to/my-project
```

It looks for risky code, leaked keys, packages with known holes and weak GitHub automation. It never runs your code. Folders such as `node_modules` are left out, and it says so.

## Save a report

```sh
suspectra skill path/to/some-skill --report answer.html
suspectra skill path/to/some-skill --output answer.json
```

The HTML page is one file. It has no scripts and loads nothing from the internet, so you can open or send it safely.

## Notice when a skill changes

```sh
suspectra approve path/to/some-skill
suspectra approved
```

`approve` remembers this exact version. `approved` compares every approved skill with its files now, and exits with 1 when one changed. To take an approval back, use `suspectra approve path/to/some-skill --forget`.

## Spar with your own app

Try the practice shop first:

```sh
git clone https://github.com/oussamatannir/suspectra.git
cd suspectra
docker pull node:24-slim
suspectra spar tests/shop
```

For your own app, put a `suspectra.json` next to its `Dockerfile`. [SPARRING.md](SPARRING.md) explains every field.

## Use it from an AI agent

Suspectra is also an [MCP](https://modelcontextprotocol.io) server. Install it with the agent part:

```sh
uv tool install --force "git+https://github.com/oussamatannir/suspectra[agent]"
```

Add the command `suspectra-mcp` to your agent as an MCP server over stdio. Many agents read a file like this:

```json
{
  "mcpServers": {
    "suspectra": { "command": "suspectra-mcp" }
  }
}
```

The agent gets three tools: `check_skill`, `check_project` and `spar_app`. The skill in [agent/suspectra-security](../agent/suspectra-security/SKILL.md) teaches it how to find a hole, fix it and test again.

## Use it in a script

`--json` prints the whole answer for programs, and the exit code tells the result:

| Code | Meaning |
| --- | --- |
| 0 | Nothing found |
| 1 | Problems found |
| 2 | Wrong use, such as a folder that does not exist |
| 3 | Not everything could be checked |

A finding counts as a problem from `medium` up. To stop only for the worst ones:

```sh
suspectra scan path/to/my-project --json --fail-on high
```

## Run the tests

```sh
git clone https://github.com/oussamatannir/suspectra.git
cd suspectra
uv sync --all-extras
uv run pytest -n 3
```

This ends with `534 passed, 53 skipped`. The slower tests need the engines and Docker:

```sh
uv run suspectra doctor --install
docker pull node:24-slim
uv run pytest -m engines
uv run pytest -m box
uv run pytest -m spar
```

They end with `27 passed`, `22 passed` and `4 passed`. The code checks are:

```sh
uv run ruff format --check src tests bench
uv run ruff check src tests bench
uv run mypy
```

## Measure the scoreboard again

```sh
uv run python bench/run.py --out my-results
```

It checks all 52 lab samples, which takes a while, and writes `SCOREBOARD.md` and `results.json` into the folder you name. That folder must exist.

## Fix common problems

| What you see | What to do |
| --- | --- |
| `needs Docker, which is not running` | Start Docker and wait until it says it is running |
| `… is missing; run: suspectra doctor --install` | Run that command. It only downloads what is missing |
| `changed since it was installed` | A file of that engine is different from the one installed. `suspectra doctor --install` puts a fresh one there |
| `wrong fingerprint, refused` | The download was not the expected file. Try again; if it stays, report it |
| `Docker 28 or newer is needed` | Update Docker. Older versions cannot close the sparring network completely |
| `could not start the app image` | The build has no internet. Run `docker pull` for the image in the `FROM` line, and copy packages in instead of downloading them |
| `Not fully checked` | Not an error: the lines above it say which part was not checked, and why |
| `saved result, the files have not changed` | Add `--fresh` to check everything again |
| `suspectra` is not found after installing | Run `uv tool update-shell`, then open a new terminal |
