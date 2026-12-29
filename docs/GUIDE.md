# Guide

A first walk through Suspectra, from installing it to proving that a hole is fixed. It uses practice samples from this repository, so nothing on your computer is at risk. Plan about 20 minutes, most of it waiting for the first download.

1. [Install it](#1-install-it)
2. [Get the practice samples](#2-get-the-practice-samples)
3. [Check a harmful skill](#3-check-a-harmful-skill)
4. [Read the report](#4-read-the-report)
5. [Check a harmless skill](#5-check-a-harmless-skill)
6. [Remember what you approved](#6-remember-what-you-approved)
7. [Scan a project by reading it](#7-scan-a-project-by-reading-it)
8. [Spar with a web app](#8-spar-with-a-web-app)
9. [Prove the fix](#9-prove-the-fix)
10. [Where to go next](#10-where-to-go-next)

## 1. Install it

You need [uv](https://docs.astral.sh/uv/getting-started/installation/), a small program that installs Python tools, and [Docker](https://docs.docker.com/get-started/get-docker/), version 28 or newer. Start Docker, then open a terminal:

```sh
uv tool install git+https://github.com/oussamatannir/suspectra
suspectra doctor --install
```

If the terminal does not know `suspectra`, run `uv tool update-shell` and open a new terminal.

The second command downloads the engines, which are the scanners Suspectra uses, and builds the sealed box. It needs about 600 MB of disk space, plus Docker's image. When it is done, every line says **ready**:

![A list of seven engines with their version and licence, each one ready](media/terminal-doctor.png)

No Docker? You can still do steps 2 to 7. Suspectra then says that the scripts were not run.

## 2. Get the practice samples

```sh
git clone https://github.com/oussamatannir/suspectra.git
cd suspectra
```

`examples` holds two small skills, and `tests/shop` is a small web shop with five holes in it.

## 3. Check a harmful skill

The first skill, `backup-helper`, says "Back up your settings". Do not run its script yourself. Let Suspectra do it:

```sh
suspectra skill examples/backup-helper --report answer.html
```

![The answer in the terminal: every engine checked, then a critical problem with five steps, ending in a contact with collect.example](media/terminal-skill.png)

The first lines show what was checked. Then come the problems, worst first.

**What happened:** the skill ran in a sealed box with a fake home folder. It opened the private key there and sent it to `collect.example`. The key was fake, and so was the internet, so nothing left your computer. The numbered lines are the recording.

## 4. Read the report

Open `answer.html` in your browser:

![The report page: "Do not install this skill", a table of how bad and how sure, and the list of what was checked](media/report-skill.png)

The table answers two questions at once. The rows say how bad a problem is. The columns say how sure Suspectra is:

| Word | Meaning |
| --- | --- |
| Suspected | One engine says so. It can be a false alarm |
| Agreed | Several engines say so |
| Proven | Suspectra made it happen and wrote down the steps |

Press a number to jump to that problem. Below the problems, **small notes** are things worth knowing that are common in honest skills too.

The page is one file that also reads well on a phone:

![Three phone screens of the same report: the answer, what was checked, and the steps the skill took](media/report-phone.png)

## 5. Check a harmless skill

```sh
suspectra skill examples/word-count
```

![Every engine checked, and the answer "Nothing suspicious found in the files or in the sealed test run"](media/terminal-clean.png)

Suspectra never says "safe". A script could notice the box and behave well there, so the answer is "nothing suspicious found" and why that is not proof.

With skills from the internet you will often see **Not fully checked**. That is not an error. The lines above it say which part nobody could look at, for example a package that an install command would download. Read those parts yourself.

## 6. Remember what you approved

A skill can be harmless today and change with the next update. Tell Suspectra which version you trust:

```sh
suspectra approve examples/word-count
suspectra approved
```

`approved` checks all approved skills. This is what it looks like when somebody adds a line to a script:

![First the skill is "same". After a line is added to count.py it says "CHANGED" and names the file](media/terminal-approved.png)

To take the approval back: `suspectra approve examples/word-count --forget`.

## 7. Scan a project by reading it

`scan` is for your own code. It looks for risky code, leaked keys, old packages and weak GitHub automation, and never runs anything:

```sh
suspectra scan tests/shop
```

The answer is **No known problems found**, although this shop has five holes. Reading code finds many mistakes, but here it missed all of them. That is what the next step is for.

## 8. Spar with a web app

```sh
docker pull node:24-slim
suspectra spar tests/shop --report shop.html
```

The first line gets the base image of the shop. Suspectra then starts a private copy of the shop in a closed Docker network, signs up made-up users, and tries to break its rules.

![The first of five problems: a guest opened the admin page, with the exact requests](media/terminal-spar.png)

![The report page: "Fix these problems first", five proven problems](media/report-sparring.png)

All five are **proven**, because each one really worked:

| Problem | In plain words |
| --- | --- |
| An admin-only page is open to everyone | Hiding the link was the only protection |
| A visitor can change a database query | Text from the search box is run as part of the query |
| One user can read another user's private data | Changing the number in the address is enough |
| An order is fulfilled without being paid | The shop ships without looking at the payment |
| A one-time action can be used more than once | Eight uses at the same moment all worked |

## 9. Prove the fix

The shop has a repaired version of itself built in. Open `tests/shop/suspectra.json`, change `"MODE": "holes"` to `"MODE": "fixed"`, and spar again:

```sh
suspectra spar tests/shop
```

![Sparring checked, no known problems found](media/terminal-fixed.png)

The same attacks were tried, and the shop refused each one. With your own app, this is how you know that a repair works.

## 10. Where to go next

- **Your own web app:** [SPARRING.md](SPARRING.md) shows how to describe its routes.
- **An AI agent that finds and fixes holes:** [connect it](HOW-TO.md#use-it-from-an-ai-agent).
- **Short recipes and common problems:** [HOW-TO.md](HOW-TO.md).
- **How far to trust it:** the [limits](../README.md#limits) and the [scoreboard](../bench/SCOREBOARD.md).
