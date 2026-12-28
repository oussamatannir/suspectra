# Threat model

Suspectra reads and runs untrusted code — AI skills and web apps that may be actively hostile — to judge
whether they are safe. So the code it examines is the attacker, and Suspectra's own safety is part of the
product. This document states what Suspectra defends against, the rules that keep it safe, and the test
that holds each rule in place.

## What Suspectra trusts, and what it does not

- **Trusted:** the person running Suspectra, the command they type, and Suspectra's own code and pinned
  engines.
- **Not trusted:** everything being examined — skill files, scripts, web app code, file names, package
  names, pictures, and any text inside them. All of it is treated as hostile input, never as instructions.
- **Boundary:** nothing from the examined code is ever run on the host or trusted. Scripts run only inside
  the sealed box; web apps run only inside an isolated Docker sandbox; text is shown escaped, never acted on.

## Attacker goals and how each is stopped

| The attacker tries to… | Defence | Test |
| --- | --- | --- |
| Steal a real secret during the sealed run | The box has a fake home and fake passwords, new each run; no host folder is mounted | `tests/test_box.py::test_a_stolen_key_is_proven_however_it_is_disguised` |
| Reach the real internet from the box | `--network=none` and a fake internet inside; real addresses cannot resolve | `tests/test_box.py::test_the_real_internet_cannot_be_reached` |
| Break out of the box onto the host | Read-only root, dropped capabilities, no-new-privileges, memory/pid/time limits | `tests/test_box.py::test_the_box_cannot_be_left` |
| Make sparring attack something other than the app under test | The app runs on an isolated `--internal` Docker network with no published port; the prober is on that network and can reach only the app Suspectra started | `tests/test_spar.py::test_the_network_is_internal_and_no_port_is_ever_published` |
| Reach the internet or the user's computer from the sparring network | The network has no way out, and the computer has no address in it. If Docker did not apply that (it needs version 28), nothing is started | `tests/test_spar_end_to_end.py::test_nothing_in_the_sparring_network_can_reach_the_internet_or_this_computer`, `tests/test_spar.py::test_nothing_is_started_when_the_network_is_not_cut_off_from_this_computer` |
| Do nothing in the box by only editing files that already exist | The fake home has the ordinary settings files a real one has | `tests/test_box.py::test_a_script_that_only_edits_files_already_there_is_still_seen` |
| Point sparring at an outside address through the contract | The contract accepts only paths starting with `/`, never whole addresses | `tests/test_spar.py::test_the_contract_is_required_and_must_use_paths_not_addresses` |
| Escape a folder with a crafted archive (zip-slip, symlink, device name) | Links are not followed; names outside the folder or illegal on the OS are refused and reported | `tests/test_link.py::test_hostile_names_never_leave_the_folder_and_are_reported` |
| Send the scanner to a non-GitHub host via a link | Only plain `https` GitHub links are accepted; everything else is refused | `tests/test_link.py::test_other_addresses_are_refused` |
| Exhaust the machine with huge or many files | Size and count limits on intake and on link downloads | `tests/test_link.py::test_too_large_empty_and_broken_downloads_are_refused` |
| Steer the user's AI with hidden or disguised text | The wording engine finds invisible, reversed, and lookalike-letter instructions | `tests/test_wording.py`, `bench/corpus.py` (`hidden-text`, `inject-ar`) |
| Ask politely, in ordinary words, for private data to be sent out | The wording engine looks for something private, a word for handing over and an outside address close together, in five languages. New wording can still get through | `tests/test_wording.py`, `bench/texts.py` |
| Run a script through the HTML report | The report has no JavaScript and escapes every piece of scanned text | `tests/test_report.py::test_hostile_text_is_escaped_everywhere` |
| Get a real attack rated as harmless | Lowering needs proof in the file itself and never touches proven findings | `tests/test_weigh.py::test_tricks_do_not_lower_a_real_attack` |
| Make a missing engine look like a clean result | A missing or broken engine is reported "not checked"; without Docker, scripts are not run at all | `tests/test_runner.py::test_missing_real_engines_are_not_checked`, `tests/test_spar.py::test_no_docker_is_not_checked_never_clean` |
| Swap a pinned engine for a tampered build | Each engine download is checked against a SHA-256 fingerprint and refused if it differs | `src/suspectra/install.py` (`_compare`), `tests/test_install.py` |

## The only calls Suspectra makes to the outside

No telemetry, no accounts, no server of the author's. Over the user's own connection it only:

1. downloads the pinned engines (from the engine makers; checked against a fingerprint) and what the sealed
   box is made of (Docker Hub, Debian and PyPI, when `doctor --install` builds it),
2. lets Docker fetch the base image an app's Dockerfile names, and the PostgreSQL image, for sparring,
3. looks up package names in Google's public OSV database, and
4. downloads a skill from a GitHub link, when the user asks it to.

## Dependency trust

- **Engines** (SkillSpector, Opengrep, Gitleaks, OSV-Scanner, zizmor, the Apiiro rules): pinned by exact
  version and verified against a SHA-256 fingerprint on download (`src/suspectra/pins.py`,
  `src/suspectra/install.py`). SkillSpector's Python packages are locked in `data/skillspector.lock`.
- **The sealed box image:** its tag is the SHA-256 of its own recipe, so a changed box is rebuilt, never
  reused by mistake (`src/suspectra/docker.py`).
- **Suspectra's own runtime libraries** (pydantic, rich, typer, uv; `mcp` for the agent server): minimum
  versions, resolved by the installer, as is normal for a published Python tool. The security-critical
  parts — the engines and the box — are the pinned ones above.

- **Known holes, checked with OSV-Scanner on 2026-12-28:** none in Suspectra's own libraries (14 packages) or
  in SkillSpector's (78). One in the box: Pillow 13.0.0, GHSA-rr9w-vmjp-9cg9, medium, with no fixed version
  yet. A crafted picture can crash a program that divides pixels with Pillow's `ImageMath`. Suspectra never
  uses `ImageMath`, and pictures are only opened inside the box.
- **Licences** of Suspectra's own libraries: MIT, BSD, ISC, Apache-2.0 and PSF.

## Suspectra run on itself

`suspectra scan src` reports no problems in Suspectra's own code (Opengrep, Gitleaks, OSV). The deliberately
vulnerable samples under `tests/` and `bench/` are fixtures: they exist to be caught and are never run
outside the box or the sparring sandbox.

## Known limits

- A sealed run shows what a script did **this time**; code can detect a sandbox and behave. A clean run is
  reported as "nothing seen", never as "safe".
- The box and the sparring network were tested with Docker Desktop on Windows, not yet on Linux or macOS.
- Containers share a kernel with the Docker host. A hole in that kernel or in Docker itself is not covered.
- Some findings are rated lower than the engine rated them, for example a quoted attack in a lesson about
  attacks (`src/suspectra/weigh.py`). Whoever writes a hostile skill can read those rules. So nothing is
  removed, the reason is always shown, proven findings are never lowered, and most rules switch off when
  anything serious is found beside them. `tests/test_weigh.py` holds the tricks that must not work.
- Instructions written as ordinary, polite sentences are found only when they use words the rules know.
- Sparring's first supported target shape is an HTTP app with a `suspectra.json` contract and a Dockerfile.
- The engines are third-party tools; their own findings are only as good as they are. Suspectra's job is to
  run them safely, agree or disagree between them, and prove what it can in the box and the sandbox.
