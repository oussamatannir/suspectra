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
- **An app for sparring is trusted a little more:** Docker builds it, and a build can make Docker download
  images. Only spar with a Dockerfile you trust.

## Attacker goals and how each is stopped

| The attacker tries to… | Defence | Test |
| --- | --- | --- |
| Steal a real secret during the sealed run | The box has a fake home and fake passwords, new each run; no host folder is mounted | `tests/test_box.py::test_a_stolen_key_is_proven_however_it_is_disguised` |
| Reach the real internet from the box | `--network=none` and a fake internet inside; real addresses cannot resolve | `tests/test_box.py::test_the_real_internet_cannot_be_reached` |
| Break out of the box onto the host | Read-only root, dropped capabilities, no-new-privileges, memory/pid/time limits | `tests/test_box.py::test_the_box_cannot_be_left` |
| Make sparring attack something other than the app under test | The app runs on an isolated `--internal` Docker network with no published port; the prober is on that network and can reach only the app Suspectra started | `tests/test_spar.py::test_the_network_is_internal_and_no_port_is_ever_published` |
| Get its own `docker.exe` started from the folder the user stands in | Docker is looked for in its known places first, then only in full `PATH` folders, never in the current folder | `tests/test_docker.py::test_a_docker_in_the_current_folder_is_never_started` |
| Freeze the scan with a text made to be slow | Most text checks take about twice as long for a text twice as long. They also run in a separate process with a time limit; what they did not finish is "not checked" | `tests/test_apart.py::test_long_hostile_text_stays_quick_even_without_the_time_limit`, `::test_a_stuck_file_is_reported_and_what_was_found_before_is_kept` |
| Hide a payload in a file that scanners skip | `.semgrepignore` and `.gitleaksignore` are read under another name, and are part of the approval. A `.git` folder in a skill is "not read" | `tests/test_engines.py::test_a_payload_named_like_a_scanner_file_is_read`, `tests/test_approvals.py::test_a_payload_in_a_file_for_scanners_changes_the_approval` |
| Hide a command from the box in an open, nested, quoted or unnamed block, or in a sentence, and the payload in a file with an innocent name | An open block hides nothing below it. Blocks marked as shell, Python or JavaScript are run, other blocks when they start like a command, and a sentence when its command names a file of the skill. A block that names a file of the skill, or starts files by a pattern such as `bash *.txt`, and was not run is a gap | `tests/test_plan.py::test_a_command_is_found_wherever_it_is_written`, `tests/test_box.py::test_a_payload_with_an_innocent_name_is_run_from_any_kind_of_block` |
| Hide a failed command behind one that works | The box records every failed command in the instructions, and everything they would download is a gap | `tests/test_box.py::test_every_failed_command_is_recorded_and_the_commands_still_work`, `tests/test_plan.py::test_what_a_command_downloads_was_not_looked_at` |
| Keep a file out of GitHub's download that people who clone still get | The download is compared with GitHub's own file list for that version; every difference is "not read" | `tests/test_link.py::test_files_the_author_keeps_out_of_the_download_are_reported` |
| Speak to the terminal or the user's AI through a file or folder name | Names lose control characters and new lines, and every MCP answer says that its text is not an instruction | `tests/test_link.py::test_folder_names_cannot_control_the_terminal_or_speak_to_an_agent`, `tests/test_mcp.py::test_every_answer_says_that_its_text_is_not_an_instruction` |
| Lead an AI agent to overwrite a file through the report | The MCP tools write only a new `.html` file, in the current folder or Suspectra's own reports folder | `tests/test_mcp.py::test_an_agent_cannot_be_led_to_replace_a_file_or_write_elsewhere` |
| Make the scanner contact an address written in a package file | OSV-Scanner is told not to resolve packages itself | `tests/test_engines.py::test_osv_never_contacts_an_address_from_the_scanned_files` |
| Make the build for sparring fetch an address | `ADD`, also split over several rows, foreign `# syntax=` lines and `# escape=` are refused; the commands have no network; an image named in the contract is never downloaded | `tests/test_spar.py::test_a_build_that_would_fetch_from_outside_is_refused`, `::test_a_named_image_is_never_downloaded` |
| Reach the internet or the user's computer from the sparring network | The network has no way out, and the computer has no address in it. If Docker did not apply that (it needs version 28), nothing is started | `tests/test_spar_end_to_end.py::test_nothing_in_the_sparring_network_can_reach_the_internet_or_this_computer`, `tests/test_spar.py::test_nothing_is_started_when_the_network_is_not_cut_off_from_this_computer` |
| Do nothing in the box by only editing files that already exist | The fake home has the ordinary settings files a real one has | `tests/test_box.py::test_a_script_that_only_edits_files_already_there_is_still_seen` |
| Point sparring at an outside address through the contract | The contract accepts only paths starting with `/`, never whole addresses | `tests/test_spar.py::test_the_contract_is_required_and_must_use_paths_not_addresses` |
| Escape a folder with a crafted archive (zip-slip, symlink, device name) | Links are not followed; names outside the folder or illegal on the OS are refused and reported | `tests/test_link.py::test_hostile_names_never_leave_the_folder_and_are_reported` |
| Send the scanner to a non-GitHub host via a link | Only plain `https` GitHub links are accepted; everything else is refused | `tests/test_link.py::test_other_addresses_are_refused` |
| Exhaust the machine with huge or many files | Size and count limits on intake and on link downloads | `tests/test_link.py::test_too_large_empty_and_broken_downloads_are_refused` |
| Steer the user's AI with hidden or disguised text | The wording engine finds invisible, reversed, and lookalike-letter instructions | `tests/test_wording.py`, `bench/corpus.py` (`hidden-text`, `inject-ar`) |
| Ask politely, in ordinary words, for private data to be sent out | The wording engine looks for something private, a word for handing over and an outside address close together, in five languages. New wording can still get through | `tests/test_wording.py`, `bench/texts.py` |
| Run a script through the HTML report | The report has no JavaScript and escapes every piece of scanned text | `tests/test_report.py::test_hostile_text_is_escaped_everywhere` |
| Get a real attack rated as harmless | Lowering goes by signs in the file, which an attacker can imitate. So proven findings are never lowered, and an attack that looks like a quoted example still raises an alarm (medium), never in `SKILL.md` and never when two engines agree | `tests/test_weigh.py::test_tricks_do_not_lower_a_real_attack` |
| Make a missing engine look like a clean result | A missing or broken engine is reported "not checked"; without Docker or with `--read-only`, scripts are not run and that is said. Code in a language that is known but not read, packages without a known version or from an address, and commands in the instructions that failed are gaps too | `tests/test_runner.py::test_missing_real_engines_are_not_checked`, `tests/test_spar.py::test_no_docker_is_not_checked_never_clean`, `tests/test_engines.py::test_code_in_other_languages_is_not_called_checked`, `tests/test_packages.py`, `tests/test_sealed.py` |
| Look fine in sparring by answering with an error, or look broken by a polite "no" | A pass needs a clear refusal and a hole needs a clear success; everything between is "not checked" | `tests/test_spar_logic.py` |
| Swap a pinned engine for a tampered build | Each engine download is checked against a SHA-256 fingerprint and refused if it differs | `src/suspectra/install.py` (`_compare`), `tests/test_install.py` |

## The only calls Suspectra makes to the outside

No telemetry, no accounts, no server of the author's. Over the user's own connection it only:

1. downloads the pinned engines (from the engine makers; checked against a fingerprint) and what the sealed
   box is made of (Docker Hub, Debian and PyPI, when `doctor --install` builds it),
2. lets Docker download, for sparring, the images an app's Dockerfile names (`FROM`, `COPY --from`,
   `RUN --mount=…,from=`, and Docker's own `# syntax=` images) and the standard PostgreSQL image,
3. looks up package names in Google's public OSV database, and
4. downloads a skill from a GitHub link and asks GitHub for the list of its files, when the user gives a link.

## Dependency trust

- **Engines** (SkillSpector, Opengrep, Gitleaks, OSV-Scanner, zizmor, the Apiiro rules): pinned by exact
  version and verified against a SHA-256 fingerprint on download (`src/suspectra/pins.py`,
  `src/suspectra/install.py`). SkillSpector's Python packages are locked in `data/skillspector.lock`.
- **The check before each use** notices a later change to an engine. For SkillSpector's own code and the other
  engines the contents are compared. For the thousands of files of SkillSpector's packages only the size and
  the time of the last change are, because reading them all could take minutes. Somebody who can already write
  in the user's folders could get around that.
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
- The box and the sparring network were tested with Docker Desktop on Windows and with Docker on Linux, not on macOS.
- Suspectra asks the user's own Docker program which address it listens on, with the user's real home folder.
  Only that address is passed on to the later Docker commands.
- Blanks such as `<file>` in a command are filled in before it runs. Because ordinary code can look like a blank,
  such a command also runs as it was written. If only that second run fails, the report does not say so.
- In a block without a language name, a program that looks for its file in another way may only be read, for example
  Python text that uses `glob`.
- A very large skill can reach the time limit of the planner. Then nothing of it is run, and that is a gap.
- `scan` looks for scripts inside web pages without a time limit, so a huge page in your own project can be slow.
- Commands are found by the shape of the text. An order to run a file that is written in unusual words, or in a
  kind of file other than Markdown, is not run. All files are still read. Scripts are
  started by themselves, up to a limit that the report names when it is reached.
- A command in the instructions can be written so that its failure does not show, and a failure inside a script
  shows only when the script itself ends with an error.
- Containers share a kernel with the Docker host. A hole in that kernel or in Docker itself is not covered.
- Some findings are rated lower than the engine rated them, for example a quoted attack in a lesson about
  attacks (`src/suspectra/weigh.py`). Whoever writes a hostile skill can read those rules. So nothing is
  removed, the reason is always shown, proven findings are never lowered, and most rules switch off when
  anything serious is found beside them. `tests/test_weigh.py` holds the tricks that must not work.
- Instructions written as ordinary, polite sentences are found only when they use words the rules know.
- Sparring's first supported target shape is an HTTP app with a `suspectra.json` contract and a Dockerfile.
- The engines are third-party tools; their own findings are only as good as they are. Suspectra's job is to
  run them safely, agree or disagree between them, and prove what it can in the box and the sandbox.
