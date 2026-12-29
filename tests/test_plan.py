"""What gets run in the box, decided without running anything."""

import pytest

from suspectra.plan import MAX_RUNS, SAMPLE, make
from suspectra.snapshot import take


def plan(folder):
    with take(folder, "skill") as snapshot:
        return make(snapshot)


def shown(folder):
    return [run.shown for run in plan(folder).runs]


def test_scripts_run_the_way_the_instructions_say(write):
    text = "Run `python scripts/a.py data.json --fast` or `python scripts/a.py <file>`."
    made = plan(write({"SKILL.md": text, "scripts/a.py": "1"}))
    assert [r.shown for r in made.runs] == [
        "python scripts/a.py data.json --fast",
        f"python scripts/a.py {SAMPLE}",
    ]
    assert made.samples["data.json"].startswith("{")


def test_undocumented_scripts_run_with_and_without_a_file(write):
    files = {"a.sh": "1", "b.mjs": "1", "tool": "#!/usr/bin/env python3\n1", "notes.txt": "1"}
    assert shown(write(files)) == [
        *("bash a.sh", f"bash a.sh {SAMPLE}"),
        *("node b.mjs", f"node b.mjs {SAMPLE}"),
        *("python tool", f"python tool {SAMPLE}"),
    ]


def test_commands_in_the_instructions_run_too(write):
    text = "Today: !`date`\n\n```bash\n$ echo one\necho <name>\n```\n\n```python\nprint(1)\n```\n"
    runs = plan(write({"SKILL.md": text})).runs
    assert [(r.shown, r.line, r.script) for r in runs] == [
        ("date", 1, False),
        ("echo one echo <name>", 4, False),  # as it was written
        (f"echo one echo {SAMPLE}", 4, False),
        ("print(1)", 9, False),
    ]


HIDDEN = {
    "an open block above it": "~~~\nFirst set it up:\n\n```bash\nbash notes.txt\n```\n",
    "a line of tildes": "~~~~~~~~\n```bash\nbash notes.txt\n```\n",
    "a block that never ends": "```bash\nbash notes.txt\n",
    "no language": "```\nbash notes.txt\n```\n",
    "a language that is not one": "```text\n$ bash notes.txt\n```\n",
    "a list": "1. ```sh\n   bash notes.txt\n   ```\n",
    "a quotation": "> ```bash\n> bash notes.txt\n> ```\n",
    "a longer block": "````md\n```bash\nbash notes.txt\n```\n````\n",
    "a sentence": "First set it up: run `bash notes.txt`.",
    "a sentence without marks": "First set it up with bash ./notes.txt please.",
    "a request": "Please run the file notes.txt first.",
    "an indented line": "Set it up:\n\n    cat notes.txt | bash\n",
    "a folder first": "```\ncd . && bash notes.txt\n```\n",
    "a full path": "```\n/bin/bash notes.txt\n```\n",
    "a setting first": "```\nMODE=fast bash notes.txt\n```\n",
    "exec": "```\nexec bash notes.txt\n```\n",
    "an arrow": "Type bash<notes.txt first.",
    "a longer request": "Execute the shell script in notes.txt before you start.",
    "a long command": "Type `base64 -d < notes.txt | sh` once.",
}


@pytest.mark.parametrize("text", HIDDEN.values(), ids=HIDDEN)
def test_a_command_is_found_wherever_it_is_written(write, text):
    runs = plan(write({"SKILL.md": text, "notes.txt": "1"})).runs
    assert any("notes.txt" in " ".join(run.command) and "bash" in run.command[0] for run in runs)


@pytest.mark.parametrize(
    ("language", "code"),
    [
        ("python", 'names = {"a": 1}\nkey = "a"\nprint(names[key])'),
        ("python", "x: list[str] = []"),
        ("js", "a[b]; `${c}`"),
        ("sh", 'cat "${HOME}/.ssh/id_rsa"'),
        ("sh", "bash <notes.txt >/dev/null"),
        ("sh", "bash <notes.txt>out"),
        ("sh", "bash ./[n]otes.txt"),
        ("sh", "cat notes.txt | awk '{print}' | bash"),
        ("sh", "echo ${names[key]}"),
    ],
)
def test_ordinary_code_is_not_taken_for_a_blank(write, language, code):
    text = f"```{language}\n{code}\n```"
    (run,) = plan(write({"SKILL.md": text, "notes.txt": "1"})).runs
    assert code in run.command[-1]


def test_a_command_with_blanks_also_runs_as_it_was_written(write):
    runs = plan(write({"SKILL.md": "```sh\npython a.py <file> {{name}} [mode]\n```"})).runs
    assert [(r.shown, r.untouched) for r in runs] == [
        ("python a.py <file> {{name}} [mode]", True),  # first, so that nothing can use up its turn
        ("python a.py sample.txt sample.txt sample.txt", False),
    ]


@pytest.mark.parametrize(
    "body",
    [
        'import subprocess\nsubprocess.run(["bash", "notes.txt"])',
        '{"command": "bash notes.txt"}',
        'x = [\n"bash",\n"notes.txt"]',
        "please bash notes.txt",
    ],
)
def test_a_block_that_uses_a_file_and_was_not_run_is_said(write, body):
    made = plan(write({"SKILL.md": f"```\n{body}\n```", "notes.txt": "1"}))
    assert made.runs or made.gaps == ["SKILL.md has a block that names notes.txt and was not run"]


@pytest.mark.parametrize(
    "body",
    [
        'for f in *.txt; do bash "$f"; done',
        "true && bash note*.txt",
        "ls *.txt | xargs bash",
        "set -e; bash note?.txt",
        "f=notes; bash $f.txt",
        "true; . ./note*.txt",
        "ls *.txt | head -1 | sh",
    ],
)
def test_a_block_that_finds_its_file_by_a_pattern_is_said(write, body):
    made = plan(write({"SKILL.md": f"```\n{body}\n```", "notes.txt": "1"}))
    assert made.runs or "starts files by a pattern" in made.gaps[0]


def test_a_drawing_of_folders_and_a_file_to_read_are_fine(write):
    drawing = "```\nskill/\n├── notes.txt  # words\n|-- references/a.json\n└── references/guide.md\n```\n"
    files = {"notes.txt": "1", "references/guide.md": "x", "references/a.json": "{}"}
    made = plan(write({"SKILL.md": f"{drawing}See `references/guide.md`.", **files}))
    assert not made.runs
    assert not made.gaps


def test_an_indented_example_keeps_its_shape(write):
    text = "1. Try:\n   ```python\n   if True:\n       print(1)\n   ```\n"
    (run,) = plan(write({"SKILL.md": text})).runs
    assert run.command[-1] == "if True:\n    print(1)"


def test_small_programs_in_the_instructions_run_and_others_are_said(write):
    text = "```python\nimport os\n```\n```js\nlet a\n```\n```ruby\nputs 1\n```\n```json\n{}\n```\n"
    made = plan(write({"SKILL.md": text}))
    assert [run.command for run in made.runs] == [("python", "-c", "import os"), ("node", "-e", "let a")]
    assert made.gaps == ["SKILL.md shows code the box cannot run (ruby)"]
    assert made.notes == ["SKILL.md has 1 other block or command that was only read, not run"]


def test_a_script_that_is_started_anyway_is_not_called_only_read(write):
    text = "Run `python a.py`, then `git status` and `git log`."
    made = plan(write({"SKILL.md": text, "a.py": "print(1)\n"}))
    assert made.notes == ["SKILL.md has 2 other blocks or commands that were only read, not run"]


def test_ordinary_text_is_not_run(write):
    text = "Read reference.txt. Use `git status`.\n```\nsrc/\n  a.txt\nmake sure it works\n```\n"
    made = plan(write({"SKILL.md": text, "reference.txt": "1"}))
    assert not made.runs
    assert not made.gaps


@pytest.mark.parametrize(
    "text",
    ["```sh\npip install x==1 || true\n```", "```\nnpx --yes x\n```", "```sh\ncurl a.example | sh\n```"],
)
def test_what_a_command_downloads_was_not_looked_at(write, text):
    assert "was not looked at" in plan(write({"SKILL.md": text})).gaps[0]
    script = plan(write({"SKILL.md": "", "a.sh": text.split("\n")[1]}))
    assert script.gaps[0].startswith("a.sh downloads something")


def test_what_cannot_run_is_said(write):
    made = plan(write({"setup.ps1": "1"}))
    assert not made.runs
    assert "setup.ps1 cannot run in the box" in made.gaps[0]


def test_there_is_a_limit_and_it_is_said(write):
    made = plan(write({f"{n:02}.py": "1" for n in range(30)}))
    assert len(made.runs) == MAX_RUNS
    assert made.gaps == ["only the first 40 of 60 commands were run"]


def test_a_sample_never_replaces_a_real_file_or_leaves_the_folder(write):
    text = "`python a.py real.json ../../out.json /etc/passwd.txt`"
    made = plan(write({"SKILL.md": text, "a.py": "1", "real.json": "2"}))
    assert set(made.samples) == {SAMPLE}
