"""What gets run in the box, decided without running anything."""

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
        (f"echo one echo {SAMPLE}", 4, False),
    ]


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
