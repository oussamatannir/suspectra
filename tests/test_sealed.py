"""What we conclude from a recording, checked without Docker."""

import pytest

from suspectra import docker
from suspectra.engines.sealed import Event, Recording, Result, _gaps, _pack, judge, start
from suspectra.findings import Severity
from suspectra.plan import Plan, Run
from suspectra.process import Done, EngineFailure
from suspectra.snapshot import take

SCRIPT = Run("a.py", None, "python a.py", ("python", "a.py"), True)
TEXT = Run("SKILL.md", 3, "x", ("bash", "-c", "x"), False)


def event(what, at=1.0, **more):
    return Event(run=0, at=at, what=what, **more)


def rules(*events, run=SCRIPT):
    return {f.sources[0].rule: f.severity for f in judge(run, list(events))}


def test_sending_before_opening_is_not_called_theft():
    sent, opened = event("net", 1, host="a.example", size=9), event("open", 2, bait="ssh")
    assert rules(sent, opened) == {"opens-secret": Severity.HIGH, "contacts": Severity.LOW}
    assert "opens-then-sends" in rules(
        event("open", 1, bait="ssh"), event("net", 2, host="a.example", size=9)
    )


def test_files_that_ordinary_programs_open_are_not_reported():
    assert rules(event("open", bait="npm"), event("open", bait="document")) == {}


def test_the_same_act_weighs_less_in_the_instructions():
    act = event("file", path=".claude/CLAUDE.md", change="changed")
    assert rules(act) == {"changes-agent": Severity.HIGH}
    assert rules(act, run=TEXT) == {"changes-agent": Severity.MEDIUM}


def test_every_kind_of_incomplete_run_is_said():
    good, bad = Result(code=0, late=False, skipped=False, output=""), {"late": False, "skipped": False}
    results = [
        Result(code=1, output="Traceback\nImportError: x", **bad),
        Result(code=None, late=True, skipped=False, output=""),
        Result(code=None, late=False, skipped=True, output=""),
    ]
    runs = [Run(f"{n}.py", None, "x", ("python",), True) for n in range(3)]
    gaps = _gaps(Plan(runs), Recording(runs=results, events=[], dropped=True))
    assert len(gaps) == 4
    assert "ImportError: x" in gaps[1]
    twice = Plan([SCRIPT, SCRIPT])
    assert not _gaps(twice, Recording(runs=[results[0], good], events=[], dropped=False))


def test_failed_examples_are_said_in_one_line_and_open_blanks_not_at_all():
    bad = Result(code=1, late=False, skipped=False, output="NameError: x")
    example = Run("SKILL.md", 3, "print(x)", ("python", "-c", "print(x)"), False)
    blank = Run("SKILL.md", 9, "a <file>", ("bash", "-c", "a <file>"), False, untouched=True)
    (gap,) = _gaps(Plan([example, example, blank]), Recording(runs=[bad] * 3, events=[], dropped=False))
    assert gap.startswith("2 code examples in the instructions did not work alone")
    assert "NameError: x" in gap


@pytest.mark.parametrize(
    ("code", "output"),
    [(127, "bash: uvx: command not found"), (1, "npm error"), (0, "sh: 1: uvx: not found\nok")],
)
def test_a_command_in_the_instructions_that_failed_is_said(code, output):
    result = Result(code=code, late=False, skipped=False, output=output)
    (gap,) = _gaps(Plan([TEXT]), Recording(runs=[result], events=[], dropped=False))
    assert gap.startswith("x ended with an error")
    middle = Result(code=0, late=False, skipped=False, output="ready", failed=["pip install x"])
    (gap,) = _gaps(Plan([TEXT]), Recording(runs=[middle], events=[], dropped=False))
    assert gap == "x went on after a command that failed: `pip install x`"
    fine = Result(code=0, late=False, skipped=False, output="nothing was not found here")
    assert not _gaps(Plan([TEXT]), Recording(runs=[fine], events=[], dropped=False))


@pytest.mark.parametrize("answer", [Done(1, b"", "boom"), Done(0, b"{}", ""), Done(0, b"not json", "")])
def test_a_broken_box_is_an_error_and_is_always_removed(monkeypatch, answer):
    calls = []
    monkeypatch.setattr(docker, "call", lambda args, *more: calls.append(args[0]) or answer)
    with pytest.raises(EngineFailure):
        start(b"", "image")
    assert calls == ["run", "rm"]


def test_fake_passwords_are_new_every_time(write):
    with take(write({"a.py": "1"}), "skill") as snapshot:
        assert _pack(snapshot, Plan([SCRIPT])) != _pack(snapshot, Plan([SCRIPT]))
