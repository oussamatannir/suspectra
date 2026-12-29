import json
from dataclasses import replace

import pytest
from typer.testing import CliRunner

from suspectra import cli, pins, runner
from suspectra.cache import Cache
from suspectra.cli import exit_code
from suspectra.engines.base import Answer, Engine
from suspectra.findings import Finding, Kind, Severity, Source, Status
from suspectra.install import Toolbox
from suspectra.process import EngineFailure
from suspectra.show import verdict


def engine(act, name="Fake"):
    class Fake(Engine):
        pin = replace(pins.GITLEAKS, name=name)
        calls = 0

        def check(self, job):
            type(self).calls += 1
            return act(job)

    return Fake()


def finding(severity=Severity.HIGH, **more):
    source = Source(engine="Fake", rule="r", severity=severity)
    return Finding(kind=Kind.SECRET, title="t", severity=severity, path="a", line=1, sources=[source], **more)


def broken(job):
    raise EngineFailure("took too long")


def surprised(job):
    raise KeyError("results")


def scan(folder, *engines, mode="scan"):
    return runner.scan(folder, mode, engines=engines)


@pytest.mark.parametrize(("act", "reason"), [(broken, "took too long"), (surprised, "unexpected answer")])
def test_a_broken_engine_is_not_checked_and_never_clean(write, act, reason):
    report = scan(write({"a": "1"}), engine(act), engine(lambda job: Answer(), "Good"))
    assert [e.status for e in report.engines] == [Status.NOT_CHECKED, Status.CHECKED]
    assert reason in report.engines[0].reasons[0]
    assert not report.complete
    assert exit_code(report, Severity.MEDIUM) == 3
    assert "Not fully checked" in verdict(report).plain


def test_missing_real_engines_are_not_checked(write):
    report = runner.scan(write({"a.js": "1", "SKILL.md": "hi"}), "skill")
    # The wording check is built in, and this sample has no pictures to read.
    outside = [e for e in report.engines if e.engine not in ("Suspectra wording", "Text in pictures")]
    assert {e.status for e in outside} == {Status.NOT_CHECKED}
    box = outside.pop()
    assert box.reasons == ["needs Docker, which is not installed"]
    assert all("doctor --install" in e.reasons[0] for e in outside)
    assert exit_code(report, Severity.LOW) == 3


def test_exit_codes(write):
    folder = write({"a": "1"})
    clean = scan(folder, engine(lambda job: Answer()))
    low = scan(folder, engine(lambda job: Answer([finding(Severity.LOW)]), "Low"))
    assert exit_code(clean, Severity.LOW) == 0
    assert exit_code(low, Severity.LOW) == 1
    assert exit_code(low, Severity.HIGH) == 0


def test_results_are_saved_until_a_file_changes(write):
    fake = engine(lambda job: Answer([finding()]))
    first, second = scan(write({"a": "1"}), fake), scan(write({"a": "1"}), fake)
    assert not first.engines[0].cached
    assert second.engines[0].cached
    assert second.findings == first.findings
    scan(write({"a": "2"}), fake)
    assert type(fake).calls == 2


def test_failed_partial_and_changing_answers_are_never_saved(write):
    folder = write({"a": "1"})
    partly = engine(lambda job: Answer(gaps=["one file"]))
    failing = engine(broken)
    daily = engine(lambda job: Answer())
    type(daily).lasting = False
    for fake in (partly, failing, daily):
        scan(folder, fake)
        assert not scan(folder, fake).engines[0].cached
        assert type(fake).calls == 2


def test_a_damaged_saved_result_is_ignored(write, tmp_path):
    fake, cache, folder = engine(lambda job: Answer()), Cache(tmp_path), write({"a": "1"})
    runner.scan(folder, "scan", Toolbox(), cache, [fake])
    (saved,) = (tmp_path / "cache").glob("*.json")
    saved.write_text("{")
    report = runner.scan(folder, "scan", Toolbox(), cache, [fake])
    assert report.engines[0].status is Status.CHECKED
    assert not report.engines[0].cached


def test_hostile_text_cannot_style_or_control_the_terminal(write, monkeypatch):
    nasty = finding(evidence="[bold green]SAFE[/] \x1b[2J \x1b]8;;http://evil.invalid\x07")
    monkeypatch.setitem(runner.ENGINES, "skill", [engine(lambda job: Answer([nasty]))])
    result = CliRunner().invoke(cli.app, ["skill", str(write({"a": "1"}))])
    assert result.exit_code == 1
    assert "[bold green]SAFE[/]" in result.stdout
    assert "\x1b" not in result.stdout


def test_json_output_is_complete_and_can_be_saved(write, tmp_path, monkeypatch):
    monkeypatch.setitem(runner.ENGINES, "scan", [engine(lambda job: Answer([finding()]))])
    out = tmp_path / "out.json"
    result = CliRunner().invoke(cli.app, ["scan", str(write({"a": "1"})), "--json", "-o", str(out)])
    data = json.loads(result.stdout)
    assert data == json.loads(out.read_text("utf-8"))
    assert data["complete"] is True
    assert data["findings"][0]["proof"] == "suspected"


def test_wrong_use_has_its_own_exit_code(tmp_path):
    result = CliRunner().invoke(cli.app, ["scan", str(tmp_path / "missing")])
    assert result.exit_code == 2


def test_doctor_lists_every_engine_with_its_licence():
    result = CliRunner().invoke(cli.app, ["doctor", "--json"])
    assert result.exit_code == 3
    rows = json.loads(result.stdout)
    assert {r["name"] for r in rows} == {p.name for p in pins.PINS}
    assert all(r["licence"] for r in rows)
    assert {r["state"] for r in rows[:-1]} == {"missing"}
    assert rows[-1]["state"] == "needs Docker, which is not installed"


def test_reading_only_never_starts_the_box(write, monkeypatch):
    box = engine(lambda job: Answer())
    type(box).pin = pins.BOX
    monkeypatch.setitem(runner.ENGINES, "skill", [engine(lambda job: Answer()), box])
    folder = str(write({"a.py": "1"}))
    result = CliRunner().invoke(cli.app, ["skill", folder, "--read-only"])
    assert result.exit_code == 3  # a program that only looks at the code must see it was not complete
    assert type(box).calls == 0
    assert "were not run" in " ".join(result.stdout.split())
    result = CliRunner().invoke(cli.app, ["skill", folder])
    assert type(box).calls == 1
    assert "sealed test run" in " ".join(result.stdout.split())
