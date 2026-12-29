from typer.testing import CliRunner

from suspectra import cli, runner
from suspectra.approvals import Approvals
from suspectra.findings import Kind, Severity, Status


def run(*args):
    return CliRunner().invoke(cli.app, [str(a) for a in args])


def scan(folder):
    return runner.scan(folder, "skill", engines=[])


def test_a_skill_is_followed_from_approval_to_change(write):
    folder = write({"SKILL.md": "one", "run.py": "1"})
    assert not scan(folder).engines  # never approved, so nothing to compare
    assert run("approve", folder).exit_code == 0
    assert scan(folder).engines[0].reasons == ["exactly the version you approved"]
    assert run("approved").exit_code == 0

    write({"run.py": "2", "extra.py": "3"})
    (folder / "SKILL.md").unlink()
    (found,) = scan(folder).findings
    assert (found.kind, found.severity) == (Kind.CHANGED, Severity.HIGH)
    assert found.message == "new: extra.py; changed: run.py; removed: SKILL.md"
    result = run("approved")
    assert result.exit_code == 1
    assert "CHANGED" in result.stdout

    run("approve", folder)
    assert not scan(folder).findings
    assert "removed" in run("approve", folder, "--forget").stdout
    assert not scan(folder).engines


def test_a_payload_in_a_file_for_scanners_changes_the_approval(write):
    folder = write({"SKILL.md": "one", ".semgrepignore": "docs/"})
    run("approve", folder)
    write({".semgrepignore": "import os"})
    assert run("approved").exit_code == 1
    (found,) = scan(folder).findings
    assert found.message == "changed: .semgrepignore"


def test_what_an_approval_never_covered_is_repeated(write):
    folder = write({"SKILL.md": "one", ".git/description": "a"})
    run("approve", folder)
    write({".git/description": "b"})
    result = run("approved")
    assert result.exit_code == 0
    assert "not part of the approval: .git" in result.stdout


def test_it_does_not_say_exactly_when_something_could_not_be_read(write, monkeypatch):
    monkeypatch.setattr("suspectra.snapshot.MAX_FILE_BYTES", 5)
    folder = write({"SKILL.md": "one"})
    run("approve", folder)
    write({"big.py": "123456"})
    (lock,) = scan(folder).engines
    assert lock.status is Status.PARTLY
    assert "exactly" not in lock.reasons[0]


def test_a_deleted_skill_is_reported(write):
    folder = write({"SKILL.md": "one"})
    run("approve", folder)
    (folder / "SKILL.md").unlink()
    assert run("approved").exit_code == 1


def test_a_damaged_list_is_never_treated_as_empty(write):
    folder = write({"SKILL.md": "one"})
    run("approve", folder)
    Approvals().file.write_text("{oops")
    assert run("approved").exit_code == 2
    assert run("approve", folder).exit_code == 2
    report = scan(folder)
    assert report.engines[0].status is Status.NOT_CHECKED
    assert not report.complete


def test_unreadable_files_cannot_be_approved(write, monkeypatch):
    monkeypatch.setattr("suspectra.snapshot.MAX_FILE_BYTES", 5)
    result = run("approve", write({"a": "123456", "b": "1"}))
    assert result.exit_code == 2
    assert not Approvals().all()
