import os
import subprocess

import pytest

from suspectra import snapshot
from suspectra.snapshot import IntakeError, take


def link(target, place) -> None:
    """A folder link. Windows allows "junctions" without administrator rights."""
    if os.name == "nt":
        subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(place), str(target)], check=True, capture_output=True
        )
    else:
        place.symlink_to(target, target_is_directory=True)


def test_links_to_other_folders_are_not_followed(write, tmp_path):
    private = tmp_path / "private"
    private.mkdir()
    (private / "diary.txt").write_text("private")
    folder = write({"a.txt": "hello"})
    link(private, folder / "innocent")
    with take(folder, "skill") as taken:
        assert set(taken.files) == {"a.txt"}
        assert taken.unread == ["innocent (a link; links are not followed)"]


def test_copy_is_deleted_afterwards_and_original_is_untouched(write):
    folder = write({"a.txt": "hello"})
    with pytest.raises(RuntimeError), take(folder, "scan") as taken:
        root = taken.root
        assert (root / "a.txt").read_text() == "hello"
        raise RuntimeError
    assert not root.parent.exists()
    assert (folder / "a.txt").read_text() == "hello"


def test_too_large_files_are_reported_not_ignored(write, monkeypatch):
    monkeypatch.setattr(snapshot, "MAX_FILE_BYTES", 10)
    with take(write({"big.txt": "x" * 11, "ok.txt": "x" * 10}), "scan") as taken:
        assert set(taken.files) == {"ok.txt"}
        assert taken.unread[0].startswith("big.txt (larger than")


@pytest.mark.parametrize(("name", "value"), [("MAX_FILES", 1), ("MAX_TOTAL_BYTES", 3)])
def test_huge_folders_are_refused(write, monkeypatch, name, value):
    monkeypatch.setattr(snapshot, name, value)
    with pytest.raises(IntakeError), take(write({"a": "xx", "b": "xx"}), "scan"):
        pass


def test_missing_or_empty_folder_is_an_error(tmp_path):
    for folder in (tmp_path / "nope", tmp_path):
        with pytest.raises(IntakeError), take(folder, "scan"):
            pass


def test_downloaded_folders_are_left_out_for_projects_but_never_for_skills(write):
    folder = write({"a.js": "1", "node_modules/x/i.js": "2", ".git/config": "3"})
    with take(folder, "scan") as taken:
        assert set(taken.files) == {"a.js"}
        assert len(taken.notes) == 2
        assert not taken.left_out
    with take(folder, "skill") as taken:
        assert set(taken.files) == {"a.js", "node_modules/x/i.js"}
        assert taken.left_out[0].startswith(".git/ (")


def test_files_that_switch_scanners_off_are_not_obeyed(write):
    with take(write({"a.js": "1", ".semgrepignore": "*", "x/.gitleaksignore": "+"}), "skill") as taken:
        assert set(taken.files) == {"a.js", ".semgrepignore", "x/.gitleaksignore"}
        assert taken.place("x/.gitleaksignore").read_text() == "+"
        on_disk = {p.relative_to(taken.root).as_posix() for p in taken.root.rglob("*") if p.is_file()}
        assert not on_disk & {".semgrepignore", "x/.gitleaksignore"}
        assert {taken.real_name(p) for p in on_disk} == set(taken.files)
        assert len(taken.notes) == 2


def test_fingerprint_follows_names_and_contents(write):
    seen = set()
    for files in ({"a": "1"}, {"a": "2"}, {"a": "1", "b": ""}):
        with take(write(files), "scan") as taken:
            seen.add(taken.fingerprint)
    assert len(seen) == 3
