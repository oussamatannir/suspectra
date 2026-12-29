"""Docker is started outside the box, so it must be the real one and never a file from the checked folder."""

import os
import shutil
import sys
from pathlib import Path

import pytest

from suspectra import docker, process

REAL = docker.program  # the quick tests replace this function


@pytest.fixture
def planted(tmp_path, monkeypatch):
    """The user stands in a folder that brings its own Docker."""
    folder = tmp_path / "hostile"
    folder.mkdir()
    name = "docker.exe" if os.name == "nt" else "docker"
    shutil.copy(sys.executable, folder / name)
    (folder / name).chmod(0o755)
    monkeypatch.chdir(folder)
    # Some shells switch this habit of Windows off. An ordinary terminal does not.
    monkeypatch.delenv("NoDefaultCurrentDirectoryInExePath", raising=False)
    monkeypatch.setattr(docker, "PLACES", ())
    return folder / name


@pytest.mark.parametrize("path", ["", ".", "{here}", "nothing{sep}.{sep}{here}"])
def test_a_docker_in_the_current_folder_is_never_started(planted, monkeypatch, path):
    monkeypatch.setenv("PATH", path.format(sep=os.pathsep, here=planted.parent))
    with pytest.raises(docker.DockerProblem, match="not installed"):
        REAL()


def test_the_installed_docker_wins_and_is_a_full_address(planted, tmp_path, monkeypatch):
    real = tmp_path / "bin" / planted.name
    real.parent.mkdir()
    shutil.copy(planted, real)
    monkeypatch.setenv("PATH", os.pathsep.join([".", str(planted.parent), str(real.parent)]))
    assert REAL() == str(real)
    usual = tmp_path / "usual" / planted.name
    usual.parent.mkdir()
    shutil.copy(planted, usual)
    monkeypatch.setattr(docker, "PLACES", (str(usual),))
    assert REAL() == str(usual)


@pytest.mark.parametrize(
    ("answer", "wanted"),
    [
        ("unix:///home/me/.colima/docker.sock", "unix:///home/me/.colima/docker.sock"),
        ("npipe:////./pipe/dockerDesktopLinuxEngine", "npipe:////./pipe/dockerDesktopLinuxEngine"),
        ("ssh://me@server", None),
        ("", None),
    ],
)
def test_the_users_own_docker_setup_is_found_without_handing_on_the_home_folder(monkeypatch, answer, wanted):
    seen = []

    def fake(args, work, timeout, stdin=b"", extra=None):
        seen.append((args, extra))
        return process.Done(0, f"{answer}\n".encode() if "context" in args else b"", "")

    monkeypatch.delenv("DOCKER_HOST", raising=False)
    monkeypatch.setenv("DOCKER_CONTEXT", "mine")
    monkeypatch.setattr(docker, "program", lambda: f"/bin/docker-{answer}")
    monkeypatch.setattr(docker, "run", fake)
    docker.call(["version"])
    docker.call(["version"])
    asked, *calls = seen
    assert asked[1]["HOME"] == str(Path.home()) and asked[1]["DOCKER_CONTEXT"] == "mine"
    assert len(calls) == 2  # the address is asked for only once
    for _, extra in calls:
        assert extra.get("DOCKER_HOST") == wanted
        assert "HOME" not in extra and "DOCKER_CONTEXT" not in extra


def test_an_address_set_by_the_user_is_used_as_it_is(monkeypatch):
    seen = []
    monkeypatch.setenv("DOCKER_HOST", "tcp://127.0.0.1:2375")
    monkeypatch.setattr(docker, "program", lambda: "/bin/docker")
    monkeypatch.setattr(
        docker, "run", lambda args, *a, extra, **k: seen.append(extra) or process.Done(0, b"", "")
    )
    docker.call(["version"])
    assert [e["DOCKER_HOST"] for e in seen] == ["tcp://127.0.0.1:2375"]
