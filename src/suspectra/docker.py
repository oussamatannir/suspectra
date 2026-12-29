"""Talk to Docker through its own command, and build the sealed box."""

import hashlib
import os
import tempfile
from collections.abc import Sequence
from functools import cache
from pathlib import Path

from suspectra.process import Done, EngineFailure, run

RECIPE = Path(__file__).parent / "box"
FILES = ("Dockerfile", "guard.py", "read_images.py", "requirements.lock")
PLACES = (
    r"C:\Program Files\Docker\Docker\resources\bin\docker.exe",
    "/usr/local/bin/docker",
    "/usr/bin/docker",
    "/opt/homebrew/bin/docker",
)
NEEDED = (
    "DOCKER_HOST",
    "DOCKER_CERT_PATH",
    "DOCKER_TLS_VERIFY",
    "ProgramFiles",
    "ProgramData",
    "XDG_RUNTIME_DIR",
)


class DockerProblem(EngineFailure):
    pass


def program() -> str:
    """Always a full address. Windows also looks in the current folder, which may be the one being checked."""
    name = "docker.exe" if os.name == "nt" else "docker"
    listed = [Path(folder) for folder in os.environ.get("PATH", "").split(os.pathsep) if folder]
    here = Path.cwd()
    folders = [folder for folder in listed if folder.is_absolute() and folder.resolve() != here.resolve()]
    for place in [*map(Path, PLACES), *(folder / name for folder in folders)]:
        if place.is_absolute() and place.is_file() and os.access(place, os.X_OK):
            return str(place)
    raise DockerProblem("needs Docker, which is not installed")


@cache
def _address(program: str, home: str, context: str) -> str:
    """Where the user's Docker listens. Many setups keep that in the home folder, which is then left alone."""
    extra = {name: home for name in ("HOME", "USERPROFILE")}
    extra |= {name: os.environ[name] for name in (*NEEDED, "DOCKER_CONFIG") if name in os.environ}
    extra |= {"DOCKER_CONTEXT": context} if context else {}
    with tempfile.TemporaryDirectory(prefix="suspectra-docker-", ignore_cleanup_errors=True) as work:
        asked = [program, "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"]
        done = run(asked, Path(work), 15, extra=extra)
    found = done.out.decode("utf-8", "replace").strip()
    return found if done.code == 0 and found.startswith(("unix://", "npipe://", "tcp://")) else ""


def call(args: Sequence[str], timeout: float = 30, stdin: bytes = b"") -> Done:
    docker = program()
    extra = {name: os.environ[name] for name in NEEDED if name in os.environ}
    if not extra.get("DOCKER_HOST"):
        address = _address(docker, str(Path.home()), os.environ.get("DOCKER_CONTEXT", ""))
        extra |= {"DOCKER_HOST": address} if address else {}
    with tempfile.TemporaryDirectory(prefix="suspectra-docker-", ignore_cleanup_errors=True) as work:
        return run([docker, *args], Path(work), timeout, stdin=stdin, extra=extra)


def tag() -> str:
    """The name of the box changes whenever its recipe does, so an old box is never used by mistake."""
    whole = b"".join((RECIPE / name).read_bytes().replace(b"\r\n", b"\n") for name in FILES)
    return f"suspectra-box:{hashlib.sha256(whole).hexdigest()[:16]}"


def running() -> bool:
    return call(["version", "--format", "{{.Server.Version}}"], 15).code == 0


def image_id(name: str) -> str:
    """The fingerprint of an image by name, or an empty string when it is not present."""
    done = call(["image", "inspect", "--format", "{{.Id}}", name], 15)
    return done.out.decode().strip() if done.code == 0 else ""


def image() -> str:
    """The fingerprint of the finished box, or an empty string when it is not built."""
    return image_id(tag())


def build() -> str:
    with tempfile.TemporaryDirectory(prefix="suspectra-box-", ignore_cleanup_errors=True) as folder:
        for name in FILES:
            (Path(folder) / name).write_bytes((RECIPE / name).read_bytes().replace(b"\r\n", b"\n"))
        done = call(["build", "--quiet", "--tag", tag(), folder], 1200)
    if done.code or not (made := image()):
        lines = [line for line in done.err.splitlines() if line.strip()]
        raise DockerProblem(f"could not build the box ({lines[-1] if lines else 'no explanation given'})")
    _forget_old_boxes()
    return made


def _forget_old_boxes() -> None:
    listed = call(["image", "ls", "--format", "{{.Repository}}:{{.Tag}}", "suspectra-box"]).out.decode()
    if old := [name for name in listed.split() if name.startswith("suspectra-box:") and name != tag()]:
        call(["image", "rm", *old], 60)
