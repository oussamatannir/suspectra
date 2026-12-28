"""Talk to Docker through its own command, and build the sealed box."""

import hashlib
import os
import shutil
import tempfile
from collections.abc import Sequence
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
    found = shutil.which("docker") or next((p for p in PLACES if Path(p).is_file()), None)
    if not found:
        raise DockerProblem("needs Docker, which is not installed")
    return found


def call(args: Sequence[str], timeout: float = 30, stdin: bytes = b"") -> Done:
    extra = {name: os.environ[name] for name in NEEDED if name in os.environ}
    with tempfile.TemporaryDirectory(prefix="suspectra-docker-", ignore_cleanup_errors=True) as work:
        return run([program(), *args], Path(work), timeout, stdin=stdin, extra=extra)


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
