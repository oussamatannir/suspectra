"""Download the pinned engines, refuse any that is not the exact file we expect, and check before use."""

import hashlib
import io
import json
import os
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
from collections.abc import Callable
from enum import StrEnum
from http.client import HTTPException
from pathlib import Path, PurePosixPath

import uv

from suspectra import docker, pins
from suspectra.pins import Pin
from suspectra.process import EngineFailure

LOCK = Path(__file__).parent / "data" / "skillspector.lock"
MAX_DOWNLOAD = 200_000_000
Fetch = Callable[[str], bytes]


class InstallError(Exception):
    pass


class State(StrEnum):
    READY = "ready"
    MISSING = "missing"
    CHANGED = "changed since it was installed"
    UNSUPPORTED = "no version for this computer"
    NO_DOCKER = "needs Docker, which is not installed"
    STOPPED = "needs Docker, which is not running"


def home() -> Path:
    if chosen := os.environ.get("SUSPECTRA_HOME"):
        return Path(chosen).resolve()
    if os.name == "nt":
        return Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local") / "suspectra"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "suspectra"
    return Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share") / "suspectra"


def this_platform() -> str:
    system = {"win32": "windows", "darwin": "macos"}.get(sys.platform, "linux")
    arm = platform.machine().lower() in {"arm64", "aarch64"}
    return f"{system}-{'arm64' if arm and system != 'windows' else 'x64'}"


def fetch(url: str) -> bytes:
    """Download a file. When the connection breaks, go on from where it stopped."""
    if not url.startswith("https://"):
        raise InstallError("Only https downloads are allowed.")
    data = bytearray()
    for wait in (1, 2, 4, 8, 0):
        headers = {"User-Agent": "suspectra"} | ({"Range": f"bytes={len(data)}-"} if data else {})
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=60) as reply:  # noqa: S310
                if reply.status != 206:  # the server starts again from the beginning
                    data.clear()
                while block := reply.read1(1 << 20):
                    data += block
                    if len(data) > MAX_DOWNLOAD:
                        raise InstallError("download is far larger than expected")
                if not reply.length:  # bytes that were promised but did not come
                    return bytes(data)
                problem = "the connection was closed too early"
        except (OSError, HTTPException) as error:
            if isinstance(error, urllib.error.HTTPError) and error.code < 500:
                raise InstallError(f"download failed ({error})") from error
            problem = str(error)
        time.sleep(wait)
    raise InstallError(f"download failed ({problem})")


def _digest(files: dict[str, str]) -> str:
    return hashlib.sha256("".join(f"{p}\0{s}\n" for p, s in sorted(files.items())).encode()).hexdigest()


def _hash_folder(folder: Path) -> dict[str, str]:
    files = (p for p in folder.rglob("*") if p.is_file())
    return {p.relative_to(folder).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in files}


def _list_folder(folder: Path) -> dict[str, str]:
    """Every file with its size and the moment it was last changed. Quick, even for thousands of files."""
    seen, waiting = {}, [str(folder)]
    while waiting:
        with os.scandir(waiting.pop()) as entries:
            for entry in entries:
                if entry.is_dir(follow_symlinks=False):
                    waiting.append(entry.path)
                    continue
                about = entry.stat(follow_symlinks=False)
                path = Path(entry.path).relative_to(folder).as_posix()
                seen[path] = f"{about.st_size} {about.st_mtime_ns}"
    return seen


class Toolbox:
    def __init__(self, folder: Path | None = None, get: Fetch = fetch) -> None:
        self.folder = (folder or home()) / "engines"
        self.get = get

    def place(self, pin: Pin) -> Path:
        return self.folder / f"{pin.name.lower().replace(' ', '-')}-{pin.version}"

    def _record(self, pin: Pin) -> Path:
        """The fingerprints of the files as they were installed."""
        return self.folder / f"{self.place(pin).name}.json"

    def program(self, pin: Pin) -> Path:
        suffix = ".exe" if os.name == "nt" else ""
        if pin is pins.SKILLSPECTOR:
            return self.place(pin) / ("Scripts" if os.name == "nt" else "bin") / (pin.program + suffix)
        return self.place(pin) / (pin.program + suffix)

    def _fingerprints(self, pin: Pin) -> dict[str, str]:
        """What is compared before each use.

        SkillSpector comes with about 14,000 files of other packages. Reading them all could take minutes, so
        for those only the size and the time of the last change are compared.
        """
        place = self.place(pin)
        if pin is not pins.SKILLSPECTOR:
            return _hash_folder(place)
        seen = _list_folder(place)
        for package in (*place.glob("Lib/site-packages"), *place.glob("lib/python*/site-packages")):
            own = _hash_folder(package / "skillspector")
            seen |= {f"{package.relative_to(place).as_posix()}/skillspector/{p}": s for p, s in own.items()}
        return seen

    def _box_state(self) -> State:
        try:
            if not docker.running():
                return State.STOPPED
            made, record = docker.image(), self._record(pins.BOX)
        except docker.DockerProblem:
            return State.NO_DOCKER
        except EngineFailure:
            return State.STOPPED
        if not made or not record.is_file():
            return State.MISSING
        return State.READY if record.read_text("utf-8") == made else State.CHANGED

    def state(self, pin: Pin) -> State:
        if pin is pins.BOX:
            return self._box_state()
        if pin.assets and "any" not in pin.assets and this_platform() not in pin.assets:
            return State.UNSUPPORTED
        record = self._record(pin)
        if not record.is_file() or not self.place(pin).is_dir():
            return State.MISSING
        try:
            same = json.loads(record.read_text("utf-8")) == self._fingerprints(pin)
        except (OSError, ValueError):
            return State.CHANGED
        return State.READY if same else State.CHANGED

    def install(self, pin: Pin) -> None:
        self.folder.mkdir(parents=True, exist_ok=True)
        if pin is pins.BOX:
            try:
                self._record(pin).write_text(docker.build(), "utf-8")
            except EngineFailure as error:
                raise InstallError(str(error)) from error
            return
        place = self.place(pin)
        if place.exists():
            shutil.rmtree(place)
        if pin is pins.SKILLSPECTOR:
            self._install_skillspector(place)
        else:
            self._install_files(pin, place)
        record = json.dumps(self._fingerprints(pin))
        self._record(pin).write_text(record, "utf-8")

    def _install_files(self, pin: Pin, place: Path) -> None:
        wanted = pin.assets.get("any") or pin.assets.get(this_platform())
        if not wanted:
            raise InstallError("there is no version for this computer")
        asset, sha = wanted
        data = self.get(pin.url.replace("{asset}", asset))
        with tempfile.TemporaryDirectory(dir=self.folder) as temp:
            unpacked = Path(temp) / "unpacked"
            unpacked.mkdir()
            if pin is pins.APIIRO:
                files = _rules(data, pin.leave_out)
                got = _digest({name: hashlib.sha256(body).hexdigest() for name, body in files.items()})
                self._compare(sha, got)
                for name, body in files.items():
                    (unpacked / name).parent.mkdir(parents=True, exist_ok=True)
                    (unpacked / name).write_bytes(body)
            else:
                self._compare(sha, hashlib.sha256(data).hexdigest())
                _unpack(asset, data, unpacked, self.program(pin).name)
            _move(unpacked, place)

    @staticmethod
    def _compare(wanted: str, got: str) -> None:
        if wanted != got:
            raise InstallError(f"wrong fingerprint, refused (expected {wanted[:12]}…, got {got[:12]}…)")

    def _install_skillspector(self, place: Path) -> None:
        tool = uv.find_uv_bin()
        python = place / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        options = ["--require-hashes", "--no-build", "--no-deps", "--no-config", "--link-mode=copy"]
        options += ["--compile-bytecode"]  # nothing is written later, so any change after this is noticed
        for step in (
            [tool, "venv", "--no-config", "--python", sys.executable, str(place)],
            [tool, "pip", "install", *options, "--python", str(python), "-r", str(LOCK)],
        ):
            done = subprocess.run(step, capture_output=True, text=True, encoding="utf-8", errors="replace")
            if done.returncode:
                shutil.rmtree(place, ignore_errors=True)
                raise InstallError((done.stderr.strip().splitlines() or ["uv failed"])[-1][:300])


def _move(source: Path, place: Path) -> None:
    """Put the finished folder in place. Antivirus programs can hold new files briefly, so retry."""
    for wait in (0.5, 1, 2, 4, 0):
        try:
            if place.exists():  # a second install running at the same time got here first
                shutil.rmtree(place)
            source.replace(place)
            return
        except PermissionError:
            if not wait:
                raise
            time.sleep(wait)


def _rules(data: bytes, leave_out: tuple[str, ...]) -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        for member in archive:
            path = PurePosixPath(*PurePosixPath(member.name).parts[1:])  # drop GitHub's top folder
            wanted = (
                path.suffix == ".yml" and not path.name.endswith(".test.yml") and path.name not in leave_out
            )
            if not member.isfile() or ".." in path.parts or not (wanted or path.name == "LICENSE"):
                continue
            if (reader := archive.extractfile(member)) is not None:
                files[path.as_posix()] = reader.read()
    return files


def _unpack(asset: str, data: bytes, place: Path, program: str) -> None:
    if asset.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            archive.extractall(place)  # noqa: S202 - the fingerprint was checked first
    elif asset.endswith(".tar.gz"):
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            archive.extractall(place, filter="data")
    else:
        (place / program).write_bytes(data)
    if not (place / program).is_file():
        raise InstallError("the download does not contain the expected program")
    (place / program).chmod(0o755)
