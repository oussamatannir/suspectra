"""Safe intake: copy the target into a private folder, so every engine sees the same files."""

import hashlib
import os
import secrets
import shutil
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

MAX_FILES = 20_000
MAX_FILE_BYTES = 25_000_000
MAX_TOTAL_BYTES = 500_000_000

# Downloaded or generated folders. Left out only for your own project: a hostile skill could hide there.
GENERATED = {"node_modules", ".venv", "venv", "__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache"}
# A scanned folder must not be able to switch a scanner off. The engines' other settings files are
# disabled by command-line options; these two have no such option, so they are copied under another name.
SWITCH_OFF_FILES = {".semgrepignore", ".gitleaksignore"}


class IntakeError(Exception):
    """The target cannot be scanned at all."""


@dataclass
class Snapshot:
    root: Path
    mode: str
    name: str = ""  # the folder's own name
    files: dict[str, str] = field(default_factory=dict)  # relative path -> SHA-256
    stored: dict[str, str] = field(default_factory=dict)  # relative path -> the other name it has in `root`
    unread: list[str] = field(default_factory=list)
    left_out: list[str] = field(default_factory=list)  # parts of a skill that are never looked at
    notes: list[str] = field(default_factory=list)

    @property
    def fingerprint(self) -> str:
        listing = "".join(f"{path}\0{sha}\n" for path, sha in sorted(self.files.items()))
        return hashlib.sha256(listing.encode("utf-8", "surrogatepass")).hexdigest()

    def place(self, path: str) -> Path:
        """Where the copy of this file is."""
        return self.root / self.stored.get(path, path)

    def real_name(self, stored: str) -> str:
        name = stored.replace("\\", "/")
        return next((path for path, other in self.stored.items() if other == name), stored)

    def with_suffix(self, suffixes: set[str]) -> set[str]:
        return {p for p in self.files if Path(p).suffix.lower() in suffixes}


def _is_text(name: str) -> bool:
    try:
        name.encode()
    except UnicodeEncodeError:
        return False
    return True


def _copy(source: Path, target: Path) -> tuple[str, int]:
    """Copy at most the allowed size, even if the file grows while we read it."""
    sha, size = hashlib.sha256(), 0
    target.parent.mkdir(parents=True, exist_ok=True)
    with source.open("rb") as reader, target.open("xb") as writer:
        while block := reader.read(1 << 20):
            size += len(block)
            if size > MAX_FILE_BYTES:
                break
            sha.update(block)
            writer.write(block)
    if size > MAX_FILE_BYTES:
        target.unlink()
        raise OverflowError
    return sha.hexdigest(), size


def _fill(snapshot: Snapshot, target: Path) -> None:
    total = 0
    folders = [target]
    while folders:
        folder = folders.pop()
        try:
            entries = sorted(os.scandir(folder), key=lambda e: e.name)
        except OSError as error:
            snapshot.unread.append(
                f"{folder.relative_to(target).as_posix()}/ (cannot open: {error.strerror})"
            )
            continue
        for entry in entries:
            path = Path(entry.path)
            relative = path.relative_to(target).as_posix()
            if not _is_text(relative):
                snapshot.unread.append(f"{relative} (a name that is not valid text)")
            elif entry.is_symlink() or entry.is_junction():
                snapshot.unread.append(f"{relative} (a link; links are not followed)")
            elif entry.is_dir(follow_symlinks=False):
                if entry.name.lower() == ".git" and snapshot.mode == "scan":
                    snapshot.notes.append(
                        f"{relative}/ was left out: Git's own files and history are not checked"
                    )
                elif entry.name.lower() == ".git":  # a script of the skill could keep its payload there
                    snapshot.left_out.append(
                        f"{relative}/ (Git's own files; for a full check, give the GitHub link or a copy "
                        "without this folder)"
                    )
                elif snapshot.mode == "scan" and entry.name in GENERATED:
                    snapshot.notes.append(f"{relative}/ was left out: downloaded or generated files")
                else:
                    folders.append(path)
            elif not entry.is_file(follow_symlinks=False):
                snapshot.unread.append(f"{relative} (not a normal file)")
            else:
                if entry.name.lower() in SWITCH_OFF_FILES:
                    snapshot.notes.append(
                        f"{relative} was read but not obeyed: it tells a scanner what to skip"
                    )
                    other = f"{entry.name.lstrip('.')}-{secrets.token_hex(8)}.txt"
                    snapshot.stored[relative] = path.with_name(other).relative_to(target).as_posix()
                if len(snapshot.files) >= MAX_FILES:
                    raise IntakeError(
                        f"This folder has more than {MAX_FILES:,} files. Choose a smaller folder."
                    )
                try:
                    sha, size = _copy(path, snapshot.place(relative))
                except OverflowError:
                    snapshot.unread.append(f"{relative} (larger than {MAX_FILE_BYTES // 1_000_000} MB)")
                    continue
                except OSError as error:
                    snapshot.unread.append(f"{relative} (cannot read: {error.strerror})")
                    continue
                snapshot.files[relative] = sha
                total += size
                if total > MAX_TOTAL_BYTES:
                    raise IntakeError(f"This folder is larger than {MAX_TOTAL_BYTES // 1_000_000} MB.")


@contextmanager
def take(target: Path, mode: str) -> Iterator[Snapshot]:
    """Give a private copy of the folder and delete it afterwards."""
    if not target.is_dir():
        raise IntakeError("That folder does not exist.")
    work = Path(tempfile.mkdtemp(prefix="suspectra-")).resolve()
    try:
        snapshot = Snapshot(root=work / "files", mode=mode, name=target.resolve().name)
        snapshot.root.mkdir()
        _fill(snapshot, target.resolve())
        if not snapshot.files:
            raise IntakeError("There are no readable files in that folder.")
        yield snapshot
    finally:
        shutil.rmtree(work, ignore_errors=True)
