"""Fetch a skill from a GitHub link, so it can be checked before anything is installed."""

import hashlib
import json
import re
import shutil
import tarfile
import tempfile
import zlib
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from urllib.parse import quote, unquote, urlsplit

from suspectra.findings import clean
from suspectra.install import InstallError, fetch
from suspectra.snapshot import MAX_FILE_BYTES, MAX_FILES, MAX_TOTAL_BYTES, IntakeError

NAME = re.compile(r"[A-Za-z0-9._-]{1,100}")
RESERVED = re.compile(r"(?i)(con|prn|aux|nul|com\d|lpt\d)(\..*)?")
MAX_LISTED = 12
MAX_MISSING = 50


@dataclass(frozen=True)
class Place:
    owner: str
    repo: str
    ref: str = "HEAD"
    folder: str = ""

    @property
    def archive(self) -> str:
        return f"https://codeload.github.com/{self.owner}/{self.repo}/tar.gz/{self.ref}"

    def listing(self, commit: str) -> str:
        """GitHub's own list of the files in this folder, for exactly this version."""
        inside = f":{quote(self.folder)}" if self.folder else ""
        return f"https://api.github.com/repos/{self.owner}/{self.repo}/git/trees/{commit}{inside}?recursive=1"

    def link(self, folder: str) -> str:
        return f"https://github.com/{self.owner}/{self.repo}/tree/{self.ref}/{folder}"


@dataclass
class Fetched:
    folder: Path
    unread: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    commit: str = ""
    # Every file in the download, with the fingerprints Git would give it. None when it was not stored.
    seen: dict[str, set[str] | None] = field(default_factory=dict)


def is_link(target: str) -> bool:
    return bool(re.match(r"(?i)[a-z][a-z0-9+.-]+://", target)) or target.lower().startswith("github.com/")


def parse(link: str) -> Place:
    """Only GitHub is supported. Everything in the link is checked before it is used."""
    parts = urlsplit(link if "://" in link else f"https://{link}")
    path = [unquote(p) for p in parts.path.split("/") if p]
    if parts.scheme != "https" or parts.username or parts.port:
        raise IntakeError("Only plain https links to GitHub can be checked.")
    if parts.hostname == "raw.githubusercontent.com" and len(path) >= 4:
        path = [*path[:2], "blob", *path[2:]]
    elif parts.hostname not in ("github.com", "www.github.com"):
        raise IntakeError(
            "Only links to GitHub can be checked. Download the skill and give its folder instead."
        )
    if len(path) < 2 or (len(path) > 2 and (path[2] not in ("tree", "blob") or len(path) < 4)):
        raise IntakeError("That link does not point to a repository, a folder or a file on GitHub.")
    owner, repo, ref = path[0], path[1].removesuffix(".git"), path[3] if len(path) > 3 else "HEAD"
    inside = path[4:]
    if len(path) > 2 and path[2] == "blob":
        inside = inside[:-1]  # a link to SKILL.md means the folder it is in
    if not all(NAME.fullmatch(p) and p not in (".", "..") for p in (owner, repo, ref)):
        raise IntakeError("That is not a valid GitHub link.")
    if any(p in (".", "..") or "\\" in p or "/" in p for p in inside):
        raise IntakeError("That is not a valid GitHub link.")
    return Place(owner, repo, ref, "/".join(inside))


def _usable(path: PurePosixPath) -> bool:
    """Names that Windows would change or treat as a device are never written."""
    return all(
        p not in ("", ".", "..")
        and not re.search(r'[<>:"\\|?*\x00-\x1f]|[. ]$', p)
        and not RESERVED.fullmatch(p)
        for p in path.parts
    )


def _unpack(data: bytes, wanted: str, result: Fetched) -> list[str]:
    """Write the wanted folder and list the skills in the repository. Nothing outside `folder` is touched."""
    skills: list[str] = []
    total = files = 0
    prefix = PurePosixPath(wanted).parts
    with tempfile.TemporaryFile() as whole:
        whole.write(data)
        whole.seek(0)
        with tarfile.open(fileobj=whole, mode="r|gz") as archive:
            for member in archive:
                commit = member.pax_headers.get("comment", "")
                if not result.commit and re.fullmatch(r"[0-9a-f]{40}", commit):
                    result.commit = commit
                    result.notes.append(f"downloaded from GitHub, version {commit[:12]}")
                full = PurePosixPath(*PurePosixPath(member.name).parts[1:])  # GitHub's top folder
                total += member.size
                files += 1
                if total > MAX_TOTAL_BYTES or files > MAX_FILES * 5:
                    raise IntakeError("This repository is too large to check from a link.")
                if member.isdir():
                    continue
                if full.name.lower() == "skill.md":
                    skills.append(full.parent.as_posix())
                if full.parts[: len(prefix)] != prefix or len(full.parts) == len(prefix):
                    continue
                path = PurePosixPath(*full.parts[len(prefix) :])
                result.seen.setdefault(path.as_posix(), None)
                if not member.isreg():
                    result.unread.append(f"{path} (a link; links are not followed)")
                elif not _usable(path):
                    result.unread.append(f"{path} (a file name this computer cannot store)")
                elif member.size > MAX_FILE_BYTES:
                    result.unread.append(f"{path} (larger than {MAX_FILE_BYTES // 1_000_000} MB)")
                elif (reader := archive.extractfile(member)) is not None:
                    target = result.folder.joinpath(*path.parts)
                    try:
                        target.parent.mkdir(parents=True, exist_ok=True)
                        body = reader.read()
                        with target.open("xb") as writer:
                            writer.write(body)
                        result.seen[path.as_posix()] = {
                            _git_name(body),
                            _git_name(body.replace(b"\r\n", b"\n")),
                        }
                    except OSError:
                        result.unread.append(f"{path} (could not be stored on this computer)")
    return skills


def _git_name(body: bytes) -> str:
    """The fingerprint Git gives to a file with this content."""
    return hashlib.sha1(b"blob %d\0" % len(body) + body, usedforsecurity=False).hexdigest()


def _compare(place: Place, result: Fetched) -> None:
    """An author can keep files out of GitHub's download that everyone who installs with Git still gets."""
    unsure = "GitHub's own list of files (not available, so files may be missing from this download)"
    if not result.commit:
        result.unread.append(unsure)
        return
    try:
        answer = json.loads(fetch(place.listing(result.commit)))
        entries = [(str(e["path"]), str(e["type"]), str(e["sha"])) for e in answer["tree"]]
        whole = answer["truncated"] is False
    except (InstallError, ValueError, KeyError, TypeError):
        result.unread.append(unsure)
        return
    problems = []
    for path, kind, sha in entries:
        if kind == "commit":
            problems.append(f"{path}/ (another repository inside this one; it was not downloaded)")
        elif kind == "blob" and path not in result.seen:
            problems.append(f"{path} (in the repository, but its author keeps it out of the download)")
        elif kind == "blob" and (known := result.seen[path]) is not None and sha not in known:
            problems.append(f"{path} (the repository has another version of it than the download)")
    result.unread += problems[:MAX_MISSING]
    if len(problems) > MAX_MISSING:
        result.unread.append(f"{len(problems) - MAX_MISSING} more files that differ from the repository")
    if not whole:
        result.unread.append("part of the repository (GitHub's list of files is too long to compare)")


@contextmanager
def download(link: str) -> Iterator[Fetched]:
    """Give a private folder with the skill in it and delete it afterwards."""
    place = parse(link)
    try:
        data = fetch(place.archive)
    except InstallError as error:
        raise IntakeError(f"Could not download it from GitHub: {error}") from error
    work = Path(tempfile.mkdtemp(prefix="suspectra-link-")).resolve()
    try:
        name = PurePosixPath(place.folder).name if place.folder else place.repo
        result = Fetched(work / (name if _usable(PurePosixPath(name)) else "skill"))
        result.folder.mkdir()
        try:
            skills = _unpack(data, place.folder, result)
        except (tarfile.TarError, EOFError, zlib.error, UnicodeError) as error:
            raise IntakeError("GitHub's download could not be opened.") from error
        if not any(result.folder.iterdir()):
            raise IntakeError("That folder does not exist in the repository, or it is empty.")
        here = [s for s in skills if not place.folder or f"{s}/".startswith(f"{place.folder}/")]
        if len(here) > 1 and (place.folder or ".") not in here:
            shown = "\n".join(f"  {clean(place.link(s))}" for s in sorted(here)[:MAX_LISTED])
            more = f"\n  and {len(here) - MAX_LISTED} more" if len(here) > MAX_LISTED else ""
            raise IntakeError(f"There are {len(here)} skills here. Choose one:\n{shown}{more}")
        _compare(place, result)
        yield result
    finally:
        shutil.rmtree(work, ignore_errors=True)
