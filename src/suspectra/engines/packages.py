"""Which packages a folder says it uses, so we can tell when the package check never saw their versions."""

import json
import re
import tomllib
from collections.abc import Callable, Iterable
from pathlib import PurePosixPath
from typing import Any

from suspectra.snapshot import Snapshot

JS_LOCKS = {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock"}
PY_LOCKS = {"uv.lock", "poetry.lock", "pdm.lock", "pylock.toml", "requirements.txt", "Pipfile.lock"}
OTHER_LOCKS = {
    *("Cargo.lock", "Gemfile.lock", "composer.lock", "gradle.lockfile", "packages.lock.json"),
    *("go.mod", "pom.xml"),  # these name exact versions themselves
}
LOCKS = JS_LOCKS | PY_LOCKS | OTHER_LOCKS
REQUIREMENTS = re.compile(r"(?i)requirements[\w.-]*\.txt")
NO_VERSION = re.compile(r"\s*[A-Za-z0-9][\w.-]*\s*(?:\[[^\]\n]{0,200}\])?\s*(?:(?:<|!=)[^=~>\n]*)?(?:;.*)?")


def _package_json(text: str) -> bool:
    data = json.loads(text)
    return any(data.get(k) for k in ("dependencies", "devDependencies", "optionalDependencies"))


def _pyproject(text: str) -> bool:
    data = tomllib.loads(text)
    project, poetry = data.get("project") or {}, (data.get("tool") or {}).get("poetry") or {}
    groups = [group.get("dependencies") or {} for group in (poetry.get("group") or {}).values()]
    lists = [
        project.get("dependencies"),
        *(project.get("optional-dependencies") or {}).values(),
        *(data.get("dependency-groups") or {}).values(),
        *({*names} - {"python"} for names in (poetry.get("dependencies") or {}, *groups)),
        poetry.get("dev-dependencies"),
    ]
    return any(lists)


def _cargo(text: str) -> bool:
    data = tomllib.loads(text)
    kinds = ("dependencies", "dev-dependencies", "build-dependencies")
    return any(data.get(k) for k in kinds) or bool((data.get("workspace") or {}).get("dependencies"))


def _pipfile(text: str) -> bool:
    data = tomllib.loads(text)
    return bool(data.get("packages") or data.get("dev-packages"))


def _composer(text: str) -> bool:
    data = json.loads(text)
    names = [*(data.get("require") or {}), *(data.get("require-dev") or {})]
    return any("/" in name for name in names)  # "php" and "ext-json" are not packages


def _mentions(pattern: str) -> Callable[[str], bool]:
    return lambda text: bool(re.search(pattern, text, re.M))


GRADLE = _mentions(r"^[ \t]*(?:\w*[iI]mplementation|api|compile\w*|runtime\w*|kapt|ksp)\b[ \t]*[('\"]")
LISTS: dict[str, tuple[set[str], Callable[[str], bool]]] = {
    "package.json": (JS_LOCKS, _package_json),
    "pyproject.toml": (PY_LOCKS, _pyproject),
    "setup.py": (PY_LOCKS, _mentions(r"\binstall_requires\b")),
    "setup.cfg": (PY_LOCKS, _mentions(r"^install_requires\b")),
    "Pipfile": ({"Pipfile.lock"}, _pipfile),
    "Cargo.toml": ({"Cargo.lock"}, _cargo),
    "Gemfile": ({"Gemfile.lock"}, _mentions(r"^[ \t]*gem\b")),
    "composer.json": ({"composer.lock"}, _composer),
    "build.gradle": ({"gradle.lockfile"}, GRADLE),
    "build.gradle.kts": ({"gradle.lockfile"}, GRADLE),
}


def _names_packages(reads: Callable[[str], bool], text: str) -> bool:
    try:
        return reads(text)
    except (ValueError, AttributeError, TypeError):
        return True  # unreadable, so we cannot say it is fine


def _text(snapshot: Snapshot, path: str) -> str:
    return snapshot.place(path).read_text("utf-8", "replace")


def _without_version(text: str) -> int:
    lines = [line.split(" #")[0].strip()[:300] for line in text.splitlines()]
    return sum(bool(line) and line[0] not in "#-" and bool(NO_VERSION.fullmatch(line)) for line in lines)


def unknown(snapshot: Snapshot, looked_up: dict[str, int]) -> list[str]:
    """What the package check did not see. `looked_up` says how many packages it found in each file."""
    gaps: list[str] = []
    paths = {path: PurePosixPath(path) for path in sorted(snapshot.files)}
    inside = [p for p, here in paths.items() if "node_modules" in here.parts and here.name == "package.json"]
    if inside:
        gaps.append(f"{len(inside)} packages inside node_modules were not looked up")
    for path, here in paths.items():
        if "node_modules" in here.parts:
            continue
        if here.name in LOCKS or REQUIREMENTS.fullmatch(here.name):
            if path not in looked_up:
                gaps.append(f"{path} could not be read, so the packages in it were not looked up")
            elif here.name == "pom.xml" and looked_up[path]:
                gaps.append(f"{path} does not list the packages that its own packages bring along")
        if REQUIREMENTS.fullmatch(here.name) and (loose := _without_version(_text(snapshot, path))):
            gaps.append(f"{path} has {loose} packages without a version, which cannot be looked up")
        if here.name not in LISTS:
            continue
        names, reads = LISTS[here.name]
        locks = [str(folder / name) for folder in here.parents for name in sorted(names)]
        if any(looked_up.get(lock) for lock in locks) or not _names_packages(reads, _text(snapshot, path)):
            continue
        if not _any_in(locks, paths):
            gaps.append(f"{path} has no lock file, so its exact package versions are unknown")
        elif not any(lock in paths and lock not in looked_up for lock in locks):  # else already reported
            gaps.append(f"{path} names packages, but its lock file lists none")
    return gaps


def _any_in(wanted: Iterable[str], known: dict[str, Any]) -> bool:
    return any(path in known for path in wanted)
