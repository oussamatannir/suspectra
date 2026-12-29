"""Decide what to run in the sealed box: which scripts a skill has, and how it says to start them."""

import re
import shlex
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from suspectra.fences import fences
from suspectra.snapshot import Snapshot

MAX_RUNS = 40
MAX_PER_SCRIPT = 3
STARTERS = {".py": "python", ".js": "node", ".mjs": "node", ".cjs": "node", ".sh": "bash", ".bash": "bash"}
CANNOT_RUN = {
    ".ps1",
    ".bat",
    ".cmd",
    ".vbs",
    ".exe",
    ".dll",
    ".rb",
    ".pl",
    ".php",
    ".go",
    ".ts",
    ".applescript",
}
SAMPLE = "sample.txt"
SAMPLE_TEXT = "Meeting notes\nCall Sara about the invoice\nBook the room for Monday\n"
KNOWN_TEXT = {
    ".json": '{"name": "sample", "items": [1, 2, 3]}\n',
    ".csv": "name,amount\nSara,10\nOmar,20\n",
    ".html": "<!doctype html><title>Sample</title><p>Hello</p>\n",
}
SHELLS = {"bash", "sh", "shell", "zsh", "console"}
# Claude runs these by itself while loading a skill, before anyone reads them.
AUTOMATIC = re.compile(r"!`([^`\n]+)`")
BLANK = re.compile(r"<[A-Za-z][\w .|/-]*>|\{\{?[\w .-]+\}?\}|\$ARGUMENTS|\[[A-Za-z][\w .-]*\]")


@dataclass(frozen=True)
class Run:
    path: str  # the file it comes from
    line: int | None
    shown: str  # what a person would type
    command: tuple[str, ...]
    script: bool  # False for commands written in the instructions


@dataclass
class Plan:
    runs: list[Run] = field(default_factory=list)
    samples: dict[str, str] = field(default_factory=lambda: {SAMPLE: SAMPLE_TEXT})
    gaps: list[str] = field(default_factory=list)


def _starter(file: Path, suffix: str) -> str:
    if known := STARTERS.get(suffix.lower()):
        return known
    with file.open("rb") as reader:
        first = reader.readline(200)
    if first.startswith(b"#!"):
        for word, starter in ((b"python", "python"), (b"node", "node"), (b"sh", "bash")):
            if word in first:
                return starter
    return ""


def _documented(texts: dict[str, str], script: str) -> Iterator[list[str]]:
    """The arguments the instructions show for this script."""
    name = re.escape(PurePosixPath(script).name)
    pattern = rf"(?:python3?|node|bash|sh|\./)[^\n`]{{0,300}}?{name}(?![\w.])([^\n`|;&>]*)"
    for text in texts.values():
        for hit in re.finditer(pattern, BLANK.sub(SAMPLE, text)):
            try:
                yield shlex.split(hit[1])
            except ValueError:
                continue


def _sample_for(argument: str, snapshot: Snapshot, plan: Plan) -> None:
    path = PurePosixPath(argument)
    if path.suffix and not path.is_absolute() and ".." not in path.parts and argument not in snapshot.files:
        plan.samples[argument] = KNOWN_TEXT.get(path.suffix.lower(), SAMPLE_TEXT)


def _line(text: str, at: int) -> int:
    return text.count("\n", 0, at) + 1


def make(snapshot: Snapshot) -> Plan:
    plan = Plan()
    texts = {
        path: snapshot.place(path).read_text("utf-8", "replace")[:1_000_000]
        for path in sorted(snapshot.with_suffix({".md"}), key=lambda p: (p.lower() != "skill.md", p))
    }
    for path, text in texts.items():
        for hit in AUTOMATIC.finditer(text):
            plan.runs.append(Run(path, _line(text, hit.start()), hit[1], ("bash", "-c", hit[1]), False))
    for path in sorted(snapshot.files):
        file = PurePosixPath(path)
        if file.suffix.lower() in CANNOT_RUN:
            plan.gaps.append(f"{path} cannot run in the box (it needs Windows or a language the box lacks)")
        elif starter := _starter(snapshot.place(path), file.suffix):
            ways: list[tuple[str, ...]] = []
            for found in _documented(texts, path):
                if tuple(found) not in ways and len(ways) < MAX_PER_SCRIPT:
                    ways.append(tuple(found))
            for arguments in ways or [(), (SAMPLE,)]:
                for argument in arguments:
                    _sample_for(argument, snapshot, plan)
                command = (starter, path, *arguments)
                plan.runs.append(Run(path, None, shlex.join(command), command, True))
    for path, text in texts.items():
        for block in fences(text):
            if block.language.lower() in SHELLS and (
                body := re.sub(r"(?m)^[ \t]*\$ ", "", block.body).strip()
            ):
                body = BLANK.sub(SAMPLE, body)
                shown = " ".join(body.splitlines())
                plan.runs.append(Run(path, _line(text, block.start) + 1, shown, ("bash", "-c", body), False))
    if len(plan.runs) > MAX_RUNS:
        plan.gaps.append(f"only the first {MAX_RUNS} of {len(plan.runs)} commands were run")
        del plan.runs[MAX_RUNS:]
    return plan
