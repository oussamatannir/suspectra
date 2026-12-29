"""What every engine connection has in common."""

import contextlib
import json
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, ClassVar

from suspectra.findings import Finding, Severity
from suspectra.install import State, Toolbox
from suspectra.pins import Pin
from suspectra.process import MAX_OUTPUT_BYTES, EngineFailure
from suspectra.snapshot import Snapshot

CODE = {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"}


@dataclass
class Job:
    snapshot: Snapshot
    work: Path  # an empty folder for this engine alone
    tools: Toolbox

    def program(self, pin: Pin) -> str:
        self.require(pin)
        return str(self.tools.program(pin))

    def require(self, pin: Pin) -> Path:
        state = self.tools.state(pin)
        if state is not State.READY:
            if state in (State.NO_DOCKER, State.STOPPED):
                raise EngineFailure(state)
            raise EngineFailure(f"{pin.name} is {state}; run: suspectra doctor --install")
        return self.tools.place(pin)

    def relative(self, path: str) -> str:
        """Turn an engine's path into one inside the scanned folder."""
        with contextlib.suppress(ValueError):
            path = Path(path).relative_to(self.snapshot.root).as_posix()
        return self.snapshot.real_name(path)


@dataclass
class Answer:
    findings: list[Finding] = field(default_factory=list)
    gaps: list[str] = field(default_factory=list)  # what the engine could not look at
    notes: list[str] = field(default_factory=list)  # worth knowing, but nothing is missing


class Engine(ABC):
    pin: ClassVar[Pin]
    revision: ClassVar[int] = (
        1  # raise when our reading of the engine's answer changes, to drop old cached results
    )
    lasting: ClassVar[bool] = True  # False when the same files can give a new answer tomorrow

    def not_needed(self, snapshot: Snapshot) -> str:
        """A reason to skip this engine for these files, or an empty string."""
        return ""

    def recipe(self, job: Job) -> str:
        """Anything besides the engine's version that changes its answer."""
        return ""

    @abstractmethod
    def check(self, job: Job) -> Answer: ...


def read_json(data: bytes) -> Any:
    try:
        return json.loads(data.decode("utf-8", "replace"))
    except ValueError as error:
        raise EngineFailure("gave an answer that could not be read") from error


def read_report(path: Path) -> Any:
    if not path.is_file():
        raise EngineFailure("gave no answer")
    if path.stat().st_size > MAX_OUTPUT_BYTES:
        raise EngineFailure("wrote far too much")
    return read_json(path.read_bytes())


def last_line(text: str) -> str:
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    return lines[-1] if lines else "no explanation given"


def severity(word: object, words: dict[str, Severity], default: Severity = Severity.MEDIUM) -> Severity:
    return words.get(str(word).lower(), default)
