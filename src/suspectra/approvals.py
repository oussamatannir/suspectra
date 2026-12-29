"""Remember the exact version of a skill you approved, and notice when it changes afterwards."""

import json
import os
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel, ValidationError

from suspectra.findings import clean
from suspectra.install import home
from suspectra.snapshot import IntakeError, Snapshot, take


class ApprovalError(Exception):
    pass


class Approval(BaseModel):
    approved: datetime
    files: dict[str, str]  # path -> SHA-256


class Change(BaseModel):
    added: list[str] = []
    changed: list[str] = []
    removed: list[str] = []

    def __bool__(self) -> bool:
        return bool(self.added or self.changed or self.removed)

    def __str__(self) -> str:
        parts = (("new", self.added), ("changed", self.changed), ("removed", self.removed))
        return "; ".join(f"{word}: {_some(paths)}" for word, paths in parts if paths)


def _some(paths: list[str]) -> str:
    return ", ".join(clean(p, 200) for p in paths[:5]) + (
        f" and {len(paths) - 5} more" if len(paths) > 5 else ""
    )


class Approvals:
    def __init__(self, folder: Path | None = None) -> None:
        self.file = (folder or home()) / "approvals.json"

    def all(self) -> dict[str, Approval]:
        if not self.file.exists():
            return {}
        try:
            saved = json.loads(self.file.read_text("utf-8"))
            return {place: Approval.model_validate(entry) for place, entry in saved.items()}
        except (OSError, ValueError, AttributeError, ValidationError) as error:
            # Starting again with an empty list would silently forget every approval.
            raise ApprovalError(f"The list of approved skills is damaged: {self.file}") from error

    def _save(self, approvals: dict[str, Approval]) -> None:
        self.file.parent.mkdir(parents=True, exist_ok=True)
        half = self.file.with_suffix(f".{os.getpid()}.tmp")
        half.write_text(json.dumps({k: v.model_dump(mode="json") for k, v in approvals.items()}), "utf-8")
        half.replace(self.file)

    def approve(self, skill: Path) -> tuple[int, list[str]]:
        """How many files the approval covers, and what it does not cover."""
        with take(skill, "skill") as snapshot:
            if snapshot.unread:
                raise ApprovalError(
                    f"Not approved, because this could not be read: {clean(snapshot.unread[0])}"
                )
            entry = Approval(approved=datetime.now(UTC), files=snapshot.files)
        self._save(self.all() | {_key(skill): entry})
        return len(entry.files), snapshot.left_out

    def forget(self, skill: Path) -> bool:
        approvals = self.all()
        known = approvals.pop(_key(skill), None) is not None
        if known:
            self._save(approvals)
        return known

    def compare(self, skill: Path, snapshot: Snapshot) -> Change | None:
        """What changed since the approval, or None when this skill was never approved."""
        entry = self.all().get(_key(skill))
        return None if entry is None else difference(entry.files, snapshot.files)

    def check(self, place: str, entry: Approval) -> tuple[str, str]:
        """What changed (empty when it is still what was approved), and what the approval never covered."""
        try:
            with take(Path(place), "skill") as snapshot:
                unread = [f"cannot be read: {line}" for line in snapshot.unread[:1]]
                changes = "; ".join([*filter(None, [str(difference(entry.files, snapshot.files))]), *unread])
                return changes, "; ".join(snapshot.left_out)
        except IntakeError as error:
            return str(error), ""


def _key(skill: Path) -> str:
    return os.path.normcase(skill.resolve())


def difference(before: dict[str, str], now: dict[str, str]) -> Change:
    return Change(
        added=sorted(now.keys() - before.keys()),
        changed=sorted(p for p in now.keys() & before.keys() if now[p] != before[p]),
        removed=sorted(before.keys() - now.keys()),
    )
