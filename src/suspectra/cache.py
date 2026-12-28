"""Remember an engine's answer for unchanged files. SkillSpector alone can take most of a minute."""

import hashlib
import os
from pathlib import Path

from suspectra import __version__
from suspectra.engines.base import Engine, Job
from suspectra.findings import EngineResult, Status
from suspectra.install import home


class Cache:
    def __init__(self, folder: Path | None = None, enabled: bool = True) -> None:
        self.folder = (folder or home()) / "cache"
        self.enabled = enabled

    def _file(self, engine: Engine, job: Job) -> Path:
        parts = (
            __version__,
            engine.pin.name,
            engine.pin.version,
            str(engine.revision),
            engine.recipe(job),
            job.snapshot.mode,
            job.snapshot.fingerprint,
        )
        return self.folder / (hashlib.sha256("\0".join(parts).encode()).hexdigest() + ".json")

    def get(self, engine: Engine, job: Job) -> EngineResult | None:
        if not (self.enabled and engine.lasting):
            return None
        try:
            saved = EngineResult.model_validate_json(self._file(engine, job).read_bytes())
        except (OSError, ValueError):
            return None  # nothing saved, or a damaged file: just run the engine again
        return saved.model_copy(update={"cached": True})

    def put(self, engine: Engine, job: Job, result: EngineResult) -> None:
        # Only complete answers are kept, so a failed run is always tried again.
        if not (self.enabled and engine.lasting and result.status is Status.CHECKED):
            return
        self.folder.mkdir(parents=True, exist_ok=True)
        file = self._file(engine, job)
        half = file.with_suffix(f".{os.getpid()}.tmp")
        half.write_text(result.model_dump_json(), "utf-8")
        half.replace(file)
