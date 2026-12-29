"""Run the engines side by side and put their answers into one report."""

import tempfile
import time
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from suspectra import __version__, apart
from suspectra.approvals import ApprovalError, Approvals
from suspectra.cache import Cache
from suspectra.engines import ENGINES
from suspectra.engines.base import Engine, Job
from suspectra.findings import EngineResult, Finding, Kind, Report, Severity, Source, Status
from suspectra.install import Toolbox
from suspectra.merge import merge
from suspectra.pins import BOX
from suspectra.process import EngineFailure
from suspectra.snapshot import Snapshot, take
from suspectra.weigh import weigh

AT_ONCE = 2  # keeps an ordinary laptop usable during a scan


def _check(engine: Engine, snapshot: Snapshot, tools: Toolbox, cache: Cache, read_only: bool) -> EngineResult:
    """Every way an engine can go wrong ends as "not checked". It must never look like a clean result."""
    start = time.monotonic()

    def result(status: Status, *reasons: str) -> EngineResult:
        spent = round(time.monotonic() - start, 1)
        name, version = engine.pin.name, engine.pin.version
        return EngineResult(engine=name, version=version, status=status, reasons=list(reasons), seconds=spent)

    try:
        if reason := engine.not_needed(snapshot):
            return result(Status.NOT_NEEDED, reason)
        if read_only and engine.pin is BOX:
            return result(Status.NOT_CHECKED, "its scripts were not run, because you asked only to read")
        with tempfile.TemporaryDirectory(dir=snapshot.root.parent, ignore_cleanup_errors=True) as work:
            job = Job(snapshot, Path(work), tools)
            if saved := cache.get(engine, job):
                return saved
            answer = engine.check(job)
            done = result(Status.PARTLY if answer.gaps else Status.CHECKED, *answer.gaps, *answer.notes)
            done.findings = answer.findings
            cache.put(engine, job, done)
            return done
    except EngineFailure as failure:
        return result(Status.NOT_CHECKED, str(failure))
    except Exception as error:  # an engine's surprise must not end the whole scan
        return result(Status.NOT_CHECKED, f"gave an unexpected answer ({type(error).__name__})")


def _approval(target: Path, snapshot: Snapshot, unread: Sequence[str]) -> EngineResult | None:
    """Compare a skill with the version the user approved earlier, if they did."""

    def result(status: Status, *reasons: str) -> EngineResult:
        return EngineResult(engine="Approval lock", version=__version__, status=status, reasons=list(reasons))

    try:
        change = Approvals().compare(target, snapshot)
    except ApprovalError as error:
        return result(Status.NOT_CHECKED, str(error))
    if change is None:
        return None
    if not change and unread:
        return result(
            Status.PARTLY, "the files that could be read are the ones you approved, but not all could be read"
        )
    if not change:
        return result(Status.CHECKED, "exactly the version you approved")
    done = result(Status.CHECKED, "not the version you approved")
    done.findings = [
        Finding(
            kind=Kind.CHANGED,
            title="This skill changed after you approved it",
            message=str(change),
            advice="Look at what changed. If you trust it, approve it again.",
            severity=Severity.HIGH,
            sources=[Source(engine=done.engine, rule="changed", severity=Severity.HIGH)],
        )
    ]
    return done


def _weighed(findings: list[Finding], snapshot: Snapshot) -> tuple[list[Finding], list[str]]:
    """When the weighing fails, every finding simply keeps the rating its engine gave."""
    if not findings:
        return [], []
    try:
        return apart.call(weigh, 60, findings, snapshot), []
    except EngineFailure as failure:
        worst = sorted(findings, key=lambda f: -f.severity.rank)
        return worst, [f"ratings are the engines' own, because weighing them {failure}"]


def scan(
    target: Path,
    mode: str,
    tools: Toolbox | None = None,
    cache: Cache | None = None,
    engines: Sequence[Engine] | None = None,
    read_only: bool = False,
    unread: Sequence[str] = (),
    notes: Sequence[str] = (),
) -> Report:
    tools, cache = tools or Toolbox(), cache or Cache()
    with take(target, mode) as snapshot, ThreadPoolExecutor(AT_ONCE) as pool:
        every = ENGINES[mode] if engines is None else engines
        results = list(pool.map(lambda engine: _check(engine, snapshot, tools, cache, read_only), every))
        every_unread = [*unread, *snapshot.unread, *snapshot.left_out]
        if mode == "skill" and (approval := _approval(target, snapshot, every_unread)):
            results.append(approval)
        found, extra = _weighed(merge(f for r in results for f in r.findings), snapshot)
        return Report(
            version=__version__,
            mode=mode,
            target=target.resolve().name,
            fingerprint=snapshot.fingerprint,
            files=len(snapshot.files),
            unread=every_unread,
            notes=[*notes, *snapshot.notes, *extra],
            engines=results,
            findings=found,
        )
