import json
import tomllib
from pathlib import PurePosixPath
from typing import Any

from suspectra import pins
from suspectra.engines.base import Answer, Engine, Job, last_line, read_report
from suspectra.findings import Finding, Kind, Severity, Source
from suspectra.process import EngineFailure, run
from suspectra.snapshot import Snapshot

NOTHING_TO_CHECK = 128
WORDS = {
    "low": Severity.LOW,
    "moderate": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
}
JS_LOCKS = {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock"}
PY_LOCKS = {"uv.lock", "poetry.lock", "pdm.lock", "pylock.toml", "requirements.txt", "Pipfile.lock"}


def _level(group: dict[str, Any], details: list[dict[str, Any]]) -> Severity:
    if any(str(i).startswith("MAL-") for i in group["ids"]):
        return Severity.CRITICAL  # not a mistake in the package: the package itself is an attack
    try:
        score = float(group.get("max_severity") or "")
    except ValueError:
        words = [WORDS.get(str((d.get("database_specific") or {}).get("severity")).lower()) for d in details]
        return max((w for w in words if w), key=lambda s: s.rank, default=Severity.MEDIUM)
    steps = ((9.0, Severity.CRITICAL), (7.0, Severity.HIGH), (4.0, Severity.MEDIUM), (0.1, Severity.LOW))
    return next((level for least, level in steps if score >= least), Severity.INFO)


def _fixed(details: list[dict[str, Any]], name: str) -> list[str]:
    return sorted(
        {
            event["fixed"]
            for detail in details
            for affected in detail.get("affected") or []
            if (affected.get("package") or {}).get("name") == name
            for span in affected.get("ranges") or []
            if span.get("type") != "GIT"
            for event in span.get("events") or []
            if "fixed" in event
        }
    )


def parse(answer: Any, job: Job) -> Answer:
    findings = []
    for result in answer.get("results") or []:
        path = job.relative(result["source"]["path"])
        for entry in result["packages"]:
            package = entry["package"]
            name, version = package["name"], package.get("version") or "unknown version"
            known = {v["id"]: v for v in entry.get("vulnerabilities") or []}
            for group in entry.get("groups") or []:
                details = [known[i] for i in group["ids"] if i in known]
                names = sorted({*group["ids"], *(group.get("aliases") or [])})
                public = next((n for n in names if n.startswith("CVE-")), names[0])
                level, fixed = _level(group, details), _fixed(details, name)
                summary = next((d["summary"] for d in details if d.get("summary")), "Known security problem")
                findings.append(
                    Finding(
                        kind=Kind.DEPENDENCY,
                        title=f"{name} {version}: {summary}",
                        message=", ".join(names),
                        advice=f"Fixed in {', '.join(fixed)}."
                        if fixed
                        else "No fixed version is listed yet.",
                        severity=level,
                        path=path,
                        subject=f"{name}@{version} {public}",
                        sources=[Source(engine=pins.OSV.name, rule=group["ids"][0], severity=level)],
                    )
                )
    return Answer(findings)


def _has_packages(name: str, text: str) -> bool:
    try:
        if name == "package.json":
            data = json.loads(text)
            return bool(data.get("dependencies") or data.get("devDependencies"))
        return bool((tomllib.loads(text).get("project") or {}).get("dependencies"))
    except (ValueError, AttributeError):
        return True  # unreadable, so we cannot say it is fine


def unlocked(snapshot: Snapshot) -> list[str]:
    """Package lists without exact versions. Without those, nobody can tell which holes are present."""
    gaps = []
    for path in sorted(snapshot.files):
        here = PurePosixPath(path)
        locks = {"package.json": JS_LOCKS, "pyproject.toml": PY_LOCKS}.get(here.name)
        if locks is None or "node_modules" in here.parts:
            continue
        if any(str(folder / lock) in snapshot.files for folder in here.parents for lock in locks):
            continue
        if _has_packages(here.name, (snapshot.root / path).read_text("utf-8", "replace")):
            gaps.append(f"{path} has no lock file, so its exact package versions are unknown")
    return gaps


class OsvScanner(Engine):
    pin = pins.OSV
    lasting = False  # new holes are published every day

    def check(self, job: Job) -> Answer:
        program = job.program(self.pin)
        settings, report = job.work / "settings.toml", job.work / "answer.json"
        settings.write_text("", "utf-8")
        command = [program, "scan", "source", "--recursive", "--no-ignore", f"--config={settings}"]
        command += ["--format=json", f"--output-file={report}", str(job.snapshot.root)]
        done = run(command, job.work, 180)
        if done.code == NOTHING_TO_CHECK:
            return Answer(gaps=unlocked(job.snapshot))
        if done.code not in (0, 1):
            raise EngineFailure(f"stopped with an error: {last_line(done.err)}")
        answer = parse(read_report(report), job)
        answer.gaps += unlocked(job.snapshot)
        return answer
