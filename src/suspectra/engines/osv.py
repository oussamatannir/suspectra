import re
from typing import Any

from suspectra import apart, pins
from suspectra.engines.base import Answer, Engine, Job, last_line, read_report
from suspectra.engines.packages import unknown
from suspectra.findings import Finding, Kind, Severity, Source
from suspectra.process import EngineFailure, run

NOTHING_TO_CHECK = 128
SOME_FAILED = 127
WORDS = {
    "low": Severity.LOW,
    "moderate": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
}
SCANNED = re.compile(r"^Scanned (.+) file and found (\d+) packages?\s*$", re.M)
BROKEN = re.compile(r"^(?:Error running|Failed to|openAndExtract)", re.M)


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


def looked_up(told: str, job: Job) -> dict[str, int]:
    """The files the scanner says it has read, with the number of packages it found in each."""
    return {job.relative(hit[1]): int(hit[2]) for hit in SCANNED.finditer(told)}


class OsvScanner(Engine):
    pin = pins.OSV
    lasting = False  # new holes are published every day

    def check(self, job: Job) -> Answer:
        program = job.program(self.pin)
        settings, report = job.work / "settings.toml", job.work / "answer.json"
        settings.write_text("", "utf-8")
        # Without "--no-resolve" it would contact any address that a pom.xml names.
        command = [program, "scan", "source", "--recursive", "--no-ignore", "--no-resolve"]
        command += [
            f"--config={settings}",
            "--format=json",
            f"--output-file={report}",
            str(job.snapshot.root),
        ]
        done = run(command, job.work, 180)
        broken = bool(BROKEN.search(done.err))
        if done.code not in (0, 1, NOTHING_TO_CHECK) and not (done.code == SOME_FAILED and broken):
            raise EngineFailure(f"stopped with an error: {last_line(done.err)}")
        answer = parse(read_report(report), job) if done.code != NOTHING_TO_CHECK else Answer()
        answer.gaps += apart.call(unknown, 60, job.snapshot, looked_up(done.err, job))
        if broken and not answer.gaps:
            answer.gaps.append("a list of packages could not be read completely")
        return answer
