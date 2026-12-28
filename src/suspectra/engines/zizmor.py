import re
from pathlib import PurePosixPath
from typing import Any

from suspectra import pins
from suspectra.engines.base import Answer, Engine, Job, last_line, read_json, severity
from suspectra.findings import Finding, Kind, Severity, Source
from suspectra.process import EngineFailure, run
from suspectra.snapshot import Snapshot

LEVELS = {
    "informational": Severity.INFO,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
}
AUTOMATION = re.compile(
    r"(^|/)(\.github/(workflows/[^/]+|dependabot)\.ya?ml|action\.ya?ml|\.pre-commit-(config|hooks)\.yaml)$"
)


def parse(answer: Any, job: Job) -> Answer:
    findings = []
    for hit in answer:
        places = hit["locations"]
        place = next((p for p in places if p["symbolic"].get("kind") == "Primary"), places[0])
        local = place["symbolic"]["key"].get("Local") or {}
        level = severity(hit["determinations"].get("severity"), LEVELS)
        findings.append(
            Finding(
                kind=Kind.WORKFLOW,
                title=str(hit["desc"]).capitalize(),
                message=place["symbolic"].get("annotation") or "",
                advice=f"See {hit['url']}",
                severity=level,
                path=job.relative(local.get("verbatim_path") or ""),
                line=place["concrete"]["location"]["start_point"]["row"] + 1,
                subject=hit["ident"],
                sources=[Source(engine=pins.ZIZMOR.name, rule=hit["ident"], severity=level)],
            )
        )
    return Answer(findings)


class Zizmor(Engine):
    pin = pins.ZIZMOR

    def not_needed(self, snapshot: Snapshot) -> str:
        if any(AUTOMATION.search(PurePosixPath(p).as_posix()) for p in snapshot.files):
            return ""
        return "no GitHub automation files"

    def check(self, job: Job) -> Answer:
        program = job.program(self.pin)
        command = [program, "--offline", "--no-config", "--no-ignores", "--collect=all", "--no-exit-codes"]
        command += ["--format=json-v1", "--no-progress", str(job.snapshot.root)]
        done = run(command, job.work, 120)
        if done.code != 0:
            raise EngineFailure(f"stopped with an error: {last_line(done.err)}")
        answer = parse(read_json(done.out), job)
        answer.gaps += [line.strip() for line in done.err.splitlines() if line.strip().startswith("WARN")]
        return answer
