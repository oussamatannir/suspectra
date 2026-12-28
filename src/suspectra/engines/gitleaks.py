from typing import Any

from suspectra import pins
from suspectra.engines.base import Answer, Engine, Job, last_line, read_report
from suspectra.findings import Finding, Kind, Severity, Source
from suspectra.process import EngineFailure, run


def parse(answer: Any, job: Job) -> Answer:
    findings = []
    for leak in answer or []:
        rule = str(leak["RuleID"])
        # The generic rule guesses from randomness; the others know the exact shape of a service's keys.
        guess = rule.startswith("generic")
        level = Severity.MEDIUM if guess else Severity.HIGH
        findings.append(
            Finding(
                kind=Kind.SECRET,
                title=f"{'Possible password' if guess else 'Password'} or key in a file ({rule})",
                message=leak.get("Description") or "",
                advice="If it is real, cancel it where it was made, make a new one and keep it out of files.",
                severity=level,
                path=job.relative(leak["File"]),
                line=leak.get("StartLine"),
                sources=[Source(engine=pins.GITLEAKS.name, rule=rule, severity=level)],
            )
        )
    return Answer(findings)


class Gitleaks(Engine):
    pin = pins.GITLEAKS
    revision = 2

    def check(self, job: Job) -> Answer:
        program = job.program(self.pin)
        settings, report = job.work / "settings.toml", job.work / "answer.json"
        settings.write_text("[extend]\nuseDefault = true\n", "utf-8")
        command = [
            program,
            "dir",
            str(job.snapshot.root),
            f"--config={settings}",
            "--redact=100",
            "--no-banner",
        ]
        command += [f"--gitleaks-ignore-path={job.work}", "--ignore-gitleaks-allow", "--max-archive-depth=2"]
        command += ["--exit-code=0", "--report-format=json", f"--report-path={report}", "--no-color"]
        done = run(command, job.work, 180)
        if done.code != 0:
            raise EngineFailure(f"stopped with an error: {last_line(done.err)}")
        return parse(read_report(report), job)
