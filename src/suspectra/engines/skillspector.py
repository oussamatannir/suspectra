from typing import Any

from suspectra import pins
from suspectra.engines.base import Answer, Engine, Job, last_line, read_json, severity
from suspectra.findings import Finding, Kind, Severity, Source
from suspectra.process import EngineFailure, run

# Started through its own Python: the ready-made launcher stops working when the folder is moved.
# "-I" keeps the scanned files and the user's settings from adding code to that Python.
# "-B" keeps it from writing files into its own folder, which is compared before each use.
START = ["-I", "-B", "-X", "utf8", "-c", "from skillspector.cli_entry import app; app()"]
LEVELS = {s.value: s for s in Severity}
BY_RULE = {
    "PE3": Kind.CREDENTIAL_ACCESS,
    "E2": Kind.CREDENTIAL_ACCESS,
    "SC3": Kind.HIDDEN_CODE,
    "SC4": Kind.DEPENDENCY,
}
BY_CATEGORY = {
    "Prompt Injection": Kind.PROMPT_INJECTION,
    "Anti-Refusal": Kind.PROMPT_INJECTION,
    "Memory Poisoning": Kind.PROMPT_INJECTION,
    "MCP Tool Poisoning": Kind.PROMPT_INJECTION,
    "Data Exfiltration": Kind.DATA_THEFT,
    "Agent Snooping": Kind.DATA_THEFT,
    "Supply Chain": Kind.SUPPLY_CHAIN,
    "Dangerous Code Execution": Kind.CODE_EXECUTION,
    "Privilege Escalation": Kind.PERMISSIONS,
    "MCP Least Privilege": Kind.PERMISSIONS,
    "Excessive Agency": Kind.PERMISSIONS,
}


def parse(answer: Any, job: Job) -> Answer:
    result = Answer()
    for issue in answer["issues"]:
        place = issue.get("location") or {}
        rule, category = str(issue["id"]), str(issue.get("category", ""))
        level = severity(issue.get("severity"), LEVELS)
        # For some rules SkillSpector repeats the title here, which is not something it read in the file.
        quote = issue.get("finding") if issue.get("finding") != issue.get("pattern") else ""
        kind = BY_RULE.get(rule) or BY_CATEGORY.get(category, Kind.OTHER)
        result.findings.append(
            Finding(
                kind=kind,
                title=issue.get("pattern") or category,
                message=issue.get("explanation") or "",
                advice=issue.get("remediation") or "",
                severity=level,
                path=job.relative(place.get("file") or ""),
                line=place.get("start_line"),
                subject=issue.get("finding") or "" if kind is Kind.DEPENDENCY else "",
                evidence=quote or "",
                sources=[Source(engine=pins.SKILLSPECTOR.name, rule=rule, severity=level)],
            )
        )
    if any(f.sources[0].rule == "AE1" for f in result.findings):
        result.gaps.append("could only read part of a file that the skill uses")
    completeness = answer.get("analysis_completeness") or {}
    if not completeness.get("is_complete"):
        status = completeness.get("status", "unknown")
        result.gaps.append(
            f"did not finish every check (coverage {completeness.get('coverage_percent', '?')}%, {status})"
        )
    return result


class SkillSpector(Engine):
    pin = pins.SKILLSPECTOR
    revision = 3

    def check(self, job: Job) -> Answer:
        program = job.program(self.pin)
        done = run(
            [program, *START, "scan", str(job.snapshot.root), "--no-llm", "--format", "json"], job.work, 300
        )
        # Its exit code also says "risky", so the answer itself decides whether the run worked.
        if not done.out.strip():
            raise EngineFailure(f"stopped with an error: {last_line(done.err)}")
        answer = read_json(done.out)
        if not isinstance(answer, dict) or not answer.get("execution_successful"):
            raise EngineFailure("reported that its own run failed")
        return parse(answer, job)
